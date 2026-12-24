//! `spindle recover-synapse-rooms`: the rooms the joined-only cutover left
//! behind (#1306).

use std::process::ExitCode;

pub(super) const USAGE: &str = "usage: spindle recover-synapse-rooms plan <source-manifest> \
    --rooms <file> --output <private-bundle>";

/// `spindle recover-synapse-rooms plan <source-manifest> --rooms <file>
/// --output <private-bundle>`.
///
/// Reads the restored source, replays the selected rooms into a temporary
/// store beside the output, and writes the evidence to the output. It takes
/// no Spindle configuration, so it has no live store to open.
///
/// Environment: `SPINDLE_SYNAPSE_PASSWORD` (database password) and
/// `SPINDLE_SYNAPSE_SIGNING_KEY_FILE` (Synapse's signing key, of which only
/// the public half is used, to check this server's own signatures).
///
/// Exits 2 when the bundle is written and a room in it needs review.
pub(super) fn command() -> ExitCode {
    #[cfg(feature = "synapse-import")]
    {
        // A panic message can quote a value, and the values here are private.
        std::panic::set_hook(Box::new(|panic| {
            if let Some(place) = panic.location() {
                eprintln!(
                    "spindle: internal error at {}:{}",
                    place.file(),
                    place.line()
                );
            }
        }));
        let arguments: Vec<String> = std::env::args().skip(2).collect();
        // The postgres client runs a runtime of its own, which must not
        // start inside this one.
        match std::thread::spawn(move || plan(&arguments)).join() {
            Ok(Ok(code)) => code,
            Ok(Err(message)) => {
                eprintln!("{message}");
                ExitCode::FAILURE
            }
            Err(_) => ExitCode::FAILURE,
        }
    }
    #[cfg(not(feature = "synapse-import"))]
    {
        eprintln!("spindle: rebuild with --features synapse-import to use this command");
        ExitCode::FAILURE
    }
}

/// The three paths of `plan`, or `None` when the arguments are wrong.
#[cfg(feature = "synapse-import")]
fn paths(arguments: &[String]) -> Option<[&std::path::Path; 3]> {
    let (command, rest) = arguments.split_first()?;
    if command != "plan" {
        return None;
    }
    let (mut manifest, mut rooms, mut output) = (None, None, None);
    let mut rest = rest.iter();
    while let Some(argument) = rest.next() {
        let (slot, value) = match argument.as_str() {
            "--rooms" => (&mut rooms, rest.next()?),
            "--output" => (&mut output, rest.next()?),
            flag if flag.starts_with('-') => return None,
            _ => (&mut manifest, argument),
        };
        if slot.replace(std::path::Path::new(value)).is_some() {
            return None;
        }
    }
    Some([manifest?, rooms?, output?])
}

/// The error is a whole message. No message repeats an argument: a room ID
/// given where a file belongs would otherwise reach the log.
#[cfg(feature = "synapse-import")]
fn plan(arguments: &[String]) -> Result<ExitCode, String> {
    use spindle_server::import::synapse::postgres::Reader;
    use spindle_server::import::synapse::recover::{self, Class};

    let [manifest, rooms, output] = paths(arguments).ok_or_else(|| USAGE.to_owned())?;
    let read = |what: &str, path: &std::path::Path| {
        std::fs::read_to_string(path)
            .map_err(|error| format!("spindle: cannot read {what}: {}", error.kind()))
    };
    let failed = |error: recover::Error| format!("spindle: {error}");
    let manifest =
        recover::parse_manifest(&read("the source manifest", manifest)?).map_err(failed)?;
    let rooms = recover::parse_rooms(&read("the room selection", rooms)?).map_err(failed)?;
    recover::refuse_existing(output).map_err(failed)?;
    let signing_key = std::env::var_os("SPINDLE_SYNAPSE_SIGNING_KEY_FILE")
        .map(|path| read("the Synapse signing key file", path.as_ref()))
        .transpose()?;

    let password = std::env::var("SPINDLE_SYNAPSE_PASSWORD").ok();
    let mut source =
        Reader::connect_no_tls(&manifest.postgres, password.as_deref()).map_err(|error| {
            format!(
                "spindle: cannot connect to the source: {}",
                recover::Error::from(error)
            )
        })?;
    let mut snapshot = source.snapshot().map_err(|error| failed(error.into()))?;
    let bundle = recover::plan(
        &manifest,
        &rooms,
        signing_key.as_deref(),
        &mut snapshot,
        recover::parent_of(output),
    )
    .map_err(failed)?;
    recover::write_bundle(output, &bundle).map_err(failed)?;

    let review = bundle.count(Class::NeedsReview);
    println!(
        "recovery plan: rooms={} archived={} pending_invite={} custody_only={} needs_review={review}",
        bundle.rooms.len(),
        bundle.count(Class::Archived),
        bundle.count(Class::PendingInvite),
        bundle.count(Class::CustodyOnly),
    );
    println!("the bundle is private: it names rooms, users and events");
    Ok(if review == 0 {
        ExitCode::SUCCESS
    } else {
        eprintln!("spindle: {review} room(s) need review; the bundle says why");
        ExitCode::from(2)
    })
}

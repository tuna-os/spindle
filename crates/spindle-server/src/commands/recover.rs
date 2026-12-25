//! `spindle recover-synapse-rooms`: the rooms the joined-only cutover left
//! behind: the plan (#1306) and its application (#1310).

use std::process::ExitCode;

pub(super) const USAGE: &str = "usage: spindle recover-synapse-rooms plan <source-manifest> \
    --rooms <file> --output <private-bundle>\n       \
    spindle recover-synapse-rooms apply <config> <private-bundle> \
    --source <source-manifest> --checkpoint <private-report>\n\
    apply needs the server stopped; plan does not";

/// `spindle recover-synapse-rooms plan|apply`.
///
/// Environment, for both: `SPINDLE_SYNAPSE_PASSWORD` (database password) and
/// `SPINDLE_SYNAPSE_SIGNING_KEY_FILE` (Synapse's signing key, of which only
/// the public half is used, to check this server's own signatures).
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
        match std::thread::spawn(move || run(&arguments)).join() {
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

/// The paths given for `positional` arguments and then for `flags`, or `None`
/// when they are not exactly those.
#[cfg(feature = "synapse-import")]
fn paths<'a, const N: usize>(
    arguments: &'a [String],
    positional: usize,
    flags: &[&str],
) -> Option<[&'a std::path::Path; N]> {
    let mut found = [None; N];
    let mut next = 0;
    let mut rest = arguments.iter();
    while let Some(argument) = rest.next() {
        let (slot, value) = if argument.starts_with('-') {
            let flag = flags.iter().position(|flag| flag == argument)?;
            (positional + flag, rest.next()?)
        } else if next < positional {
            next += 1;
            (next - 1, argument)
        } else {
            return None;
        };
        if found[slot]
            .replace(std::path::Path::new(value.as_str()))
            .is_some()
        {
            return None;
        }
    }
    let paths: Option<Vec<_>> = found.into_iter().collect();
    paths?.try_into().ok()
}

#[cfg(feature = "synapse-import")]
fn run(arguments: &[String]) -> Result<ExitCode, String> {
    match arguments.split_first() {
        Some((command, rest)) if command == "plan" => plan(rest),
        Some((command, rest)) if command == "apply" => apply(rest),
        _ => Err(USAGE.to_owned()),
    }
}

// No message repeats an argument: a room ID given where a file belongs would
// otherwise reach the log.

#[cfg(feature = "synapse-import")]
fn read(what: &str, path: &std::path::Path) -> Result<String, String> {
    std::fs::read_to_string(path)
        .map_err(|error| format!("spindle: cannot read {what}: {}", error.kind()))
}

#[cfg(feature = "synapse-import")]
#[allow(clippy::needless_pass_by_value, reason = "used in map_err")]
fn failed(error: spindle_server::import::synapse::recover::Error) -> String {
    format!("spindle: {error}")
}

#[cfg(feature = "synapse-import")]
fn signing_key() -> Result<Option<String>, String> {
    std::env::var_os("SPINDLE_SYNAPSE_SIGNING_KEY_FILE")
        .map(|path| read("the Synapse signing key file", path.as_ref()))
        .transpose()
}

#[cfg(feature = "synapse-import")]
fn connect(
    manifest: &spindle_server::import::synapse::recover::SourceManifest,
) -> Result<spindle_server::import::synapse::postgres::Reader, String> {
    let password = std::env::var("SPINDLE_SYNAPSE_PASSWORD").ok();
    spindle_server::import::synapse::postgres::Reader::connect_no_tls(
        &manifest.postgres,
        password.as_deref(),
    )
    .map_err(|error| {
        format!(
            "spindle: cannot connect to the source: {}",
            spindle_server::import::synapse::recover::Error::from(error)
        )
    })
}

/// Install the archived rooms of a bundle that the target does not have.
///
/// The store lets one process open it, so a running server is refused, and a
/// server cannot start before this ends.
///
/// Exits 2 when the run is complete and an archived room was not installed.
#[cfg(feature = "synapse-import")]
fn apply(arguments: &[String]) -> Result<ExitCode, String> {
    use spindle_server::import::synapse::recover::{
        self,
        apply::{self, Apply, Outcome, Stage},
    };

    let [config, bundle, manifest, checkpoint] =
        paths(arguments, 2, &["--source", "--checkpoint"]).ok_or_else(|| USAGE.to_owned())?;
    // The error of the parser quotes the line, which can hold a secret.
    let config = spindle_server::Config::load(config)
        .map_err(|_| "spindle: the configuration cannot be loaded".to_owned())?;
    let bundle = apply::parse_bundle(&read("the bundle", bundle)?).map_err(failed)?;
    let manifest =
        recover::parse_manifest(&read("the source manifest", manifest)?).map_err(failed)?;
    apply::check_report_path(checkpoint).map_err(failed)?;
    let signing_key = signing_key()?;

    // Opening makes a store where there is none, and that would be a wrong
    // path rather than a target.
    if !std::fs::read_dir(&config.storage.path).is_ok_and(|mut entries| entries.next().is_some()) {
        return Err("spindle: there is no store at the configured storage path".to_owned());
    }
    let store = spindle_store::FjallStore::open(&config.storage.path).map_err(|_| {
        "spindle: cannot open the target store; stop the server, which holds it while it runs"
            .to_owned()
    })?;
    let store = std::sync::Arc::new(store);

    let mut source = connect(&manifest)?;
    let mut snapshot = source.snapshot().map_err(|error| failed(error.into()))?;
    let mut writing = false;
    let report = Apply {
        bundle: &bundle,
        manifest: &manifest,
        server_name: &config.server.name,
        signing_key: signing_key.as_deref(),
        snapshot: &mut snapshot,
        store: &store,
        work_parent: recover::parent_of(checkpoint),
        batch: None,
    }
    .run(&mut |stage| match stage {
        Stage::Checked(report) => {
            apply::write_report(checkpoint, report)?;
            writing = report.count(Outcome::Pending) > 0;
            Ok(())
        }
        Stage::Batch => Ok(()),
        Stage::Completed(report) => apply::write_report(checkpoint, report),
    })
    .map_err(|error| {
        let error = failed(error);
        if writing {
            format!(
                "{error}\nspindle: a room can be unfinished; do not start the server, \
                 and run the same command again"
            )
        } else {
            error
        }
    })?;

    let refused = report.count(Outcome::NeedsCoalescing) + report.count(Outcome::Conflict);
    println!(
        "recovery apply: rooms={} installed={} already_applied={} needs_coalescing={} \
         conflict={} not_archived={}",
        report.rooms.len(),
        report.count(Outcome::Installed),
        report.count(Outcome::AlreadyApplied),
        report.count(Outcome::NeedsCoalescing),
        report.count(Outcome::Conflict),
        report.count(Outcome::NotArchived),
    );
    println!(
        "local users without an account={} deactivated={}",
        report.users(|room| &room.missing_users),
        report.users(|room| &room.deactivated_users),
    );
    println!("the report is private: it names rooms and users");
    Ok(if refused == 0 {
        ExitCode::SUCCESS
    } else {
        eprintln!("spindle: {refused} archived room(s) were not installed; the report says why");
        ExitCode::from(2)
    })
}

/// Read the restored source, replay the selected rooms into a temporary
/// store beside the output, and write the evidence to the output. It takes no
/// Spindle configuration, so it has no live store to open.
///
/// Exits 2 when the bundle is written and a room in it needs review.
#[cfg(feature = "synapse-import")]
fn plan(arguments: &[String]) -> Result<ExitCode, String> {
    use spindle_server::import::synapse::recover::{self, Class};

    let [manifest, rooms, output] =
        paths(arguments, 1, &["--rooms", "--output"]).ok_or_else(|| USAGE.to_owned())?;
    let manifest =
        recover::parse_manifest(&read("the source manifest", manifest)?).map_err(failed)?;
    let rooms = recover::parse_rooms(&read("the room selection", rooms)?).map_err(failed)?;
    recover::refuse_existing(output).map_err(failed)?;
    let signing_key = signing_key()?;

    let mut source = connect(&manifest)?;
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

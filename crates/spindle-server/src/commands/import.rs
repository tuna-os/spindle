//! Offline imports from another homeserver: Synapse, a Synapse rehearsal and MAS.

use std::process::ExitCode;

/// Split a comma-separated command-line list, dropping empty entries.
#[cfg(feature = "synapse-import")]
fn rehearsal_list(argument: &str) -> Vec<String> {
    let mut items: Vec<String> = argument
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_owned)
        .collect();
    items.sort_unstable();
    items.dedup();
    items
}

/// The disposable login password for one rehearsal user.
///
/// `SPINDLE_REHEARSAL_PASSWORD_DIR` names a directory holding one file per
/// localpart (a mounted Kubernetes Secret, say), so each user keeps a
/// distinct password. Without it, `SPINDLE_REHEARSAL_PASSWORD` is used for
/// every user.
#[cfg(feature = "synapse-import")]
fn rehearsal_password(localpart: &str) -> Result<String, String> {
    let password = if let Ok(dir) = std::env::var("SPINDLE_REHEARSAL_PASSWORD_DIR") {
        let path = std::path::Path::new(&dir).join(localpart);
        std::fs::read_to_string(&path)
            .map_err(|error| format!("cannot read {}: {error}", path.display()))?
            .trim_end_matches(['\r', '\n'])
            .to_owned()
    } else {
        std::env::var("SPINDLE_REHEARSAL_PASSWORD").map_err(|_| {
            "set SPINDLE_REHEARSAL_PASSWORD or SPINDLE_REHEARSAL_PASSWORD_DIR \
             for the disposable local logins"
                .to_owned()
        })?
    };
    if password.is_empty() {
        return Err(format!("the rehearsal password for {localpart} is empty"));
    }
    Ok(password)
}

/// `spindle import-mas <config> --mas-database <postgres> [--mas-config
/// <file>] [--dry-run]` -- carry MAS's accounts into the built-in provider
/// (#797); see `import_mas`. `None` for any other command.
pub(super) fn mas_import_command() -> Option<ExitCode> {
    if std::env::args().nth(1).as_deref() != Some("import-mas") {
        return None;
    }
    #[cfg(feature = "mas-import")]
    {
        let arguments: Vec<String> = std::env::args().skip(2).collect();
        // The postgres client runs a runtime of its own, which must not
        // start inside this one.
        Some(
            if let Ok(code) = std::thread::spawn(move || import_mas(&arguments)).join() {
                code
            } else {
                eprintln!("spindle: MAS import worker panicked");
                ExitCode::FAILURE
            },
        )
    }
    #[cfg(not(feature = "mas-import"))]
    {
        eprintln!("spindle: rebuild with --features mas-import to use this command");
        Some(ExitCode::FAILURE)
    }
}

#[cfg(feature = "mas-import")]
const IMPORT_MAS_USAGE: &str = "usage: spindle import-mas <config> --mas-database <postgres> \
    [--mas-config <MAS config.yaml>] [--dry-run]";

/// `spindle import-mas`: carry MAS's users, passwords, addresses, upstream
/// links, admin flags and locks into the store (#797), offline.
///
/// * `--mas-database`: MAS's `PostgreSQL`, as a URL or key=value string.
///   The password may come from `SPINDLE_MAS_DB_PASSWORD` instead.
/// * `--mas-config`: the `config.yaml` MAS runs with. Its
///   `passwords.schemes` say how each stored hash was made, secrets
///   (peppers) included; without it MAS's default scheme is assumed.
/// * `--dry-run`: decide and count everything, write nothing.
///
/// The JSON report goes to stdout. The exit is non-zero when anything MAS
/// has was refused, so a script can tell a clean import from one that
/// needs a look.
#[cfg(feature = "mas-import")]
fn import_mas(arguments: &[String]) -> ExitCode {
    use spindle_server::import::mas;
    let mut positional = Vec::new();
    let (mut database, mut mas_config, mut dry_run) = (None, None, false);
    let mut rest = arguments.iter();
    while let Some(argument) = rest.next() {
        match argument.as_str() {
            "--mas-database" => database = rest.next(),
            "--mas-config" => mas_config = rest.next(),
            "--dry-run" => dry_run = true,
            _ => positional.push(argument),
        }
    }
    let ([config_path], Some(database)) = (positional.as_slice(), database) else {
        eprintln!("{IMPORT_MAS_USAGE}");
        return ExitCode::FAILURE;
    };
    let schemes = match mas_config {
        Some(path) => match std::fs::read_to_string(path)
            .map_err(|error| format!("{path}: {error}"))
            .and_then(|yaml| mas::Schemes::from_mas_config(&yaml))
        {
            Ok(schemes) => schemes,
            Err(error) => {
                eprintln!("spindle: {error}");
                return ExitCode::FAILURE;
            }
        },
        None => mas::Schemes::default(),
    };
    let Some((store, config)) = super::shared::open_store_with_config(config_path) else {
        return ExitCode::FAILURE;
    };
    let password = std::env::var("SPINDLE_MAS_DB_PASSWORD").ok();
    let snapshot = match mas::postgres::connect_no_tls(database, password.as_deref())
        .and_then(|mut client| mas::postgres::read(&mut client))
    {
        Ok(snapshot) => snapshot,
        Err(error) => {
            eprintln!("spindle: {error}");
            return ExitCode::FAILURE;
        }
    };
    let report = match mas::apply(&store, &config, &snapshot, &schemes, dry_run) {
        Ok(report) => report,
        Err(error) => {
            eprintln!("spindle: MAS import stopped: {error}; run it again to continue");
            return ExitCode::FAILURE;
        }
    };
    match serde_json::to_string_pretty(&report) {
        Ok(text) => println!("{text}"),
        Err(error) => {
            eprintln!("spindle: {error}");
            return ExitCode::FAILURE;
        }
    }
    if dry_run {
        eprintln!("spindle: dry run, nothing written");
    }
    if report.refused.is_empty() {
        ExitCode::SUCCESS
    } else {
        eprintln!(
            "spindle: {} item(s) refused; see \"refused\" in the report",
            report.refused.len()
        );
        ExitCode::FAILURE
    }
}

#[cfg(feature = "synapse-import")]
const IMPORT_USAGE: &str = "usage: spindle import-synapse <config> <postgres-config> \
    [--media <synapse media_store_path>] [--checkpoint <file>] [--dry-run] [--no-validate] \
    [--rooms <id>,...] [--users <id>,...] [--exclude-rooms <file>] [--allow-nonempty] \
    [--catch-up] [--validate-only]";

/// The full Synapse import (#240, #563).
///
/// Options:
///
/// * `--media <dir>`: Synapse's `media_store_path`, read-only. Without it
///   media is skipped and the report says so.
/// * `--checkpoint <file>`: the restart checkpoint and final JSON report.
///   Defaults to `<storage.path>.synapse-import.json`. Running the same
///   command again resumes from it.
/// * `--dry-run`: read, plan and compare every room, and write nothing.
/// * `--no-validate`: skip the read-back check of the written store.
/// * `--rooms`, `--users`: import only these (comma-separated).
/// * `--exclude-rooms <file>`: one `<room_id> <reason>` per line.
/// * `--allow-nonempty`: import into a store that already holds data and
///   has no checkpoint of this run, such as a second, supplementary source.
/// * `--catch-up`: bring a store that holds an earlier import up to date
///   (ADR 0009). It needs the checkpoint of a completed base import and
///   fails if a notification moved after the base import's fence.
/// * `--validate-only`: check a finished import against Synapse again.
///
/// Environment: `SPINDLE_SYNAPSE_PASSWORD` (database password),
/// `SPINDLE_SYNAPSE_SIGNING_KEY_FILE` (Synapse's signing key), and
/// `SPINDLE_REHEARSAL_PASSWORD_DIR` (a known login password per localpart,
/// for test users only; every other account gets an unguessable one).
#[cfg(feature = "synapse-import")]
#[allow(clippy::too_many_lines)]
fn import_synapse(arguments: &[String]) -> ExitCode {
    use spindle_server::import::synapse::full;

    let (Some(config_path), Some(postgres)) = (arguments.first(), arguments.get(1)) else {
        eprintln!("{IMPORT_USAGE}");
        return ExitCode::FAILURE;
    };
    let mut media_root = None;
    let mut checkpoint = None;
    let mut dry_run = false;
    let mut validate = true;
    let mut validate_only = false;
    let mut allow_nonempty = false;
    let mut catch_up = false;
    let mut only_rooms = None;
    let mut only_users = None;
    let mut exclude_rooms = std::collections::BTreeMap::new();
    let mut rest = arguments[2..].iter();
    while let Some(flag) = rest.next() {
        let mut value = || rest.next().cloned();
        match flag.as_str() {
            "--dry-run" => dry_run = true,
            "--no-validate" => validate = false,
            "--validate-only" => validate_only = true,
            "--allow-nonempty" => allow_nonempty = true,
            "--catch-up" => catch_up = true,
            "--media" => media_root = value().map(std::path::PathBuf::from),
            "--checkpoint" => checkpoint = value().map(std::path::PathBuf::from),
            "--rooms" => {
                only_rooms = value().map(|list| rehearsal_list(&list).into_iter().collect());
            }
            "--users" => {
                only_users = value().map(|list| rehearsal_list(&list).into_iter().collect());
            }
            "--exclude-rooms" => {
                let Some(path) = value() else {
                    eprintln!("{IMPORT_USAGE}");
                    return ExitCode::FAILURE;
                };
                let text = match std::fs::read_to_string(&path) {
                    Ok(text) => text,
                    Err(error) => {
                        eprintln!("spindle: cannot read {path}: {error}");
                        return ExitCode::FAILURE;
                    }
                };
                for line in text.lines().map(str::trim) {
                    if line.is_empty() || line.starts_with('#') {
                        continue;
                    }
                    let (room_id, reason) =
                        line.split_once(char::is_whitespace).unwrap_or((line, ""));
                    exclude_rooms.insert(room_id.to_owned(), reason.trim().to_owned());
                }
            }
            other => {
                eprintln!("spindle: unknown option {other}\n{IMPORT_USAGE}");
                return ExitCode::FAILURE;
            }
        }
    }

    let config = match spindle_server::Config::load(config_path) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("spindle: cannot read {config_path}: {error}");
            return ExitCode::FAILURE;
        }
    };
    let checkpoint = checkpoint.unwrap_or_else(|| {
        let mut path = config.storage.path.clone().into_os_string();
        path.push(".synapse-import.json");
        std::path::PathBuf::from(path)
    });
    let previous = match full::load_checkpoint(&checkpoint) {
        Ok(previous) => previous,
        Err(error) => {
            eprintln!("spindle: {error}");
            return ExitCode::FAILURE;
        }
    };
    if let Some(previous) = &previous {
        eprintln!(
            "resuming from {}: {} phases and {} rooms done",
            checkpoint.display(),
            previous.phases_done.len(),
            previous.rooms.len()
        );
        if previous.dry_run != dry_run {
            eprintln!(
                "spindle: the checkpoint is from a {} run; remove it or match --dry-run",
                if previous.dry_run { "dry" } else { "writing" }
            );
            return ExitCode::FAILURE;
        }
    }
    let signing_key = match std::env::var("SPINDLE_SYNAPSE_SIGNING_KEY_FILE") {
        Ok(path) => match std::fs::read_to_string(&path) {
            Ok(source) => Some(source),
            Err(error) => {
                eprintln!("spindle: cannot read Synapse signing key file {path}: {error}");
                return ExitCode::FAILURE;
            }
        },
        Err(_) => None,
    };
    let password_dir = std::env::var("SPINDLE_REHEARSAL_PASSWORD_DIR").ok();

    let store = match spindle_store::FjallStore::open(&config.storage.path) {
        Ok(store) => std::sync::Arc::new(store),
        Err(error) => {
            eprintln!("spindle: cannot open the target store: {error}");
            return ExitCode::FAILURE;
        }
    };
    if previous.is_none() && !dry_run && !allow_nonempty {
        let marker = spindle_core::keys::store_marker();
        match spindle_store::ReadView::scan_prefix(store.as_ref(), &[]) {
            Ok(rows) if rows.iter().all(|(key, _)| *key == marker) => {}
            Ok(_) => {
                eprintln!(
                    "spindle: the target store holds data and there is no checkpoint at {}; \
                     use an empty store, or --allow-nonempty for a supplementary source",
                    checkpoint.display()
                );
                return ExitCode::FAILURE;
            }
            Err(error) => {
                eprintln!("spindle: cannot inspect the target store: {error}");
                return ExitCode::FAILURE;
            }
        }
    }

    let options = full::Options {
        server_name: config.server.name.clone(),
        checkpoint,
        media_root,
        only_rooms,
        only_users,
        exclude_rooms,
        dry_run,
        allow_nonempty,
        catch_up,
        signing_key,
        password_for: Box::new(move |localpart| {
            let dir = password_dir.as_ref()?;
            let password = std::fs::read_to_string(std::path::Path::new(dir).join(localpart))
                .ok()?
                .trim_end_matches(['\r', '\n'])
                .to_owned();
            (!password.is_empty()).then_some(password)
        }),
    };

    let database_password = std::env::var("SPINDLE_SYNAPSE_PASSWORD").ok();
    let mut source = match spindle_server::import::synapse::postgres::Reader::connect_no_tls(
        postgres,
        database_password.as_deref(),
    ) {
        Ok(source) => source,
        Err(error) => {
            eprintln!("spindle: cannot connect to Synapse PostgreSQL: {error}");
            return ExitCode::FAILURE;
        }
    };
    let mut snapshot = match source.snapshot() {
        Ok(snapshot) => snapshot,
        Err(error) => {
            eprintln!("spindle: cannot start Synapse snapshot: {error}");
            return ExitCode::FAILURE;
        }
    };
    let run = if validate_only {
        previous.ok_or_else(|| {
            full::Error::Checkpoint(
                "--validate-only needs the checkpoint of a finished import".to_owned(),
            )
        })
    } else {
        full::run(
            &options,
            &mut snapshot,
            &store,
            spindle_server::blobs_for(&config),
            previous,
        )
    };
    let mut report = match run {
        Ok(report) => report,
        Err(error) => {
            eprintln!(
                "spindle: import stopped: {error}\nrun the same command again to resume from {}",
                options.checkpoint.display()
            );
            return ExitCode::FAILURE;
        }
    };
    if validate
        && !dry_run
        && let Err(error) = full::validate(
            &options,
            &mut snapshot,
            &store,
            spindle_server::blobs_for(&config),
            &mut report,
        )
    {
        eprintln!("spindle: validation stopped: {error}");
        return ExitCode::FAILURE;
    }
    println!(
        "import {}: rooms={} excluded_rooms={} events={} seconds={:.0} report={}",
        if dry_run { "dry run" } else { "done" },
        report.rooms.len(),
        report.excluded_rooms.len(),
        report
            .rooms
            .values()
            .map(|room| room.imported_events)
            .sum::<u64>(),
        report.seconds,
        options.checkpoint.display()
    );
    for (name, domain) in &report.domains {
        println!(
            "  {name}: source={} imported={} skipped={:?}",
            domain.source, domain.imported, domain.skipped
        );
    }
    for (room_id, excluded) in &report.excluded_rooms {
        println!(
            "  excluded {room_id} (v{}): {}",
            excluded.version, excluded.reason
        );
    }
    let clean = report.validation.as_ref().is_none_or(|validation| {
        validation.rooms_divergent.is_empty()
            && validation.rooms_short.is_empty()
            && validation.sample_mismatches.is_empty()
            && validation
                .domains
                .values()
                .all(|(_, mismatches)| mismatches.is_empty())
    });
    if clean {
        ExitCode::SUCCESS
    } else {
        eprintln!("spindle: validation found mismatches; see the report");
        ExitCode::from(2)
    }
}

/// Build an isolated cutover rehearsal from live Synapse.
///
/// `room_ids` and `user_ids` are comma-separated lists. Every room is read
/// and validated, then persisted; every user gets their recovery material
/// (account data, device and cross-signing keys, signatures, key backup)
/// and a disposable local login. All reads come from one source snapshot,
/// and nothing is written until every read has succeeded.
#[cfg(feature = "synapse-import")]
#[allow(clippy::too_many_lines)]
fn import_synapse_rehearsal(
    config_path: &str,
    postgres: &str,
    room_ids: &str,
    user_ids: &str,
) -> ExitCode {
    let config = match spindle_server::Config::load(config_path) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("spindle: cannot read {config_path}: {error}");
            return ExitCode::FAILURE;
        }
    };
    let room_ids = rehearsal_list(room_ids);
    let user_ids = rehearsal_list(user_ids);
    if room_ids.is_empty() || user_ids.is_empty() {
        eprintln!("spindle: name at least one room and one user");
        return ExitCode::FAILURE;
    }
    let mut users = Vec::with_capacity(user_ids.len());
    for user_id in &user_ids {
        let Some((localpart, domain)) = user_id
            .strip_prefix('@')
            .and_then(|user| user.split_once(':'))
        else {
            eprintln!("spindle: {user_id:?} is not a Matrix user ID");
            return ExitCode::FAILURE;
        };
        if domain != config.server.name {
            eprintln!(
                "spindle: {user_id} does not belong to configured server {}",
                config.server.name
            );
            return ExitCode::FAILURE;
        }
        match rehearsal_password(localpart) {
            Ok(password) => users.push((user_id.clone(), localpart.to_owned(), password)),
            Err(error) => {
                eprintln!("spindle: {error}");
                return ExitCode::FAILURE;
            }
        }
    }

    let store = match spindle_store::FjallStore::open(&config.storage.path) {
        Ok(store) => std::sync::Arc::new(store),
        Err(error) => {
            eprintln!("spindle: cannot open rehearsal store: {error}");
            return ExitCode::FAILURE;
        }
    };
    let marker = spindle_core::keys::store_marker();
    match spindle_store::ReadView::scan_prefix(store.as_ref(), &[]) {
        Ok(rows) if rows.iter().all(|(key, _)| *key == marker) => {}
        Ok(rows) => {
            let existing = rows.iter().filter(|(key, _)| *key != marker).count();
            eprintln!("spindle: rehearsal target holds {existing} rows; use an empty storage path");
            return ExitCode::FAILURE;
        }
        Err(error) => {
            eprintln!("spindle: cannot inspect rehearsal store: {error}");
            return ExitCode::FAILURE;
        }
    }

    let database_password = std::env::var("SPINDLE_SYNAPSE_PASSWORD").ok();
    let mut source = match spindle_server::import::synapse::postgres::Reader::connect_no_tls(
        postgres,
        database_password.as_deref(),
    ) {
        Ok(source) => source,
        Err(error) => {
            eprintln!("spindle: cannot connect to Synapse PostgreSQL: {error}");
            return ExitCode::FAILURE;
        }
    };
    let mut snapshot = match source.snapshot() {
        Ok(snapshot) => snapshot,
        Err(error) => {
            eprintln!("spindle: cannot start Synapse snapshot: {error}");
            return ExitCode::FAILURE;
        }
    };

    // Read everything first, so a bad room or user fails the run while the
    // target store is still empty and the run can simply be repeated.
    let mut sources = Vec::with_capacity(room_ids.len());
    for room_id in &room_ids {
        let source_room = match snapshot.read_room(room_id) {
            Ok(room) => room,
            Err(error) => {
                eprintln!("spindle: cannot read source room {room_id}: {error}");
                return ExitCode::FAILURE;
            }
        };
        let bodies = match snapshot.event_bodies(room_id) {
            Ok(bodies) => bodies,
            Err(error) => {
                eprintln!("spindle: cannot read event bodies of {room_id}: {error}");
                return ExitCode::FAILURE;
            }
        };
        sources.push((source_room, bodies));
    }
    let mut recoveries = Vec::with_capacity(users.len());
    for (user_id, _, _) in &users {
        match snapshot.recovery_data(user_id) {
            Ok(recovery) => recoveries.push(recovery),
            Err(error) => {
                eprintln!("spindle: cannot read recovery data of {user_id}: {error}");
                return ExitCode::FAILURE;
            }
        }
    }

    if let Ok(path) = std::env::var("SPINDLE_SYNAPSE_SIGNING_KEY_FILE") {
        let source = match std::fs::read_to_string(&path) {
            Ok(source) => source,
            Err(error) => {
                eprintln!("spindle: cannot read Synapse signing key file {path}: {error}");
                return ExitCode::FAILURE;
            }
        };
        if let Err(error) =
            spindle_server::signing::ServerKey::install_synapse(store.as_ref(), &source)
        {
            eprintln!("spindle: cannot install Synapse signing key: {error}");
            return ExitCode::FAILURE;
        }
    }

    let rooms =
        spindle_server::rooms::Rooms::new(std::sync::Arc::clone(&store), &config.server.name);
    for (source_room, bodies) in &sources {
        match spindle_server::import::persist_rehearsal(&rooms, source_room, bodies) {
            Ok(outcome) => println!(
                "room {}: room_events={}",
                source_room.room_id, outcome.imported
            ),
            Err(error) => {
                eprintln!(
                    "spindle: room rehearsal failed for {}: {error}",
                    source_room.room_id
                );
                return ExitCode::FAILURE;
            }
        }
    }
    let account_data =
        spindle_server::account_data::AccountData::new(std::sync::Arc::clone(&store));
    let devices = spindle_server::devices::Devices::new(std::sync::Arc::clone(&store));
    let backups = spindle_server::backups::Backups::new(std::sync::Arc::clone(&store));
    let accounts = spindle_server::accounts::Accounts::new(store.as_ref(), &config.server.name);
    for (recovery, (user_id, localpart, password)) in recoveries.iter().zip(&users) {
        let recovered = match spindle_server::import::synapse::recovery::restore(
            recovery,
            &account_data,
            &devices,
            &backups,
        ) {
            Ok(outcome) => outcome,
            Err(error) => {
                eprintln!("spindle: recovery-data rehearsal failed for {user_id}: {error}");
                return ExitCode::FAILURE;
            }
        };
        if let Err(error) = accounts.register(localpart, password) {
            eprintln!("spindle: cannot create disposable login for {user_id}: {error}");
            return ExitCode::FAILURE;
        }
        println!(
            "user {user_id}: account_data={} device_keys={} cross_signing_keys={} \
             signatures={} skipped_signatures={} backup_versions={} backup_sessions={}",
            recovered.account_data,
            recovered.device_keys,
            recovered.cross_signing_keys,
            recovered.signatures,
            recovered.skipped_signatures,
            recovered.backup_versions,
            recovered.backup_sessions
        );
    }
    if let Err(error) =
        spindle_store::Store::sync(store.as_ref(), spindle_store::Durability::Strict)
    {
        eprintln!("spindle: cannot sync rehearsal store: {error}");
        return ExitCode::FAILURE;
    }

    println!(
        "rehearsal ready: rooms={} users={}",
        room_ids.len(),
        user_ids.len()
    );
    println!(
        "rehearsal only: no media, remote cached keys, receipts, pushers, or federation cutover"
    );
    ExitCode::SUCCESS
}

/// `spindle import-synapse <config> <postgres-config> [options]` -- the
/// full import (#240, #563). See `import_synapse` for the options.
pub(super) fn synapse_command() -> ExitCode {
    #[cfg(feature = "synapse-import")]
    {
        let arguments: Vec<String> = std::env::args().skip(2).collect();
        if let Ok(code) = std::thread::spawn(move || import_synapse(&arguments)).join() {
            code
        } else {
            eprintln!("spindle: Synapse import worker panicked");
            ExitCode::FAILURE
        }
    }
    #[cfg(not(feature = "synapse-import"))]
    {
        eprintln!("spindle: rebuild with --features synapse-import to use this command");
        ExitCode::FAILURE
    }
}

/// `spindle import-synapse-rehearsal <config> <postgres-config> <room-ids>
/// <user-ids>`.
pub(super) fn rehearsal_command() -> ExitCode {
    #[cfg(feature = "synapse-import")]
    {
        let (Some(config_path), Some(postgres), Some(room_id), Some(user_id)) = (
            std::env::args().nth(2),
            std::env::args().nth(3),
            std::env::args().nth(4),
            std::env::args().nth(5),
        ) else {
            eprintln!(
                "usage: spindle import-synapse-rehearsal \
                 <config> <postgres-config> <room-id>[,<room-id>...] \
                 <user-id>[,<user-id>...]"
            );
            return ExitCode::FAILURE;
        };
        if let Ok(code) = std::thread::spawn(move || {
            import_synapse_rehearsal(&config_path, &postgres, &room_id, &user_id)
        })
        .join()
        {
            code
        } else {
            eprintln!("spindle: Synapse rehearsal worker panicked");
            ExitCode::FAILURE
        }
    }
    #[cfg(not(feature = "synapse-import"))]
    {
        eprintln!("spindle: rebuild with --features synapse-import to use this command");
        ExitCode::FAILURE
    }
}

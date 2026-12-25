//! The command-line commands of the `spindle` binary.
//!
//! `dispatch` is the one routing table. Every command here runs offline,
//! against the store with the server stopped (fjall holds a directory lock),
//! except `prune-snapshots` and `recover-synapse-rooms plan`, which never open it,
//! `issue-admin-token` and `revoke-admin-token`, which ask the running server,
//! and `help` and `--version`, which need nothing. `help` holds the list of commands: an
//! argument that is not in it is a config path, for which `main` starts the
//! server, or a mistake, which is refused.

mod admin;
#[cfg(unix)]
mod admin_token;
mod backup;
mod help;
mod import;
mod maintenance;
mod recover;
mod sfu;
mod shared;

use std::process::ExitCode;

/// Run the command the first argument names. `None` means it names none, so
/// the caller serves.
pub(crate) async fn dispatch() -> Option<ExitCode> {
    let command = std::env::args().nth(1)?;
    if let Some(listed) = help::find(&command) {
        // Wherever it stands, and before the command sees it: several take
        // any word as a file name, and `backup` would write to `--help`.
        if std::env::args()
            .skip(2)
            .any(|argument| help::is_help_flag(&argument))
        {
            help::print_command(listed);
            return Some(ExitCode::SUCCESS);
        }
    }
    match command.as_str() {
        "--version" | "-V" => {
            println!("spindle {}", spindle_server::VERSION);
            Some(ExitCode::SUCCESS)
        }
        "help" | "--help" | "-h" => Some(help::help_command(std::env::args().nth(2).as_deref())),
        name if help::find(name).is_none() => {
            (!help::is_config_path(name)).then(|| help::refuse(name))
        }
        "import-synapse" => Some(import::synapse_command()),
        "import-synapse-rehearsal" => Some(import::rehearsal_command()),
        "recover-synapse-rooms" => Some(recover::command()),
        "import-mas" => import::mas_import_command(),
        "promote-admin" => Some(admin::promote_admin_command()),
        #[cfg(unix)]
        "issue-admin-token" => Some(admin_token::issue_command()),
        #[cfg(unix)]
        "revoke-admin-token" => Some(admin_token::revoke_command()),
        "sfu" => Some(sfu::sfu_command().await),
        "backup" => Some(backup::backup_command()),
        "restore" => Some(backup::restore_command().await),
        "verify-media" => Some(backup::verify_media_command().await),
        _ => admin::credential_command()
            .or_else(admin::identity_command)
            .or_else(maintenance::command),
    }
}

//! The command-line commands of the `spindle` binary.
//!
//! `dispatch` is the one routing table. Every command here runs offline,
//! against the store with the server stopped (fjall holds a directory lock),
//! except `sfu`, which also reads the store, `issue-admin-token` and
//! `revoke-admin-token`, which ask the running server, and `--version`,
//! which needs nothing. A command that is not named
//! here is not a command, and `main` starts the server.

mod admin;
#[cfg(unix)]
mod admin_token;
mod backup;
mod import;
mod maintenance;
mod sfu;
mod shared;

use std::process::ExitCode;

/// Run the command the first argument names. `None` means it names none, so
/// the caller serves.
pub(crate) async fn dispatch() -> Option<ExitCode> {
    let command = std::env::args().nth(1)?;
    match command.as_str() {
        "--version" | "-V" => {
            println!("spindle {}", spindle_server::VERSION);
            Some(ExitCode::SUCCESS)
        }
        "import-synapse" => Some(import::synapse_command()),
        "import-synapse-rehearsal" => Some(import::rehearsal_command()),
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
        _ => admin::credential_command().or_else(maintenance::command),
    }
}

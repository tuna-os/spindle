//! What the binary says about itself: `spindle help`, `spindle <command>
//! --help`, and the refusal of a first argument that means nothing.

use std::path::Path;
use std::process::ExitCode;

#[cfg(unix)]
use super::admin_token;
use super::{admin, backup, import, maintenance, recover, sfu};

/// The state a command needs the server in.
#[derive(Clone, Copy)]
enum Server {
    /// The command opens the store, and fjall lets one process hold it.
    Stopped,
    /// The command asks the server to do the work.
    #[cfg(unix)]
    Running,
    Any,
}

/// One command as the help shows it.
pub(super) struct Command {
    name: &'static str,
    /// One sentence with no full stop, for the list and the command's own help.
    summary: &'static str,
    server: Server,
    /// The text the command itself prints when its arguments are wrong.
    usage: &'static str,
    /// The cargo feature this build lacks and the command needs.
    missing_feature: Option<&'static str>,
}

const fn offline(name: &'static str, summary: &'static str, usage: &'static str) -> Command {
    Command {
        name,
        summary,
        server: Server::Stopped,
        usage,
        missing_feature: None,
    }
}

const NO_MAS: Option<&str> = if cfg!(feature = "mas-import") {
    None
} else {
    Some("mas-import")
};
const NO_SYNAPSE: Option<&str> = if cfg!(feature = "synapse-import") {
    None
} else {
    Some("synapse-import")
};

/// Every command. `dispatch` runs nothing that is not here, so a new command
/// cannot work and stay out of the help.
const COMMANDS: &[Command] = &[
    offline(
        "backup",
        "Write the store to a backup file, without media",
        backup::BACKUP_USAGE,
    ),
    offline(
        "gc",
        "Delete state-trie nodes that no stored record reaches",
        maintenance::GC_USAGE,
    ),
    Command {
        missing_feature: NO_MAS,
        ..offline(
            "import-mas",
            "Import accounts from a Matrix Authentication Service database",
            import::IMPORT_MAS_USAGE,
        )
    },
    Command {
        missing_feature: NO_SYNAPSE,
        ..offline(
            "import-synapse",
            "Import a Synapse PostgreSQL database",
            import::IMPORT_USAGE,
        )
    },
    Command {
        missing_feature: NO_SYNAPSE,
        ..offline(
            "import-synapse-rehearsal",
            "Copy some Synapse rooms and users into a throwaway store",
            import::REHEARSAL_USAGE,
        )
    },
    #[cfg(unix)]
    Command {
        server: Server::Running,
        ..offline(
            "issue-admin-token",
            "Print a short-lived admin API token for an admin account",
            admin_token::ISSUE_USAGE,
        )
    },
    offline(
        "issue-reset-link",
        "Print a single-use password-reset link for an account",
        admin::RESET_LINK_USAGE,
    ),
    offline(
        "link-identity",
        "Link an account to an upstream OIDC identity",
        admin::LINK_IDENTITY_USAGE,
    ),
    offline(
        "list-identities",
        "List the upstream OIDC identities of an account",
        admin::LIST_IDENTITIES_USAGE,
    ),
    offline(
        "maintain",
        "Run gc, then compact the store so the freed bytes return",
        maintenance::MAINTAIN_USAGE,
    ),
    offline(
        "migrate",
        "Move the store to the schema of this version, or list the steps",
        crate::migrate_command::USAGE,
    ),
    offline(
        "promote-admin",
        "Make a registered account a server admin",
        admin::PROMOTE_ADMIN_USAGE,
    ),
    Command {
        server: Server::Any,
        ..offline(
            "prune-snapshots",
            "Remove old copies of the store that upgrades left",
            maintenance::PRUNE_USAGE,
        )
    },
    Command {
        server: Server::Any,
        missing_feature: NO_SYNAPSE,
        ..offline(
            "recover-synapse-rooms",
            "Plan, or with the server stopped apply, the recovery of Synapse rooms every local user has left",
            recover::USAGE,
        )
    },
    offline(
        "reindex-search",
        "Rebuild the message search index",
        maintenance::REINDEX_USAGE,
    ),
    offline(
        "restore",
        "Load a backup file into the store and check its media",
        backup::RESTORE_USAGE,
    ),
    #[cfg(unix)]
    Command {
        server: Server::Running,
        ..offline(
            "revoke-admin-token",
            "End an admin API token before it expires",
            admin_token::REVOKE_USAGE,
        )
    },
    offline(
        "set-password-hash",
        "Store password hashes read from stdin",
        admin::PASSWORD_HASH_USAGE,
    ),
    offline(
        "sfu",
        "Turn the LiveKit SFU on or off, or show its status",
        sfu::SFU_USAGE,
    ),
    offline(
        "stats",
        "Show the rows and bytes of each keyspace",
        maintenance::STATS_USAGE,
    ),
    offline(
        "unlink-identity",
        "Remove the link of an account to an upstream OIDC identity",
        admin::UNLINK_IDENTITY_USAGE,
    ),
    offline(
        "verify",
        "Check every room in the store",
        maintenance::VERIFY_USAGE,
    ),
    offline(
        "verify-media",
        "Check that the media files the store names exist",
        backup::VERIFY_MEDIA_USAGE,
    ),
];

pub(super) fn find(name: &str) -> Option<&'static Command> {
    COMMANDS.iter().find(|command| command.name == name)
}

pub(super) fn is_help_flag(argument: &str) -> bool {
    matches!(argument, "--help" | "-h")
}

/// `spindle help [<command>]`.
pub(super) fn help_command(topic: Option<&str>) -> ExitCode {
    match topic {
        None => print_overview(),
        Some(topic) if is_help_flag(topic) => print_overview(),
        Some(topic) => match find(topic) {
            Some(command) => print_command(command),
            None => return refuse(topic),
        },
    }
    ExitCode::SUCCESS
}

fn print_overview() {
    println!(
        "spindle {}, a Matrix homeserver\n\n\
         usage: spindle [<config>]          start the server (default config: spindle.toml)\n       \
         spindle <command> [<args>]  run one command\n       \
         spindle <command> --help    show how to use a command\n       \
         spindle help                show this help (also --help, -h)\n       \
         spindle --version           show the version (also -V)\n\n\
         Commands, and the state the server must be in:",
        spindle_server::VERSION
    );
    let width = COMMANDS
        .iter()
        .map(|command| command.name.len())
        .max()
        .unwrap_or(0);
    for command in COMMANDS {
        let server = match command.server {
            Server::Stopped => "stopped",
            #[cfg(unix)]
            Server::Running => "running",
            Server::Any => "any",
        };
        let note = if command.missing_feature.is_some() {
            " (not in this build)"
        } else {
            ""
        };
        println!(
            "  {:width$}  {server:7}  {}{note}",
            command.name, command.summary
        );
    }
}

pub(super) fn print_command(command: &Command) {
    let server = match command.server {
        Server::Stopped => "The server must be stopped.",
        #[cfg(unix)]
        Server::Running => "The server must be running.",
        Server::Any => "The server can be running.",
    };
    println!("{}. {server}\n\n{}", command.summary, command.usage);
    if let Some(feature) = command.missing_feature {
        println!("\nThis build does not have it: rebuild with --features {feature}.");
    }
}

/// Whether an argument that names no command is a config path.
///
/// A file that exists is one whatever its name. A missing one is still one
/// when it is spelled like a path: an operator whose unit names a config that
/// is not there needs the file error, which `Config::load` gives.
pub(super) fn is_config_path(argument: &str) -> bool {
    let path = Path::new(argument);
    if path.exists() && !path.is_dir() {
        return true;
    }
    !argument.starts_with('-')
        && (argument.contains(std::path::is_separator) || path.extension().is_some())
}

/// Refuse an argument that is neither a command nor a config path.
pub(super) fn refuse(argument: &str) -> ExitCode {
    if argument.starts_with('-') {
        eprintln!("spindle: unknown option `{argument}`");
    } else {
        eprintln!("spindle: `{argument}` is not a command or a config file");
    }
    if let Some(meant) = suggestion(argument) {
        eprintln!("did you mean `spindle {meant}`?");
    }
    eprintln!("run `spindle help` for the list of commands");
    ExitCode::FAILURE
}

/// The nearest thing that could have been typed. Dashes do not count, so
/// `--backup` finds `backup` and `version` finds `--version`.
fn suggestion(argument: &str) -> Option<&'static str> {
    let typed = argument.trim_start_matches('-');
    COMMANDS
        .iter()
        .map(|command| command.name)
        .chain(["--help", "--version"])
        .map(|name| (distance(typed, name.trim_start_matches('-')), name))
        // A third of the name: two slips in `backup`, but `bogus` is not a
        // slip for `stats`.
        .filter(|(distance, name)| *distance <= name.trim_start_matches('-').len() / 3)
        .min_by_key(|(distance, _)| *distance)
        .map(|(_, name)| name)
}

/// The edit distance, with a swap of two neighbours as one edit: it is the
/// commonest slip, and a name as short as `help` is allowed only one.
fn distance(left: &str, right: &str) -> usize {
    let left: Vec<char> = left.chars().collect();
    let right: Vec<char> = right.chars().collect();
    let mut before: Vec<usize> = Vec::new();
    let mut above: Vec<usize> = (0..=right.len()).collect();
    for i in 1..=left.len() {
        let mut row = vec![i];
        for j in 1..=right.len() {
            let changed = usize::from(left[i - 1] != right[j - 1]);
            let mut best = (above[j - 1] + changed)
                .min(above[j] + 1)
                .min(row[j - 1] + 1);
            if i > 1 && j > 1 && left[i - 1] == right[j - 2] && left[i - 2] == right[j - 1] {
                best = best.min(before[j - 2] + 1);
            }
            row.push(best);
        }
        before = std::mem::replace(&mut above, row);
    }
    above[right.len()]
}

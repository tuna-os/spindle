//! Offline account commands: `promote-admin`, `set-password-hash`,
//! `issue-reset-link`, `link-identity`, `unlink-identity`, `list-identities`.

use std::process::ExitCode;

use spindle_server::{Config, upstream};
use spindle_store::FjallStore;

use super::shared::open_store_with_config;

pub(super) const PROMOTE_ADMIN_USAGE: &str = "usage: spindle promote-admin <config> <localpart>";
pub(super) const PASSWORD_HASH_USAGE: &str =
    "usage: spindle set-password-hash <config> [<localpart>] < hashes";
pub(super) const RESET_LINK_USAGE: &str =
    "usage: spindle issue-reset-link <config> <localpart> [--ttl 24h]";
pub(super) const LINK_IDENTITY_USAGE: &str =
    "usage: spindle link-identity <config> <localpart> <provider> <subject>";
pub(super) const UNLINK_IDENTITY_USAGE: &str =
    "usage: spindle unlink-identity <config> <localpart> <provider> <subject>";
pub(super) const LIST_IDENTITIES_USAGE: &str =
    "usage: spindle list-identities <config> <localpart>";

/// Set the admin flag on an existing account, offline.
///
/// Refuses an unknown localpart rather than creating it: an admin
/// account minted with a password nobody chose would be a credential
/// nobody can present, and a typo'd localpart silently created would be
/// an admin nobody meant to exist.
fn promote_admin(config_path: &str, localpart: &str) -> ExitCode {
    let config = match Config::load(config_path) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("spindle: {error}");
            return ExitCode::FAILURE;
        }
    };
    let store = match FjallStore::open(&config.storage.path) {
        Ok(store) => store,
        Err(error) => {
            eprintln!(
                "spindle: cannot open storage at {}: {error}",
                config.storage.path.display()
            );
            return ExitCode::FAILURE;
        }
    };
    let accounts = spindle_server::accounts::Accounts::new(&store, &config.server.name);
    match accounts.set_admin(localpart, true) {
        Ok(true) => {
            println!("{localpart} is now a server admin");
            ExitCode::SUCCESS
        }
        Ok(false) => {
            eprintln!("spindle: no account named {localpart} — register it first");
            ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!("spindle: {error}");
            ExitCode::FAILURE
        }
    }
}

/// The credential commands, offline against the store:
/// `spindle set-password-hash <config> [<localpart>]` stores Argon2 PHC or
/// bcrypt hashes computed elsewhere (#611), read from stdin so they never
/// sit in a process listing or shell history (with a localpart, stdin is
/// that account's one hash; without, each line is `<localpart> <hash>`;
/// a MAS migration takes `import-mas`, which also carries each hash's
/// scheme); and `spindle issue-reset-link <config>
/// <localpart> [--ttl 24h]` prints a password-reset link for a server that
/// sends no mail (the running server's equivalent is the admin API's
/// `reset_link`). `None` when the command is neither.
pub(super) fn credential_command() -> Option<ExitCode> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    match arguments.first().map(String::as_str) {
        Some("set-password-hash") => {
            let Some(config_path) = arguments.get(1) else {
                eprintln!("{PASSWORD_HASH_USAGE}");
                return Some(ExitCode::FAILURE);
            };
            Some(set_password_hash(
                config_path,
                arguments.get(2).map(String::as_str),
            ))
        }
        Some("issue-reset-link") => Some(issue_reset_link(&arguments[1..])),
        _ => None,
    }
}

/// Print a single-use password-reset link for one account, offline.
///
/// The URL goes to stdout and nowhere else: it is the credential, to be
/// handed to its user by whatever channel the operator trusts. A newer
/// link (or a mailed one) supersedes it.
fn issue_reset_link(arguments: &[String]) -> ExitCode {
    let mut positional = Vec::new();
    let mut ttl_ms = spindle_server::email::DEFAULT_RESET_LINK_TTL_MS;
    let mut rest = arguments.iter();
    while let Some(argument) = rest.next() {
        if argument == "--ttl" {
            let Some(text) = rest.next() else {
                eprintln!("{RESET_LINK_USAGE}");
                return ExitCode::FAILURE;
            };
            match spindle_server::email::parse_ttl(text) {
                Ok(ttl) => ttl_ms = ttl,
                Err(why) => {
                    eprintln!("spindle: --ttl: {why}");
                    return ExitCode::FAILURE;
                }
            }
        } else {
            positional.push(argument.as_str());
        }
    }
    let [config_path, localpart] = positional.as_slice() else {
        eprintln!("{RESET_LINK_USAGE}");
        return ExitCode::FAILURE;
    };
    let config = match Config::load(config_path) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("spindle: {error}");
            return ExitCode::FAILURE;
        }
    };
    if !config.auth.builtin_oidc {
        eprintln!("spindle: reset links open the built-in provider's pages; set auth.builtin_oidc");
        return ExitCode::FAILURE;
    }
    let store = match FjallStore::open(&config.storage.path) {
        Ok(store) => store,
        Err(error) => {
            eprintln!(
                "spindle: cannot open storage at {}: {error}",
                config.storage.path.display()
            );
            return ExitCode::FAILURE;
        }
    };
    let localpart = localpart
        .strip_prefix('@')
        .and_then(|rest| rest.split_once(':'))
        .map_or(*localpart, |(name, _)| name)
        .to_lowercase();
    match spindle_server::email::issue_reset_link(&store, &config, &localpart, ttl_ms) {
        Ok((url, _)) => {
            println!("{url}");
            eprintln!(
                "spindle: a single-use link for {localpart}, valid for {} minutes; \
                 it signs every device out when used",
                ttl_ms / 60_000
            );
            ExitCode::SUCCESS
        }
        Err(why) => {
            eprintln!("spindle: {why}");
            ExitCode::FAILURE
        }
    }
}

/// `spindle link-identity <config> <localpart> <provider> <subject>`,
/// `spindle unlink-identity` with the same arguments, and `spindle
/// list-identities <config> <localpart>`: tie an account that predates an
/// `[[auth.upstream_oidc]]` provider to its identity there, offline (#1270).
/// The running server's equivalent is the admin API's `external_ids`.
/// `None` when the command is none of them.
pub(super) fn identity_command() -> Option<ExitCode> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    let (command, rest) = arguments.split_first()?;
    let config_path = match (*command, rest) {
        ("link-identity" | "unlink-identity", [config, _, _, _])
        | ("list-identities", [config, _]) => config,
        ("link-identity", _) => {
            eprintln!("{LINK_IDENTITY_USAGE}");
            return Some(ExitCode::FAILURE);
        }
        ("unlink-identity", _) => {
            eprintln!("{UNLINK_IDENTITY_USAGE}");
            return Some(ExitCode::FAILURE);
        }
        ("list-identities", _) => {
            eprintln!("{LIST_IDENTITIES_USAGE}");
            return Some(ExitCode::FAILURE);
        }
        _ => return None,
    };
    let Some((store, config)) = open_store_with_config(config_path) else {
        return Some(ExitCode::FAILURE);
    };
    let done = match (*command, rest) {
        ("link-identity", [_, account, provider, subject]) => {
            upstream::link_offline(&store, &config, account, provider, subject).map(|new| {
                let already = if new { "" } else { "already " };
                println!("{account} is {already}linked to {provider} {subject}");
            })
        }
        ("unlink-identity", [_, account, provider, subject]) => {
            upstream::unlink_offline(&store, &config, account, provider, subject)
                .map(|()| println!("{account} is no longer linked to {provider} {subject}"))
        }
        (_, [_, account, ..]) => upstream::links_offline(&store, &config, account).map(|links| {
            for (provider, subject) in links {
                println!("{provider}\t{subject}");
            }
        }),
        _ => return None,
    };
    Some(match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("spindle: {why}");
            ExitCode::FAILURE
        }
    })
}

/// Store pre-computed password hashes, offline (#611).
///
/// Every line is validated and applied on its own; a refused line is
/// reported by line number and localpart — never with its hash — and
/// makes the command exit non-zero once the rest are done, so a bulk
/// import tells the operator exactly which accounts still need attention.
fn set_password_hash(config_path: &str, localpart: Option<&str>) -> ExitCode {
    use std::io::Read as _;
    let config = match Config::load(config_path) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("spindle: {error}");
            return ExitCode::FAILURE;
        }
    };
    let mut input = String::new();
    if let Err(error) = std::io::stdin().read_to_string(&mut input) {
        eprintln!("spindle: cannot read stdin: {error}");
        return ExitCode::FAILURE;
    }
    let entries: Vec<(usize, String, String)> = match localpart {
        Some(localpart) => vec![(1, localpart.to_owned(), input.trim().to_owned())],
        None => input
            .lines()
            .enumerate()
            .filter(|(_, line)| !line.trim().is_empty() && !line.trim_start().starts_with('#'))
            .map(|(index, line)| {
                let mut fields = line.split_whitespace();
                (
                    index + 1,
                    fields.next().unwrap_or_default().to_owned(),
                    fields.next().unwrap_or_default().to_owned(),
                )
            })
            .collect(),
    };
    let store = match FjallStore::open(&config.storage.path) {
        Ok(store) => store,
        Err(error) => {
            eprintln!(
                "spindle: cannot open storage at {}: {error}",
                config.storage.path.display()
            );
            return ExitCode::FAILURE;
        }
    };
    let accounts = spindle_server::accounts::Accounts::new(&store, &config.server.name);
    let (mut stored, mut failed) = (0_usize, 0_usize);
    for (line, localpart, hash) in entries {
        // `@alice:server` is accepted as well as `alice`.
        let localpart = localpart
            .strip_prefix('@')
            .and_then(|rest| rest.split_once(':'))
            .map_or(localpart.as_str(), |(name, _)| name)
            .to_lowercase();
        match accounts.set_password_hash(&localpart, &hash) {
            Ok(true) => stored += 1,
            Ok(false) => {
                failed += 1;
                eprintln!("spindle: line {line}: no account named {localpart}");
            }
            Err(error) => {
                failed += 1;
                eprintln!("spindle: line {line}: {localpart}: {error}");
            }
        }
    }
    println!("stored {stored} password hash(es), {failed} refused");
    if failed == 0 && stored > 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// `spindle promote-admin <config> <localpart>` -- the offline path that
/// mints the FIRST admin (#83). Every later admin is granted through the API
/// by an existing one, which keeps the grant in the audit log; the first has
/// no one to grant it, so it happens here, against the store, with the
/// server stopped.
pub(super) fn promote_admin_command() -> ExitCode {
    let (Some(config_path), Some(localpart)) = (std::env::args().nth(2), std::env::args().nth(3))
    else {
        eprintln!("{PROMOTE_ADMIN_USAGE}");
        return ExitCode::FAILURE;
    };
    promote_admin(&config_path, &localpart)
}

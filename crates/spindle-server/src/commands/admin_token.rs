//! `issue-admin-token` and `revoke-admin-token` (#1269): the account
//! commands that need the server running, because it is the server that
//! mints and holds the token.

use std::process::ExitCode;

use spindle_server::Config;
use spindle_server::host_admin::DEFAULT_TTL_MS;
use spindle_server::host_admin::socket::{Request, Response, ask};

/// `spindle issue-admin-token <config> <localpart> [--ttl 15m]`
///
/// The token goes to stdout and nothing else does, so a script can capture
/// it; its ID and lifetime go to stderr.
pub(super) fn issue_command() -> ExitCode {
    const USAGE: &str = "usage: spindle issue-admin-token <config> <localpart> [--ttl 15m]";
    let mut positional = Vec::new();
    let mut ttl_ms = DEFAULT_TTL_MS;
    let mut rest = std::env::args().skip(2);
    while let Some(argument) = rest.next() {
        if argument == "--ttl" {
            let Some(text) = rest.next() else {
                eprintln!("{USAGE}");
                return ExitCode::FAILURE;
            };
            match spindle_server::email::parse_lifetime(&text) {
                Ok(ttl) => ttl_ms = ttl,
                Err(why) => {
                    eprintln!("spindle: --ttl: {why}");
                    return ExitCode::FAILURE;
                }
            }
        } else {
            positional.push(argument);
        }
    }
    let [config_path, name] = positional.as_slice() else {
        eprintln!("{USAGE}");
        return ExitCode::FAILURE;
    };
    // `@alice:server` is accepted as well as `alice`.
    let localpart = name
        .strip_prefix('@')
        .and_then(|rest| rest.split_once(':'))
        .map_or(name.as_str(), |(localpart, _)| localpart)
        .to_lowercase();
    match request(config_path, &Request::Issue { localpart, ttl_ms }) {
        Some(Response::Issued {
            access_token,
            token_id,
            user_id,
        }) => {
            println!("{access_token}");
            eprintln!(
                "spindle: admin token {token_id} for {user_id}, valid for {} seconds; \
                 end it sooner with `spindle revoke-admin-token {config_path} {token_id}`",
                ttl_ms / 1000
            );
            ExitCode::SUCCESS
        }
        other => refused(other),
    }
}

/// `spindle revoke-admin-token <config> <token-id>`
///
/// By ID and not by token, so the credential never sits in a process
/// listing or shell history.
pub(super) fn revoke_command() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(2).collect();
    let [config_path, token_id] = arguments.as_slice() else {
        eprintln!("usage: spindle revoke-admin-token <config> <token-id>");
        return ExitCode::FAILURE;
    };
    let revoke = Request::Revoke {
        token_id: token_id.clone(),
    };
    match request(config_path, &revoke) {
        Some(Response::Revoked { user_id }) => {
            println!("revoked admin token {token_id} of {user_id}");
            ExitCode::SUCCESS
        }
        other => refused(other),
    }
}

/// Ask the server the config describes; `None` once the reason it could not
/// be asked has been printed.
fn request(config_path: &str, request: &Request) -> Option<Response> {
    let config = match Config::load(config_path) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("spindle: {error}");
            return None;
        }
    };
    let Some(path) = &config.auth.admin_token_socket else {
        eprintln!("spindle: set auth.admin_token_socket and restart the server to use this");
        return None;
    };
    match ask(path, request) {
        Ok(response) => Some(response),
        Err(error) => {
            eprintln!(
                "spindle: cannot ask the server on {}: {error}; it must be running, and this \
                 command must run as root or as the server's user",
                path.display()
            );
            None
        }
    }
}

fn refused(response: Option<Response>) -> ExitCode {
    match response {
        Some(Response::Refused { reason }) => eprintln!("spindle: refused: {reason}"),
        Some(_) => eprintln!("spindle: the server answered something else"),
        None => {}
    }
    ExitCode::FAILURE
}

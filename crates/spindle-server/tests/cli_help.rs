//! #1268: the binary says what it can do, and does not take a mistyped
//! command for a config file.

use std::process::{Command, Output};

use tempfile::TempDir;

/// Every command, and the state it needs the server in. Written out so
/// that a command added without its help line shows up as a difference.
const COMMANDS: &[(&str, &str)] = &[
    ("backup", "stopped"),
    ("gc", "stopped"),
    ("import-mas", "stopped"),
    ("import-synapse", "stopped"),
    ("import-synapse-rehearsal", "stopped"),
    #[cfg(unix)]
    ("issue-admin-token", "running"),
    ("issue-reset-link", "stopped"),
    ("link-identity", "stopped"),
    ("list-identities", "stopped"),
    ("maintain", "stopped"),
    ("migrate", "stopped"),
    ("promote-admin", "stopped"),
    ("prune-snapshots", "any"),
    ("recover-synapse-rooms", "any"),
    ("reindex-search", "stopped"),
    ("restore", "stopped"),
    #[cfg(unix)]
    ("revoke-admin-token", "running"),
    ("set-password-hash", "stopped"),
    ("sfu", "stopped"),
    ("stats", "stopped"),
    ("unlink-identity", "stopped"),
    ("verify", "stopped"),
    ("verify-media", "stopped"),
];

/// Run in an empty directory, so that no stray file is taken for a config
/// and anything a command writes by mistake can be seen.
fn run_in(work: &TempDir, args: &[&str]) -> Output {
    let bin = std::env::var_os("NEXTEST_BIN_EXE_spindle")
        .unwrap_or_else(|| std::ffi::OsString::from(env!("CARGO_BIN_EXE_spindle")));
    Command::new(bin)
        .args(args)
        .current_dir(work.path())
        .output()
        .expect("the spindle binary runs")
}

fn run(args: &[&str]) -> Output {
    run_in(&TempDir::new().unwrap(), args)
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
fn help_lists_every_command_and_the_state_the_server_must_be_in() {
    for form in ["help", "--help", "-h"] {
        let output = run(&[form]);
        assert!(output.status.success(), "{form}: {output:?}");
        let help = text(&output.stdout);
        let listed: Vec<(&str, &str)> = help
            .lines()
            .skip_while(|line| !line.starts_with("Commands"))
            .skip(1)
            .take_while(|line| !line.is_empty())
            .map(|line| {
                let mut words = line.split_whitespace();
                let name = words.next().unwrap();
                let server = words.next().unwrap();
                assert!(words.next().is_some(), "no description: {line}");
                (name, server)
            })
            .collect();
        assert_eq!(listed, COMMANDS, "{help}");
    }
}

#[test]
fn a_command_asked_for_help_prints_its_usage_and_does_not_run() {
    for (command, _) in COMMANDS {
        for args in [
            &[*command, "--help"][..],
            &[command, "-h"],
            &["help", command],
            // After the arguments too: `backup` would otherwise take it
            // for the name of the file to write.
            &[command, "spindle.toml", "--help"],
        ] {
            let work = TempDir::new().unwrap();
            let output = run_in(&work, args);
            assert!(output.status.success(), "{args:?}: {output:?}");
            let usage = text(&output.stdout);
            assert!(
                usage.contains(&format!("usage: spindle {command} ")),
                "{args:?}: {usage}"
            );
            assert_eq!(std::fs::read_dir(work.path()).unwrap().count(), 0);
        }
    }
}

/// The help table and the dispatch are two lists. A command in the first
/// and not the second would start the server.
#[test]
fn every_listed_command_is_dispatched() {
    for (command, _) in COMMANDS {
        let output = run(&[command]);
        assert!(!output.status.success(), "{command}: {output:?}");
        let stderr = text(&output.stderr);
        assert!(
            stderr.contains(&format!("usage: spindle {command} "))
                || stderr.contains("rebuild with --features"),
            "{command}: {stderr}"
        );
    }
}

#[test]
fn an_unknown_command_or_option_is_refused_with_a_suggestion() {
    // Misspelled on purpose, which CI's spelling check cannot know.
    // spellchecker:off
    for (typed, meant) in [
        ("bakcup", Some("backup")),
        ("promote-admn", Some("promote-admin")),
        ("--backup", Some("backup")),
        ("--hlep", Some("--help")),
        ("--versoin", Some("--version")),
        ("version", Some("--version")),
        ("--bogus", None),
        ("bogus", None),
    ] {
        // spellchecker:on
        let output = run(&[typed]);
        assert!(!output.status.success(), "{typed}: {output:?}");
        let stderr = text(&output.stderr);
        assert!(!stderr.contains("os error"), "{typed}: {stderr}");
        assert!(stderr.contains(typed), "{typed}: {stderr}");
        assert!(stderr.contains("spindle help"), "{typed}: {stderr}");
        match meant {
            Some(meant) => assert!(
                stderr.contains(&format!("did you mean `spindle {meant}`?")),
                "{typed}: {stderr}"
            ),
            None => assert!(!stderr.contains("did you mean"), "{typed}: {stderr}"),
        }
    }
    let output = run(&["help", "backupp"]);
    assert!(!output.status.success(), "{output:?}");
    assert!(text(&output.stderr).contains("did you mean `spindle backup`?"));
}

/// A file is a config whatever its name is. The config is a broken one, so
/// the server that reads it stops there.
#[test]
fn an_existing_file_is_still_a_config_path() {
    let work = TempDir::new().unwrap();
    for name in ["spindle.toml", "homeserver"] {
        std::fs::write(work.path().join(name), "[server\n").unwrap();
        let output = run_in(&work, &[name]);
        assert!(!output.status.success(), "{output:?}");
        let stderr = text(&output.stderr);
        assert!(stderr.contains("invalid configuration"), "{stderr}");
    }
}

/// An operator whose config is not where the unit says needs the path and
/// the reason, not a list of commands.
#[test]
fn a_missing_config_path_is_still_a_file_error() {
    for path in ["spindle.toml", "/nonexistent/spindle"] {
        let output = run(&[path]);
        assert!(!output.status.success(), "{output:?}");
        let stderr = text(&output.stderr);
        assert!(stderr.contains(&format!("cannot read {path}")), "{stderr}");
    }
}

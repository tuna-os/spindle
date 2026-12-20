//! #891: the maintenance run an operator (or a timer) invokes.
//!
//! `spindle-store`'s `maintain` tests cover the run itself. These cover
//! the command line around it: the run reports both halves of itself,
//! a dry run says it changed nothing, and a missing config is a usage
//! error rather than a started server -- the fall-through every offline
//! command here has to refuse, because `serve` is what a first argument
//! it does not know becomes.

use std::process::Command;

use tempfile::TempDir;

/// Write a config naming a store directory under `work`.
fn config_for(work: &TempDir, data: &str) -> std::path::PathBuf {
    let config_path = work.path().join(format!("{data}.toml"));
    std::fs::write(
        &config_path,
        format!(
            "[server]\nname = \"example.org\"\n[storage]\npath = \"{}\"\n",
            work.path().join(data).display()
        ),
    )
    .unwrap();
    config_path
}

/// Nextest sets `NEXTEST_BIN_EXE_spindle` to the extracted binary when running
/// from an archive, where the compile-time `CARGO_BIN_EXE_spindle` is absent.
fn spindle_bin() -> std::ffi::OsString {
    std::env::var_os("NEXTEST_BIN_EXE_spindle")
        .unwrap_or_else(|| std::ffi::OsString::from(env!("CARGO_BIN_EXE_spindle")))
}

fn run(args: &[&std::ffi::OsStr]) -> std::process::Output {
    Command::new(spindle_bin())
        .args(args)
        .output()
        .expect("the spindle binary runs")
}

fn os(value: &str) -> &std::ffi::OsStr {
    std::ffi::OsStr::new(value)
}

/// Put real rows in the store the config names, so the run has a store
/// with a state trie to collect rather than only a schema marker.
fn seed(config_path: &std::path::Path) {
    let config = spindle_server::Config::load(config_path.to_str().unwrap()).unwrap();
    let store = spindle_store::FjallStore::open(&config.storage.path).unwrap();
    let room_store = spindle_store::RoomStore::new(&store, "!seeded:example.org");
    let mut log = spindle_core::RoomLog::new(spindle_store::ReadView::key_table(&store));
    for number in 0..6 {
        let entry = log.append_local(format!("$seed-{number}"), None).unwrap();
        let entry = entry.clone();
        room_store
            .commit_entry(&entry, &log, spindle_store::Durability::Strict)
            .unwrap();
    }
}

#[test]
fn maintain_reports_the_collection_and_the_disk() {
    let work = TempDir::new().unwrap();
    let config = config_for(&work, "data");
    seed(&config);

    let ran = run(&[os("maintain"), config.as_os_str()]);
    assert!(
        ran.status.success(),
        "maintain failed: {}",
        String::from_utf8_lossy(&ran.stderr)
    );
    let said = String::from_utf8_lossy(&ran.stdout);
    assert!(said.contains("gc:"), "the collection reports: {said:?}");
    assert!(
        said.contains("maintain: store files"),
        "the disk before and after reports: {said:?}"
    );

    let again = run(&[os("maintain"), config.as_os_str()]);
    assert!(
        again.status.success(),
        "a second run failed: {}",
        String::from_utf8_lossy(&again.stderr)
    );
}

#[test]
fn maintain_dry_run_says_it_changed_nothing() {
    let work = TempDir::new().unwrap();
    let config = config_for(&work, "data");
    seed(&config);

    let ran = run(&[os("maintain"), config.as_os_str(), os("--dry-run")]);
    assert!(
        ran.status.success(),
        "maintain --dry-run failed: {}",
        String::from_utf8_lossy(&ran.stderr)
    );
    let said = String::from_utf8_lossy(&ran.stdout);
    assert!(
        said.contains("maintain: dry run, nothing deleted or compacted"),
        "{said:?}"
    );
}

#[test]
fn maintain_without_a_config_is_a_usage_error() {
    let output = run(&[os("maintain")]);
    assert!(!output.status.success(), "a missing config must fail");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("usage: spindle maintain"), "{stderr:?}");
}

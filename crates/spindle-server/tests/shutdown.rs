//! #292's production shape: a SIGTERM to a server with a federation
//! listener closes the store on the thread that opened it, after every
//! listener is gone, and the process exits.
//!
//! The federation listener is a spawned task holding its own copy of the
//! router, and through it the store. Abandoned, it would be the store's
//! last owner at exit, dropped by the runtime tearing its tasks down --
//! and fjall's close joins its worker threads, which is where #292 caught
//! it waiting forever. So `serve` drains and joins the listener before it
//! closes the store, and logs the close; the log is what this reads, since
//! the ordering is not otherwise visible from outside the process.

#![cfg(unix)]

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use spindle_store::{FjallStore, ReadView, Store};
use tempfile::TempDir;

/// Poll the captured output until `marker` appears, killing the server
/// and failing if it does not within the deadline.
fn wait_for(output: &Mutex<Vec<String>>, marker: &str, child: &mut std::process::Child) {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if output
            .lock()
            .unwrap()
            .iter()
            .any(|line| line.contains(marker))
        {
            return;
        }
        if let Ok(Some(status)) = child.try_wait() {
            panic!(
                "the server exited ({status}) before logging {marker:?}:\n{}",
                output.lock().unwrap().join("\n")
            );
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!(
                "the server did not log {marker:?} within 30 s:\n{}",
                output.lock().unwrap().join("\n")
            );
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Run the server on `config` until it has logged every marker, send it a
/// SIGTERM, and return its exit status and everything it logged.
fn serve_until_sigterm(
    config: &std::path::Path,
    markers: &[&str],
) -> (std::process::ExitStatus, String) {
    // Nextest sets NEXTEST_BIN_EXE_spindle to the extracted binary when running
    // from an archive, where the compile-time CARGO_BIN_EXE_spindle is absent.
    let bin = std::env::var_os("NEXTEST_BIN_EXE_spindle")
        .unwrap_or_else(|| std::ffi::OsString::from(env!("CARGO_BIN_EXE_spindle")));
    let mut child = Command::new(bin)
        .arg(config)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("the spindle binary runs");
    let stdout = child.stdout.take().unwrap();
    let output: Arc<Mutex<Vec<String>>> = Arc::default();
    let reader = std::thread::spawn({
        let output = Arc::clone(&output);
        move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                output.lock().unwrap().push(line);
            }
        }
    });

    for marker in markers {
        wait_for(&output, marker, &mut child);
    }
    let signalled = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(signalled.success());

    let deadline = Instant::now() + Duration::from_secs(30);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!(
                "the server did not exit within 30 s of SIGTERM:\n{}",
                output.lock().unwrap().join("\n")
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    reader.join().unwrap();
    let lines = output.lock().unwrap().join("\n");
    (status, lines)
}

#[test]
fn sigterm_with_a_federation_listener_closes_the_store_and_exits() {
    let work = TempDir::new().unwrap();
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let cert = work.path().join("cert.pem");
    std::fs::write(&cert, certified.cert.pem()).unwrap();
    let key = work.path().join("key.pem");
    std::fs::write(&key, certified.signing_key.serialize_pem()).unwrap();
    let config = work.path().join("spindle.toml");
    std::fs::write(
        &config,
        format!(
            "[server]\nname = \"example.org\"\nbind = \"127.0.0.1:0\"\n\
             [storage]\npath = \"{}\"\n\
             [federation]\nbind = \"127.0.0.1:0\"\ntls_cert = \"{}\"\ntls_key = \"{}\"\n",
            work.path().join("data").display(),
            cert.display(),
            key.display()
        ),
    )
    .unwrap();

    // Both listeners are up. The signal is listened for before either is
    // bound, so this is not racing the handler's installation.
    let (status, lines) = serve_until_sigterm(
        &config,
        &["federation listening on", "spindle listening on"],
    );
    assert!(status.success(), "exit {status}:\n{lines}");
    assert!(
        lines.contains("storage closed"),
        "the store did not close on the serving thread:\n{lines}"
    );
    assert!(lines.contains("shut down cleanly"), "{lines}");
    // The close came after the listener was gone, not before: the order
    // the lines were logged in is the order the shutdown ran in.
    let position = |marker: &str| lines.find(marker).unwrap_or(usize::MAX);
    assert!(
        position("terminating, draining") < position("storage closed"),
        "{lines}"
    );
}

/// A stop does not leave the next start a long journal to replay, which is
/// most of what a restart costs. Counted in bytes of journal: an open reads
/// them all, and looks up every row in them, before anything is served.
#[test]
fn sigterm_leaves_the_next_start_no_long_journal() {
    let work = TempDir::new().unwrap();
    let data = work.path().join("data");
    let config = work.path().join("spindle.toml");
    std::fs::write(
        &config,
        format!(
            "[server]\nname = \"example.org\"\nbind = \"127.0.0.1:0\"\n\
             [storage]\npath = \"{}\"\n",
            data.display()
        ),
    )
    .unwrap();
    // Outside every keyspace the server reads, so it is only weight, and
    // noise, so that compression does not shorten the journal.
    let row = |n: u32| {
        let mut state = u64::from(n) + 1;
        let noise = (0..2 * 1024).flat_map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state.to_le_bytes()
        });
        let value: Vec<u8> = noise.collect();
        (format!("weight/{n:05}").into_bytes(), value)
    };
    let store = FjallStore::open(&data).unwrap();
    // A flush at half way leaves the journal as it is, because it is still
    // short, and the rest makes it a long one.
    for n in 0..4_200 {
        store.commit_deferred(&[row(n)]).unwrap();
        if n == 2_100 {
            store.flush_to_segments().unwrap();
        }
    }
    drop(store);
    let store = FjallStore::open(&data).unwrap();
    let before = store.journal_bytes().unwrap();
    drop(store);
    assert!(before > 64 * 1024 * 1024, "{before}");

    let (status, lines) = serve_until_sigterm(&config, &["spindle listening on"]);
    assert!(status.success(), "exit {status}:\n{lines}");

    let store = FjallStore::open(&data).unwrap();
    let after = store.journal_bytes().unwrap();
    assert!(
        after * 100 < before,
        "a clean stop left {after} of {before} journal bytes to replay:\n{lines}"
    );
    for n in 0..4_200 {
        let (key, value) = row(n);
        assert_eq!(store.get(&key).unwrap(), Some(value));
    }
}

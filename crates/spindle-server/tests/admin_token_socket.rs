//! #1269: a short-lived admin token from the host, while the server runs.
//!
//! Everything here drives the real binary: the server as an operator starts
//! it, and the command line an operator types beside it. That is the claim
//! under test -- no restart, no new account, nothing on the network -- and
//! an in-process router could not show it.

#![cfg(unix)]

use std::io::{BufRead, BufReader, Read as _, Write as _};
use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use spindle_server::accounts::Accounts;
use tempfile::TempDir;

const AUDIT: &str = "/_spindle/admin/v1/audit";
const USERS: &str = "/_spindle/admin/v1/users";

/// Nextest sets `NEXTEST_BIN_EXE_spindle` to the extracted binary when running
/// from an archive, where the compile-time `CARGO_BIN_EXE_spindle` is absent.
fn spindle_bin() -> std::ffi::OsString {
    std::env::var_os("NEXTEST_BIN_EXE_spindle")
        .unwrap_or_else(|| std::ffi::OsString::from(env!("CARGO_BIN_EXE_spindle")))
}

struct Server {
    child: Child,
    base: String,
    config: PathBuf,
    socket: PathBuf,
    http: reqwest::Client,
    /// A lasting session of `root`, an admin other than the one under test.
    root: String,
    _work: TempDir,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Start the server on `config` and return it with the address it logged.
fn spawn(config: &std::path::Path) -> (Child, String) {
    let mut child = Command::new(spindle_bin())
        .arg(config)
        .env("NO_COLOR", "1")
        .stdout(Stdio::piped())
        .spawn()
        .expect("the spindle binary runs");
    // The port is chosen here rather than logged, so readiness is a connect.
    let bind = spindle_server::Config::load(config).unwrap().server.bind;
    let stdout = child.stdout.take().unwrap();
    // Drained so that a full pipe never stops the server.
    std::thread::spawn(move || BufReader::new(stdout).lines().for_each(drop));
    let deadline = Instant::now() + Duration::from_secs(30);
    while std::net::TcpStream::connect(&bind).is_err() {
        assert!(child.try_wait().unwrap().is_none(), "the server exited");
        assert!(Instant::now() < deadline, "the server did not start");
        std::thread::sleep(Duration::from_millis(20));
    }
    (child, format!("http://{bind}"))
}

/// A running server with `alice` and `root` as admins, `bob` as an ordinary
/// user, and one admin account in each state that must be refused.
fn start(socket_setting: bool) -> Server {
    let work = TempDir::new().unwrap();
    let data = work.path().join("data");
    // In the storage directory, where the operator docs put it.
    let socket = data.join("admin.sock");
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let config = work.path().join("spindle.toml");
    let setting = if socket_setting {
        format!("[auth]\nadmin_token_socket = \"{}\"\n", socket.display())
    } else {
        String::new()
    };
    std::fs::write(
        &config,
        format!(
            "[server]\nname = \"example.org\"\nbind = \"127.0.0.1:{port}\"\n\
             [storage]\npath = \"{}\"\n{setting}",
            data.display()
        ),
    )
    .unwrap();
    let root = {
        let store = spindle_store::FjallStore::open(&data).unwrap();
        let accounts = Accounts::new(&store, "example.org");
        for name in ["alice", "root", "bob", "gone", "locked", "suspended"] {
            accounts.register(name, "hunter2").unwrap();
            accounts.set_admin(name, name != "bob").unwrap();
        }
        accounts.set_deactivated("gone", true).unwrap();
        accounts.set_locked("locked", true).unwrap();
        accounts.set_suspended("suspended", true).unwrap();
        accounts
            .create_session("root", None, None, false)
            .unwrap()
            .access_token
    };
    let (child, base) = spawn(&config);
    Server {
        child,
        base,
        config,
        socket,
        http: reqwest::Client::new(),
        root,
        _work: work,
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

impl Server {
    fn command(&self, name: &str, rest: &[&str]) -> Output {
        Command::new(spindle_bin())
            .arg(name)
            .arg(&self.config)
            .args(rest)
            .output()
            .expect("the spindle binary runs")
    }

    /// Issue a token, and return it with the ID the command reports.
    fn issue(&self, rest: &[&str]) -> (String, String) {
        let output = self.command("issue-admin-token", rest);
        let stderr = text(&output.stderr);
        assert!(output.status.success(), "{stderr}");
        let token = text(&output.stdout).trim().to_owned();
        assert!(!token.is_empty());
        assert!(!stderr.contains(&token), "the token is on stdout only");
        let id = stderr
            .split_whitespace()
            .find(|word| word.starts_with("HAT"))
            .unwrap_or_else(|| panic!("no token ID in {stderr}"))
            .trim_end_matches([',', ';'])
            .to_owned();
        (token, id)
    }

    async fn call(
        &self,
        method: reqwest::Method,
        path: &str,
        token: &str,
        body: Option<Value>,
    ) -> (u16, Value) {
        let mut request = self
            .http
            .request(method, format!("{}{path}", self.base))
            .bearer_auth(token);
        if let Some(body) = body {
            request = request
                .header("content-type", "application/json")
                .body(body.to_string());
        }
        let response = request.send().await.unwrap();
        let status = response.status().as_u16();
        let body = response.text().await.unwrap();
        (status, serde_json::from_str(&body).unwrap_or(Value::Null))
    }

    async fn get(&self, path: &str, token: &str) -> (u16, Value) {
        self.call(reqwest::Method::GET, path, token, None).await
    }

    /// The audit records of one action, read as `root`.
    async fn audited(&self, action: &str) -> Vec<Value> {
        let (status, body) = self
            .get(&format!("{AUDIT}?action={action}"), &self.root)
            .await;
        assert_eq!(status, 200, "{body}");
        body["entries"].as_array().unwrap().clone()
    }
}

#[tokio::test]
async fn a_token_issued_on_the_host_drives_the_admin_api_and_nothing_else() {
    let server = start(true);
    let (_, before) = server.get(USERS, &server.root).await;
    let (_, devices_before) = server
        .get(&format!("{USERS}/@alice:example.org/devices"), &server.root)
        .await;

    let (token, id) = server.issue(&["alice"]);
    let (status, users) = server.get(USERS, &token).await;
    assert_eq!(status, 200, "{users}");
    // No account was made for it, and no device either.
    assert_eq!(users["total"], before["total"]);
    let (_, devices) = server
        .get(&format!("{USERS}/@alice:example.org/devices"), &server.root)
        .await;
    assert_eq!(devices, devices_before);

    // It is not a Matrix session: it cannot read alice's account, nor trade
    // itself for a session that outlives it.
    for (method, path) in [
        (reqwest::Method::GET, "/_matrix/client/v3/account/whoami"),
        (reqwest::Method::GET, "/_matrix/client/v3/sync"),
        (reqwest::Method::POST, "/_matrix/client/v1/login/get_token"),
    ] {
        let (status, body) = server.call(method, path, &token, Some(json!({}))).await;
        assert_eq!(status, 401, "{path}: {body}");
    }

    // Issue and use are both on the record, by ID and never by token.
    let issued = server.audited("issue_admin_token").await;
    assert_eq!(issued.len(), 1, "{issued:?}");
    assert_eq!(issued[0]["target"], "@alice:example.org");
    assert_eq!(issued[0]["detail"]["token_id"], *id);
    assert_eq!(issued[0]["detail"]["ttl_ms"], 15 * 60 * 1000);
    let used = server.audited("use_admin_token").await;
    assert_eq!(used.len(), 1, "{used:?}");
    assert_eq!(used[0]["actor"], "@alice:example.org");
    assert_eq!(used[0]["target"], USERS);
    assert_eq!(used[0]["detail"]["token_id"], *id);
    assert_eq!(used[0]["detail"]["method"], "GET");
    let (_, log) = server.get(AUDIT, &server.root).await;
    assert!(!log.to_string().contains(&token));
}

#[tokio::test]
async fn only_an_admin_in_good_standing_gets_a_token() {
    let server = start(true);
    for (name, why) in [
        ("nobody", "no account"),
        ("bob", "not a server admin"),
        ("gone", "deactivated"),
        ("locked", "locked"),
        ("suspended", "suspended"),
    ] {
        let output = server.command("issue-admin-token", &[name]);
        let stderr = text(&output.stderr);
        assert!(!output.status.success(), "{name} got a token");
        assert!(output.stdout.is_empty(), "{name}");
        assert!(stderr.contains(why), "{name}: {stderr}");
    }
    assert!(server.audited("issue_admin_token").await.is_empty());

    // The standing is asked again on each use, so a demotion ends a token
    // that is already out.
    let (token, _) = server.issue(&["@alice:example.org"]);
    assert_eq!(server.get(USERS, &token).await.0, 200);
    let (status, body) = server
        .call(
            reqwest::Method::PUT,
            &format!("{USERS}/@alice:example.org/admin"),
            &server.root,
            Some(json!({ "admin": false })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(server.get(USERS, &token).await.0, 403);
}

/// The same localpart on another server is another person: a full user ID
/// names the account here only when its server is this one.
#[tokio::test]
async fn a_user_id_of_another_server_is_refused() {
    let server = start(true);
    for name in [
        "@alice:attacker.example",
        "@alice:example.org.attacker.example",
        "@alice:example.org:8448",
        "@alice:",
        "@alice",
        "@:example.org",
        "alice:attacker.example",
        "alice:example.org",
    ] {
        let output = server.command("issue-admin-token", &[name]);
        let stderr = text(&output.stderr);
        assert!(!output.status.success(), "{name} got a token");
        assert!(output.stdout.is_empty(), "{name}");
        assert!(
            stderr.contains("is not a user of example.org"),
            "{name}: {stderr}"
        );
    }
    assert!(server.audited("issue_admin_token").await.is_empty());

    // The server decides, so a peer that skips the command line is refused too.
    let mut stream = UnixStream::connect(&server.socket).unwrap();
    stream
        .write_all(b"{\"op\":\"issue\",\"user\":\"@alice:attacker.example\",\"ttl_ms\":1000}\n")
        .unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).unwrap();
    assert!(answer.contains("is not a user of example.org"), "{answer}");

    // Both spellings of the local account still work, in any case.
    for name in ["Alice", "@Alice:example.org"] {
        let (token, _) = server.issue(&[name]);
        assert_eq!(server.get(USERS, &token).await.0, 200, "{name}");
    }
}

#[tokio::test]
async fn a_token_expires() {
    let server = start(true);
    let (token, _) = server.issue(&["alice", "--ttl", "1s"]);
    // Past the lifetime however slow the host is: a wait only grows.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let (status, body) = server.get(USERS, &token).await;
    assert_eq!(status, 401, "{body}");
    assert_eq!(body["errcode"], "M_UNKNOWN_TOKEN");

    for ttl in ["0", "61m", "2d", "soon"] {
        let output = server.command("issue-admin-token", &["alice", "--ttl", ttl]);
        assert!(!output.status.success(), "--ttl {ttl} was accepted");
    }
}

#[tokio::test]
async fn a_token_can_be_revoked_and_ends_with_the_process() {
    let mut server = start(true);
    let (kept, _) = server.issue(&["alice"]);
    let (token, id) = server.issue(&["alice"]);
    let output = server.command("revoke-admin-token", &[&id]);
    assert!(output.status.success(), "{}", text(&output.stderr));
    assert_eq!(server.get(USERS, &token).await.0, 401);
    // Only the one named.
    assert_eq!(server.get(USERS, &kept).await.0, 200);
    let revoked = server.audited("revoke_admin_token").await;
    assert_eq!(revoked.len(), 1, "{revoked:?}");
    assert_eq!(revoked[0]["detail"]["token_id"], *id);
    assert!(
        !server
            .command("revoke-admin-token", &[&id])
            .status
            .success()
    );

    // Killed, so the socket file is left behind; the next start replaces it.
    server.child.kill().unwrap();
    server.child.wait().unwrap();
    assert!(server.socket.exists());
    server.child = spawn(&server.config).0;
    // The old client holds a pooled connection to the killed process.
    server.http = reqwest::Client::new();
    assert_eq!(server.get(USERS, &kept).await.0, 401);
    let (fresh, _) = server.issue(&["alice"]);
    assert_eq!(server.get(USERS, &fresh).await.0, 200);

    // A clean stop leaves no socket behind.
    let pid = server.child.id().to_string();
    assert!(
        Command::new("kill")
            .args(["-TERM", &pid])
            .status()
            .unwrap()
            .success()
    );
    assert!(server.child.wait().unwrap().success());
    assert!(!server.socket.exists());
}

#[tokio::test]
async fn the_socket_is_private_and_bounded_and_has_no_http_equivalent() {
    let server = start(true);
    let metadata = std::fs::symlink_metadata(&server.socket).unwrap();
    assert!(metadata.file_type().is_socket());
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);

    // Neither a request that is not one, nor one that never ends, wedges it.
    for sent in [b"GET / HTTP/1.1\r\n\r\n".to_vec(), vec![b'x'; 64 * 1024]] {
        let mut stream = UnixStream::connect(&server.socket).unwrap();
        // The server may hang up before it has read all of it.
        let _ = stream.write_all(&sent);
        let mut answer = String::new();
        let _ = stream.read_to_string(&mut answer);
        assert!(!answer.contains("access_token"), "{answer}");
    }
    server.issue(&["alice"]);

    // Even an admin cannot ask for one over HTTP.
    for path in [
        "/_spindle/admin/v1/issue_admin_token",
        "/_spindle/admin/v1/admin_token",
        "/_spindle/admin/v1/users/@alice:example.org/admin_token",
    ] {
        let (status, _) = server
            .call(reqwest::Method::POST, path, &server.root, Some(json!({})))
            .await;
        assert_eq!(status, 404, "{path}");
    }
}

#[tokio::test]
async fn without_the_setting_there_is_no_socket() {
    let server = start(false);
    assert!(!server.socket.exists());
    let output = server.command("issue-admin-token", &["alice"]);
    assert!(!output.status.success());
    let stderr = text(&output.stderr);
    assert!(stderr.contains("auth.admin_token_socket"), "{stderr}");
}

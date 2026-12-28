//! gzip on the large room reads, and on nothing else.
//!
//! What is counted is bytes on the wire. The clients that gain are the ones
//! on a slow link, where the size of the answer is the wait.

use std::sync::Arc;
use std::time::Duration;

use axum::http::{HeaderMap, StatusCode};
use serde_json::{Value, json};
use spindle_store::FjallStore;
use tempfile::TempDir;

struct Server {
    _dir: TempDir,
    name: String,
    base: String,
    /// Does not decode, so it sees the bytes that were sent.
    raw: reqwest::Client,
    /// Asks for gzip and decodes it, as clients do.
    decoding: reqwest::Client,
}

/// One answer: status, headers and the body's bytes.
type Answer = (StatusCode, HeaderMap, Vec<u8>);

impl Server {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let name = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
        let dir = TempDir::new().unwrap();
        let store = Arc::new(FjallStore::open(dir.path().join("store")).unwrap());
        let config = spindle_server::Config::parse(&format!(
            "[server]\nname = \"{name}\"\n[storage]\npath = \"{}\"\n[ratelimit]\nenabled = false\n",
            dir.path().display()
        ))
        .unwrap();
        let app = spindle_server::app(config, store).expect("the app builds");
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Self {
            _dir: dir,
            base: format!("http://{name}"),
            name,
            raw: reqwest::Client::builder().no_gzip().build().unwrap(),
            decoding: reqwest::Client::new(),
        }
    }

    async fn ask(
        &self,
        client: &reqwest::Client,
        (method, path, body): (&str, &str, &Value),
        token: &str,
        accept: Option<&str>,
    ) -> Answer {
        let mut request = client
            .request(method.parse().unwrap(), format!("{}{path}", self.base))
            .bearer_auth(token);
        if !body.is_null() {
            request = request
                .header("content-type", "application/json")
                .body(body.to_string());
        }
        if let Some(accept) = accept {
            request = request.header("accept-encoding", accept);
        }
        let response = request.send().await.unwrap();
        let (status, headers) = (response.status(), response.headers().clone());
        (status, headers, response.bytes().await.unwrap().to_vec())
    }

    /// A JSON call that must succeed.
    async fn call(&self, method: &str, path: &str, token: &str, body: &Value) -> Value {
        let (status, _, bytes) = self.ask(&self.raw, (method, path, body), token, None).await;
        let text = String::from_utf8_lossy(&bytes);
        assert_eq!(status, StatusCode::OK, "{method} {path}: {text}");
        serde_json::from_slice(&bytes).unwrap()
    }

    async fn register(&self, username: &str) -> String {
        let body = json!({
            "username": username, "password": "hunter2",
            "auth": { "type": "m.login.dummy", "session": "register" },
        });
        self.call("POST", "/_matrix/client/v3/register", "", &body)
            .await["access_token"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    async fn say(&self, token: &str, room: &str, txn: &str, text: &str) {
        self.call(
            "PUT",
            &format!("/_matrix/client/v3/rooms/{room}/send/m.room.message/{txn}"),
            token,
            &json!({ "msgtype": "m.text", "body": text }),
        )
        .await;
    }
}

/// A room of seventeen members with forty messages, and its creator's token.
/// The display names are long so that `/joined_members`, the shortest of the
/// answers, is over the size that is worth compressing.
async fn busy_room(server: &Server) -> (String, String) {
    let alice = server.register("alice").await;
    let room = server
        .call(
            "POST",
            "/_matrix/client/v3/createRoom",
            &alice,
            &json!({ "preset": "public_chat" }),
        )
        .await["room_id"]
        .as_str()
        .unwrap()
        .to_owned();
    for index in 0..16 {
        let name = format!("member-number-{index}");
        let member = server.register(&name).await;
        server
            .call(
                "POST",
                &format!("/_matrix/client/v3/rooms/{room}/join"),
                &member,
                &json!({}),
            )
            .await;
        let me = format!("@{name}:{}", server.name);
        server
            .call(
                "PUT",
                &format!("/_matrix/client/v3/profile/{me}/displayname"),
                &member,
                &json!({ "displayname": format!("{name} {}", "of the crew ".repeat(20)) }),
            )
            .await;
    }
    for index in 0..40 {
        server
            .say(
                &alice,
                &room,
                &format!("t{index}"),
                &format!("message {index}"),
            )
            .await;
    }
    (alice, room)
}

fn encoding(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("content-encoding")
        .map(|value| value.to_str().unwrap())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_large_room_read_is_sent_in_under_half_the_bytes_and_decodes_to_the_same_answer() {
    let server = Server::start().await;
    let (alice, room) = busy_room(&server).await;
    let sliding = json!({ "lists": { "all": {
        "ranges": [[0, 19]], "timeline_limit": 40, "required_state": [["*", "*"]],
    } } });
    let rooms = format!("/_matrix/client/v3/rooms/{room}");
    for (method, path, body) in [
        ("GET", "/_matrix/client/v3/sync".to_owned(), &Value::Null),
        (
            "POST",
            "/_matrix/client/unstable/org.matrix.simplified_msc3575/sync".to_owned(),
            &sliding,
        ),
        (
            "GET",
            format!("{rooms}/messages?dir=b&limit=40"),
            &Value::Null,
        ),
        ("GET", format!("{rooms}/members"), &Value::Null),
        ("GET", format!("{rooms}/joined_members"), &Value::Null),
        ("GET", format!("{rooms}/state"), &Value::Null),
    ] {
        let request = (method, path.as_str(), body);
        let (status, headers, plain) = server.ask(&server.raw, request, &alice, None).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        assert_eq!(encoding(&headers), None, "{path}: nobody asked for gzip");
        // A client can refuse gzip by name, and that is not asking for it.
        let (_, headers, _) = server
            .ask(&server.raw, request, &alice, Some("gzip;q=0, identity"))
            .await;
        assert_eq!(encoding(&headers), None, "{path}: gzip was refused");

        let (_, headers, wire) = server
            .ask(&server.raw, request, &alice, Some("gzip, deflate, br"))
            .await;
        assert!(
            wire.len() * 2 < plain.len(),
            "{path}: {} bytes on the wire for an answer of {}",
            wire.len(),
            plain.len()
        );
        assert_eq!(encoding(&headers), Some("gzip"), "{path}");
        assert_eq!(headers["vary"], "accept-encoding", "{path}");
        // Sent whole: a client on a slow link can tell a cut answer from a
        // complete one, and can show how far along it is.
        assert_eq!(
            headers["content-length"].to_str().unwrap(),
            wire.len().to_string(),
            "{path}"
        );
        assert_eq!(headers["content-type"], "application/json", "{path}");

        let (_, _, decoded) = server.ask(&server.decoding, request, &alice, None).await;
        let decoded: Value = serde_json::from_slice(&decoded).unwrap();
        let plain: Value = serde_json::from_slice(&plain).unwrap();
        // `assert!`, because the two answers are pages long when printed.
        assert!(
            without_clocks(decoded) == without_clocks(plain),
            "{path}: the decoded answer is another answer"
        );
    }
}

/// `value` without the fields that move between two reads: ages, and the
/// position that sliding sync gives each connection.
fn without_clocks(mut value: Value) -> Value {
    match &mut value {
        Value::Object(map) => {
            map.remove("age");
            map.remove("last_active_ago");
            map.remove("pos");
            for entry in map.values_mut() {
                *entry = without_clocks(entry.take());
            }
        }
        Value::Array(items) => {
            for item in items {
                *item = without_clocks(item.take());
            }
        }
        _ => {}
    }
    value
}

#[tokio::test(flavor = "multi_thread")]
async fn a_long_poll_answers_when_the_event_arrives_and_a_small_answer_is_left_alone() {
    let server = Server::start().await;
    let (alice, room) = busy_room(&server).await;
    let since = server
        .call("GET", "/_matrix/client/v3/sync", &alice, &Value::Null)
        .await["next_batch"]
        .as_str()
        .unwrap()
        .to_owned();

    // Thirty seconds is the poll; the send is what must end it.
    let path = format!("/_matrix/client/v3/sync?since={since}&timeout=30000");
    let poll = server.ask(
        &server.raw,
        ("GET", path.as_str(), &Value::Null),
        &alice,
        Some("gzip"),
    );
    let send = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        server.say(&alice, &room, "wake", "wake up").await;
    };
    let ((_, headers, body), ()) =
        tokio::time::timeout(Duration::from_secs(20), async { tokio::join!(poll, send) })
            .await
            .expect("the event ends the poll");
    assert_eq!(encoding(&headers), None);
    assert!(String::from_utf8(body).unwrap().contains("wake up"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_route_that_did_not_ask_is_never_compressed_however_large_its_answer() {
    let server = Server::start().await;
    let alice = server.register("alice").await;
    let filler = "a".repeat(20_000);

    let version = server
        .call(
            "POST",
            "/_matrix/client/v3/room_keys/version",
            &alice,
            &json!({
                "algorithm": "m.megolm_backup.v1.curve25519-aes-sha2",
                "auth_data": { "public_key": "abcdef" },
            }),
        )
        .await["version"]
        .as_str()
        .unwrap()
        .to_owned();
    let backup = format!("/_matrix/client/v3/room_keys/keys?version={version}");
    server
        .call(
            "PUT",
            &backup,
            &alice,
            &json!({ "rooms": { "!r:example.org": { "sessions": { "s": {
                "first_message_index": 0, "forwarded_count": 0, "is_verified": true,
                "session_data": { "ciphertext": filler },
            } } } } }),
        )
        .await;
    let me = server
        .call(
            "GET",
            "/_matrix/client/v3/account/whoami",
            &alice,
            &Value::Null,
        )
        .await["user_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let own_data = format!("/_matrix/client/v3/user/{me}/account_data/org.example.large");
    server
        .call("PUT", &own_data, &alice, &json!({ "filler": filler }))
        .await;

    for path in [backup, own_data] {
        let (status, headers, body) = server
            .ask(
                &server.raw,
                ("GET", path.as_str(), &Value::Null),
                &alice,
                Some("gzip"),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{path}");
        assert!(body.len() > filler.len(), "{path}: sent whole");
        assert_eq!(encoding(&headers), None, "{path}");
    }
}

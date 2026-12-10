//! MSC4551: the sliding-sync receipts extension, under
//! `org.matrix.msc4551.receipts`.
//!
//! The unprefixed `receipts` extension wraps each room's value in an
//! `m.receipt` event. MSC4551's key sends the bare content map, and defines
//! a room's first receipts as the user's own plus everyone's on the events of
//! the timeline sent with them.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use spindle_store::FjallStore;
use tempfile::TempDir;
use tower::ServiceExt;

struct Harness {
    _dir: TempDir,
    app: axum::Router,
    store: Arc<FjallStore>,
}

impl Harness {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let store = Arc::new(FjallStore::open(dir.path()).unwrap());
        let config = spindle_server::Config::parse(
            "[server]\nname = \"example.org\"\n[ratelimit]\nenabled = false\n",
        )
        .unwrap();
        let app =
            spindle_server::app(config, Arc::clone(&store)).expect("a signing key is established");
        Self {
            _dir: dir,
            app,
            store,
        }
    }

    async fn call(&self, request: Request<Body>) -> (StatusCode, Value) {
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 8 * 1024 * 1024)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn register(&self, username: &str) -> String {
        let (status, body) = self
            .call(
                Request::builder()
                    .method("POST")
                    .uri("/_matrix/client/v3/register")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "username": username,
                            "password": "hunter2",
                            "auth": { "type": "m.login.dummy", "session": "register" },
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["access_token"].as_str().unwrap().to_owned()
    }

    async fn request(
        &self,
        method: &str,
        path: &str,
        token: &str,
        body: &Value,
    ) -> (StatusCode, Value) {
        self.call(
            Request::builder()
                .method(method)
                .uri(path)
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
    }

    /// A named room, so window assertions read as room names.
    async fn named_room(&self, token: &str, name: &str) -> String {
        let (status, body) = self
            .request("POST", "/_matrix/client/v3/createRoom", token, &json!({}))
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let room = body["room_id"].as_str().unwrap().to_owned();
        self.request(
            "PUT",
            &format!("/_matrix/client/v3/rooms/{room}/state/m.room.name"),
            token,
            &json!({ "name": name }),
        )
        .await;
        room
    }

    async fn say(&self, room: &str, token: &str, text: &str, txn: &str) {
        let (status, body) = self
            .request(
                "PUT",
                &format!("/_matrix/client/v3/rooms/{room}/send/m.room.message/{txn}"),
                token,
                &json!({ "msgtype": "m.text", "body": text }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    async fn invite(&self, room: &str, token: &str, username: &str) {
        let (status, body) = self
            .request(
                "POST",
                &format!("/_matrix/client/v3/rooms/{room}/invite"),
                token,
                &json!({ "user_id": format!("@{username}:example.org") }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    async fn join(&self, room: &str, token: &str) {
        let (status, body) = self
            .request(
                "POST",
                &format!("/_matrix/client/v3/rooms/{room}/join"),
                token,
                &json!({}),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    async fn sliding(&self, token: &str, pos: Option<&str>, body: &Value) -> Value {
        let (status, response) = self.sliding_status(token, pos, body).await;
        assert_eq!(status, StatusCode::OK, "{response}");
        response
    }

    async fn sliding_status(
        &self,
        token: &str,
        pos: Option<&str>,
        body: &Value,
    ) -> (StatusCode, Value) {
        let path = match pos {
            Some(pos) => {
                format!("/_matrix/client/unstable/org.matrix.simplified_msc3575/sync?pos={pos}")
            }
            None => "/_matrix/client/unstable/org.matrix.simplified_msc3575/sync".to_owned(),
        };
        self.request("POST", &path, token, body).await
    }
}

fn pos(response: &Value) -> String {
    response["pos"]
        .as_str()
        .unwrap_or_else(|| panic!("a pos: {response}"))
        .to_owned()
}

const KEY: &str = "org.matrix.msc4551.receipts";

fn request(extension: &str, timeline_limit: u32) -> Value {
    json!({
        "lists": { "main": { "ranges": [[0, 5]], "timeline_limit": timeline_limit } },
        "extensions": { extension: { "enabled": true } },
    })
}

impl Harness {
    async fn send(&self, room: &str, token: &str, txn: &str) -> String {
        let (status, body) = self
            .request(
                "PUT",
                &format!("/_matrix/client/v3/rooms/{room}/send/m.room.message/{txn}"),
                token,
                &json!({ "msgtype": "m.text", "body": txn }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["event_id"].as_str().unwrap().to_owned()
    }

    async fn receipt(&self, room: &str, token: &str, kind: &str, event: &str) {
        let (status, body) = self
            .request(
                "POST",
                &format!("/_matrix/client/v3/rooms/{room}/receipt/{kind}/{event}"),
                token,
                &json!({}),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    /// Alice and Bob in one room with three messages from Alice.
    async fn room_with_three(&self) -> (String, String, String, [String; 3]) {
        let alice = self.register("alice").await;
        let bob = self.register("bob").await;
        let room = self.named_room(&alice, "Receipts").await;
        self.invite(&room, &alice, "bob").await;
        self.join(&room, &bob).await;
        let first = self.send(&room, &alice, "one").await;
        let second = self.send(&room, &alice, "two").await;
        let third = self.send(&room, &alice, "three").await;
        (alice, bob, room, [first, second, third])
    }
}

#[tokio::test]
async fn msc4551_sends_the_bare_content_map_and_the_unprefixed_key_stays_wrapped() {
    let harness = Harness::new();
    let (alice, bob, room, [first, ..]) = harness.room_with_three().await;
    harness.receipt(&room, &bob, "m.read", &first).await;

    let prefixed = harness.sliding(&alice, None, &request(KEY, 10)).await;
    let value = &prefixed["extensions"][KEY]["rooms"][&room];
    assert!(
        value[&first]["m.read"]["@bob:example.org"]["ts"].is_u64(),
        "bare content map: {prefixed}"
    );
    assert!(
        value["type"].is_null() && value["content"].is_null(),
        "{prefixed}"
    );
    assert!(prefixed["extensions"]["receipts"].is_null(), "{prefixed}");

    let plain = harness
        .sliding(&alice, None, &request("receipts", 10))
        .await;
    let value = &plain["extensions"]["receipts"]["rooms"][&room];
    assert_eq!(value["type"], "m.receipt", "{plain}");
    assert!(
        value["content"][&first]["m.read"]["@bob:example.org"]["ts"].is_u64(),
        "{plain}"
    );
}

#[tokio::test]
async fn msc4551_first_receipts_are_own_anywhere_and_others_on_the_timeline() {
    let harness = Harness::new();
    let (alice, bob, room, [first, second, third]) = harness.room_with_three().await;
    // Alice's own receipt is on an event the one-event timeline leaves out;
    // Bob's is on one the timeline leaves out too, and on the newest.
    harness.receipt(&room, &alice, "m.read", &first).await;
    harness.receipt(&room, &bob, "m.read", &second).await;
    harness.receipt(&room, &bob, "m.read", &third).await;

    let response = harness.sliding(&alice, None, &request(KEY, 1)).await;
    let value = &response["extensions"][KEY]["rooms"][&room];
    assert!(
        value[&first]["m.read"]["@alice:example.org"]["ts"].is_u64(),
        "own receipt outside the timeline: {response}"
    );
    assert!(
        value[&third]["m.read"]["@bob:example.org"]["ts"].is_u64(),
        "other's receipt on a timeline event: {response}"
    );
    assert!(
        value[&second].is_null(),
        "other's receipt off the timeline is left out: {response}"
    );
}

#[tokio::test]
async fn msc4551_an_expanded_timeline_sends_its_receipts_though_none_changed() {
    let harness = Harness::new();
    let (alice, bob, room, [first, second, _]) = harness.room_with_three().await;
    harness.receipt(&room, &bob, "m.read", &first).await;
    harness.receipt(&room, &bob, "m.read", &second).await;

    let initial = harness.sliding(&alice, None, &request(KEY, 1)).await;
    assert!(
        initial["extensions"][KEY]["rooms"][&room][&first].is_null(),
        "{initial}"
    );
    let grown = harness
        .sliding(&alice, Some(&pos(&initial)), &request(KEY, 3))
        .await;
    assert_eq!(grown["rooms"][&room]["expanded_timeline"], true, "{grown}");
    let value = &grown["extensions"][KEY]["rooms"][&room];
    assert!(
        value[&first]["m.read"]["@bob:example.org"]["ts"].is_u64(),
        "the receipt on a newly sent timeline event: {grown}"
    );
}

#[tokio::test]
async fn msc4551_another_users_private_receipt_is_never_sent_and_wakes_nobody() {
    let harness = Harness::new();
    let (alice, bob, room, [first, ..]) = harness.room_with_three().await;
    harness.receipt(&room, &bob, "m.read.private", &first).await;

    let initial = harness.sliding(&alice, None, &request(KEY, 10)).await;
    assert!(
        initial["extensions"][KEY]["rooms"][&room].is_null(),
        "{initial}"
    );

    harness.receipt(&room, &bob, "m.read.private", &first).await;
    let started = std::time::Instant::now();
    let path = format!(
        "/_matrix/client/unstable/org.matrix.simplified_msc3575/sync?pos={}&timeout=1000",
        pos(&initial)
    );
    let (status, quiet) = harness
        .request("POST", &path, &alice, &request(KEY, 10))
        .await;
    assert_eq!(status, StatusCode::OK, "{quiet}");
    assert!(
        started.elapsed() >= std::time::Duration::from_millis(800),
        "a private receipt of another user woke the long poll: {quiet}"
    );
    assert!(
        quiet["extensions"][KEY]["rooms"][&room].is_null(),
        "{quiet}"
    );
}

#[tokio::test]
async fn msc4551_is_advertised_unstable_only() {
    let harness = Harness::new();
    let (status, body) = harness
        .call(
            Request::builder()
                .uri("/_matrix/client/versions")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["unstable_features"]["org.matrix.msc4551"], true,
        "{body}"
    );
    assert!(
        body["unstable_features"]["org.matrix.msc4551.stable"].is_null(),
        "{body}"
    );
}

//! MSC4548: the sliding-sync account-data extension.
//!
//! The extension answers to `org.matrix.msc4548.account_data` as well as
//! `account_data`, and sends the user's own room account data for a room of
//! any membership -- a left room and an invite included -- where receipts
//! and typing still leave out the rooms the user is out of.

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
}

impl Harness {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let store = Arc::new(FjallStore::open(dir.path()).unwrap());
        let config = spindle_server::Config::parse(
            "[server]\nname = \"example.org\"\n[ratelimit]\nenabled = false\n",
        )
        .unwrap();
        let app = spindle_server::app(config, store).expect("a signing key is established");
        Self { _dir: dir, app }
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

    async fn leave(&self, room: &str, token: &str) {
        let (status, body) = self
            .request(
                "POST",
                &format!("/_matrix/client/v3/rooms/{room}/leave"),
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

/// A window over every room, with the account-data extension under `key`.
fn asking(key: &str) -> Value {
    json!({
        "lists": { "main": { "ranges": [[0, 9]], "required_state": [], "timeline_limit": 1 } },
        "extensions": {
            key: { "enabled": true },
            "receipts": { "enabled": true },
            "typing": { "enabled": true },
        },
    })
}

async fn put_account_data(harness: &Harness, token: &str, path: &str, body: &Value) {
    let (status, response) = harness.request("PUT", path, token, body).await;
    assert_eq!(status, StatusCode::OK, "{response}");
}

fn tag(room: &str) -> String {
    format!("/_matrix/client/v3/user/@alice:example.org/rooms/{room}/account_data/m.tag")
}

fn types(events: &Value) -> Vec<String> {
    let mut types: Vec<String> = events
        .as_array()
        .unwrap_or_else(|| panic!("events: {events}"))
        .iter()
        .map(|event| event["type"].as_str().unwrap().to_owned())
        .collect();
    types.sort();
    types
}

#[tokio::test]
async fn a_left_room_in_scope_still_carries_the_users_account_data() {
    let harness = Harness::new();
    let alice = harness.register("alice").await;
    let room = harness.named_room(&alice, "Goodbye").await;
    let _stays = harness.named_room(&alice, "Stays").await;
    put_account_data(
        &harness,
        &alice,
        &tag(&room),
        &json!({ "tags": { "m.favourite": {} } }),
    )
    .await;
    put_account_data(
        &harness,
        &alice,
        &format!(
            "/_matrix/client/v3/user/@alice:example.org/rooms/{room}/account_data/m.fully_read"
        ),
        &json!({ "event_id": "$somewhere" }),
    )
    .await;
    // A receipt and typing, which the leave must keep out of the answer.
    let (status, sent) = harness
        .request(
            "PUT",
            &format!("/_matrix/client/v3/rooms/{room}/send/m.room.message/m1"),
            &alice,
            &json!({ "msgtype": "m.text", "body": "hi" }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{sent}");
    let (status, body) = harness
        .request(
            "POST",
            &format!(
                "/_matrix/client/v3/rooms/{room}/receipt/m.read/{}",
                sent["event_id"].as_str().unwrap()
            ),
            &alice,
            &json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = harness
        .request(
            "PUT",
            &format!("/_matrix/client/v3/rooms/{room}/typing/@alice:example.org"),
            &alice,
            &json!({ "typing": true, "timeout": 30_000 }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // The connection starts without the extension, and alice then leaves.
    let mut plain = asking("account_data");
    plain["extensions"] = json!({});
    let first = harness.sliding(&alice, None, &plain).await;
    harness.leave(&room, &alice).await;

    // Switching it on mid-connection sends the left room's data in full,
    // under the prefixed key as well as the plain one.
    for key in ["org.matrix.msc4548.account_data", "account_data"] {
        let response = harness
            .sliding(&alice, Some(&pos(&first)), &asking(key))
            .await;
        assert!(response["rooms"][&room].is_object(), "{key}: {response}");
        let data = &response["extensions"]["account_data"]["rooms"][&room];
        assert_eq!(types(data), ["m.fully_read", "m.tag"], "{key}: {response}");
        assert!(
            response["extensions"]["receipts"]["rooms"][&room].is_null(),
            "{key}: receipts of a left room: {response}"
        );
        assert!(
            response["extensions"]["typing"]["rooms"][&room].is_null(),
            "{key}: typing in a left room: {response}"
        );
    }
}

#[tokio::test]
async fn an_invite_carries_the_users_account_data() {
    let harness = Harness::new();
    let alice = harness.register("alice").await;
    let bob = harness.register("bob").await;
    let room = harness.named_room(&bob, "Invited").await;
    harness.invite(&room, &bob, "alice").await;
    put_account_data(
        &harness,
        &alice,
        &tag(&room),
        &json!({ "tags": { "u.low": {} } }),
    )
    .await;

    let response = harness
        .sliding(&alice, None, &asking("org.matrix.msc4548.account_data"))
        .await;
    let data = &response["extensions"]["account_data"]["rooms"][&room];
    assert_eq!(types(data), ["m.tag"], "{response}");
    assert_eq!(data[0]["content"]["tags"]["u.low"], json!({}), "{response}");
}

#[tokio::test]
async fn global_and_room_data_are_full_once_then_only_what_changed() {
    let harness = Harness::new();
    let alice = harness.register("alice").await;
    let room = harness.named_room(&alice, "Tagged").await;
    let global =
        |kind: &str| format!("/_matrix/client/v3/user/@alice:example.org/account_data/{kind}");
    put_account_data(
        &harness,
        &alice,
        &global("io.example.one"),
        &json!({ "n": 1 }),
    )
    .await;
    put_account_data(
        &harness,
        &alice,
        &global("io.example.two"),
        &json!({ "n": 2 }),
    )
    .await;
    put_account_data(&harness, &alice, &tag(&room), &json!({ "tags": {} })).await;

    let mut off = asking("account_data");
    off["extensions"] = json!({});
    let first = harness.sliding(&alice, None, &off).await;
    assert!(first["extensions"].get("account_data").is_none(), "{first}");

    // First enable, mid-connection: everything.
    let enabled = harness
        .sliding(
            &alice,
            Some(&pos(&first)),
            &asking("org.matrix.msc4548.account_data"),
        )
        .await;
    let all = types(&enabled["extensions"]["account_data"]["global"]);
    assert!(all.contains(&"io.example.one".to_owned()), "{enabled}");
    assert!(all.contains(&"io.example.two".to_owned()), "{enabled}");
    assert_eq!(
        types(&enabled["extensions"]["account_data"]["rooms"][&room]),
        ["m.tag"],
        "{enabled}"
    );

    // Then only what changed, global and room each.
    put_account_data(
        &harness,
        &alice,
        &global("io.example.two"),
        &json!({ "n": 3 }),
    )
    .await;
    put_account_data(
        &harness,
        &alice,
        &tag(&room),
        &json!({ "tags": { "m.favourite": {} } }),
    )
    .await;
    let next = harness
        .sliding(&alice, Some(&pos(&enabled)), &json!({}))
        .await;
    assert_eq!(
        types(&next["extensions"]["account_data"]["global"]),
        ["io.example.two"],
        "{next}"
    );
    assert_eq!(
        types(&next["extensions"]["account_data"]["rooms"][&room]),
        ["m.tag"],
        "{next}"
    );

    // Nothing changed: nothing sent.
    let quiet = harness
        .sliding(&alice, Some(&pos(&next)), &json!({ "timeout": 100 }))
        .await;
    assert_eq!(
        quiet["extensions"]["account_data"]["global"],
        json!([]),
        "{quiet}"
    );
    assert!(
        quiet["extensions"]["account_data"]["rooms"]
            .as_object()
            .unwrap()
            .is_empty(),
        "{quiet}"
    );

    // A fresh connection (no `pos`) is full again.
    let fresh = harness
        .sliding(&alice, None, &asking("org.matrix.msc4548.account_data"))
        .await;
    assert!(
        types(&fresh["extensions"]["account_data"]["global"])
            .contains(&"io.example.one".to_owned()),
        "{fresh}"
    );
}

#[tokio::test]
async fn a_room_out_of_scope_is_sent_in_full_on_entering_it() {
    let harness = Harness::new();
    let alice = harness.register("alice").await;
    let older = harness.named_room(&alice, "Older").await;
    let newer = harness.named_room(&alice, "Newer").await;
    put_account_data(&harness, &alice, &tag(&older), &json!({ "tags": {} })).await;
    // Only the newest room is in the window, so only it is in scope.
    let mut narrow = asking("org.matrix.msc4548.account_data");
    narrow["lists"]["main"]["ranges"] = json!([[0, 0]]);
    harness.say(&newer, &alice, "bump", "t1").await;
    let first = harness.sliding(&alice, None, &narrow).await;
    let rooms = first["extensions"]["account_data"]["rooms"]
        .as_object()
        .unwrap();
    assert!(!rooms.contains_key(&older), "{first}");

    // Widening the window brings the room into scope: its data, in full.
    let wide = asking("org.matrix.msc4548.account_data");
    let second = harness.sliding(&alice, Some(&pos(&first)), &wide).await;
    assert_eq!(
        types(&second["extensions"]["account_data"]["rooms"][&older]),
        ["m.tag"],
        "{second}"
    );
}

/// A long poll on `pos`, given five seconds to answer, while `change` runs.
async fn poll(
    harness: &Arc<Harness>,
    token: &str,
    pos: String,
    timeout_ms: u64,
    mut body: Value,
    change: impl std::future::Future<Output = ()>,
) -> (Value, std::time::Duration) {
    body["timeout"] = json!(timeout_ms);
    let started = std::time::Instant::now();
    let waiting = {
        let harness = Arc::clone(harness);
        let token = token.to_owned();
        tokio::spawn(async move { harness.sliding(&token, Some(&pos), &body).await })
    };
    change.await;
    let response = tokio::time::timeout(std::time::Duration::from_secs(10), waiting)
        .await
        .expect("the long poll did not answer")
        .unwrap();
    (response, started.elapsed())
}

#[tokio::test]
async fn account_data_in_scope_wakes_a_long_poll_and_out_of_scope_does_not() {
    let harness = Arc::new(Harness::new());
    let alice = harness.register("alice").await;
    let older = harness.named_room(&alice, "Older").await;
    let newer = harness.named_room(&alice, "Newer").await;
    harness.say(&newer, &alice, "bump", "t1").await;
    let mut narrow = asking("org.matrix.msc4548.account_data");
    narrow["lists"]["main"]["ranges"] = json!([[0, 0]]);
    narrow["extensions"] = json!({ "org.matrix.msc4548.account_data": { "enabled": true } });
    let first = harness.sliding(&alice, None, &narrow).await;
    let mut position = pos(&first);

    // Global: wakes.
    let (woken, _) = poll(
        &harness,
        &alice,
        position.clone(),
        30_000,
        json!({}),
        async {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            put_account_data(
                &harness,
                &alice,
                "/_matrix/client/v3/user/@alice:example.org/account_data/io.example.wake",
                &json!({}),
            )
            .await;
        },
    )
    .await;
    assert_eq!(
        types(&woken["extensions"]["account_data"]["global"]),
        ["io.example.wake"],
        "{woken}"
    );
    position = pos(&woken);

    // A room in scope: wakes.
    let (woken, _) = poll(
        &harness,
        &alice,
        position.clone(),
        30_000,
        json!({}),
        async {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            put_account_data(&harness, &alice, &tag(&newer), &json!({ "tags": {} })).await;
        },
    )
    .await;
    assert_eq!(
        types(&woken["extensions"]["account_data"]["rooms"][&newer]),
        ["m.tag"],
        "{woken}"
    );
    position = pos(&woken);

    // A room out of scope: the poll runs out its timeout and says nothing.
    let (quiet, elapsed) = poll(&harness, &alice, position, 1_000, json!({}), async {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        put_account_data(&harness, &alice, &tag(&older), &json!({ "tags": {} })).await;
    })
    .await;
    assert!(
        elapsed >= std::time::Duration::from_millis(900),
        "an out-of-scope change woke the poll after {elapsed:?}: {quiet}"
    );
    assert!(
        quiet["extensions"]["account_data"]["rooms"]
            .as_object()
            .unwrap()
            .is_empty(),
        "{quiet}"
    );
}

#[tokio::test]
async fn versions_advertises_the_unstable_flag_and_not_a_stable_one() {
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
    let features = &body["unstable_features"];
    assert_eq!(features["org.matrix.msc4548"], json!(true), "{body}");
    assert!(
        features.get("org.matrix.msc4548.stable").is_none(),
        "{body}"
    );
}

//! MSC4538: the to-device extension for sliding sync, under its unstable
//! key `org.matrix.msc4538.to_device`.
//!
//! The queue and its acknowledgement-by-token are the unprefixed extension's.
//! What MSC4538 adds, and what is pinned here: the answer's `messages`
//! field, a `limit` that must be a positive integer (`M_BAD_JSON`), and a
//! `since` the server never issued (`M_INVALID_PARAM`).
#![allow(dead_code)]

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use spindle_store::FjallStore;
use tempfile::TempDir;
use tower::ServiceExt;

const KEY: &str = "org.matrix.msc4538.to_device";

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

    /// A second device of an existing account.
    async fn login(&self, username: &str) -> String {
        let (status, body) = self
            .call(
                Request::builder()
                    .method("POST")
                    .uri("/_matrix/client/v3/login")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "type": "m.login.password",
                            "identifier": { "type": "m.id.user", "user": username },
                            "password": "hunter2",
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["access_token"].as_str().unwrap().to_owned()
    }
}

fn pos(response: &Value) -> String {
    response["pos"].as_str().unwrap().to_owned()
}

fn body(extensions: &Value) -> Value {
    json!({
        "lists": { "main": { "ranges": [[0, 9]], "timeline_limit": 1 } },
        "extensions": extensions,
    })
}

async fn bob_with_messages(harness: &Harness, count: usize) -> String {
    let alice = harness.register("alice").await;
    let bob = harness.register("bob").await;
    let (_, whoami) = harness
        .request("GET", "/_matrix/client/v3/account/whoami", &bob, &json!({}))
        .await;
    let device = whoami["device_id"].as_str().unwrap().to_owned();
    for n in 0..count {
        let device = device.clone();
        let (status, reply) = harness
            .request(
                "PUT",
                &format!("/_matrix/client/v3/sendToDevice/m.test/txn{n}"),
                &alice,
                &json!({ "messages": { "@bob:example.org": { device: { "n": n } } } }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{reply}");
    }
    bob
}

fn numbers(response: &Value) -> Vec<u64> {
    response["extensions"][KEY]["messages"]
        .as_array()
        .unwrap_or_else(|| panic!("a messages array: {response}"))
        .iter()
        .map(|message| message["content"]["n"].as_u64().unwrap())
        .collect()
}

#[tokio::test]
async fn msc4538_answers_under_messages_in_arrival_order_and_acks_by_token() {
    let harness = Harness::new();
    let bob = bob_with_messages(&harness, 3).await;

    let on = body(&json!({ KEY: { "enabled": true } }));
    let first = harness.sliding(&bob, None, &on).await;
    assert_eq!(numbers(&first), [0, 1, 2], "{first}");
    assert!(first["extensions"][KEY].get("events").is_none(), "{first}");
    assert!(first["extensions"].get("to_device").is_none(), "{first}");
    let next = first["extensions"][KEY]["next_batch"].as_str().unwrap();

    // Unacknowledged: delivered again.
    let again = harness.sliding(&bob, None, &on).await;
    assert_eq!(numbers(&again), [0, 1, 2], "{again}");

    // Acknowledged: never repeated.
    let acked = body(&json!({ KEY: { "enabled": true, "since": next } }));
    let after = harness.sliding(&bob, None, &acked).await;
    assert_eq!(numbers(&after), Vec::<u64>::new(), "{after}");
}

#[tokio::test]
async fn msc4538_limit_pages_through_the_queue() {
    let harness = Harness::new();
    let bob = bob_with_messages(&harness, 3).await;

    let mut since: Option<String> = None;
    let mut seen = Vec::new();
    for _ in 0..4 {
        let mut ext = json!({ "enabled": true, "limit": 2 });
        if let Some(since) = &since {
            ext["since"] = json!(since);
        }
        let response = harness
            .sliding(&bob, None, &body(&json!({ KEY: ext })))
            .await;
        let page = numbers(&response);
        assert!(page.len() <= 2, "{response}");
        seen.extend(page);
        since = response["extensions"][KEY]["next_batch"]
            .as_str()
            .map(str::to_owned);
    }
    assert_eq!(seen, [0, 1, 2]);
}

#[tokio::test]
async fn msc4538_refuses_a_limit_that_is_not_a_positive_integer() {
    let harness = Harness::new();
    let bob = harness.register("bob").await;
    for limit in [json!(0), json!(-1), json!(1.5), json!("ten")] {
        let (status, response) = harness
            .sliding_status(
                &bob,
                None,
                &body(&json!({ KEY: { "enabled": true, "limit": limit } })),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{limit}: {response}");
        assert_eq!(response["errcode"], "M_BAD_JSON", "{limit}: {response}");
    }
}

#[tokio::test]
async fn msc4538_refuses_a_since_the_server_never_issued() {
    let harness = Harness::new();
    let bob = harness.register("bob").await;
    for since in ["garbage", "s999999_foreign", "s99999999"] {
        let (status, response) = harness
            .sliding_status(
                &bob,
                None,
                &body(&json!({ KEY: { "enabled": true, "since": since } })),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{since}: {response}");
        assert_eq!(
            response["errcode"], "M_INVALID_PARAM",
            "{since}: {response}"
        );
    }
}

#[tokio::test]
async fn the_unprefixed_extension_keeps_events_and_its_lenient_since() {
    let harness = Harness::new();
    let bob = bob_with_messages(&harness, 1).await;

    let plain = body(&json!({ "to_device": { "enabled": true } }));
    let response = harness.sliding(&bob, None, &plain).await;
    assert_eq!(
        response["extensions"]["to_device"]["events"]
            .as_array()
            .unwrap()
            .len(),
        1,
        "{response}"
    );
    assert!(response["extensions"].get(KEY).is_none(), "{response}");

    // A token that is not ours restarts the queue rather than failing, and
    // limit 0 is clamped, not refused.
    let odd = body(&json!({ "to_device": { "enabled": true, "since": "garbage", "limit": 0 } }));
    let (status, restarted) = harness.sliding_status(&bob, None, &odd).await;
    assert_ne!(
        restarted["errcode"], "M_INVALID_PARAM",
        "{status}: {restarted}"
    );
}

#[tokio::test]
async fn a_queued_message_wakes_an_msc4538_long_poll() {
    let harness = Arc::new(Harness::new());
    let alice = harness.register("alice").await;
    let bob = harness.register("bob").await;
    let (_, whoami) = harness
        .request("GET", "/_matrix/client/v3/account/whoami", &bob, &json!({}))
        .await;
    let device = whoami["device_id"].as_str().unwrap().to_owned();

    let on = body(&json!({ KEY: { "enabled": true } }));
    let first = harness.sliding(&bob, None, &on).await;
    let mut poll = on;
    poll["timeout"] = json!(30_000);
    poll["extensions"][KEY]["since"] = first["extensions"][KEY]["next_batch"].clone();

    let waiting = {
        let harness = Arc::clone(&harness);
        let bob = bob.clone();
        let since = pos(&first);
        tokio::spawn(async move { harness.sliding(&bob, Some(&since), &poll).await })
    };
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let (status, reply) = harness
        .request(
            "PUT",
            "/_matrix/client/v3/sendToDevice/m.test/wake",
            &alice,
            &json!({ "messages": { "@bob:example.org": { device: { "n": 7 } } } }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    let woken = tokio::time::timeout(std::time::Duration::from_secs(5), waiting)
        .await
        .expect("the long poll slept through a queued to-device message")
        .unwrap();
    assert_eq!(numbers(&woken), [7], "{woken}");
}

#[tokio::test]
async fn versions_advertise_msc4538_unstable_and_not_stable() {
    let harness = Harness::new();
    let (status, versions) = harness
        .call(
            Request::builder()
                .uri("/_matrix/client/versions")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(versions["unstable_features"]["org.matrix.msc4538"], true);
    assert!(
        versions["unstable_features"]
            .get("org.matrix.msc4538.stable")
            .is_none()
    );
}

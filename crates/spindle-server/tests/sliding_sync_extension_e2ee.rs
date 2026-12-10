//! MSC4543: the sliding-sync E2EE extension.
//!
//! The extension answers under `e2ee` or `org.matrix.msc4543.e2ee`. A
//! response to a request without `pos` has key counts and fallback key
//! types but no `device_lists`, because the client holds no earlier list to
//! amend. `/keys/changes` takes a sliding-sync `pos` as `from` and `to`,
//! and says `M_UNKNOWN_POS` about a token it cannot place.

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
        let path = match pos {
            Some(pos) => {
                format!("/_matrix/client/unstable/org.matrix.simplified_msc3575/sync?pos={pos}")
            }
            None => "/_matrix/client/unstable/org.matrix.simplified_msc3575/sync".to_owned(),
        };
        let (status, response) = self.request("POST", &path, token, body).await;
        assert_eq!(status, StatusCode::OK, "{response}");
        response
    }

    async fn upload_device(&self, token: &str, user: &str) {
        let (status, whoami) = self
            .request(
                "GET",
                "/_matrix/client/v3/account/whoami",
                token,
                &json!({}),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{whoami}");
        let (status, body) = self
            .request(
                "POST",
                "/_matrix/client/v3/keys/upload",
                token,
                &json!({ "device_keys": { "user_id": user, "device_id": whoami["device_id"] } }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
}

fn request_with(extension: &str) -> Value {
    json!({
        "lists": { "main": { "ranges": [[0, 1]], "timeline_limit": 1 } },
        "extensions": { extension: { "enabled": true } },
    })
}

async fn shared_room(harness: &Harness, alice: &str, bob: &str) -> String {
    let (status, body) = harness
        .request("POST", "/_matrix/client/v3/createRoom", alice, &json!({}))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let room = body["room_id"].as_str().unwrap().to_owned();
    harness.invite(&room, alice, "bob").await;
    harness.join(&room, bob).await;
    room
}

async fn keys_upload_counts(harness: &Harness, token: &str) {
    let (status, body) = harness
        .request(
            "POST",
            "/_matrix/client/v3/keys/upload",
            token,
            &json!({
                "one_time_keys": { "signed_curve25519:AAAAAQ": { "key": "one" } },
                "fallback_keys": { "signed_curve25519:FB": { "key": "fallback" } },
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn the_prefixed_key_switches_the_extension_on() {
    let harness = Harness::new();
    let alice = harness.register("alice").await;
    keys_upload_counts(&harness, &alice).await;
    let response = harness
        .sliding(&alice, None, &request_with("org.matrix.msc4543.e2ee"))
        .await;
    let e2ee = &response["extensions"]["e2ee"];
    assert_eq!(
        e2ee["device_one_time_keys_count"]["signed_curve25519"], 1,
        "{response}"
    );
}

#[tokio::test]
async fn a_response_without_pos_has_no_device_lists_and_a_later_one_does() {
    let harness = Harness::new();
    let alice = harness.register("alice").await;
    let bob = harness.register("bob").await;
    let room = shared_room(&harness, &alice, &bob).await;
    keys_upload_counts(&harness, &bob).await;

    let enabled = request_with("e2ee");
    let response = harness.sliding(&bob, None, &enabled).await;
    let e2ee = &response["extensions"]["e2ee"];
    assert!(e2ee.get("device_lists").is_none(), "{response}");
    assert_eq!(
        e2ee["device_one_time_keys_count"]["signed_curve25519"], 1,
        "{response}"
    );
    assert_eq!(
        e2ee["device_unused_fallback_key_types"],
        json!(["signed_curve25519"]),
        "{response}"
    );
    let pos = response["pos"].as_str().unwrap().to_owned();

    harness.upload_device(&alice, "@alice:example.org").await;
    let response = harness.sliding(&bob, Some(&pos), &enabled).await;
    assert_eq!(
        response["extensions"]["e2ee"]["device_lists"]["changed"],
        json!(["@alice:example.org"]),
        "{response}"
    );
    let pos = response["pos"].as_str().unwrap().to_owned();

    harness.leave(&room, &alice).await;
    let response = harness.sliding(&bob, Some(&pos), &enabled).await;
    assert_eq!(
        response["extensions"]["e2ee"]["device_lists"]["left"],
        json!(["@alice:example.org"]),
        "{response}"
    );
}

#[tokio::test]
async fn keys_changes_takes_sliding_sync_positions() {
    let harness = Harness::new();
    let alice = harness.register("alice").await;
    let bob = harness.register("bob").await;
    shared_room(&harness, &alice, &bob).await;

    let enabled = request_with("e2ee");
    let first = harness.sliding(&bob, None, &enabled).await;
    let from = first["pos"].as_str().unwrap().to_owned();
    harness.upload_device(&alice, "@alice:example.org").await;
    let second = harness.sliding(&bob, Some(&from), &enabled).await;
    let to = second["pos"].as_str().unwrap().to_owned();
    assert!(from.contains('.') && to.contains('.'), "{from} {to}");

    let (status, body) = harness
        .request(
            "GET",
            &format!("/_matrix/client/v3/keys/changes?from={from}&to={to}"),
            &bob,
            &json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["changed"], json!(["@alice:example.org"]), "{body}");

    // A classic token keeps working as an end of the window.
    let (status, body) = harness
        .request(
            "GET",
            "/_matrix/client/v3/keys/changes?from=s0&to=s0",
            &bob,
            &json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn keys_changes_rejects_a_token_it_cannot_place_with_unknown_pos() {
    let harness = Harness::new();
    let alice = harness.register("alice").await;
    for (from, to) in [("garbage", "s1"), ("s1", "s1.x"), ("s1.2.3", "s1")] {
        let (status, body) = harness
            .request(
                "GET",
                &format!("/_matrix/client/v3/keys/changes?from={from}&to={to}"),
                &alice,
                &json!({}),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{from} {to}: {body}");
        assert_eq!(body["errcode"], "M_UNKNOWN_POS", "{from} {to}: {body}");
    }
}

#[tokio::test]
async fn versions_advertise_msc4543_unstable_and_not_stable() {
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
        body["unstable_features"]["org.matrix.msc4543"], true,
        "{body}"
    );
    assert!(
        body["unstable_features"]
            .get("org.matrix.msc4543.stable")
            .is_none(),
        "{body}"
    );
}

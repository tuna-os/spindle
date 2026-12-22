//! Invite blocking (MSC4380): a user whose `m.invite_permission_config`
//! says `default_action: "block"` cannot be invited, and the invites that
//! already wait for them are not served over `/sync`.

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
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn send(
        &self,
        method: &str,
        uri: &str,
        token: &str,
        body: &Value,
    ) -> (StatusCode, Value) {
        self.call(
            Request::builder()
                .method(method)
                .uri(uri)
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
    }

    async fn ok(&self, method: &str, uri: &str, token: &str, body: &Value) -> Value {
        let (status, body) = self.send(method, uri, token, body).await;
        assert_eq!(status, StatusCode::OK, "{method} {uri}: {body}");
        body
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
}

const BLOCK: &str =
    "/_matrix/client/v3/user/@bob:example.org/account_data/m.invite_permission_config";

async fn setup() -> (Harness, String, String, String) {
    let h = Harness::new();
    let alice = h.register("alice").await;
    let bob = h.register("bob").await;
    let room = h
        .ok("POST", "/_matrix/client/v3/createRoom", &alice, &json!({}))
        .await["room_id"]
        .as_str()
        .unwrap()
        .to_owned();
    (h, alice, bob, room)
}

async fn block(h: &Harness, bob: &str, content: &Value) {
    h.ok("PUT", BLOCK, bob, content).await;
}

fn is_blocked(status: StatusCode, body: &Value) -> bool {
    status == StatusCode::FORBIDDEN && body["errcode"] == "M_INVITE_BLOCKED"
}

#[tokio::test]
async fn msc4380_blocked_user_cannot_be_invited_by_any_client_route() {
    let (h, alice, bob, room) = setup().await;
    block(&h, &bob, &json!({ "default_action": "block" })).await;

    let (status, body) = h
        .send(
            "POST",
            &format!("/_matrix/client/v3/rooms/{room}/invite"),
            &alice,
            &json!({ "user_id": "@bob:example.org" }),
        )
        .await;
    assert!(is_blocked(status, &body), "invite: {status} {body}");

    let (status, body) = h
        .send(
            "PUT",
            &format!("/_matrix/client/v3/rooms/{room}/state/m.room.member/@bob:example.org"),
            &alice,
            &json!({ "membership": "invite" }),
        )
        .await;
    assert!(is_blocked(status, &body), "state PUT: {status} {body}");

    let (status, body) = h
        .send(
            "POST",
            "/_matrix/client/v3/createRoom",
            &alice,
            &json!({ "invite": ["@bob:example.org"] }),
        )
        .await;
    assert!(is_blocked(status, &body), "createRoom: {status} {body}");

    let (status, body) = h
        .send(
            "POST",
            "/_matrix/client/v3/createRoom",
            &alice,
            &json!({ "initial_state": [{
                "type": "m.room.member",
                "state_key": "@bob:example.org",
                "content": { "membership": "invite" },
            }] }),
        )
        .await;
    assert!(
        is_blocked(status, &body),
        "createRoom initial_state: {status} {body}"
    );

    let (_, sync) = h
        .send("GET", "/_matrix/client/v3/sync", &bob, &json!({}))
        .await;
    assert!(
        sync["rooms"]["invite"]
            .as_object()
            .is_none_or(serde_json::Map::is_empty)
    );

    // The block hides an invite that is stored. Lifting it shows that
    // none of the refused requests stored one.
    block(&h, &bob, &json!({})).await;
    let (_, sync) = h
        .send("GET", "/_matrix/client/v3/sync", &bob, &json!({}))
        .await;
    assert!(
        sync["rooms"]["invite"]
            .as_object()
            .is_none_or(serde_json::Map::is_empty),
        "{sync}"
    );
}

#[tokio::test]
async fn msc4380_other_values_and_the_unblocked_state_let_invites_through() {
    let (h, alice, bob, room) = setup().await;
    block(&h, &bob, &json!({ "default_action": "allow" })).await;
    block(&h, &bob, &json!({})).await;
    h.ok(
        "POST",
        &format!("/_matrix/client/v3/rooms/{room}/invite"),
        &alice,
        &json!({ "user_id": "@bob:example.org" }),
    )
    .await;
}

#[tokio::test]
async fn msc4380_invite_already_waiting_is_hidden_and_returns_when_unblocked() {
    let (h, alice, bob, room) = setup().await;
    h.ok(
        "POST",
        &format!("/_matrix/client/v3/rooms/{room}/invite"),
        &alice,
        &json!({ "user_id": "@bob:example.org" }),
    )
    .await;
    let sync = h
        .ok("GET", "/_matrix/client/v3/sync", &bob, &json!({}))
        .await;
    assert!(sync["rooms"]["invite"][room.as_str()].is_object());

    block(&h, &bob, &json!({ "default_action": "block" })).await;
    let sync = h
        .ok("GET", "/_matrix/client/v3/sync", &bob, &json!({}))
        .await;
    assert!(sync["rooms"]["invite"][room.as_str()].is_null(), "{sync}");

    block(&h, &bob, &json!({})).await;
    let sync = h
        .ok("GET", "/_matrix/client/v3/sync", &bob, &json!({}))
        .await;
    assert!(sync["rooms"]["invite"][room.as_str()].is_object());
}

#[tokio::test]
async fn msc4380_unstable_account_data_type_blocks_too_and_versions_advertise_it() {
    let (h, alice, bob, room) = setup().await;
    h.ok(
        "PUT",
        "/_matrix/client/v3/user/@bob:example.org/account_data/org.matrix.msc4380.invite_permission_config",
        &bob,
        &json!({ "default_action": "block" }),
    )
    .await;
    let (status, body) = h
        .send(
            "POST",
            &format!("/_matrix/client/v3/rooms/{room}/invite"),
            &alice,
            &json!({ "user_id": "@bob:example.org" }),
        )
        .await;
    assert!(is_blocked(status, &body), "{status} {body}");

    let versions = h
        .ok("GET", "/_matrix/client/versions", &alice, &json!({}))
        .await;
    assert_eq!(versions["unstable_features"]["org.matrix.msc4380"], true);
    assert_eq!(
        versions["unstable_features"]["org.matrix.msc4380.stable"],
        true
    );
}

/// Scheduling an invite is asking for it, so the block answers then.
#[tokio::test]
async fn msc4380_a_delayed_invite_is_blocked_when_it_is_scheduled() {
    let (h, alice, bob, room) = setup().await;
    let uri =
        |txn: &str| format!("/_matrix/client/v3/rooms/{room}/delayed_event/m.room.member/{txn}");
    let invite = json!({
        "delay_ms": 60000,
        "state_key": "@bob:example.org",
        "content": { "membership": "invite" },
    });
    let (status, body) = h.send("PUT", &uri("one"), &alice, &invite).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    block(&h, &bob, &json!({ "default_action": "block" })).await;
    let (status, body) = h.send("PUT", &uri("two"), &alice, &invite).await;
    assert!(is_blocked(status, &body), "delayed: {status} {body}");
}

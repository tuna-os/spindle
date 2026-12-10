//! MSC4287: sharing the key backup preference between clients.
//!
//! The global account-data type `m.key_backup` carries `{"enabled": bool}`.
//! The server stores and returns it as it does any other type. It does not
//! check `enabled` and it does not touch the server-side key backup.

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
        Self::with_config("")
    }

    /// The default harness plus `extra` TOML, for the tests about caps.
    fn with_config(extra: &str) -> Self {
        let dir = TempDir::new().unwrap();
        let store = Arc::new(FjallStore::open(dir.path()).unwrap());
        let config =
            spindle_server::Config::parse(&format!("[server]\nname = \"example.org\"\n{extra}"))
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

    async fn put(&self, path: &str, token: &str, body: &Value) -> (StatusCode, Value) {
        self.call(
            Request::builder()
                .method("PUT")
                .uri(path)
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
    }

    async fn get(&self, path: &str, token: &str) -> (StatusCode, Value) {
        self.call(
            Request::builder()
                .uri(path)
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
    }

    async fn sync(&self, token: &str) -> Value {
        let (status, body) = self.get("/_matrix/client/v3/sync", token).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }
}

/// The `content` stored under `event_type`, or `None` if the events block has
/// no such type.

const PATH: &str = "/_matrix/client/v3/user/@alice:example.org/account_data/m.key_backup";

fn from_events(events: &Value, event_type: &str) -> Option<Value> {
    events
        .as_array()?
        .iter()
        .find(|event| event["type"] == event_type)
        .map(|event| event["content"].clone())
}

#[tokio::test]
async fn msc4287_preference_round_trips_and_appears_in_sync() {
    let harness = Harness::new();
    let alice = harness.register("alice").await;

    for enabled in [true, false] {
        let content = json!({ "enabled": enabled });
        let (status, body) = harness.put(PATH, &alice, &content).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, body) = harness.get(PATH, &alice).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body, content);

        let sync = harness.sync(&alice).await;
        assert_eq!(
            from_events(&sync["account_data"]["events"], "m.key_backup"),
            Some(content),
        );
    }
}

#[tokio::test]
async fn msc4287_invalid_or_missing_enabled_is_stored_unchanged() {
    let harness = Harness::new();
    let alice = harness.register("alice").await;

    for content in [
        json!({ "enabled": "yes" }),
        json!({ "enabled": 1 }),
        json!({ "enabled": null }),
        json!({ "enabled": { "nested": [true] } }),
        json!({}),
        json!({ "other": true }),
    ] {
        let (status, body) = harness.put(PATH, &alice, &content).await;
        assert_eq!(status, StatusCode::OK, "{content}: {body}");
        let (status, body) = harness.get(PATH, &alice).await;
        assert_eq!(status, StatusCode::OK, "{content}: {body}");
        assert_eq!(body, content);
        let sync = harness.sync(&alice).await;
        assert_eq!(
            from_events(&sync["account_data"]["events"], "m.key_backup"),
            Some(content),
        );
    }
}

#[tokio::test]
async fn msc4287_preference_does_not_touch_server_side_key_backup() {
    let harness = Harness::new();
    let alice = harness.register("alice").await;

    let (status, body) = harness.put(PATH, &alice, &json!({ "enabled": true })).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // No backup version was created by storing the preference.
    let (status, body) = harness
        .get("/_matrix/client/v3/room_keys/version", &alice)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
}

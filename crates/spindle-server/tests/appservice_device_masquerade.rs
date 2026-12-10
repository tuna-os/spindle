//! MSC4326: an appservice that asserts a user may also assert a device.
//!
//! What the suite pins: `device_id` (and the unstable
//! `org.matrix.msc3202.device_id`) shows in `/whoami`; a device the user
//! lacks is a 400 `M_UNKNOWN_DEVICE`, or `ORG.MATRIX.MSC4326.M_UNKNOWN_DEVICE`
//! under the unstable spelling; a device alone acts as the service's sender.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use spindle_store::FjallStore;
use tempfile::TempDir;
use tower::ServiceExt;

const AS_TOKEN: &str = "as_secret_token_for_tests";
const GHOST: &str = "@_bridge_ghost:example.org";

fn registration_yaml() -> &'static str {
    r#"
id: testbridge
url: null
as_token: as_secret_token_for_tests
hs_token: hs_secret_token_for_tests
sender_localpart: _bridge_bot
device_management: true
namespaces:
  users:
    - exclusive: true
      regex: "@_bridge_.*:example\\.org"
"#
}

struct Harness {
    _dir: TempDir,
    _reg_dir: TempDir,
    app: axum::Router,
}

impl Harness {
    fn new() -> Self {
        let reg_dir = TempDir::new().unwrap();
        let reg_path = reg_dir.path().join("bridge.yaml");
        std::fs::write(&reg_path, registration_yaml()).unwrap();
        let dir = TempDir::new().unwrap();
        let store = Arc::new(FjallStore::open(dir.path()).unwrap());
        let config = spindle_server::Config::parse(&format!(
            "[server]\nname = \"example.org\"\n[ratelimit]\nenabled = false\n\
             [appservices]\nregistrations = [\"{}\"]\n",
            reg_path.display()
        ))
        .unwrap();
        let app = spindle_server::app(config, store).expect("the app builds");
        Self {
            _dir: dir,
            _reg_dir: reg_dir,
            app,
        }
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

    async fn send(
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

    async fn get(&self, path: &str) -> (StatusCode, Value) {
        self.call(
            Request::builder()
                .uri(path)
                .header("authorization", format!("Bearer {AS_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
    }

    async fn put_device(&self, user: &str, device: &str) {
        let (status, body) = self
            .call(
                Request::builder()
                    .method("PUT")
                    .uri(format!(
                        "/_matrix/client/v3/devices/{device}?user_id={user}"
                    ))
                    .header("authorization", format!("Bearer {AS_TOKEN}"))
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
    }
}

const WHOAMI: &str = "/_matrix/client/v3/account/whoami";

#[tokio::test]
async fn msc4326_stable_device_id_is_the_acting_device() {
    let h = Harness::new();
    h.put_device(GHOST, "GHOSTDEV").await;
    let (status, body) = h
        .get(&format!("{WHOAMI}?user_id={GHOST}&device_id=GHOSTDEV"))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["user_id"], GHOST);
    assert_eq!(body["device_id"], "GHOSTDEV");
}

#[tokio::test]
async fn msc4326_unstable_spelling_still_works() {
    let h = Harness::new();
    h.put_device(GHOST, "GHOSTDEV").await;
    let (status, body) = h
        .get(&format!(
            "{WHOAMI}?user_id={GHOST}&org.matrix.msc3202.device_id=GHOSTDEV"
        ))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["device_id"], "GHOSTDEV");
}

#[tokio::test]
async fn msc4326_unknown_device_is_refused() {
    let h = Harness::new();
    h.put_device(GHOST, "GHOSTDEV").await;
    let (status, body) = h
        .get(&format!("{WHOAMI}?user_id={GHOST}&device_id=NOPE"))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["errcode"], "M_UNKNOWN_DEVICE");
    let (status, body) = h
        .get(&format!(
            "{WHOAMI}?user_id={GHOST}&org.matrix.msc3202.device_id=NOPE"
        ))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["errcode"], "ORG.MATRIX.MSC4326.M_UNKNOWN_DEVICE");
}

#[tokio::test]
async fn msc4326_device_alone_acts_as_the_sender() {
    let h = Harness::new();
    let sender = "@_bridge_bot:example.org";
    let (status, body) = h.get(&format!("{WHOAMI}?device_id=BOTDEV")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    h.put_device(sender, "BOTDEV").await;
    let (status, body) = h.get(&format!("{WHOAMI}?device_id=BOTDEV")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["user_id"], sender);
    assert_eq!(body["device_id"], "BOTDEV");
}

#[tokio::test]
async fn msc4326_no_device_keeps_the_synthetic_one() {
    let h = Harness::new();
    let (status, body) = h.get(&format!("{WHOAMI}?user_id={GHOST}")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["device_id"], "appservice_testbridge");
}

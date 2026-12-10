//! MSC4277: harmonised reporting endpoints.
//!
//! All three report endpoints answer `200 {}` whether or not the subject
//! exists, and file nothing for one that does not. `score` is ignored.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use spindle_server::accounts::Accounts;
use spindle_store::FjallStore;
use tempfile::TempDir;
use tower::ServiceExt;

struct Harness {
    _dir: TempDir,
    store: Arc<FjallStore>,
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
        let app = spindle_server::app(config, Arc::clone(&store)).unwrap();
        Self {
            _dir: dir,
            store,
            app,
        }
    }

    /// The offline promotion path, as the CLI subcommand does it. Admin is
    /// not something an account can grant itself over HTTP, which is why
    /// the audit assertion below needs this rather than a first-user rule.
    fn promote(&self, localpart: &str) {
        assert!(
            Accounts::new(self.store.as_ref(), "example.org")
                .set_admin(localpart, true)
                .unwrap(),
            "the account exists"
        );
    }

    async fn call(&self, request: Request<Body>) -> (StatusCode, Value) {
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 4 * 1024 * 1024)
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

    async fn create_room(&self, token: &str) -> String {
        let (status, body) = self
            .call(
                Request::builder()
                    .method("POST")
                    .uri("/_matrix/client/v3/createRoom")
                    .header("authorization", format!("Bearer {token}"))
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["room_id"].as_str().unwrap().to_owned()
    }

    async fn say(&self, room: &str, token: &str, txn: &str) -> String {
        let (status, body) = self
            .call(
                Request::builder()
                    .method("PUT")
                    .uri(format!(
                        "/_matrix/client/v3/rooms/{room}/send/m.room.message/{txn}"
                    ))
                    .header("authorization", format!("Bearer {token}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({ "msgtype": "m.text", "body": txn }).to_string(),
                    ))
                    .unwrap(),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["event_id"].as_str().unwrap().to_owned()
    }

    async fn report(
        &self,
        room: &str,
        event: &str,
        token: &str,
        payload: &Value,
    ) -> (StatusCode, Value) {
        self.call(
            Request::builder()
                .method("POST")
                .uri(format!("/_matrix/client/v3/rooms/{room}/report/{event}"))
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(payload.to_string()))
                .unwrap(),
        )
        .await
    }
}

impl Harness {
    async fn post(&self, uri: &str, token: &str, payload: &Value) -> (StatusCode, Value) {
        self.call(
            Request::builder()
                .method("POST")
                .uri(uri)
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(payload.to_string()))
                .unwrap(),
        )
        .await
    }

    /// How many reports the operator can see.
    async fn filed(&self, admin: &str) -> u64 {
        let (status, body) = self
            .call(
                Request::builder()
                    .uri("/_spindle/admin/v1/event_reports")
                    .header("authorization", format!("Bearer {admin}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["total"].as_u64().unwrap()
    }
}

/// MSC4277: a room, an event and a user that do not exist answer exactly
/// as ones that do, and nothing is filed for them.
#[tokio::test]
async fn msc4277_missing_subjects_answer_200_and_file_nothing() {
    let harness = Harness::new();
    let alice = harness.register("alice").await;
    let bob = harness.register("bob").await;
    harness.promote("alice");
    let room = harness.create_room(&alice).await;
    let event = harness.say(&room, &alice, "hi").await;
    let payload = json!({ "reason": "probe" });

    // Existing subjects: reported by bob, a stranger to the room.
    let (room_status, room_body) = harness
        .post(
            &format!("/_matrix/client/v3/rooms/{room}/report"),
            &bob,
            &payload,
        )
        .await;
    let (user_status, user_body) = harness
        .post(
            "/_matrix/client/v3/users/@alice:example.org/report",
            &bob,
            &payload,
        )
        .await;
    assert_eq!(harness.filed(&alice).await, 2);

    // Missing subjects answer identically.
    for (uri, real) in [
        (
            "/_matrix/client/v3/rooms/!nope:example.org/report".to_owned(),
            (room_status, room_body),
        ),
        (
            "/_matrix/client/v3/users/@ghost:example.org/report".to_owned(),
            (user_status, user_body),
        ),
    ] {
        let (status, body) = harness.post(&uri, &bob, &payload).await;
        assert_eq!((status, body), real, "{uri}");
    }
    let (status, body) = harness
        .post(
            "/_matrix/client/v3/users/@ghost:elsewhere.example/report",
            &bob,
            &payload,
        )
        .await;
    assert_eq!((status, body), (StatusCode::OK, json!({})));
    let (status, body) = harness
        .post(
            &format!("/_matrix/client/v3/rooms/{room}/report/$missing"),
            &alice,
            &payload,
        )
        .await;
    assert_eq!((status, body), (StatusCode::OK, json!({})));
    assert_eq!(
        harness.filed(&alice).await,
        2,
        "nothing filed for a missing subject"
    );
    let _ = event;
}

/// MSC4277: `score` is ignored, whatever it holds, and is not stored.
#[tokio::test]
async fn msc4277_score_is_ignored_and_not_stored() {
    let harness = Harness::new();
    let alice = harness.register("alice").await;
    harness.promote("alice");
    let room = harness.create_room(&alice).await;
    let event = harness.say(&room, &alice, "hi").await;
    let uri = format!("/_matrix/client/v3/rooms/{room}/report/{event}");

    for payload in [
        json!({}),
        json!({ "score": -100 }),
        json!({ "score": 50 }),
        json!({ "score": -1000, "reason": "r" }),
        json!({ "score": "bad" }),
    ] {
        let (status, body) = harness.post(&uri, &alice, &payload).await;
        assert_eq!(status, StatusCode::OK, "{payload}: {body}");
        assert_eq!(body, json!({}));
    }
    let (status, list) = harness
        .call(
            Request::builder()
                .uri("/_spindle/admin/v1/event_reports")
                .header("authorization", format!("Bearer {alice}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{list}");
    let reports = list["event_reports"].as_array().unwrap();
    assert_eq!(reports.len(), 5, "{list}");
    assert!(
        reports.iter().all(|report| report["score"].is_null()),
        "{list}"
    );
}

/// MSC4277 leaves existing subjects as they were: filed and audited.
#[tokio::test]
async fn msc4277_existing_subjects_still_file_and_audit() {
    let harness = Harness::new();
    let alice = harness.register("alice").await;
    harness.promote("alice");
    let room = harness.create_room(&alice).await;

    let (status, body) = harness
        .post(
            &format!("/_matrix/client/v3/rooms/{room}/report"),
            &alice,
            &json!({ "reason": "spam" }),
        )
        .await;
    assert_eq!((status, body), (StatusCode::OK, json!({})));
    assert_eq!(harness.filed(&alice).await, 1);
    let (_, log) = harness
        .call(
            Request::builder()
                .uri("/_spindle/admin/v1/audit")
                .header("authorization", format!("Bearer {alice}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert!(
        log["entries"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|entry| entry["action"] == "report" && entry["target"] == room.as_str()),
        "{log}"
    );
}

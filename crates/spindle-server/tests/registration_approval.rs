//! MSC3866: a registration that waits for an administrator.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use spindle_server::accounts::Accounts;
use spindle_store::FjallStore;
use tempfile::TempDir;
use tower::ServiceExt;

const PREFIX: &str = "/_spindle/admin/v1";

struct Harness {
    #[allow(dead_code, reason = "keeps the data directory alive for the store")]
    dir: TempDir,
    store: Arc<FjallStore>,
    app: axum::Router,
}

impl Harness {
    fn new(require_approval: bool) -> Self {
        let dir = TempDir::new().unwrap();
        let store = Arc::new(FjallStore::open(dir.path()).unwrap());
        let config = spindle_server::Config::parse(&format!(
            "[server]\nname = \"example.org\"\n[ratelimit]\nenabled = false\n\
             [registration]\nrequire_approval = {require_approval}\n"
        ))
        .unwrap();
        let app = spindle_server::app(config, Arc::clone(&store)).expect("the app builds");
        Self { dir, store, app }
    }

    async fn send(
        &self,
        method: &str,
        path: &str,
        token: Option<&str>,
        payload: Option<&Value>,
    ) -> (StatusCode, Value) {
        let mut builder = Request::builder().method(method).uri(path);
        if let Some(token) = token {
            builder = builder.header("authorization", format!("Bearer {token}"));
        }
        let body = if let Some(payload) = payload {
            builder = builder.header("content-type", "application/json");
            Body::from(payload.to_string())
        } else {
            Body::empty()
        };
        let response = self
            .app
            .clone()
            .oneshot(builder.body(body).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn register(&self, username: &str) -> (StatusCode, Value) {
        self.send(
            "POST",
            "/_matrix/client/v3/register",
            None,
            Some(&json!({
                "username": username,
                "password": "hunter2",
                "auth": { "type": "m.login.dummy" },
            })),
        )
        .await
    }

    async fn login(&self, username: &str) -> (StatusCode, Value) {
        self.send(
            "POST",
            "/_matrix/client/v3/login",
            None,
            Some(&json!({
                "type": "m.login.password",
                "identifier": { "type": "m.id.user", "user": username },
                "password": "hunter2",
            })),
        )
        .await
    }

    /// An admin's token, made below the API as `promote-admin` would.
    async fn admin(&self) -> String {
        let accounts = Accounts::new(self.store.as_ref(), "example.org");
        accounts.register("root", "hunter2").unwrap();
        accounts.set_admin("root", true).unwrap();
        let (status, body) = self.login("root").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["access_token"].as_str().unwrap().to_owned()
    }
}

#[tokio::test]
async fn a_registration_waits_until_an_admin_approves_it() {
    let harness = Harness::new(true);
    let admin = harness.admin().await;

    let (status, body) = harness.register("alice").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["user_id"], "@alice:example.org");
    assert!(
        body.get("access_token").is_none(),
        "a pending account gets no session: {body}"
    );

    let (status, body) = harness.login("alice").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["errcode"], "ORG.MATRIX.MSC3866_USER_AWAITING_APPROVAL");
    // A wrong password is not told apart from an unknown user by this.
    let (status, wrong) = harness
        .send(
            "POST",
            "/_matrix/client/v3/login",
            None,
            Some(&json!({
                "type": "m.login.password",
                "identifier": { "type": "m.id.user", "user": "alice" },
                "password": "wrong",
            })),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(wrong["errcode"], "M_FORBIDDEN");

    let (status, body) = harness
        .send(
            "GET",
            &format!("{PREFIX}/registrations/pending"),
            Some(&admin),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["total"], 1);
    assert_eq!(body["pending"][0]["user_id"], "@alice:example.org");

    let (status, body) = harness
        .send(
            "POST",
            &format!("{PREFIX}/registrations/pending/@alice:example.org/approve"),
            Some(&admin),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (status, body) = harness.login("alice").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["access_token"].is_string());

    // Approved once; the row is no longer pending.
    let (status, _) = harness
        .send(
            "POST",
            &format!("{PREFIX}/registrations/pending/alice/approve"),
            Some(&admin),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (_, audit) = harness
        .send("GET", &format!("{PREFIX}/audit"), Some(&admin), None)
        .await;
    assert!(
        audit.to_string().contains("registration.approve"),
        "{audit}"
    );
}

#[tokio::test]
async fn a_rejection_disables_the_account_and_keeps_its_name() {
    let harness = Harness::new(true);
    let admin = harness.admin().await;
    harness.register("mallory").await;

    let (status, body) = harness
        .send(
            "POST",
            &format!("{PREFIX}/registrations/pending/mallory/reject"),
            Some(&admin),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (status, body) = harness.login("mallory").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["errcode"], "M_FORBIDDEN");
    let (_, body) = harness.register("mallory").await;
    assert_eq!(body["errcode"], "M_USER_IN_USE");
    let (_, body) = harness
        .send(
            "GET",
            &format!("{PREFIX}/registrations/pending"),
            Some(&admin),
            None,
        )
        .await;
    assert_eq!(body["total"], 0);

    // A rejected account cannot be approved afterwards.
    let (status, _) = harness
        .send(
            "POST",
            &format!("{PREFIX}/registrations/pending/mallory/approve"),
            Some(&admin),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn the_queue_is_for_admins_and_off_by_default() {
    let harness = Harness::new(false);
    let (status, body) = harness.register("bob").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let token = body["access_token"].as_str().unwrap().to_owned();

    let (status, _) = harness
        .send(
            "GET",
            &format!("{PREFIX}/registrations/pending"),
            Some(&token),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = harness
        .send(
            "GET",
            &format!("{PREFIX}/registrations/pending"),
            None,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

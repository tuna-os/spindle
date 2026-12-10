//! MSC4452: the preview capability and the disabled-endpoint refusal.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use spindle_store::FjallStore;
use std::sync::Arc;
use tempfile::TempDir;
use tower::ServiceExt;

async fn call(app: &axum::Router, req: Request<Body>) -> (StatusCode, Value) {
    let response = app.clone().oneshot(req).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// A server with the given `[previews]` body, and a registered token.
async fn server(previews: &str) -> (TempDir, axum::Router, String) {
    let dir = TempDir::new().unwrap();
    let store = Arc::new(FjallStore::open(dir.path()).unwrap());
    let config = spindle_server::Config::parse(&format!(
        "[server]\nname = \"example.org\"\n[ratelimit]\nenabled = false\n[previews]\n{previews}\n"
    ))
    .unwrap();
    let app = spindle_server::app(config, store).unwrap();
    let (status, body) = call(
        &app,
        Request::builder()
            .method("POST")
            .uri("/_matrix/client/v3/register")
            .header("content-type", "application/json")
            .body(Body::from(
                json!({
                    "username": "alice",
                    "password": "correct horse battery staple",
                    "auth": { "type": "m.login.dummy" },
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let token = body["access_token"].as_str().unwrap().to_owned();
    (dir, app, token)
}

async fn capabilities(app: &axum::Router, token: &str) -> Value {
    let (status, body) = call(
        app,
        Request::builder()
            .uri("/_matrix/client/v3/capabilities")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    body["capabilities"].clone()
}

#[tokio::test]
async fn msc4452_capability_reports_enabled() {
    let (_dir, app, token) = server("enabled = true").await;
    let caps = capabilities(&app, &token).await;
    assert_eq!(caps["m.preview_url"], json!({ "enabled": true }));
    assert_eq!(
        caps["io.element.msc4452.preview_url"],
        json!({ "enabled": true })
    );
}

#[tokio::test]
async fn msc4452_capability_reports_disabled_and_endpoint_forbids() {
    let (_dir, app, token) = server("enabled = false").await;
    let caps = capabilities(&app, &token).await;
    assert_eq!(caps["m.preview_url"], json!({ "enabled": false }));
    assert_eq!(
        caps["io.element.msc4452.preview_url"],
        json!({ "enabled": false })
    );
    let (status, body) = call(
        &app,
        Request::builder()
            .uri("/_matrix/client/v1/media/preview_url?url=https%3A%2F%2Fexample.com%2F")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["errcode"], "M_FORBIDDEN");
}

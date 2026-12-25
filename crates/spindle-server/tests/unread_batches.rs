//! Unread scoring reads a room's unread events in bounded batches (#1313).
//!
//! `Rooms::unscored` used to hand back every unread body of a room at once,
//! so the first `/sync` after a restart, for a reader far behind in a large
//! room, held all of them together. Counted, not timed.

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use spindle_server::rooms::Rooms;
use spindle_store::FjallStore;
use tempfile::TempDir;
use tower::ServiceExt;

/// The most log entries one batch may examine.
const BATCH: usize = 256;
const MESSAGES: usize = 1_000;
const MENTION_EVERY: usize = 10;

async fn call(
    app: &axum::Router,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: &Value,
) -> Value {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json");
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 8 * 1024 * 1024)
        .await
        .unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    assert_eq!(status, StatusCode::OK, "{method} {path}: {body}");
    body
}

/// The new account's access token and user ID.
async fn register(app: &axum::Router, username: &str) -> (String, String) {
    let body = call(
        app,
        "POST",
        "/_matrix/client/v3/register",
        None,
        &json!({
            "username": username,
            "password": "hunter2",
            "auth": { "type": "m.login.dummy", "session": "register" },
        }),
    )
    .await;
    (
        body["access_token"].as_str().unwrap().to_owned(),
        body["user_id"].as_str().unwrap().to_owned(),
    )
}

#[tokio::test]
async fn unread_events_are_scored_in_bounded_batches() {
    let dir = TempDir::new().unwrap();
    let store = Arc::new(FjallStore::open(dir.path()).unwrap());
    let config = spindle_server::Config::parse(&format!(
        "[server]\nname = \"example.org\"\n\n[ratelimit]\nenabled = false\n\n\
         [storage]\npath = \"{}\"\nlog_tail_window = 32\n",
        dir.path().display()
    ))
    .unwrap();
    let app = spindle_server::app(config, Arc::clone(&store)).unwrap();
    let (alice, _) = register(&app, "alice").await;
    let (bob, bob_id) = register(&app, "bob").await;
    let room = call(
        &app,
        "POST",
        "/_matrix/client/v3/createRoom",
        Some(&alice),
        &json!({ "preset": "public_chat" }),
    )
    .await["room_id"]
        .as_str()
        .unwrap()
        .to_owned();
    call(
        &app,
        "POST",
        &format!("/_matrix/client/v3/join/{room}"),
        Some(&bob),
        &json!({}),
    )
    .await;

    let mut sent = BTreeSet::new();
    for n in 0..MESSAGES {
        let mut content = json!({ "msgtype": "m.text", "body": n.to_string() });
        if n % MENTION_EVERY == 0 {
            content["m.mentions"] = json!({ "user_ids": [bob_id] });
        }
        call(
            &app,
            "PUT",
            &format!("/_matrix/client/v3/rooms/{room}/send/m.room.message/{n}"),
            Some(&alice),
            &content,
        )
        .await;
        sent.insert(n.to_string());
    }

    let rooms = Rooms::new(Arc::clone(&store), "example.org");
    rooms.set_log_tail_window(32);
    let boundary = rooms.unread(&room, &bob_id).unwrap().boundary.unwrap();
    let mut covered = Vec::new();
    let mut walk = None;
    loop {
        let batch = rooms.unscored(&room, &bob_id, boundary, walk).unwrap();
        assert!(
            batch.events.len() <= BATCH,
            "one batch carries {} events",
            batch.events.len()
        );
        covered.extend(
            batch
                .events
                .iter()
                .map(|(_, event)| event["content"]["body"].as_str().unwrap().to_owned()),
        );
        walk = batch.next;
        if walk.is_none() {
            break;
        }
    }
    assert_eq!(covered.len(), MESSAGES, "an event was skipped or repeated");
    assert_eq!(covered.into_iter().collect::<BTreeSet<_>>(), sent);

    // Scored from nothing, and again from the tally the first sync left.
    for _ in 0..2 {
        let sync = call(
            &app,
            "GET",
            "/_matrix/client/v3/sync",
            Some(&bob),
            &json!({}),
        )
        .await;
        assert_eq!(
            sync["rooms"]["join"][&room]["unread_notifications"],
            json!({
                "notification_count": MESSAGES,
                "highlight_count": MESSAGES / MENTION_EVERY,
            })
        );
    }
}

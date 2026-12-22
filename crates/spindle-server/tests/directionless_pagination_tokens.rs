//! MSC4492: pagination tokens are directionless.
//!
//! A token from `/sync` (`next_batch`), `/messages`, `/relations`, `/context`
//! or a `/search` result's `context` is a position in a room's timeline, and
//! it is valid as the `from` or `to` of `/messages` and `/relations` in that
//! room. Only `dir` says which way to walk. `/sync` itself still takes only
//! its own tokens as `since`.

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
            "[server]\nname = \"example.org\"\n\n[ratelimit]\nenabled = false\n",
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

    async fn post(&self, path: &str, token: &str, payload: &Value) -> (StatusCode, Value) {
        self.call(
            Request::builder()
                .method("POST")
                .uri(path)
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(payload.to_string()))
                .unwrap(),
        )
        .await
    }

    async fn put(&self, path: &str, token: &str, payload: &Value) -> (StatusCode, Value) {
        self.call(
            Request::builder()
                .method("PUT")
                .uri(path)
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(payload.to_string()))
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

    async fn room(&self, token: &str) -> String {
        let (_, created) = self
            .post("/_matrix/client/v3/createRoom", token, &json!({}))
            .await;
        created["room_id"].as_str().unwrap().to_owned()
    }

    async fn send(
        &self,
        room: &str,
        token: &str,
        kind: &str,
        txn: &str,
        content: &Value,
    ) -> String {
        let (status, body) = self
            .put(
                &format!("/_matrix/client/v3/rooms/{room}/send/{kind}/{txn}"),
                token,
                content,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["event_id"].as_str().unwrap().to_owned()
    }

    async fn say(&self, room: &str, token: &str, txn: &str) -> String {
        self.send(
            room,
            token,
            "m.room.message",
            txn,
            &json!({"msgtype": "m.text", "body": txn}),
        )
        .await
    }

    async fn react(&self, room: &str, token: &str, target: &str, txn: &str) -> String {
        self.send(
            room,
            token,
            "m.reaction",
            txn,
            &json!({"m.relates_to": {"rel_type": "m.annotation", "event_id": target, "key": txn}}),
        )
        .await
    }

    /// `next_batch` of a `/sync` that reads everything so far.
    async fn sync_token(&self, token: &str) -> String {
        let (status, body) = self.get("/_matrix/client/v3/sync?timeout=0", token).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["next_batch"].as_str().unwrap().to_owned()
    }

    /// The event ids of a `/messages` or `/relations` response.
    fn ids(body: &Value) -> Vec<String> {
        body["chunk"]
            .as_array()
            .unwrap()
            .iter()
            .map(|event| event["event_id"].as_str().unwrap().to_owned())
            .collect()
    }

    async fn messages(&self, room: &str, token: &str, query: &str) -> Vec<String> {
        let (status, body) = self
            .get(
                &format!("/_matrix/client/v3/rooms/{room}/messages?{query}"),
                token,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{query}: {body}");
        Self::ids(&body)
    }

    async fn relations(&self, room: &str, token: &str, target: &str, query: &str) -> Value {
        let (status, body) = self
            .get(
                &format!("/_matrix/client/v1/rooms/{room}/relations/{target}?{query}"),
                token,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{query}: {body}");
        body
    }
}

#[tokio::test]
async fn a_sync_token_pages_messages_in_both_directions_and_bounds_it() {
    let harness = Harness::new();
    let token = harness.register("alice").await;
    let room = harness.room(&token).await;
    let m1 = harness.say(&room, &token, "m1").await;
    let m2 = harness.say(&room, &token, "m2").await;
    let first = harness.sync_token(&token).await;
    let m3 = harness.say(&room, &token, "m3").await;
    let second = harness.sync_token(&token).await;
    let m4 = harness.say(&room, &token, "m4").await;
    assert!(first.starts_with('s'), "{first}");

    // Forward from the first token: what came after it.
    assert_eq!(
        harness
            .messages(&room, &token, &format!("dir=f&from={first}"))
            .await,
        [m3.clone(), m4.clone()]
    );
    // Backward from it: what came before, newest first.
    let back = harness
        .messages(&room, &token, &format!("dir=b&limit=2&from={first}"))
        .await;
    assert_eq!(back, [m2, m1]);
    // `to` bounds the page, with either token as the bound.
    assert_eq!(
        harness
            .messages(&room, &token, &format!("dir=f&from={first}&to={second}"))
            .await,
        std::slice::from_ref(&m3)
    );
    assert_eq!(
        harness
            .messages(&room, &token, &format!("dir=b&from={second}&to={first}"))
            .await,
        [m3]
    );
}

#[tokio::test]
async fn a_sync_token_outside_the_room_is_the_end_of_the_room() {
    let harness = Harness::new();
    let token = harness.register("alice").await;
    let room = harness.room(&token).await;
    let m1 = harness.say(&room, &token, "m1").await;
    let m2 = harness.say(&room, &token, "m2").await;

    // Past the head: nothing is after it, and going back starts at the head.
    let past = "s999999999";
    assert!(
        harness
            .messages(&room, &token, &format!("dir=f&from={past}"))
            .await
            .is_empty()
    );
    assert_eq!(
        harness
            .messages(&room, &token, &format!("dir=b&limit=2&from={past}"))
            .await,
        [m2, m1.clone()]
    );
    // At or before the first event: nothing is before it, and going forward
    // starts at the room's first event.
    assert!(
        harness
            .messages(&room, &token, "dir=b&from=s0")
            .await
            .is_empty()
    );
    let forward = harness
        .messages(&room, &token, "dir=f&limit=100&from=s0")
        .await;
    assert!(forward.contains(&m1), "{forward:?}");
    let all = harness.messages(&room, &token, "dir=f&limit=100").await;
    assert_eq!(forward, all);
}

#[tokio::test]
async fn a_sync_token_pages_relations_and_bounds_them() {
    let harness = Harness::new();
    let token = harness.register("alice").await;
    let room = harness.room(&token).await;
    let target = harness.say(&room, &token, "target").await;
    let r1 = harness.react(&room, &token, &target, "r1").await;
    let first = harness.sync_token(&token).await;
    let r2 = harness.react(&room, &token, &target, "r2").await;
    let second = harness.sync_token(&token).await;
    let r3 = harness.react(&room, &token, &target, "r3").await;

    let after = harness
        .relations(&room, &token, &target, &format!("dir=f&from={first}"))
        .await;
    assert_eq!(Harness::ids(&after), [r2.clone(), r3.clone()]);
    let bounded = harness
        .relations(
            &room,
            &token,
            &target,
            &format!("dir=f&from={first}&to={second}"),
        )
        .await;
    assert_eq!(Harness::ids(&bounded), std::slice::from_ref(&r2));
    // The same stretch, walked the other way.
    let bounded = harness
        .relations(
            &room,
            &token,
            &target,
            &format!("dir=b&from={second}&to={first}"),
        )
        .await;
    assert_eq!(Harness::ids(&bounded), std::slice::from_ref(&r2));
    let before = harness
        .relations(&room, &token, &target, &format!("dir=f&to={first}"))
        .await;
    assert_eq!(Harness::ids(&before), std::slice::from_ref(&r1));

    // The response carries both ends, and either is a token for the room.
    let all = harness.relations(&room, &token, &target, "dir=f").await;
    assert_eq!(Harness::ids(&all), [r1, r2, r3]);
    let prev = all["prev_batch"].as_str().unwrap();
    assert!(prev.starts_with('t'), "{prev}");
    assert!(
        harness
            .messages(&room, &token, &format!("dir=b&limit=1&from={prev}"))
            .await
            .len()
            == 1
    );

    // A relations token pages relations and `/messages` alike.
    let page = harness.relations(&room, &token, &target, "limit=1").await;
    let next = page["next_batch"].as_str().unwrap();
    let rest = harness
        .relations(&room, &token, &target, &format!("from={next}"))
        .await;
    assert_eq!(Harness::ids(&rest).len(), 2);
    harness
        .messages(&room, &token, &format!("dir=b&from={next}"))
        .await;
}

#[tokio::test]
async fn tokens_from_context_and_search_page_messages() {
    let harness = Harness::new();
    let token = harness.register("alice").await;
    let room = harness.room(&token).await;
    let m1 = harness.say(&room, &token, "m1").await;
    let m2 = harness.say(&room, &token, "marker").await;
    let m3 = harness.say(&room, &token, "m3").await;

    let (status, context) = harness
        .get(
            &format!("/_matrix/client/v3/rooms/{room}/context/{m2}?limit=0"),
            &token,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{context}");
    let end = context["end"].as_str().unwrap();
    let start = context["start"].as_str().unwrap();
    assert_eq!(
        harness
            .messages(&room, &token, &format!("dir=f&from={end}"))
            .await
            .last(),
        Some(&m3)
    );
    assert_eq!(
        harness
            .messages(&room, &token, &format!("dir=b&limit=1&from={start}"))
            .await,
        std::slice::from_ref(&m1)
    );

    let (status, found) = harness
        .post(
            "/_matrix/client/v3/search",
            &token,
            &json!({"search_categories": {"room_events": {
                "search_term": "marker",
                "event_context": {"before_limit": 1, "after_limit": 1},
            }}}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{found}");
    let hit = &found["search_categories"]["room_events"]["results"][0]["context"];
    // `after_limit: 1` already put m3 in the window, and `end` is the
    // position after the window's newest event (MSC4492: the token names a
    // position, `dir` picks the way). Paging forward from it must not hand
    // m3 back a second time; paging backward from the same token does.
    let after: Vec<&str> = hit["events_after"]
        .as_array()
        .unwrap()
        .iter()
        .map(|event| event["event_id"].as_str().unwrap())
        .collect();
    assert_eq!(after, [m3.as_str()]);
    let end = hit["end"].as_str().unwrap();
    assert!(
        harness
            .messages(&room, &token, &format!("dir=f&from={end}"))
            .await
            .is_empty()
    );
    assert_eq!(
        harness
            .messages(&room, &token, &format!("dir=b&limit=1&from={end}"))
            .await,
        [m3]
    );
    // Likewise `start` is the position before the window's oldest event:
    // forward from it replays that event, which `before_limit: 1` included.
    let start = hit["start"].as_str().unwrap();
    assert_eq!(
        harness
            .messages(&room, &token, &format!("dir=f&limit=1&from={start}"))
            .await,
        [m1]
    );
}

#[tokio::test]
async fn sync_since_still_takes_only_sync_tokens() {
    let harness = Harness::new();
    let token = harness.register("alice").await;
    let room = harness.room(&token).await;
    let m1 = harness.say(&room, &token, "m1").await;
    let (_, page) = harness
        .get(
            &format!("/_matrix/client/v3/rooms/{room}/messages?dir=b&limit=1"),
            &token,
        )
        .await;
    let end = page["end"].as_str().unwrap().to_owned();
    assert!(end.starts_with('t'), "{end} after {m1}");
    let (status, body) = harness
        .get(
            &format!("/_matrix/client/v3/sync?timeout=0&since={end}"),
            &token,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
}

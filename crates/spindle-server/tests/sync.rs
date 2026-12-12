//! `/sync`, and the token discipline it forces.
//!
//! `/sync` is the one endpoint that needs an order *across* rooms, which the
//! linear index does not give: `li` orders events within a room and says
//! nothing about two rooms' events relative to each other. So SPEC §10.2's
//! global stream exists for exactly this, and a sync token is a position in
//! it — a different thing from a `/messages` token, which is a position in one
//! room's `li`. Both are opaque to clients, so the only mistake a client can
//! make is handing back the wrong one; the tests below say that is a 400 with
//! a reason rather than a silently wrong answer.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use spindle_store::FjallStore;
use tempfile::TempDir;
use tower::ServiceExt;

struct Harness {
    #[allow(dead_code, reason = "keeps the data directory alive for the store")]
    dir: TempDir,
    store: Arc<FjallStore>,
    app: axum::Router,
    push_enabled: bool,
}

impl Harness {
    fn new() -> Self {
        Self::with_push(true)
    }

    fn with_push(push_enabled: bool) -> Self {
        let dir = TempDir::new().unwrap();
        let store = Arc::new(FjallStore::open(dir.path()).unwrap());
        let app = Self::build(&store, push_enabled);
        Self {
            dir,
            store,
            app,
            push_enabled,
        }
    }

    /// A server whose per-account send budget does not interrupt a test that
    /// has to put a long absence's worth of events in a room.
    fn unlimited() -> Self {
        let dir = TempDir::new().unwrap();
        let store = Arc::new(FjallStore::open(dir.path()).unwrap());
        let config = spindle_server::Config::parse(
            "[server]\nname = \"example.org\"\n[ratelimit]\nenabled = false\n",
        )
        .unwrap();
        let app = spindle_server::app(config, Arc::clone(&store)).unwrap();
        Self {
            dir,
            store,
            app,
            push_enabled: true,
        }
    }

    fn build(store: &Arc<FjallStore>, push_enabled: bool) -> axum::Router {
        let config = spindle_server::Config::parse(&format!(
            "[server]\nname = \"example.org\"\n[push]\nenabled = {push_enabled}\n"
        ))
        .unwrap();
        spindle_server::app(config, Arc::clone(store)).expect("a signing key is established")
    }

    /// A second server over the same store.
    ///
    /// Shares the handle rather than reopening the directory, which fjall 3
    /// locks while any handle lives. The stream counter this test is about is
    /// re-read from the stored rows whenever a server is built, so the claim
    /// survives -- see `restart.rs` for the fuller note.
    fn restart(&mut self) {
        self.app = Self::build(&self.store, self.push_enabled);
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

    async fn create_room(&self, token: &str) -> String {
        let (status, body) = self
            .post("/_matrix/client/v3/createRoom", token, &json!({}))
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["room_id"].as_str().unwrap().to_owned()
    }

    async fn say(&self, room_id: &str, token: &str, text: &str, txn: &str) {
        let (status, body) = self
            .put(
                &format!("/_matrix/client/v3/rooms/{room_id}/send/m.room.message/{txn}"),
                token,
                &json!({ "msgtype": "m.text", "body": text }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    /// The `/messages` page before `from`, oldest last, up to a hundred.
    async fn messages_before(&self, room_id: &str, token: &str, from: &str) -> Value {
        let (status, page) = self
            .get(
                &format!("/_matrix/client/v3/rooms/{room_id}/messages?dir=b&from={from}&limit=100"),
                token,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{page}");
        page
    }

    async fn sync(&self, token: &str, since: Option<&str>) -> Value {
        let path = match since {
            Some(since) => format!("/_matrix/client/v3/sync?since={since}"),
            None => "/_matrix/client/v3/sync".to_owned(),
        };
        let (status, body) = self.get(&path, token).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }
}

/// The `m.room.message` bodies of a `/messages` page, in page order.
fn page_bodies(page: &Value) -> Vec<String> {
    page["chunk"]
        .as_array()
        .expect("a chunk")
        .iter()
        .filter_map(|event| event["content"]["body"].as_str())
        .map(ToOwned::to_owned)
        .collect()
}

/// #820: an incremental sync gives the newest `timeline_limit` events, says
/// it was limited, and carries what the skipped span changed in the state.
/// It used to send every event since the token with `limited` false, so a
/// client back after a week got a week of every room in one response.
#[tokio::test]
async fn a_long_absence_gets_the_newest_events_and_is_told_the_window_was_limited() {
    let harness = Harness::unlimited();
    let token = harness.register("alice").await;
    let room_id = harness.create_room(&token).await;
    let initial = harness.sync(&token, None).await;
    let since = initial["next_batch"].as_str().unwrap().to_owned();

    harness.say(&room_id, &token, "m00", "t00").await;
    // A state change inside the span the sync will skip.
    let (status, body) = harness
        .put(
            &format!("/_matrix/client/v3/rooms/{room_id}/state/m.room.topic"),
            &token,
            &json!({ "topic": "set while the client was away" }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    for number in 1..30 {
        harness
            .say(
                &room_id,
                &token,
                &format!("m{number:02}"),
                &format!("t{number:02}"),
            )
            .await;
    }

    let (status, body) = harness
        .get(
            &format!("/_matrix/client/v3/sync?since={since}&timeline_limit=5"),
            &token,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let room = &body["rooms"]["join"][&room_id];

    assert_eq!(
        bodies(room),
        vec!["m25", "m26", "m27", "m28", "m29"],
        "the newest five, oldest first: {room}"
    );
    assert_eq!(room["timeline"]["limited"], true, "{room}");

    // The topic changed in the skipped span, so the block that is the state
    // at the start of the window has to carry it: the timeline does not.
    let state = room["state"]["events"].as_array().expect("a state block");
    let topic = state
        .iter()
        .find(|event| event["type"] == "m.room.topic")
        .unwrap_or_else(|| panic!("the skipped topic change is missing: {room}"));
    assert_eq!(topic["content"]["topic"], "set while the client was away");

    // And `prev_batch` pages back through the rest, ending at the first
    // message sent since the token.
    let from = room["timeline"]["prev_batch"].as_str().unwrap().to_owned();
    let page = harness.messages_before(&room_id, &token, &from).await;
    let earlier = page_bodies(&page);
    assert_eq!(earlier.first().map(String::as_str), Some("m24"), "{page}");
    assert!(earlier.iter().any(|body| body == "m00"), "{page}");
}

/// `/sync` said the window begins here (#331): what `/messages?dir=b`
/// gives from that token is what came before the window.
#[tokio::test]
async fn a_timeline_carries_the_token_that_pages_back_to_what_came_before_it() {
    let harness = Harness::new();
    let token = harness.register("alice").await;
    let room_id = harness.create_room(&token).await;
    harness.say(&room_id, &token, "before", "t0").await;
    // The initial window reaches back to the room's creation, so there is
    // nothing before it -- and a client that asks is told so, rather than
    // being unable to ask.
    let initial = harness.sync(&token, None).await;
    let room = &initial["rooms"]["join"][&room_id];
    assert_eq!(room["timeline"]["limited"], false, "{room}");
    let from = room["timeline"]["prev_batch"]
        .as_str()
        .expect("the initial window says where it begins")
        .to_owned();
    let page = harness.messages_before(&room_id, &token, &from).await;
    assert_eq!(page["chunk"].as_array().unwrap().len(), 0, "{page}");

    // An incremental window begins where the client's token left off, and
    // paging back from it reaches the earlier message without repeating
    // the window's own.
    let since = initial["next_batch"].as_str().unwrap().to_owned();
    harness.say(&room_id, &token, "after one", "t1").await;
    harness.say(&room_id, &token, "after two", "t2").await;
    let incremental = harness.sync(&token, Some(&since)).await;
    let room = &incremental["rooms"]["join"][&room_id];
    assert_eq!(bodies(room), vec!["after one", "after two"], "{room}");
    let from = room["timeline"]["prev_batch"]
        .as_str()
        .expect("an incremental window says where it begins")
        .to_owned();
    let page = harness.messages_before(&room_id, &token, &from).await;
    assert_eq!(page_bodies(&page), vec!["before"], "{page}");

    // A room left carries its departure as the window, and paging back from
    // there reaches what was said while the member was in it.
    let (status, body) = harness
        .post(
            &format!("/_matrix/client/v3/rooms/{room_id}/leave"),
            &token,
            &json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let after_leaving = harness.sync(&token, None).await;
    let room = &after_leaving["rooms"]["leave"][&room_id];
    let from = room["timeline"]["prev_batch"]
        .as_str()
        .expect("a left room's window says where it begins")
        .to_owned();
    let page = harness.messages_before(&room_id, &token, &from).await;
    assert_eq!(
        page_bodies(&page),
        vec!["after two", "after one", "before"],
        "{page}"
    );
}

/// A room joined inside the window is one the client knows only from its
/// invite, so it is told the room the way an initial sync would (#331): the
/// tail of the timeline rather than the join alone, the state before it, and
/// where the window begins. A room joined before the window still gets only
/// the difference.
#[tokio::test]
async fn a_room_joined_since_the_token_arrives_as_an_initial_sync_would_send_it() {
    let harness = Harness::new();
    let alice = harness.register("alice").await;
    let bob = harness.register("bob").await;
    let room_id = harness.create_room(&alice).await;
    harness.say(&room_id, &alice, "before bob", "t0").await;

    let since = harness.sync(&bob, None).await["next_batch"]
        .as_str()
        .unwrap()
        .to_owned();
    harness
        .post(
            &format!("/_matrix/client/v3/rooms/{room_id}/invite"),
            &alice,
            &json!({ "user_id": "@bob:example.org" }),
        )
        .await;
    let invited = harness.sync(&bob, Some(&since)).await;
    assert!(
        invited["rooms"]["invite"][&room_id].is_object(),
        "{invited}"
    );
    let since = invited["next_batch"].as_str().unwrap().to_owned();
    harness
        .post(
            &format!("/_matrix/client/v3/rooms/{room_id}/join"),
            &bob,
            &json!({}),
        )
        .await;

    let joined = harness.sync(&bob, Some(&since)).await;
    let room = &joined["rooms"]["join"][&room_id];
    assert_eq!(bodies(room), vec!["before bob"], "{room}");
    // The whole room fit in the window, so there is no state *before* it
    // and the client meets the room through its timeline, creation first.
    assert!(
        room["state"]["events"].as_array().unwrap().is_empty(),
        "{room}"
    );
    assert!(kinds(room).contains(&"m.room.create"), "{room}");
    let from = room["timeline"]["prev_batch"]
        .as_str()
        .expect("the window says where it begins")
        .to_owned();
    // The whole room fit, so the window begins at its creation.
    let page = harness.messages_before(&room_id, &bob, &from).await;
    assert_eq!(page["chunk"].as_array().unwrap().len(), 0, "{page}");

    // Once in, bob is told only what happened since, like anyone else.
    let since = joined["next_batch"].as_str().unwrap().to_owned();
    harness.say(&room_id, &alice, "after bob", "t1").await;
    let later = harness.sync(&bob, Some(&since)).await;
    let room = &later["rooms"]["join"][&room_id];
    assert_eq!(bodies(room), vec!["after bob"], "{room}");
    assert_eq!(
        room["state"]["events"].as_array().unwrap().len(),
        0,
        "{room}"
    );
}

/// The event types in a room's sync window, in order.
fn kinds(room: &Value) -> Vec<&str> {
    room["timeline"]["events"]
        .as_array()
        .expect("a timeline")
        .iter()
        .filter_map(|event| event["type"].as_str())
        .collect()
}

/// `state` is the state before the window, as the spec has it, and MSC4222's
/// `state_after` the state after it. Until #229 this server sent the state
/// after the window under both names: a client folding the timeline onto it
/// lands in the same place, so no client noticed, but a reader entitled to
/// take `state` at its word -- Complement's sync checker looks there before
/// the timeline -- found a knocker's second reason where it expected the
/// first. The name is changed inside the window here so the two blocks are
/// forced to differ.
#[tokio::test]
async fn the_state_block_is_the_state_before_the_window() {
    let harness = Harness::new();
    let alice = harness.register("alice").await;
    let room_id = harness.create_room(&alice).await;
    let name_path = format!("/_matrix/client/v3/rooms/{room_id}/state/m.room.name");
    harness
        .put(&name_path, &alice, &json!({ "name": "before" }))
        .await;
    harness.say(&room_id, &alice, "one", "t0").await;
    harness.say(&room_id, &alice, "two", "t1").await;
    harness
        .put(&name_path, &alice, &json!({ "name": "inside" }))
        .await;
    harness.say(&room_id, &alice, "three", "t2").await;

    let name_in = |events: &Value| -> Option<String> {
        events
            .as_array()
            .unwrap()
            .iter()
            .find(|event| event["type"] == "m.room.name")
            .map(|event| event["content"]["name"].as_str().unwrap().to_owned())
    };

    // A two-event window: the rename and the message after it.
    let (status, initial) = harness
        .get("/_matrix/client/v3/sync?timeout=0&timeline_limit=2", &alice)
        .await;
    assert_eq!(status, StatusCode::OK, "{initial}");
    let room = &initial["rooms"]["join"][&room_id];
    assert_eq!(kinds(room), vec!["m.room.name", "m.room.message"], "{room}");
    assert_eq!(
        name_in(&room["state"]["events"]),
        Some("before".to_owned()),
        "the state block must not know what the window is about to tell it: {room}"
    );
    // Everything set before the window is there in full.
    let types: Vec<&str> = room["state"]["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|event| event["type"].as_str())
        .collect();
    assert!(types.contains(&"m.room.create"), "{types:?}");
    assert!(types.contains(&"m.room.member"), "{types:?}");
    assert!(room.get("state_after").is_none(), "{room}");

    // Under MSC4222 the block is the state after the window, and says so.
    let (status, after) = harness
        .get(
            "/_matrix/client/v3/sync?timeout=0&timeline_limit=2&use_state_after=true",
            &alice,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{after}");
    let room = &after["rooms"]["join"][&room_id];
    assert_eq!(
        name_in(&room["state_after"]["events"]),
        Some("inside".to_owned()),
        "{room}"
    );
    assert!(room.get("state").is_none(), "{room}");
}

fn bodies(room: &Value) -> Vec<String> {
    room["timeline"]["events"]
        .as_array()
        .expect("a timeline")
        .iter()
        .filter_map(|event| event["content"]["body"].as_str())
        .map(ToOwned::to_owned)
        .collect()
}

#[tokio::test]
async fn an_initial_sync_gives_state_and_a_tail_and_an_incremental_one_gives_the_difference() {
    let harness = Harness::new();
    let token = harness.register("alice").await;
    let room_id = harness.create_room(&token).await;
    harness.say(&room_id, &token, "before", "t0").await;

    let initial = harness.sync(&token, None).await;
    let since = initial["next_batch"].as_str().expect("a token").to_owned();
    assert!(since.starts_with('s'), "{since}");

    let room = &initial["rooms"]["join"][&room_id];
    assert!(!room.is_null(), "the joined room is missing: {initial}");
    assert_eq!(bodies(room), vec!["before"]);
    // Initial sync carries the room's state, and a client has nothing to
    // render the room from otherwise -- but `state` is the state *before*
    // the window, and this window reaches back to the room's creation, so
    // the state arrives as the timeline's own events and the block is
    // empty. See `the_state_block_is_the_state_before_the_window` for the
    // case where it is not.
    assert!(
        room["state"]["events"].as_array().unwrap().is_empty(),
        "{room}"
    );
    assert!(kinds(room).contains(&"m.room.create"), "{room}");
    assert!(kinds(room).contains(&"m.room.member"), "{room}");

    // Nothing has happened since, so the room is absent rather than present
    // and empty -- a client diffing what it was sent would read an empty
    // timeline as a change.
    let quiet = harness.sync(&token, Some(&since)).await;
    assert!(
        quiet["rooms"]["join"].as_object().unwrap().is_empty(),
        "{quiet}"
    );

    harness.say(&room_id, &token, "after", "t1").await;
    let incremental = harness.sync(&token, Some(&since)).await;
    let room = &incremental["rooms"]["join"][&room_id];
    assert_eq!(bodies(room), vec!["after"], "{incremental}");
    // Only the difference: the earlier message is not sent again.
    assert_eq!(
        room["state"]["events"].as_array().unwrap().len(),
        0,
        "incremental sync repeated the state: {room}"
    );
}

/// The reason the global stream exists. `li` orders events inside one room and
/// says nothing across rooms, so two rooms both at `li = 5` are not the same
/// moment. A sync token has to order them anyway.
#[tokio::test]
async fn one_token_orders_events_across_rooms() {
    let harness = Harness::new();
    let token = harness.register("alice").await;
    let first = harness.create_room(&token).await;
    let second = harness.create_room(&token).await;

    let since = harness.sync(&token, None).await["next_batch"]
        .as_str()
        .unwrap()
        .to_owned();

    // Interleaved across the two rooms.
    harness.say(&first, &token, "first-1", "a").await;
    harness.say(&second, &token, "second-1", "b").await;
    harness.say(&first, &token, "first-2", "c").await;

    let incremental = harness.sync(&token, Some(&since)).await;
    let join = incremental["rooms"]["join"].as_object().unwrap();
    assert_eq!(join.len(), 2, "{incremental}");
    assert_eq!(bodies(&join[&first]), vec!["first-1", "first-2"]);
    assert_eq!(bodies(&join[&second]), vec!["second-1"]);

    // And the token advances past all of them, so a follow-up is quiet.
    let next = incremental["next_batch"].as_str().unwrap().to_owned();
    let quiet = harness.sync(&token, Some(&next)).await;
    assert!(
        quiet["rooms"]["join"].as_object().unwrap().is_empty(),
        "{quiet}"
    );
}

#[tokio::test]
async fn a_token_from_the_other_endpoint_is_refused_with_a_reason() {
    let harness = Harness::new();
    let token = harness.register("alice").await;
    let room_id = harness.create_room(&token).await;
    harness.say(&room_id, &token, "hello", "t0").await;

    let sync_token = harness.sync(&token, None).await["next_batch"]
        .as_str()
        .unwrap()
        .to_owned();
    let (_, messages) = harness
        .get(
            &format!("/_matrix/client/v3/rooms/{room_id}/messages?limit=1"),
            &token,
        )
        .await;
    let page_token = messages["end"].as_str().expect("an end token").to_owned();
    assert!(page_token.starts_with('t'), "{page_token}");
    assert!(
        messages["start"].as_str().unwrap().starts_with('t'),
        "{messages}"
    );

    // A sync token handed to /messages pages from that position:
    // MSC4492 makes pagination tokens directionless, and a sync token
    // is a position in the room's timeline like any other.
    let (status, body) = harness
        .get(
            &format!("/_matrix/client/v3/rooms/{room_id}/messages?from={sync_token}"),
            &token,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["chunk"].is_array(), "{body}");

    // But a pagination token handed to /sync is still refused: /sync
    // takes only its own tokens as `since`.
    let (status, body) = harness
        .get(
            &format!("/_matrix/client/v3/sync?since={page_token}"),
            &token,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"].as_str().unwrap().contains("`t` token"),
        "{body}"
    );

    // Something neither endpoint minted.
    let (status, body) = harness
        .get("/_matrix/client/v3/sync?since=banana", &token)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
}

#[tokio::test]
async fn an_invite_shows_up_as_an_invite_and_not_as_a_joined_room() {
    let harness = Harness::new();
    let alice = harness.register("alice").await;
    let bob = harness.register("bob").await;
    let room_id = harness.create_room(&alice).await;

    harness
        .post(
            &format!("/_matrix/client/v3/rooms/{room_id}/invite"),
            &alice,
            &json!({ "user_id": "@bob:example.org" }),
        )
        .await;

    let sync = harness.sync(&bob, None).await;
    assert!(
        sync["rooms"]["join"].as_object().unwrap().is_empty(),
        "an invite was reported as a join: {sync}"
    );
    assert!(
        sync["rooms"]["invite"][&room_id].is_object(),
        "the invite is missing: {sync}"
    );

    harness
        .post(
            &format!("/_matrix/client/v3/rooms/{room_id}/join"),
            &bob,
            &json!({}),
        )
        .await;
    let sync = harness.sync(&bob, None).await;
    assert!(sync["rooms"]["join"][&room_id].is_object(), "{sync}");
    assert!(
        sync["rooms"]["invite"].as_object().unwrap().is_empty(),
        "still invited after joining: {sync}"
    );
}

/// The stream counter is on disk, not only in memory. One that restarted at
/// zero would re-issue ids that already name other events, overwriting them --
/// worse than forgetting, because `/sync` would then deliver the wrong room's
/// events for a token a client still holds.
#[tokio::test]
async fn the_global_stream_survives_a_restart() {
    let mut harness = Harness::new();
    let token = harness.register("alice").await;
    let room_id = harness.create_room(&token).await;
    harness.say(&room_id, &token, "before", "t0").await;

    let since = harness.sync(&token, None).await["next_batch"]
        .as_str()
        .unwrap()
        .to_owned();

    harness.restart();

    harness.say(&room_id, &token, "after", "t1").await;
    let incremental = harness.sync(&token, Some(&since)).await;
    let room = &incremental["rooms"]["join"][&room_id];
    assert_eq!(
        bodies(room),
        vec!["after"],
        "the stream did not continue across the restart: {incremental}"
    );

    // The new token is strictly beyond the old one, which it would not be if
    // the counter had restarted.
    let next = incremental["next_batch"].as_str().unwrap().to_owned();
    let (old, new) = (
        since.trim_start_matches('s').parse::<u64>().unwrap(),
        next.trim_start_matches('s').parse::<u64>().unwrap(),
    );
    assert!(new > old, "the stream went backwards: {since} -> {next}");
}

#[tokio::test]
async fn a_long_poll_returns_as_soon_as_something_happens() {
    let harness = Arc::new(Harness::new());
    let token = harness.register("alice").await;
    let room_id = harness.create_room(&token).await;
    let since = harness.sync(&token, None).await["next_batch"]
        .as_str()
        .unwrap()
        .to_owned();

    let waiting = {
        let harness = Arc::clone(&harness);
        let token = token.clone();
        let since = since.clone();
        tokio::spawn(async move {
            harness
                .get(
                    &format!("/_matrix/client/v3/sync?since={since}&timeout=30000"),
                    &token,
                )
                .await
        })
    };

    // Give the poll a moment to block, then say something.
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    harness.say(&room_id, &token, "wake up", "t1").await;

    let (status, body) = tokio::time::timeout(std::time::Duration::from_secs(5), waiting)
        .await
        .expect("the long poll did not return when an event landed")
        .unwrap();
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(bodies(&body["rooms"]["join"][&room_id]), vec!["wake up"]);
}

#[tokio::test]
async fn creating_a_room_wakes_an_existing_long_poll() {
    let harness = Arc::new(Harness::new());
    let token = harness.register("alice").await;
    let since = harness.sync(&token, None).await["next_batch"]
        .as_str()
        .unwrap()
        .to_owned();

    let waiting = {
        let harness = Arc::clone(&harness);
        let token = token.clone();
        let since = since.clone();
        tokio::spawn(async move {
            harness
                .get(
                    &format!("/_matrix/client/v3/sync?since={since}&timeout=30000"),
                    &token,
                )
                .await
        })
    };

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let room_id = harness.create_room(&token).await;

    let (status, body) = tokio::time::timeout(std::time::Duration::from_secs(5), waiting)
        .await
        .expect("the long poll did not return when the room was created")
        .unwrap();
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        body["rooms"]["join"][&room_id].is_object(),
        "the created room was absent: {body}"
    );
}

/// The stream is server-global, so other users' news moves it too. A
/// long-poll that answered every move handed its user empty responses, and
/// matrix-rust-sdk sleeps a second before a sync that follows the last
/// within a second: the room key its user's device was sent next waited
/// that second out, and the encrypted messages fetched meanwhile stayed
/// undecryptable (#705). The poll stays open through someone else's room
/// message and someone else's to-device message, and answers with the one
/// meant for it.
#[tokio::test]
async fn a_long_poll_waits_through_news_for_someone_else() {
    let harness = Arc::new(Harness::new());
    let alice = harness.register("alice").await;
    let bob = harness.register("bob").await;
    let (status, devices) = harness.get("/_matrix/client/v3/devices", &bob).await;
    assert_eq!(status, StatusCode::OK, "{devices}");
    let bob_device = devices["devices"][0]["device_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, devices) = harness.get("/_matrix/client/v3/devices", &alice).await;
    assert_eq!(status, StatusCode::OK, "{devices}");
    let alice_device = devices["devices"][0]["device_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let alices_room = harness.create_room(&alice).await;
    let since = harness.sync(&bob, None).await["next_batch"]
        .as_str()
        .unwrap()
        .to_owned();

    let waiting = {
        let harness = Arc::clone(&harness);
        let bob = bob.clone();
        tokio::spawn(async move {
            harness
                .get(
                    &format!("/_matrix/client/v3/sync?since={since}&timeout=30000"),
                    &bob,
                )
                .await
        })
    };

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    harness.say(&alices_room, &alice, "not for bob", "t1").await;
    let (status, body) = harness
        .put(
            "/_matrix/client/v3/sendToDevice/m.room.encrypted/to-herself",
            &alice,
            &json!({"messages": {"@alice:example.org": {&alice_device: {"ciphertext": "hers"}}}}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let (status, body) = harness
        .put(
            "/_matrix/client/v3/sendToDevice/m.room.encrypted/the-room-key",
            &alice,
            &json!({"messages": {"@bob:example.org": {&bob_device: {"ciphertext": "the key"}}}}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (status, body) = tokio::time::timeout(std::time::Duration::from_secs(5), waiting)
        .await
        .expect("the long poll did not return when bob's to-device message landed")
        .unwrap();
    assert_eq!(status, StatusCode::OK, "{body}");
    let to_device: Vec<&str> = body["to_device"]["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|event| event["content"]["ciphertext"].as_str())
        .collect();
    assert_eq!(
        to_device,
        vec!["the key"],
        "the poll answered before bob's message: {body}"
    );
}

/// Waiting through someone else's news still ends at the timeout, with an
/// empty answer whose token is past what the client was not shown -- so
/// the next poll does not wake for it again.
#[tokio::test]
async fn a_long_poll_with_nothing_for_its_user_times_out_past_the_stream() {
    let harness = Arc::new(Harness::new());
    let alice = harness.register("alice").await;
    let bob = harness.register("bob").await;
    let alices_room = harness.create_room(&alice).await;
    let since = harness.sync(&bob, None).await["next_batch"]
        .as_str()
        .unwrap()
        .to_owned();

    let waiting = {
        let harness = Arc::clone(&harness);
        let bob = bob.clone();
        let since = since.clone();
        tokio::spawn(async move {
            harness
                .get(
                    &format!("/_matrix/client/v3/sync?since={since}&timeout=300"),
                    &bob,
                )
                .await
        })
    };
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    harness.say(&alices_room, &alice, "not for bob", "t1").await;

    let (status, body) = tokio::time::timeout(std::time::Duration::from_secs(5), waiting)
        .await
        .expect("the long poll outlived its timeout")
        .unwrap();
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["rooms"]["join"], json!({}), "{body}");
    assert_ne!(body["next_batch"].as_str(), Some(since.as_str()), "{body}");
}

/// Once the receiver acknowledges its mailbox, pending rows no longer keep
/// the global counter alive. Push is disabled so its cursor cannot mask this.
#[tokio::test]
async fn acknowledged_to_device_positions_survive_restart_without_push() {
    let mut harness = Harness::with_push(false);
    let token = harness.register("alice").await;
    let room = harness.create_room(&token).await;
    let (status, devices) = harness.get("/_matrix/client/v3/devices", &token).await;
    assert_eq!(status, StatusCode::OK, "{devices}");
    let device = devices["devices"][0]["device_id"].as_str().unwrap();
    let (status, body) = harness
        .put(
            "/_matrix/client/v3/sendToDevice/m.room.encrypted/restart-proof",
            &token,
            &json!({"messages": {"@alice:example.org": {device: {"ciphertext": "fixture"}}}}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let delivered = harness.sync(&token, None).await;
    assert_eq!(
        delivered["to_device"]["events"].as_array().unwrap().len(),
        1
    );
    let acknowledged = harness.sync(&token, delivered["next_batch"].as_str()).await;
    assert!(
        acknowledged["to_device"]["events"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let since = acknowledged["next_batch"].as_str().unwrap().to_owned();
    harness.restart();
    harness
        .say(
            &room,
            &token,
            "after mailbox drain and restart",
            "after-restart",
        )
        .await;
    let incremental = harness.sync(&token, Some(&since)).await;
    assert_eq!(
        bodies(&incremental["rooms"]["join"][&room]),
        vec!["after mailbox drain and restart"]
    );
}

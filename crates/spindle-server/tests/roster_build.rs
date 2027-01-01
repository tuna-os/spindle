//! How often a room's roster is built when many ask for it at once.
//!
//! The roster is cached against the room's state, so any state event makes
//! the held one stale, and right after the event is when every waiting
//! `/sync` in the room asks for it. Building it from nothing reads each
//! member's event; carrying the held one over a change reads what changed.
//! Counted in reads, not timed.

use std::sync::{Arc, Barrier};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use spindle_server::metrics::Metrics;
use spindle_store::FjallStore;
use tower::ServiceExt;

const MEMBERS: usize = 30;
const ASKERS: usize = 16;

async fn call(app: &axum::Router, method: &str, path: &str, token: &str, body: Value) -> Value {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(path)
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    assert_eq!(status, StatusCode::OK, "{method} {path}: {bytes:?}");
    serde_json::from_slice(&bytes).unwrap()
}

async fn register(app: &axum::Router, name: &str) -> String {
    let body = json!({
        "username": name,
        "password": "hunter2",
        "auth": { "type": "m.login.dummy", "session": "register" },
    });
    call(app, "POST", "/_matrix/client/v3/register", "", body).await["access_token"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn many_who_ask_at_once_share_one_build() {
    let dir = tempfile::TempDir::new().unwrap();
    let store = Arc::new(FjallStore::open(dir.path()).unwrap());
    let config = spindle_server::Config::parse(
        "[server]\nname = \"example.org\"\n\n[ratelimit]\nenabled = false\n",
    )
    .unwrap();
    let (app, state) =
        spindle_server::app_with_state(config, Arc::clone(&store), Arc::new(Metrics::new()))
            .unwrap();

    let owner = register(&app, "owner").await;
    let public = json!({ "preset": "public_chat" });
    let created = call(
        &app,
        "POST",
        "/_matrix/client/v3/createRoom",
        &owner,
        public,
    )
    .await;
    let room = created["room_id"].as_str().unwrap().to_owned();
    for index in 1..MEMBERS {
        let token = register(&app, &format!("member{index}")).await;
        let path = format!("/_matrix/client/v3/rooms/{room}/join");
        call(&app, "POST", &path, &token, json!({})).await;
    }

    for round in 0..5 {
        assert_eq!(state.rooms.roster(&room).unwrap().joined.len(), MEMBERS);
        let path = format!("/_matrix/client/v3/rooms/{room}/state/m.room.topic");
        let topic = json!({ "topic": format!("round {round}") });
        call(&app, "PUT", &path, &owner, topic).await;

        let before = store.reads();
        let start = Arc::new(Barrier::new(ASKERS));
        let askers: Vec<_> = (0..ASKERS)
            .map(|_| {
                let (rooms, room, start) =
                    (Arc::clone(&state.rooms), room.clone(), Arc::clone(&start));
                std::thread::spawn(move || {
                    start.wait();
                    rooms.roster(&room).unwrap().joined.len()
                })
            })
            .collect();
        for asker in askers {
            assert_eq!(asker.join().unwrap(), MEMBERS, "everyone has the roster");
        }
        let reads = store.reads() - before;
        // One build, and room for whatever else the server reads meanwhile.
        assert!(
            reads < 2 * MEMBERS as u64,
            "round {round}: {ASKERS} at once read {reads} events for a roster of {MEMBERS}"
        );
    }
}

/// One state event must not cost a read of every member: a large room has
/// joins, leaves and new names all the time, and each makes the held roster
/// stale.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_change_does_not_read_every_member() {
    let dir = tempfile::TempDir::new().unwrap();
    let store = Arc::new(FjallStore::open(dir.path()).unwrap());
    let config = spindle_server::Config::parse(
        "[server]\nname = \"example.org\"\n\n[ratelimit]\nenabled = false\n",
    )
    .unwrap();
    let (app, state) =
        spindle_server::app_with_state(config, Arc::clone(&store), Arc::new(Metrics::new()))
            .unwrap();
    let owner = register(&app, "owner").await;
    let guest = register(&app, "guest").await;
    let public = json!({ "preset": "public_chat" });
    let path = "/_matrix/client/v3/createRoom";
    let created = call(&app, "POST", path, &owner, public).await;
    let room = created["room_id"].as_str().unwrap().to_owned();
    let key = spindle_server::signing::ServerKey::load_or_create(store.as_ref()).unwrap();
    for index in 1..MEMBERS * 4 {
        let user = format!("@member{index}:example.org");
        state
            .rooms
            .set_membership(&room, &user, &user, "join", None, key.pair())
            .unwrap();
    }
    assert_eq!(state.rooms.roster(&room).unwrap().joined.len(), MEMBERS * 4);

    let at = format!("/_matrix/client/v3/rooms/{room}");
    for (method, path, token, body, joined) in [
        (
            "PUT",
            "state/m.room.topic",
            &owner,
            json!({"topic": "t"}),
            0,
        ),
        ("POST", "join", &guest, json!({}), 1),
        (
            "PUT",
            "state/m.room.member/@guest:example.org",
            &guest,
            json!({"membership": "join", "displayname": "G"}),
            1,
        ),
        ("POST", "leave", &guest, json!({}), 0),
    ] {
        call(&app, method, &format!("{at}/{path}"), token, body).await;
        let before = store.reads();
        let roster = state.rooms.roster(&room).unwrap();
        let reads = store.reads() - before;
        assert_eq!(roster.joined.len(), MEMBERS * 4 + joined, "{path}");
        // What changed and the six heroes, and room for whatever else the
        // server reads meanwhile.
        assert!(
            reads < MEMBERS as u64,
            "{path}: read {reads} events for a roster of {}",
            MEMBERS * 4
        );
    }
}

/// Somebody's new name, and somebody gone, in a large room: every client in
/// the room syncs for each, and none of them has to look at the members.
/// The server is a new one each time, which holds no roster yet, so that
/// whoever asks for one pays for it in reads.
///
/// Push is off, because its loop reads the same events in the background.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_member_who_moves_does_not_cost_each_sync_the_roster() {
    let dir = tempfile::TempDir::new().unwrap();
    let store = Arc::new(FjallStore::open(dir.path()).unwrap());
    let open = || {
        let config = spindle_server::Config::parse(
            "[server]\nname = \"example.org\"\n\n[ratelimit]\nenabled = false\n\
[push]\nenabled = false\n",
        )
        .unwrap();
        spindle_server::app_with_state(config, Arc::clone(&store), Arc::new(Metrics::new()))
            .unwrap()
    };
    let (app, state) = open();
    let owner = register(&app, "owner").await;
    let guest = register(&app, "guest").await;
    let public = json!({ "preset": "public_chat" });
    let path = "/_matrix/client/v3/createRoom";
    let created = call(&app, "POST", path, &owner, public).await;
    let room = created["room_id"].as_str().unwrap().to_owned();
    for index in 1..MEMBERS * 8 {
        let user = format!("@member{index}:example.org");
        state
            .rooms
            .set_membership(&room, &user, &user, "join", None, state.key.pair())
            .unwrap();
    }
    let at = format!("/_matrix/client/v3/rooms/{room}");
    call(&app, "POST", &format!("{at}/join"), &guest, json!({})).await;

    for (method, path, body, left) in [
        (
            "PUT",
            "state/m.room.member/@guest:example.org",
            json!({ "membership": "join", "displayname": "G" }),
            json!([]),
        ),
        ("POST", "leave", json!({}), json!(["@guest:example.org"])),
    ] {
        let sync = "/_matrix/client/v3/sync?timeout=0";
        let first = call(&app, "GET", sync, &owner, json!({})).await;
        let since = first["next_batch"].as_str().unwrap();
        call(&app, method, &format!("{at}/{path}"), &guest, body).await;

        let (app, state) = open();
        state.rooms.warm(&room).unwrap();
        let before = store.reads();
        let sync = format!("{sync}&since={since}");
        let body = call(&app, "GET", &sync, &owner, json!({})).await;
        let reads = store.reads() - before;
        assert_eq!(body["device_lists"]["left"], left, "{path}: {body}");
        assert_eq!(body["device_lists"]["changed"], json!([]), "{path}: {body}");
        assert!(
            reads < MEMBERS as u64 * 4,
            "{path}: one sync read {reads} rows in a room of {} members",
            MEMBERS * 8
        );
    }
}

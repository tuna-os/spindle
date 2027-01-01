//! What does a slow disk hold up?
//!
//! Every write ends in a sync, and a sync takes as long as the disk does:
//! tens of microseconds on a fast local drive, milliseconds on a network
//! volume, longer when a neighbour is busy. These tests stop the disk
//! completely in the middle of one sync and count what still gets done.
//!
//! Counted rather than timed: with the sync held, whatever finishes did
//! not need it, however long it took to finish.

use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use spindle_store::FjallStore;
use tempfile::TempDir;
use tower::ServiceExt;

const WRITERS: u64 = 16;

/// Long enough for a loaded machine, and only ever waited out by a failure.
const PATIENCE: Duration = Duration::from_secs(20);

/// A disk that can be stopped: a sync that starts while it is waits.
#[derive(Default)]
struct Disk {
    /// Whether it is stopped, and how many syncs are waiting on it.
    state: Mutex<(bool, u64)>,
    changed: Condvar,
}

impl Disk {
    fn sync_begins(&self) {
        let mut state = self.state.lock().unwrap();
        state.1 += 1;
        while state.0 {
            state = self.changed.wait(state).unwrap();
        }
        state.1 -= 1;
    }

    fn stop(&self, stopped: bool) {
        self.state.lock().unwrap().0 = stopped;
        self.changed.notify_all();
    }

    fn waiting(&self) -> u64 {
        self.state.lock().unwrap().1
    }
}

/// Lets the disk go when dropped, so a failed assertion ends the test
/// instead of leaving the runtime waiting for its blocked workers.
struct Stopped(Arc<Disk>);

impl Drop for Stopped {
    fn drop(&mut self) {
        self.0.stop(false);
    }
}

async fn call(
    app: axum::Router,
    method: &'static str,
    uri: String,
    token: Option<String>,
    body: Value,
) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json");
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let request = request.body(Body::from(body.to_string())).unwrap();
    let response = app.oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// Poll `done` until it holds or [`PATIENCE`] runs out.
///
/// Sleeps this thread, which is the test's own and no worker. A Tokio timer
/// needs a free worker to fire, and none being free is what these tests are
/// here to catch.
fn eventually(done: impl Fn() -> bool) -> bool {
    let until = std::time::Instant::now() + PATIENCE;
    while std::time::Instant::now() < until {
        if done() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    done()
}

/// A server on `store`, and alice's access token.
async fn server(store: &Arc<FjallStore>) -> (axum::Router, String) {
    let config = spindle_server::Config::parse(
        "[server]\nname = \"example.org\"\n\n[ratelimit]\nenabled = false\n",
    )
    .unwrap();
    let app = spindle_server::app(config, Arc::clone(store)).unwrap();

    let (_, registered) = call(
        app.clone(),
        "POST",
        "/_matrix/client/v3/register".to_owned(),
        None,
        json!({
            "username": "alice",
            "password": "hunter2",
            "auth": { "type": "m.login.dummy", "session": "register" },
        }),
    )
    .await;
    let token = registered["access_token"].as_str().unwrap().to_owned();
    (app, token)
}

/// A new room, with someone from another server in it if `federated`.
async fn room(app: &axum::Router, token: &str, federated: bool) -> String {
    let mut initial_state = Vec::new();
    if federated {
        initial_state.push(json!({
            "type": "m.room.member",
            "state_key": "@bob:elsewhere.example",
            "content": { "membership": "invite" },
        }));
    }
    let (status, created) = call(
        app.clone(),
        "POST",
        "/_matrix/client/v3/createRoom".to_owned(),
        Some(token.to_owned()),
        json!({ "initial_state": initial_state }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created}");
    created["room_id"].as_str().unwrap().to_owned()
}

/// [`WRITERS`] messages sent at once while one sync is stuck, to a room
/// each or all to one. On two workers, which is what two cores give:
/// every message still reaches the journal, a request that writes nothing
/// is still answered, and once the disk is back one more sync covers all
/// the messages that were waiting for it.
///
/// With `federated`, each room has a member on another server, so each
/// message is also queued for that server: a second batch.
async fn a_stuck_sync_holds_up_only_who_needs_it(rooms: u64, federated: bool) {
    let batches = if federated { 2 * WRITERS } else { WRITERS };
    let dir = TempDir::new().unwrap();
    let store = Arc::new(FjallStore::open(dir.path()).unwrap());
    let disk = Arc::new(Disk::default());
    store.before_each_sync({
        let disk = Arc::clone(&disk);
        move || disk.sync_begins()
    });
    let (app, token) = server(&store).await;
    let mut room_ids = Vec::new();
    for _ in 0..rooms {
        room_ids.push(room(&app, &token, federated).await);
    }

    let journalled = store.journalled();
    let barriers = store.barriers();
    let shared = store.group_commits().1;
    disk.stop(true);
    let stopped = Stopped(Arc::clone(&disk));

    let sends: Vec<_> = (0..WRITERS)
        .map(|n| {
            let room = &room_ids[usize::try_from(n % rooms).unwrap()];
            tokio::spawn(call(
                app.clone(),
                "PUT",
                format!("/_matrix/client/v3/rooms/{room}/send/m.room.message/t{n}"),
                Some(token.clone()),
                json!({ "msgtype": "m.text", "body": "x" }),
            ))
        })
        .collect();

    let all_in = eventually(|| store.journalled() - journalled >= batches);
    assert!(
        all_in,
        "{} of {batches} batches reached the journal while a sync was stuck",
        store.journalled() - journalled
    );
    // One leads the stuck sync and the rest are parked for the next. Waited
    // for, because a message is in the journal a moment before it asks. At
    // least, because the server's own background work may be waiting too.
    assert!(
        eventually(|| store.group_commits().1 - shared >= WRITERS - 1),
        "every other message must wait to share the next sync"
    );
    assert_eq!(disk.waiting(), 1, "one sync in flight, and it is stuck");
    assert!(
        sends.iter().all(|send| !send.is_finished()),
        "no message may be acknowledged before it is synced"
    );

    let first = &room_ids[0];
    for read in [
        "/_matrix/client/versions".to_owned(),
        format!("/_matrix/client/v3/rooms/{first}/messages?dir=b&limit=5"),
    ] {
        let answer = tokio::spawn(call(
            app.clone(),
            "GET",
            read.clone(),
            Some(token.clone()),
            Value::Null,
        ));
        assert!(
            eventually(|| answer.is_finished()),
            "{read} writes nothing, so it must not wait for the disk"
        );
        assert_eq!(answer.await.unwrap().0, StatusCode::OK);
    }

    drop(stopped);
    for send in sends {
        let (status, body) = send.await.unwrap();
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    let paid = store.barriers() - barriers;
    assert!(
        paid <= 3,
        "{paid} syncs for {WRITERS} messages: the stuck one, one for all that \
         came during it, and at most one of the server's own"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stuck_sync_holds_up_no_other_room() {
    a_stuck_sync_holds_up_only_who_needs_it(WRITERS, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stuck_sync_holds_up_nobody_else_in_the_room() {
    a_stuck_sync_holds_up_only_who_needs_it(1, false).await;
}

/// The same room with a member on another server. Queuing a message for
/// that server used to sync the disk with the room locked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stuck_sync_holds_up_nobody_else_in_a_federated_room() {
    a_stuck_sync_holds_up_only_who_needs_it(1, true).await;
}

/// A new room is on disk before its creator is told of it, as a message is.
#[tokio::test]
async fn a_room_is_synced_before_its_creator_is_told() {
    let dir = TempDir::new().unwrap();
    let store = Arc::new(FjallStore::open(dir.path()).unwrap());
    let rooms = spindle_server::rooms::Rooms::new(Arc::clone(&store), "example.org");
    let key = spindle_server::signing::ServerKey::load_or_create(store.as_ref()).unwrap();
    let barriers = store.barriers();
    rooms
        .create(
            "@alice:example.org",
            key.pair(),
            None,
            None,
            None,
            &[],
            &[],
            None,
            None,
            None,
            &serde_json::Map::new(),
        )
        .unwrap();
    assert_eq!(store.barriers() - barriers, 1);
}

/// A request that writes to many rooms, or to one room many times, waited
/// for a sync after each write. They share one, which runs before the
/// answer.
#[tokio::test]
async fn the_room_writes_of_one_request_share_a_sync() {
    const ROOMS: u64 = 30;
    let dir = TempDir::new().unwrap();
    let store = Arc::new(FjallStore::open(dir.path()).unwrap());
    let (app, token) = server(&store).await;
    for n in 0..ROOMS {
        room(&app, &token, n % 2 == 0).await;
    }
    let invite: Vec<_> = (0..ROOMS)
        .map(|n| format!("@guest{n}:example.org"))
        .collect();
    for (method, uri, body) in [
        (
            "PUT",
            "/_matrix/client/v3/profile/@alice:example.org/displayname",
            json!({ "displayname": "Alice" }),
        ),
        (
            "POST",
            "/_matrix/client/v3/createRoom",
            json!({ "invite": invite }),
        ),
        (
            "POST",
            "/_matrix/client/v3/account/deactivate",
            json!({ "auth": {
                "type": "m.login.password",
                "identifier": { "type": "m.id.user", "user": "alice" },
                "password": "hunter2",
            } }),
        ),
    ] {
        let (barriers, journalled) = (store.barriers(), store.journalled());
        let (status, answer) = call(
            app.clone(),
            method,
            uri.to_owned(),
            Some(token.clone()),
            body,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{uri}: {answer}");
        assert!(store.journalled() - journalled >= ROOMS, "{uri}");
        let syncs = store.barriers() - barriers;
        assert!(
            (1..=ROOMS / 3).contains(&syncs),
            "{uri}: {syncs} syncs for {ROOMS} writes"
        );
    }
}

//! #816: a room's log keeps only a tail window of its entry index in
//! memory (`[storage] log_tail_window`); the rest is read back from the
//! store.
//!
//! The assertions are the room-budget ones, one level down: the
//! resident index stays at the window however long the room grows, and
//! nothing a client or a peer can observe changes -- the same state,
//! the same messages at the same indexes, the same chain, and the next
//! send lands on the very next index.

use std::sync::Arc;

use serde_json::{Value, json};
use spindle_server::rooms::Rooms;
use spindle_store::FjallStore;
use tempfile::TempDir;

const SERVER: &str = "example.org";
const ALICE: &str = "@alice:example.org";
const WINDOW: usize = 8;
const MESSAGES: usize = 120;

fn store() -> (TempDir, Arc<FjallStore>) {
    let dir = TempDir::new().unwrap();
    let store = Arc::new(FjallStore::open(dir.path()).unwrap());
    (dir, store)
}

fn message(n: usize) -> Value {
    json!({ "msgtype": "m.text", "body": format!("message {n}") })
}

/// Everything a client or a peer could tell apart about a room.
#[derive(Debug, PartialEq)]
struct Fingerprint {
    state: Vec<String>,
    messages: Vec<(String, i64)>,
    next_forward: i64,
    head_chain: String,
    extremities: Vec<String>,
}

fn fingerprint(rooms: &Rooms, room_id: &str) -> Fingerprint {
    let mut state: Vec<String> = rooms
        .state(room_id)
        .unwrap()
        .iter()
        .map(Value::to_string)
        .collect();
    state.sort();
    let (events, _) = rooms.messages(room_id, None, 10_000).unwrap();
    let lock = rooms.lock_for_test(room_id).unwrap();
    let log = lock.read().unwrap();
    Fingerprint {
        state,
        messages: events
            .into_iter()
            .map(|event| (event.event_id, event.li))
            .collect(),
        next_forward: log.next_forward(),
        head_chain: format!("{:?}", log.head_chain()),
        extremities: log
            .forward_extremities()
            .iter()
            .map(|id| id.as_str().to_owned())
            .collect(),
    }
}

fn resident_index_len(rooms: &Rooms, room_id: &str) -> usize {
    let lock = rooms.lock_for_test(room_id).unwrap();
    lock.read().unwrap().resident_index_len()
}

fn create(rooms: &Rooms, key: &spindle_server::signing::ServerKey) -> String {
    rooms
        .create(
            ALICE,
            key.pair(),
            Some("windowed room"),
            None,
            None,
            &[],
            &[],
            None,
            None,
            None,
            &serde_json::Map::new(),
        )
        .unwrap()
}

/// A room of `MESSAGES` messages written with no window, and what it
/// looked like.
fn seed(store: &Arc<FjallStore>) -> (spindle_server::signing::ServerKey, String, Fingerprint) {
    let key = spindle_server::signing::ServerKey::load_or_create(store.as_ref()).unwrap();
    let rooms = Rooms::new(Arc::clone(store), SERVER);
    let room = create(&rooms, &key);
    for n in 0..MESSAGES {
        rooms
            .send(&room, ALICE, key.pair(), "m.room.message", &message(n))
            .unwrap();
    }
    let print = fingerprint(&rooms, &room);
    (key, room, print)
}

#[test]
fn a_loaded_room_keeps_only_the_tail_of_its_index() {
    let (_dir, store) = store();
    let (key, room, before) = seed(&store);

    let rooms = Rooms::new(Arc::clone(&store), SERVER);
    rooms.set_log_tail_window(WINDOW);
    assert_eq!(
        &fingerprint(&rooms, &room),
        &before,
        "the load changed the room"
    );
    assert!(
        resident_index_len(&rooms, &room) <= WINDOW,
        "a room of {} entries holds {} in its index",
        before.messages.len(),
        resident_index_len(&rooms, &room)
    );

    // The next send lands on the very next index, on the old head: the
    // append path resolves its parent through the window's edge.
    let sent = rooms
        .send(&room, ALICE, key.pair(), "m.room.message", &message(9_999))
        .unwrap();
    let after = fingerprint(&rooms, &room);
    assert_eq!(after.messages[0], (sent, before.next_forward));
    assert_eq!(after.messages[1], before.messages[0]);
    assert_eq!(after.next_forward, before.next_forward + 1);
    assert_eq!(after.extremities.len(), 1, "the room forked");
    assert!(resident_index_len(&rooms, &room) <= WINDOW);
}

#[test]
fn a_room_born_under_the_window_grows_past_it() {
    let (_dir, store) = store();
    let key = spindle_server::signing::ServerKey::load_or_create(store.as_ref()).unwrap();
    let rooms = Rooms::new(Arc::clone(&store), SERVER);
    rooms.set_log_tail_window(WINDOW);
    let room = create(&rooms, &key);
    for n in 0..MESSAGES {
        rooms
            .send(&room, ALICE, key.pair(), "m.room.message", &message(n))
            .unwrap();
        assert!(
            resident_index_len(&rooms, &room) <= WINDOW,
            "the index grew past the window at message {n}"
        );
    }
    let before = fingerprint(&rooms, &room);
    // The timeline the fingerprint reads carries the creation events
    // beside the messages sent, so it is longer than MESSAGES alone.
    assert!(before.messages.len() > MESSAGES);

    // And a fresh load of the room the window grew is the same room.
    let reloaded = Rooms::new(Arc::clone(&store), SERVER);
    reloaded.set_log_tail_window(WINDOW);
    assert_eq!(&fingerprint(&reloaded, &room), &before);
    assert!(resident_index_len(&reloaded, &room) <= WINDOW);
}

#[test]
fn a_window_of_zero_keeps_the_whole_log_resident() {
    let (_dir, store) = store();
    let (_key, room, before) = seed(&store);

    let rooms = Rooms::new(Arc::clone(&store), SERVER);
    rooms.set_log_tail_window(0);
    assert_eq!(&fingerprint(&rooms, &room), &before);
    assert_eq!(
        resident_index_len(&rooms, &room),
        usize::try_from(before.next_forward - 1).unwrap(),
        "no window: every entry stays resident"
    );
}

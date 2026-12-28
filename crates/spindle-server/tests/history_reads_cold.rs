//! #1313: `/backfill`, `/get_missing_events` and the timeline of a room the
//! user is out of each start somewhere in a room's history. What they read
//! must not grow with what lies on the far side of where they start or stop.
//!
//! The count is rows scanned by the store, which is what a cold walk turns
//! into memory.

use std::sync::Arc;

use serde_json::{Value, json};
use spindle_server::rooms::Rooms;
use spindle_server::signing::ServerKey;
use spindle_store::FjallStore;
use tempfile::TempDir;

const ALICE: &str = "@alice:example.org";
const BOB: &str = "@bob:example.org";
const HISTORY: usize = 600;
/// Well over what any read here returns, and well under [`HISTORY`].
const BUDGET: u64 = 100;

struct ColdRoom {
    _dir: TempDir,
    store: Arc<FjallStore>,
    rooms: Rooms,
    room: String,
    /// The messages, oldest first.
    sent: Vec<String>,
}

/// A room Bob joined and left before [`HISTORY`] messages were said, under a
/// small resident window so that nearly all of it is cold.
fn cold_room() -> ColdRoom {
    let dir = TempDir::new().unwrap();
    let store = Arc::new(FjallStore::open(dir.path()).unwrap());
    let key = ServerKey::load_or_create(store.as_ref()).unwrap();
    let rooms = Rooms::new(Arc::clone(&store), "example.org");
    rooms.set_log_tail_window(16);
    let room = rooms
        .create(
            ALICE,
            key.pair(),
            None,
            None,
            Some("public_chat"),
            &[],
            &[],
            None,
            None,
            None,
            &serde_json::Map::new(),
        )
        .unwrap();
    for membership in ["join", "leave"] {
        rooms
            .set_membership(&room, BOB, BOB, membership, None, key.pair())
            .unwrap();
    }
    let sent = (0..HISTORY)
        .map(|n| {
            let content = json!({ "msgtype": "m.text", "body": format!("message {n}") });
            rooms
                .send(&room, ALICE, key.pair(), "m.room.message", &content)
                .unwrap()
        })
        .collect();
    ColdRoom {
        _dir: dir,
        store,
        rooms,
        room,
        sent,
    }
}

impl ColdRoom {
    /// What `read` returns, and the rows it scanned.
    fn counted<T>(&self, read: impl FnOnce(&Rooms) -> T) -> (T, u64) {
        let before = self.store.scanned();
        let result = read(&self.rooms);
        (result, self.store.scanned() - before)
    }
}

fn ids(events: &[(String, Value)]) -> Vec<&str> {
    events.iter().map(|(id, _)| id.as_str()).collect()
}

#[test]
fn backfill_from_an_old_event_does_not_read_what_is_newer() {
    let cold = cold_room();
    let from = std::slice::from_ref(&cold.sent[100]);

    let (events, scanned) = cold.counted(|rooms| rooms.backfill(&cold.room, from, 10).unwrap());

    let expected: Vec<&str> = cold.sent[91..=100]
        .iter()
        .rev()
        .map(String::as_str)
        .collect();
    assert_eq!(ids(&events), expected);
    assert!(scanned <= BUDGET, "scanned {scanned} rows");
}

#[test]
fn a_narrow_gap_does_not_read_past_either_end() {
    let cold = cold_room();
    let earliest = std::slice::from_ref(&cold.sent[100]);
    let latest = std::slice::from_ref(&cold.sent[106]);

    // A limit wider than the gap: the walk has to stop at `earliest`.
    let (events, scanned) = cold.counted(|rooms| {
        rooms
            .missing_events(&cold.room, earliest, latest, 100, 0, false)
            .unwrap()
    });

    assert_eq!(ids(&events), cold.sent[101..106]);
    assert!(scanned <= BUDGET, "scanned {scanned} rows");
}

/// `earliest` and `latest` are a peer's to choose, in either order.
#[test]
fn a_gap_with_nothing_in_it_is_empty() {
    let cold = cold_room();
    for (earliest, latest) in [(100, 100), (106, 100), (101, 100), (100, 101)] {
        let events = cold
            .rooms
            .missing_events(
                &cold.room,
                std::slice::from_ref(&cold.sent[earliest]),
                std::slice::from_ref(&cold.sent[latest]),
                100,
                0,
                false,
            )
            .unwrap();
        assert!(events.is_empty(), "{earliest}..{latest}: {events:?}");
    }
}

#[test]
fn a_departed_timeline_does_not_read_what_came_after() {
    let cold = cold_room();
    let departure = cold.rooms.departure_of(BOB, &cold.room).unwrap().unwrap();
    let until = cold.rooms.stream_position();

    let ((events, limited, _), scanned) = cold.counted(|rooms| {
        rooms
            .departed_window(BOB, &cold.room, &departure, None, until, 2)
            .unwrap()
    });

    let memberships: Vec<&Value> = events
        .iter()
        .map(|event| &event["content"]["membership"])
        .collect();
    assert_eq!(memberships, ["join", "leave"]);
    assert!(limited);
    assert!(scanned <= BUDGET, "scanned {scanned} rows");
}

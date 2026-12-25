//! #1313: a `/messages` page below the resident tail reads about a page
//! of log rows, not the room's history.
//!
//! The count is rows scanned by the store, which is what a cold page
//! turns into memory.

use std::sync::Arc;

use serde_json::{Value, json};
use spindle_server::rooms::Rooms;
use spindle_store::FjallStore;
use tempfile::TempDir;

const ALICE: &str = "@alice:example.org";
const WINDOW: usize = 8;
const PAGE: usize = 10;
/// Well over a page and its token, and well under any depth tested.
const BUDGET: u64 = 100;

/// The page's message bodies, its next token, and the rows it scanned.
fn page(rooms: &Rooms, store: &FjallStore, room: &str, from: i64) -> (Vec<Value>, i64, u64) {
    let before = store.scanned();
    let (events, next) = rooms.messages(room, Some(from), PAGE).unwrap();
    let scanned = store.scanned() - before;
    let bodies = events
        .iter()
        .map(|event| event.json["content"]["body"].clone())
        .collect();
    (bodies, next.unwrap(), scanned)
}

/// A page at a fixed position and one a fixed distance under the tail, in
/// a room of `messages` messages.
fn pages(messages: usize) -> [(Vec<Value>, i64, u64); 2] {
    let dir = TempDir::new().unwrap();
    let store = Arc::new(FjallStore::open(dir.path()).unwrap());
    let key = spindle_server::signing::ServerKey::load_or_create(store.as_ref()).unwrap();
    let rooms = Rooms::new(Arc::clone(&store), "example.org");
    rooms.set_log_tail_window(WINDOW);
    let room = rooms
        .create(
            ALICE,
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
    for n in 0..messages {
        let content = json!({ "msgtype": "m.text", "body": format!("message {n}") });
        rooms
            .send(&room, ALICE, key.pair(), "m.room.message", &content)
            .unwrap();
    }
    let head = i64::try_from(messages).unwrap();
    [
        page(&rooms, &store, &room, 400),
        page(&rooms, &store, &room, head - 200),
    ]
}

#[test]
fn a_cold_page_costs_the_page_and_not_the_room() {
    let [short_fixed, short_deep] = pages(600);
    let [long_fixed, long_deep] = pages(6_000);

    assert_eq!(short_fixed.0.len(), PAGE);
    assert_eq!(
        (&short_fixed.0, short_fixed.1),
        (&long_fixed.0, long_fixed.1),
        "the same position in a longer room is the same page"
    );
    assert_eq!(long_deep.0.len(), PAGE);
    assert_eq!(long_deep.1, short_deep.1 + 5_400);
    for (name, scanned) in [
        ("600 events, from 400", short_fixed.2),
        ("6000 events, from 400", long_fixed.2),
        ("600 events, 200 under the tail", short_deep.2),
        ("6000 events, 200 under the tail", long_deep.2),
    ] {
        assert!(scanned <= BUDGET, "{name}: scanned {scanned} rows");
    }
}

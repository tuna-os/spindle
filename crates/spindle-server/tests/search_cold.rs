//! #1313: a `/search` page below the resident tail reads about a page of
//! log rows, not the room's history.
//!
//! The count is rows scanned by the store, which is what a cold walk
//! turns into memory.

use std::sync::Arc;

use serde_json::{Value, json};
use spindle_server::rooms::{ReadScope, Rooms};
use spindle_store::FjallStore;
use tempfile::TempDir;

const ALICE: &str = "@alice:example.org";
const WINDOW: usize = 8;
const PAGE: usize = 5;
/// Several walk batches, and well under any depth tested.
const BUDGET: u64 = 300;

struct Room {
    _dir: TempDir,
    store: Arc<FjallStore>,
    rooms: Rooms,
    id: String,
}

/// A room of `messages` messages whose bodies are `message 0` onwards.
fn room(messages: usize) -> Room {
    let dir = TempDir::new().unwrap();
    let store = Arc::new(FjallStore::open(dir.path()).unwrap());
    let key = spindle_server::signing::ServerKey::load_or_create(store.as_ref()).unwrap();
    let rooms = Rooms::new(Arc::clone(&store), "example.org");
    rooms.set_log_tail_window(WINDOW);
    let id = rooms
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
            .send(&id, ALICE, key.pair(), "m.room.message", &content)
            .unwrap();
    }
    Room {
        _dir: dir,
        store,
        rooms,
        id,
    }
}

/// The number in a message's body.
fn number(event: &Value) -> Option<usize> {
    event["content"]["body"]
        .as_str()?
        .strip_prefix("message ")?
        .parse()
        .ok()
}

/// One page of the messages whose number `every` divides: the numbers,
/// the next token, and the rows scanned.
fn page(room: &Room, scope: &ReadScope, from: i64, every: usize) -> (Vec<usize>, Option<i64>, u64) {
    let reader = room.rooms.reader_with(ALICE, &room.id, scope.clone());
    let before = room.store.scanned();
    let (hits, next) = reader
        .search(Some(from), PAGE, &|event| {
            number(event).is_some_and(|n| n % every == 0)
        })
        .unwrap();
    let scanned = room.store.scanned() - before;
    let numbers = hits.iter().filter_map(|hit| number(&hit.json)).collect();
    (numbers, next, scanned)
}

/// Every page from `from` down, joined.
fn all_pages(room: &Room, scope: &ReadScope, mut from: i64, every: usize) -> Vec<usize> {
    let mut found = Vec::new();
    loop {
        let (numbers, next, _) = page(room, scope, from, every);
        found.extend(numbers);
        match next {
            Some(next) => from = next,
            None => return found,
        }
    }
}

#[test]
fn a_cold_search_page_costs_the_page_and_not_the_room() {
    let short = page(&room(600), &ReadScope::Whole, 400, 10);
    let long = page(&room(6_000), &ReadScope::Whole, 400, 10);

    assert_eq!(short.0.len(), PAGE);
    assert!(short.1.is_some());
    assert_eq!(
        (&short.0, short.1),
        (&long.0, long.1),
        "the same position in a longer room is the same page"
    );
    for (name, scanned) in [("600 events", short.2), ("6000 events", long.2)] {
        assert!(scanned <= BUDGET, "{name}: scanned {scanned} rows");
    }
}

#[test]
fn paging_returns_every_hit_once_across_batches_and_unreadable_stretches() {
    let room = room(700);
    let expected: Vec<usize> = (0..700).rev().filter(|n| n % 50 == 0).collect();
    assert_eq!(
        all_pages(&room, &ReadScope::Whole, i64::MAX, 50),
        expected,
        "hits further apart than one batch"
    );

    // Two stints with a stretch longer than a batch between them, which
    // the walk must cross without ending early or looping.
    let scope = ReadScope::Within(vec![(0, 100), (500, 600)]);
    let (every_hit, next) = room
        .rooms
        .reader_with(ALICE, &room.id, scope.clone())
        .search(None, usize::MAX, &|event| number(event).is_some())
        .unwrap();
    assert_eq!(next, None);
    let expected: Vec<usize> = every_hit
        .iter()
        .filter(|hit| scope.admits(hit.li))
        .filter_map(|hit| number(&hit.json))
        .filter(|n| n % 10 == 0)
        .collect();
    assert!(expected.len() > PAGE * 3);
    assert_eq!(all_pages(&room, &scope, i64::MAX, 10), expected);
}

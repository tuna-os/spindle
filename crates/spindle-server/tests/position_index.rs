//! #816: the stored event-to-position index.
//!
//! A windowed log reads the positions of entries outside its window
//! from the store. These tests stand on a real store and ask the three
//! questions the index has to answer: a store written before the index
//! existed loads as the same room and gains a complete index on that
//! load; a fill interrupted halfway is finished by the next load, not
//! trusted; and a truncation takes the removed entries' positions with
//! it, so a removed event resolves nowhere afterwards.

use std::sync::Arc;

use serde_json::{Value, json};
use spindle_core::keys;
use spindle_core::{EventId, LogReader};
use spindle_server::position_index;
use spindle_server::rooms::Rooms;
use spindle_store::{Durability, FjallStore, ReadView, Store, log_reader::StoreLogReader};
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

fn create(rooms: &Rooms, key: &spindle_server::signing::ServerKey) -> String {
    rooms
        .create(
            ALICE,
            key.pair(),
            Some("positioned room"),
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

/// Take the index back out of the store: the store a build from before
/// the index existed would have written, byte for byte in every other
/// keyspace.
fn strip_index(store: &Arc<FjallStore>, room_id: &str) {
    let prefix = keys::event_position_prefix(room_id);
    for (key, _) in ReadView::scan_prefix(store.as_ref(), &prefix).unwrap() {
        Store::delete(store.as_ref(), &key).unwrap();
    }
    Store::delete(store.as_ref(), &keys::position_marker(room_id)).unwrap();
}

fn position_rows(store: &Arc<FjallStore>, room_id: &str) -> Vec<(String, i64)> {
    let prefix = keys::event_position_prefix(room_id);
    ReadView::scan_prefix(store.as_ref(), &prefix)
        .unwrap()
        .into_iter()
        .map(|(key, value)| {
            let event_id = String::from_utf8(key[prefix.len()..].to_vec()).unwrap();
            let li = i64::from_be_bytes(value.as_slice().try_into().unwrap());
            (event_id, li)
        })
        .collect()
}

fn resident_position_len(rooms: &Rooms, room_id: &str) -> usize {
    let lock = rooms.lock_for_test(room_id).unwrap();
    lock.read().unwrap().resident_position_len()
}

fn held_len(rooms: &Rooms, room_id: &str) -> usize {
    let lock = rooms.lock_for_test(room_id).unwrap();
    lock.read().unwrap().len()
}

/// A store written before the index existed loads as the same room,
/// and that load fills the index: every entry gains a row, the marker
/// lands, and the resident positions sit at the window. The next load
/// has nothing to fill.
#[test]
fn a_store_written_before_the_index_fills_it_on_load() {
    let (_dir, store) = store();
    let (_key, room, before) = seed(&store);
    strip_index(&store, &room);
    assert!(position_rows(&store, &room).is_empty());
    assert!(
        position_index::marker(store.as_ref(), &room)
            .unwrap()
            .is_none()
    );

    let rooms = Rooms::new(Arc::clone(&store), SERVER);
    rooms.set_log_tail_window(WINDOW);
    assert_eq!(
        &fingerprint(&rooms, &room),
        &before,
        "the load changed the room"
    );
    assert!(
        resident_position_len(&rooms, &room) <= WINDOW,
        "a room of {} entries holds {} positions",
        before.messages.len(),
        resident_position_len(&rooms, &room)
    );
    let rows = position_rows(&store, &room);
    assert_eq!(
        rows.len(),
        held_len(&rooms, &room),
        "the fill left the index short of the log"
    );
    // Every message's row names the position the room gives it. (The
    // index also holds the creation bundle's rows, which the timeline
    // walk does not report; the count above covers those.)
    for (event_id, li) in &before.messages {
        let row = rows
            .iter()
            .find(|(id, _)| id == event_id)
            .map(|(_, at)| *at);
        assert_eq!(
            row,
            Some(*li),
            "row for {event_id} names the wrong position"
        );
    }
    assert!(
        position_index::marker(store.as_ref(), &room)
            .unwrap()
            .is_some()
    );

    // The second load finds the marker and fills nothing: same room,
    // same bound, same rows.
    let reloaded = Rooms::new(Arc::clone(&store), SERVER);
    reloaded.set_log_tail_window(WINDOW);
    assert_eq!(&fingerprint(&reloaded, &room), &before);
    assert!(resident_position_len(&reloaded, &room) <= WINDOW);
    assert_eq!(position_rows(&store, &room).len(), rows.len());
}

/// A fill interrupted halfway -- rows for the older entries, no
/// marker -- is not trusted: the next load repeats it whole, and the
/// room answers as the room the fill never ran on.
#[test]
fn an_interrupted_fill_is_completed_by_the_next_load() {
    let (_dir, store) = store();
    let (_key, room, before) = seed(&store);
    strip_index(&store, &room);

    // The interrupted fill: rows through the middle of the log, each
    // with the value the fill would have written, and no marker.
    let half: Vec<(String, i64)> = before
        .messages
        .iter()
        .filter(|(_, li)| *li <= 60)
        .cloned()
        .collect();
    assert!(!half.is_empty());
    let batch: Vec<_> = half
        .iter()
        .map(|(id, li)| position_index::row(&room, id, *li))
        .collect();
    Store::commit(store.as_ref(), &batch, Durability::Strict).unwrap();
    assert!(
        position_index::marker(store.as_ref(), &room)
            .unwrap()
            .is_none()
    );

    let rooms = Rooms::new(Arc::clone(&store), SERVER);
    rooms.set_log_tail_window(WINDOW);
    assert_eq!(&fingerprint(&rooms, &room), &before);
    assert!(
        position_index::marker(store.as_ref(), &room)
            .unwrap()
            .is_some()
    );
    assert_eq!(position_rows(&store, &room).len(), held_len(&rooms, &room));

    // An event from the stretch the interrupted fill never reached
    // answers its position through the reader, at the index the
    // unwindowed room gives it. (The walk reports newest first, so the
    // head of the list is the newest message and the tail the oldest.)
    let lock = rooms.lock_for_test(&room).unwrap();
    let log = lock.read().unwrap();
    let (late_id, late_li) = before.messages.first().unwrap();
    assert!(*late_li > 60, "the newest message is past the partial fill");
    assert_eq!(
        log.position_of(&EventId::new(late_id.as_str())),
        Some(*late_li)
    );
    let (early_id, early_li) = before.messages.last().unwrap();
    assert_eq!(
        log.position_of(&EventId::new(early_id.as_str())),
        Some(*early_li)
    );
}

/// A truncation deletes the removed entries' position rows with their
/// log rows: afterwards the store's index names exactly the events the
/// log still holds, and a removed event resolves nowhere -- not in the
/// resident index, and not through the reader.
#[test]
fn truncation_takes_the_removed_positions_with_it() {
    let (_dir, store) = store();
    let (_key, room, before) = seed(&store);

    let rooms = Rooms::new(Arc::clone(&store), SERVER);
    rooms.set_log_tail_window(WINDOW);
    assert_eq!(&fingerprint(&rooms, &room), &before);
    assert_eq!(position_rows(&store, &room).len(), held_len(&rooms, &room));

    rooms.truncate_room_log(&room, 60).unwrap();

    let held: Vec<String> = {
        let lock = rooms.lock_for_test(&room).unwrap();
        let log = lock.read().unwrap();
        log.entries()
            .map(|entry| entry.event_id.as_str().to_owned())
            .collect()
    };
    // A message the truncation removed: named by the walk before, held
    // no longer. Its position must resolve nowhere.
    let removed_id = before
        .messages
        .iter()
        .map(|(id, _)| id)
        .find(|id| !held.contains(id))
        .expect("the truncation removed at least one message")
        .clone();
    {
        let lock = rooms.lock_for_test(&room).unwrap();
        let log = lock.read().unwrap();
        assert_eq!(log.position_of(&EventId::new(removed_id.as_str())), None);
        assert!(!log.holds(&EventId::new(removed_id.as_str())));
    }
    let mut row_ids: Vec<String> = position_rows(&store, &room)
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    row_ids.sort();
    let mut held_sorted = held.clone();
    held_sorted.sort();
    assert_eq!(
        row_ids, held_sorted,
        "the store's index and the log disagree about what the room holds"
    );
    let reader = store.log_reader(&room);
    assert_eq!(reader.position_of(&EventId::new(removed_id.as_str())), None);
}

/// The entry-write path and the lazy fill share one row format: rows the
/// store wrote with each entry, and rows the fill rewrites after the
/// index is stripped, are byte for byte the same, and the store's
/// reader answers the same position from either.
#[test]
fn entry_write_and_lazy_fill_rows_agree_under_position_of() {
    let (_dir, store) = store();
    let (_key, room, before) = seed(&store);
    let prefix = keys::event_position_prefix(&room);
    let written = ReadView::scan_prefix(store.as_ref(), &prefix).unwrap();
    assert!(!written.is_empty());

    strip_index(&store, &room);
    let rooms = Rooms::new(Arc::clone(&store), SERVER);
    rooms.set_log_tail_window(WINDOW);
    // The load that windows the room is the one that fills the index.
    assert_eq!(&fingerprint(&rooms, &room), &before);
    let filled = ReadView::scan_prefix(store.as_ref(), &prefix).unwrap();
    assert_eq!(filled, written, "the fill wrote a different row format");

    let reader = StoreLogReader::new(Arc::clone(&store), room.clone());
    for (event_id, li) in &before.messages {
        assert_eq!(
            reader.position_of(&EventId::new(event_id.as_str())),
            Some(*li)
        );
    }
    for (key, value) in &written {
        let event_id = String::from_utf8(key[prefix.len()..].to_vec()).unwrap();
        assert_eq!(
            reader.position_of(&EventId::new(event_id.as_str())),
            position_index::position(value)
        );
    }
}

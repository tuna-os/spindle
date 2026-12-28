//! #816: the store's [`LogReader`] serves a room's persisted rows back
//! to a windowed log -- point reads, at-or-before seeks and ranges --
//! and a log restored from this store answers for entries outside its
//! resident window through it.

use std::sync::Arc;

use spindle_core::{EventId, LogEntry, RoomLog, StateKey};
use spindle_store::{Durability, FjallStore, ReadView, RoomStore};
use tempfile::TempDir;

const ROOM: &str = "!room:example.org";

/// Field-wise equality: `LogEntry` deliberately has no `PartialEq`, so
/// a served entry is compared the way the rest of the suite compares
/// entries.
fn same(a: &LogEntry, b: &LogEntry) {
    assert_eq!(a.li, b.li, "li");
    assert_eq!(a.event_id, b.event_id, "event_id");
    assert_eq!(a.prev_events, b.prev_events, "prev_events");
    assert_eq!(a.depth, b.depth, "depth");
    assert_eq!(a.state_key, b.state_key, "state_key");
    assert_eq!(a.chain, b.chain, "chain");
    assert_eq!(
        a.state_root.as_bytes(),
        b.state_root.as_bytes(),
        "state_root"
    );
}

fn same_all(actual: &[LogEntry], expected: &[LogEntry]) {
    assert_eq!(actual.len(), expected.len(), "length");
    for (a, e) in actual.iter().zip(expected) {
        same(a, e);
    }
}

fn room_with(table: &Arc<dyn spindle_core::StateKeyTable>, events: usize) -> RoomLog {
    let mut room = RoomLog::new(table.clone());
    room.append_local("$create", Some(StateKey::new("m.room.create", "")))
        .unwrap();
    for number in 0..events {
        room.append_local(format!("$event-{number}"), None).unwrap();
    }
    room
}

#[test]
fn the_reader_serves_the_rows_that_were_saved() {
    let dir = TempDir::new().unwrap();
    let store = FjallStore::open(dir.path()).unwrap();
    let original = room_with(&store.key_table(), 40);
    RoomStore::new(&store, ROOM).save(&original).unwrap();
    let expected: Vec<_> = original.entries().collect();

    let store = Arc::new(store);
    let reader = store.log_reader(ROOM);

    for entry in &expected {
        let served = reader.entry_at(entry.li.get()).unwrap();
        same(&served, entry);
    }
    assert!(reader.entry_at(10_000).is_none());

    // At-or-before: exact hits, a probe past the head, and one before
    // the room starts.
    for entry in &expected {
        let served = reader.entry_at_or_before(entry.li.get()).unwrap();
        assert_eq!(served.li, entry.li);
    }
    let head = reader.entry_at_or_before(10_000).unwrap();
    assert_eq!(head.li, expected.last().unwrap().li);
    assert!(reader.entry_at_or_before(0).is_none());

    // Ranges: the whole room, a bounded stretch, and a limit from each end.
    let all = reader.first_in(i64::MIN, i64::MAX, usize::MAX);
    same_all(&all, &expected);
    same_all(&reader.last_in(i64::MIN, i64::MAX, usize::MAX), &expected);
    let indices = |entries: Vec<spindle_core::LogEntry>| -> Vec<i64> {
        entries.iter().map(|entry| entry.li.get()).collect()
    };
    assert_eq!(indices(reader.first_in(5, 9, 100)), [5, 6, 7, 8, 9]);
    assert_eq!(indices(reader.first_in(5, 9, 2)), [5, 6]);
    assert_eq!(indices(reader.last_in(5, 9, 2)), [8, 9]);
    assert!(reader.first_in(9, 5, 100).is_empty());

    // Another room's reader serves nothing: the rows are keyed by room.
    let other = store.log_reader("!other:example.org");
    assert!(other.entry_at(1).is_none());
    assert!(other.first_in(i64::MIN, i64::MAX, usize::MAX).is_empty());
    assert!(other.last_in(i64::MIN, i64::MAX, usize::MAX).is_empty());
}

#[test]
fn a_windowed_log_answers_through_the_reader_after_a_reopen() {
    let dir = TempDir::new().unwrap();
    let store = FjallStore::open(dir.path()).unwrap();
    let original = room_with(&store.key_table(), 60);
    RoomStore::new(&store, ROOM).save(&original).unwrap();
    drop(store);

    let store = FjallStore::open(dir.path()).unwrap();
    let restored = RoomStore::new(&store, ROOM).load().unwrap().unwrap();
    let mut log = restored.log;
    let store = Arc::new(store);
    log.attach_reader(store.log_reader(ROOM), 4);

    assert_eq!(log.resident_index_len(), 4);
    assert_eq!(log.len(), original.len());
    // The first entry is far outside the window and still answers, by
    // index and by id, exactly as the original log holds it.
    let first = original.entry_at(1).unwrap();
    let served = log.entry_at(1).unwrap();
    same(&served, &first);
    same(&log.get(&first.event_id).unwrap(), &first);
    let walked: Vec<_> = log.entries().collect();
    let expected: Vec<_> = original.entries().collect();
    same_all(&walked, &expected);
}

/// The reader serves an event's position from the stored index: the
/// position `save` wrote with each entry, for every entry, and no
/// position for an event the room does not hold or another room's.
#[test]
fn the_reader_serves_positions_of_saved_entries() {
    let dir = TempDir::new().unwrap();
    let store = FjallStore::open(dir.path()).unwrap();
    let original = room_with(&store.key_table(), 40);
    RoomStore::new(&store, ROOM).save(&original).unwrap();
    let expected: Vec<_> = original.entries().collect();

    let store = Arc::new(store);
    let reader = store.log_reader(ROOM);
    for entry in &expected {
        assert_eq!(
            reader.position_of(&entry.event_id),
            Some(entry.li.get()),
            "position of {}",
            entry.event_id.as_str()
        );
    }
    assert_eq!(reader.position_of(&EventId::new("$never")), None);
    let other = store.log_reader("!other:example.org");
    assert_eq!(other.position_of(&expected[0].event_id), None);

    // A whole-room save is born complete: the marker row is there, at
    // the newest entry's index, so no load has a fill to run.
    let marker = ReadView::get(store.as_ref(), &spindle_core::keys::position_marker(ROOM))
        .unwrap()
        .expect("a saved room carries its position marker");
    assert_eq!(
        i64::from_be_bytes(marker.as_slice().try_into().unwrap()),
        expected.last().unwrap().li.get()
    );
}

/// Positions are written in the entry's own commit on the serving
/// path too, and a log reopened onto them windows its positions down
/// with its entries and still answers for the oldest event.
#[test]
fn positions_committed_with_each_entry_answer_after_a_reopen() {
    let dir = TempDir::new().unwrap();
    let store = FjallStore::open(dir.path()).unwrap();
    let room_store = RoomStore::new(&store, ROOM);
    let mut log = RoomLog::new(store.key_table());
    let create = log
        .append_local("$create", Some(StateKey::new("m.room.create", "")))
        .unwrap()
        .clone();
    room_store
        .commit_entry(&create, &log, Durability::Relaxed)
        .unwrap();
    for number in 0..60 {
        let entry = log
            .append_local(format!("$event-{number}"), None)
            .unwrap()
            .clone();
        room_store
            .commit_entry(&entry, &log, Durability::Relaxed)
            .unwrap();
    }
    let original = log;
    drop(store);

    let store = FjallStore::open(dir.path()).unwrap();
    let restored = RoomStore::new(&store, ROOM).load().unwrap().unwrap();
    let mut log = restored.log;
    let store = Arc::new(store);
    log.attach_reader(store.log_reader(ROOM), 4);

    assert_eq!(log.resident_index_len(), 4);
    assert_eq!(log.resident_position_len(), 4);
    assert_eq!(log.len(), original.len());
    let first = original.entry_at(1).unwrap();
    assert_eq!(log.position_of(&first.event_id), Some(1));
    same(&log.get(&first.event_id).unwrap(), &first);
}

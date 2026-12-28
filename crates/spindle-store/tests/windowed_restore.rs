//! A windowed restore must answer exactly as a whole one does, while
//! never holding the whole log (#816).

use std::sync::Arc;

use spindle_core::keys::periodic_chain_checkpoint;
use spindle_core::{LogEntry, RoomLog, StateKey};
use spindle_store::codec::PeriodicChainCheckpointRecord;
use spindle_store::{Durability, FjallStore, ReadView, RoomStore, Store};
use tempfile::TempDir;

const ROOM: &str = "!room:example.org";
/// Above the 512 resident states, so the window is what bounds the load.
const WINDOW: usize = 600;
const EVENTS: usize = 2_000;

fn build(store: &Arc<FjallStore>, indexed: bool) {
    let rooms = RoomStore::new(store.as_ref(), ROOM);
    let mut room = RoomLog::new(store.key_table());
    for number in 0..EVENTS {
        let key = match number {
            0 => Some(StateKey::new("m.room.create", "")),
            n if n % 100 == 0 => Some(StateKey::new("m.room.member", format!("@u{n}:e.org"))),
            _ => None,
        };
        let entry = room
            .append_local(format!("$event-{number}"), key)
            .unwrap()
            .clone();
        rooms.journal_entry_with(&entry, &room, &[]).unwrap();
    }
    let mut records = Vec::new();
    if indexed {
        records.push(spindle_store::position_index::marker_row(ROOM, 1));
    }
    store.commit(&records, Durability::Strict).unwrap();
}

fn lines(log: &RoomLog) -> Vec<String> {
    log.entries()
        .map(|entry: LogEntry| format!("{entry:?}"))
        .collect()
}

fn restore(store: &Arc<FjallStore>, window: usize) -> RoomLog {
    let (restored, profile) = RoomStore::new(store.as_ref(), ROOM)
        .load_runtime_windowed(store.log_reader(ROOM), window)
        .unwrap()
        .unwrap();
    assert_eq!(profile.rows, EVENTS);
    assert!(!profile.window_fallback);
    restored.log
}

#[test]
fn a_windowed_restore_holds_a_window_and_answers_as_a_whole_one() {
    let dir = TempDir::new().unwrap();
    let store = Arc::new(FjallStore::open(dir.path()).unwrap());
    build(&store, true);
    let mut whole = RoomStore::new(store.as_ref(), ROOM)
        .load_runtime()
        .unwrap()
        .unwrap()
        .log;
    let mut windowed = restore(&store, WINDOW);
    assert_eq!(windowed.resident_index_len(), WINDOW, "before any trim");
    assert_eq!(windowed.resident_position_len(), WINDOW);

    whole.attach_reader(store.log_reader(ROOM), WINDOW);
    windowed.attach_reader(store.log_reader(ROOM), WINDOW);
    assert_eq!(windowed.len(), whole.len());
    assert_eq!(windowed.resident_index_len(), whole.resident_index_len());
    assert_eq!(windowed.resident_len(), whole.resident_len());
    assert_eq!(lines(&windowed), lines(&whole));
    assert_eq!(
        format!("{:?}", windowed.head_chain()),
        format!("{:?}", whole.head_chain())
    );
    let next = windowed.append_local("$next", None).unwrap().clone();
    let expected = whole.append_local("$next", None).unwrap().clone();
    assert_eq!(format!("{next:?}"), format!("{expected:?}"));
}

/// A periodic chain point the rows disagree with means checking the chain
/// from the start, which a window that has let entries go cannot do. The
/// room must still load, whole.
fn a_stale_chain_point_falls_back_to_a_whole_restore(at: i64) {
    let dir = TempDir::new().unwrap();
    let store = Arc::new(FjallStore::open(dir.path()).unwrap());
    build(&store, true);
    let stale = PeriodicChainCheckpointRecord { at, chain: [7; 32] };
    store
        .put(&periodic_chain_checkpoint(ROOM), &stale.encode())
        .unwrap();

    let whole = RoomStore::new(store.as_ref(), ROOM)
        .load_runtime()
        .unwrap()
        .unwrap()
        .log;
    let (restored, profile) = RoomStore::new(store.as_ref(), ROOM)
        .load_runtime_windowed(store.log_reader(ROOM), WINDOW)
        .unwrap()
        .unwrap();

    assert!(profile.window_fallback);
    assert_eq!(profile.rows, EVENTS);
    assert_eq!(restored.log.resident_index_len(), EVENTS);
    assert_eq!(lines(&restored.log), lines(&whole));
    assert_eq!(
        format!("{:?}", restored.log.head_chain()),
        format!("{:?}", whole.head_chain())
    );
}

#[test]
fn a_chain_point_that_disagrees_past_the_window_still_loads() {
    a_stale_chain_point_falls_back_to_a_whole_restore(1_500);
}

#[test]
fn a_chain_point_past_the_end_of_the_log_still_loads() {
    a_stale_chain_point_falls_back_to_a_whole_restore(1_000_000);
}

#[test]
fn a_room_without_a_position_index_is_restored_whole() {
    let dir = TempDir::new().unwrap();
    let store = Arc::new(FjallStore::open(dir.path()).unwrap());
    build(&store, false);
    let log = restore(&store, WINDOW);
    assert_eq!(log.resident_index_len(), EVENTS);
}

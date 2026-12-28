//! A clean close does not leave the next open a long journal to replay.
//!
//! What is counted is bytes of journal: an open reads all of them, and looks
//! up every row in them, before it returns.

use std::time::Duration;

use spindle_store::{Durability, FjallStore, ReadView, Store};

const LIMIT: Duration = Duration::from_secs(60);

/// Rows whose journal is longer than the 64 MiB one is allocated at.
const LONG: u32 = 4_200;

/// Values no compression shrinks, so the journal is as long as the data.
fn value(n: u32) -> Vec<u8> {
    let mut state = (u64::from(n) + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    (0..16 * 1024)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state.to_le_bytes()[0]
        })
        .collect()
}

fn key(n: u32) -> Vec<u8> {
    format!("row/{n:06}").into_bytes()
}

fn fill(store: &FjallStore, rows: std::ops::Range<u32>) {
    for n in rows {
        store.commit_deferred(&[(key(n), value(n))]).unwrap();
    }
    store.sync(Durability::Group).unwrap();
}

/// A journal past the length at which the engine starts another, which is
/// what a flush a little before that length leaves behind.
fn fill_long(store: &FjallStore) {
    fill(store, 0..LONG / 2);
    store.flush_to_segments().unwrap();
    fill(store, LONG / 2..LONG);
}

fn assert_holds(store: &FjallStore, rows: u32) {
    for n in 0..rows {
        assert_eq!(store.get(&key(n)).unwrap(), Some(value(n)), "row {n}");
    }
}

/// The journal an open would replay: what the file holds once an open has cut
/// off the part that was only allocated.
fn replayed(store: &FjallStore) -> u64 {
    store.journal_bytes().unwrap()
}

#[test]
fn a_long_journal_is_not_replayed_twice() {
    let dir = tempfile::tempdir().unwrap();
    let store = FjallStore::open(dir.path()).unwrap();
    fill_long(&store);
    drop(store);

    // The control: a close without the flush, and the next open reads the
    // whole journal, the half already in a segment too.
    let store = FjallStore::open(dir.path()).unwrap();
    assert!(replayed(&store) > u64::from(LONG) * 16 * 1024);

    // This process has appended nothing to the journal it reopened, which is
    // the case the engine's own flush does not start a new journal for.
    assert!(store.flush_for_close(LIMIT).unwrap());
    drop(store);

    let store = FjallStore::open(dir.path()).unwrap();
    assert_eq!(replayed(&store), 0);
    assert_holds(&store, LONG);
}

/// Writes after a reopen follow the flushed ones: the sequence numbers go on
/// from the segment, not from the empty journal.
#[test]
fn a_row_rewritten_after_the_flush_wins() {
    let dir = tempfile::tempdir().unwrap();
    let store = FjallStore::open(dir.path()).unwrap();
    fill_long(&store);
    assert!(store.flush_for_close(LIMIT).unwrap());
    drop(store);

    let store = FjallStore::open(dir.path()).unwrap();
    store.put(&key(7), b"newer").unwrap();
    store.delete(&key(8)).unwrap();
    drop(store);

    let store = FjallStore::open(dir.path()).unwrap();
    assert_eq!(store.get(&key(7)).unwrap(), Some(b"newer".to_vec()));
    assert_eq!(store.get(&key(8)).unwrap(), None);
    assert_eq!(store.get(&key(9)).unwrap(), Some(value(9)));
}

#[test]
fn a_short_journal_and_a_full_disk_are_left_alone() {
    let dir = tempfile::tempdir().unwrap();
    let store = FjallStore::open(dir.path()).unwrap();
    fill(&store, 0..100);
    assert!(!store.flush_for_close(LIMIT).unwrap());

    fill_long(&store);
    store.set_disk_guard(u64::MAX, u64::MAX);
    assert!(
        store.flush_for_close(LIMIT).is_err(),
        "a flush needs room the disk guard says there is none of"
    );
    drop(store);
    let store = FjallStore::open(dir.path()).unwrap();
    assert_holds(&store, LONG);
}

/// A close never writes the segment that starts a compaction, which it would
/// have to wait for.
#[test]
fn a_close_stops_short_of_a_compaction() {
    let dir = tempfile::tempdir().unwrap();
    let store = FjallStore::open(dir.path()).unwrap();
    // The first segment of an empty store is moved down at once; the same
    // rows again overlap it, so the next three wait side by side.
    for _ in 0..4 {
        fill(&store, 0..500);
        store.flush_to_segments().unwrap();
    }
    // Short of 64 MB until here, so the journal is still the first one.
    fill(&store, 0..2_200);
    assert!(store.journal_bytes().unwrap() > 64 * 1024 * 1024);
    assert!(!store.flush_for_close(LIMIT).unwrap());
    drop(store);
    let store = FjallStore::open(dir.path()).unwrap();
    assert_holds(&store, 2_200);
}

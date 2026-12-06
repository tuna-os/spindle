//! #891: the maintenance run -- the collection and the compaction in
//! one.
//!
//! `gc` alone leaves the freed bytes in the segments that held the dead
//! rows, so the tests below pin the two halves of the run separately: a
//! run sweeps exactly the nodes the collector would, and the store on
//! disk is smaller afterwards by bytes a count can check. A dry run is
//! the control: it reports the same sweep and returns nothing.

use spindle_core::keys::{Keyspace, content_addressed, keyspace_prefix};
use spindle_core::{RoomLog, StateKey, StateRoot, StateSnapshot};
use spindle_store::gc::{GcOptions, collect_state_nodes};
use spindle_store::maintain::maintain;
use spindle_store::{Durability, FjallStore, ReadView, RoomStore, Store};
use tempfile::TempDir;

fn member(index: usize) -> StateKey {
    StateKey::new("m.room.member", format!("@u{index}:example.org"))
}

/// A room of `entries` state changes: the live half of the fixture,
/// whose nodes every run below must keep.
fn seed(store: &FjallStore, room: &str, entries: usize) -> RoomLog {
    let room_store = RoomStore::new(store, room);
    let mut log = RoomLog::new(store.key_table());
    for index in 0..entries {
        let entry = log
            .append_local(format!("$kept-{index}"), Some(member(index)))
            .unwrap()
            .clone();
        room_store
            .commit_entry(&entry, &log, Durability::Relaxed)
            .unwrap();
    }
    log
}

/// Nodes of a state nothing names: what an interrupted write leaves.
/// The same planting as `state_gc`'s, because the two fixtures want the
/// same garbage.
fn plant_garbage(store: &FjallStore, tag: &str) -> u64 {
    let mut state = StateSnapshot::new(store.key_table());
    for index in 0..40 {
        state = state.apply(
            &StateKey::new("m.room.member", format!("@{tag}{index}:example.org")),
            format!("${tag}-{index}"),
        );
    }
    let nodes = state.delta_nodes(None);
    let planted = nodes.len() as u64;
    let writes: Vec<_> = nodes
        .into_iter()
        .map(|(address, bytes)| {
            (
                content_addressed(Keyspace::StateNode, address.as_bytes()),
                bytes,
            )
        })
        .collect();
    store
        .commit_state_deferred(&writes, &store.key_table())
        .unwrap();
    store.sync(Durability::Strict).unwrap();
    planted
}

fn node_count(store: &FjallStore) -> u64 {
    store
        .scan_prefix(&keyspace_prefix(Keyspace::StateNode))
        .unwrap()
        .len() as u64
}

/// The garbage is in segments, as it is in a store that has been running:
/// in the memtable it would have no bytes in a segment file to return.
fn store_with_garbage() -> (TempDir, FjallStore, RoomLog, u64) {
    let dir = TempDir::new().unwrap();
    let store = FjallStore::open(dir.path()).unwrap();
    let log = seed(&store, "!kept:example.org", 30);
    let mut planted = 0;
    for tag in ["dead-a", "dead-b", "dead-c", "dead-d"] {
        planted += plant_garbage(&store, tag);
    }
    Store::flush_to_segments(&store).unwrap();
    (dir, store, log, planted)
}

#[test]
fn a_run_sweeps_the_dead_nodes_and_returns_their_bytes() {
    let (_dir, store, log, planted) = store_with_garbage();
    let nodes_before = node_count(&store);

    let report = maintain(&store, false, &GcOptions::default()).unwrap();

    assert_eq!(report.gc.swept, planted, "the run sweeps the garbage");
    assert_eq!(
        node_count(&store),
        nodes_before - planted,
        "and only the garbage"
    );
    assert!(
        report.disk_after < report.disk_before,
        "the store on disk shrank: {} -> {}",
        report.disk_before,
        report.disk_after
    );
    assert_eq!(report.returned(), report.disk_before - report.disk_after);
    assert_eq!(
        store.disk_space().unwrap(),
        report.disk_after,
        "the second measurement is the store as the run left it"
    );

    // The live half reads back whole: an exhaustive load rehydrates
    // every entry's state, which is the load a wrong sweep breaks.
    let restored = RoomStore::new(&store, "!kept:example.org")
        .load_exhaustive()
        .unwrap()
        .expect("the room is there");
    assert!(restored.unverified.is_empty());
    let entry = log.entry_at_or_before(30).expect("the last entry");
    StateSnapshot::rehydrate(
        entry.state_root,
        &mut |address: &StateRoot| {
            store
                .get(&content_addressed(Keyspace::StateNode, address.as_bytes()))
                .unwrap()
        },
        store.key_table(),
    )
    .expect("the state at the last entry reads back");

    let second = maintain(&store, false, &GcOptions::default()).unwrap();
    assert_eq!(second.gc.swept, 0, "a second run finds nothing to do");
}

#[test]
fn a_dry_run_reports_the_sweep_and_returns_nothing() {
    let (_dir, store, _log, planted) = store_with_garbage();
    let nodes_before = node_count(&store);

    let report = maintain(&store, true, &GcOptions::default()).unwrap();

    assert_eq!(report.gc.swept, planted, "the dry run counts the garbage");
    assert_eq!(node_count(&store), nodes_before, "and deletes none of it");
    assert_eq!(
        report.disk_after, report.disk_before,
        "an unchanged store measures the same twice"
    );
    assert_eq!(report.returned(), 0);
    assert_eq!(
        collect_state_nodes(&store, true).unwrap().swept,
        planted,
        "the garbage is still there for a real run"
    );
}

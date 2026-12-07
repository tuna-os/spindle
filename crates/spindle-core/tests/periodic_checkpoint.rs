//! #816: a restore can start its chain checking from a recorded value
//! partway along the log instead of from the first entry.
//!
//! The record is a hint and the rows outrank it, so each test here is a
//! pair: the restore the record makes possible, and the same rows
//! without it (or with a record that disagrees) falling back to checking
//! every row. The assertions are on chain values and error positions,
//! never on time.

use std::collections::HashMap;
use std::sync::Arc;

use spindle_core::{
    ChainHash, EventId, LogRestore, MemStateKeyTable, PeriodicChainCheckpoint, RestoreError,
    RestoredEntry, RoomLog, StateKey, StateKeyTable, StateRoot,
};

const ENTRIES: i64 = 16;
/// The point the tests record at: halfway along the log.
const POINT: i64 = 8;
/// A stored chain value that is not the chain of anything.
const WRONG: [u8; 32] = [0xAB; 32];

fn table() -> Arc<dyn StateKeyTable> {
    MemStateKeyTable::shared()
}

/// A log of `ENTRIES` sequenced entries and the rows a store would hold
/// for it, plus the state nodes a restore reads. The first entry sets a
/// state slot so the snapshots have nodes to read; the rest share it.
fn seeded() -> (RoomLog, Vec<RestoredEntry>, HashMap<StateRoot, Vec<u8>>) {
    let mut log = RoomLog::new(table());
    for i in 1..=ENTRIES {
        let state_key = (i == 1).then(|| StateKey::new("m.room.create", ""));
        log.append_local(format!("$e{i}"), state_key).unwrap();
    }
    let entries = log
        .entries()
        .map(|entry| RestoredEntry {
            li: entry.li,
            event_id: entry.event_id.clone(),
            prev_events: entry.prev_events.clone(),
            depth: entry.depth,
            state_key: entry.state_key.clone(),
            expected_state_root: *entry.state_root.as_bytes(),
            chain: entry.chain.map(|chain| *chain.as_bytes()),
        })
        .collect();
    let head = log
        .state_after(log.entries().next_back().unwrap().li)
        .unwrap()
        .clone();
    let nodes = head.delta_nodes(None).into_iter().collect();
    (log, entries, nodes)
}

/// The point the appends would have recorded at `POINT`: that entry's
/// own chain value.
fn point_at(log: &RoomLog, at: i64) -> PeriodicChainCheckpoint {
    PeriodicChainCheckpoint {
        at,
        chain: log.entry_at(at).unwrap().chain.unwrap(),
    }
}

fn restore(
    entries: Vec<RestoredEntry>,
    point: Option<PeriodicChainCheckpoint>,
    nodes: &HashMap<StateRoot, Vec<u8>>,
    table: &Arc<dyn StateKeyTable>,
) -> Result<RoomLog, RestoreError> {
    let mut restore = LogRestore::new(
        ENTRIES + 1,
        0,
        [EventId::new(format!("$e{ENTRIES}"))],
        entries.len(),
        table.clone(),
    );
    if let Some(point) = point {
        restore = restore.with_periodic_checkpoint(point);
    }
    for entry in entries {
        restore.push(entry)?;
    }
    Ok(restore
        .finish_runtime(&mut |root| nodes.get(root).cloned())?
        .log)
}

/// Corrupt the stored chain of the entry at `li`, as a damaged row
/// would: the value is kept, and it is wrong.
fn corrupt(entries: &mut [RestoredEntry], li: i64) {
    let entry = entries
        .iter_mut()
        .find(|entry| entry.li.get() == li)
        .unwrap();
    entry.chain = Some(WRONG);
}

#[test]
fn an_agreeing_point_skips_the_stretch_it_covers() {
    let (log, mut entries, nodes) = seeded();
    corrupt(&mut entries, 3);

    // Without the point the damaged row is caught where it stands.
    let without = restore(entries.clone(), None, &nodes, log.table());
    assert_eq!(without.unwrap_err(), RestoreError::BrokenChain(3));

    // With it, the stretch below the point is taken as recorded, the
    // entry at the point checks the record, and the entries above it
    // are checked as always: the room comes back whole, with the same
    // head as the log that was written.
    let restored = restore(entries, Some(point_at(&log, POINT)), &nodes, log.table()).unwrap();
    assert_eq!(restored.len(), usize::try_from(ENTRIES).unwrap());
    assert_eq!(restored.head_chain(), log.head_chain());
}

#[test]
fn a_point_that_disagrees_is_ignored() {
    let (log, entries, nodes) = seeded();
    let wrong = PeriodicChainCheckpoint {
        at: POINT,
        chain: ChainHash::from_bytes(WRONG),
    };

    // Clean rows and a wrong record: the record loses, the rows are
    // checked, and the room is the one that was written.
    let restored = restore(entries.clone(), Some(wrong), &nodes, log.table()).unwrap();
    assert_eq!(restored.head_chain(), log.head_chain());

    // A damaged row under a wrong record is caught exactly where the
    // same rows without a record are caught: the fallback really does
    // check the stretch the record covered.
    let mut damaged = entries;
    corrupt(&mut damaged, 3);
    let without = restore(damaged.clone(), None, &nodes, log.table());
    let with = restore(damaged, Some(wrong), &nodes, log.table());
    assert_eq!(without.unwrap_err(), RestoreError::BrokenChain(3));
    assert_eq!(with.unwrap_err(), RestoreError::BrokenChain(3));
}

#[test]
fn a_point_past_the_last_entry_is_ignored() {
    let (log, entries, nodes) = seeded();
    let past = PeriodicChainCheckpoint {
        at: ENTRIES + 100,
        chain: log.head_chain(),
    };

    let restored = restore(entries.clone(), Some(past), &nodes, log.table()).unwrap();
    assert_eq!(restored.head_chain(), log.head_chain());

    let mut damaged = entries;
    corrupt(&mut damaged, 3);
    assert_eq!(
        restore(damaged, Some(past), &nodes, log.table()).unwrap_err(),
        RestoreError::BrokenChain(3)
    );
}

#[test]
fn a_point_whose_entry_carries_no_chain_is_ignored() {
    let (log, mut entries, nodes) = seeded();
    // The entry at the point has lost its chain value, so the record
    // cannot be checked against it and must not be trusted. What
    // happens next is what the rows alone do: the entry after it names
    // a chain the restore cannot reproduce, with or without the point.
    entries
        .iter_mut()
        .find(|entry| entry.li.get() == POINT)
        .unwrap()
        .chain = None;

    let without = restore(entries.clone(), None, &nodes, log.table());
    let with = restore(entries, Some(point_at(&log, POINT)), &nodes, log.table());
    assert_eq!(without.unwrap_err(), RestoreError::BrokenChain(POINT + 1));
    assert_eq!(with.unwrap_err(), RestoreError::BrokenChain(POINT + 1));
}

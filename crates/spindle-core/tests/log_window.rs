//! #816: the resident entry index is a tail window, not the room.
//!
//! A log backed by a [`LogReader`] keeps only its newest entries in
//! memory and reads the rest back through the reader. These tests stand
//! a fake store in for the persisted rows and assert the two halves of
//! the bargain: the resident count stays at the window however long the
//! room grows, and every answer the log gives -- point lookups, walks,
//! state, forks, appends, truncation -- is the answer the unwindowed
//! log gives.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use spindle_core::{
    EventId, EventInput, LinearIndex, LogEntry, LogReader, LogRestore, MemStateKeyTable,
    RestoreError, RestoredEntry, RoomLog, StateKey, StateKeyTable, StateRoot,
};

/// A room's persisted rows, in memory: what was committed to it, it
/// serves back. The counters are the point -- a window that quietly
/// scanned the whole store per read would pass every correctness test
/// here and fail the reason the window exists.
#[derive(Debug, Default)]
struct FakeStore {
    rows: BTreeMap<i64, LogEntry>,
    point_reads: Mutex<usize>,
    scanned_rows: Mutex<usize>,
    position_reads: Mutex<usize>,
}

impl FakeStore {
    fn commit(&mut self, entry: &LogEntry) {
        self.rows.insert(entry.li.get(), entry.clone());
    }

    fn point_reads(&self) -> usize {
        *self.point_reads.lock().unwrap()
    }

    fn scanned_rows(&self) -> usize {
        *self.scanned_rows.lock().unwrap()
    }

    fn position_reads(&self) -> usize {
        *self.position_reads.lock().unwrap()
    }
}

impl LogReader for FakeStore {
    fn entry_at(&self, li: i64) -> Option<LogEntry> {
        *self.point_reads.lock().unwrap() += 1;
        self.rows.get(&li).cloned()
    }

    fn entry_at_or_before(&self, li: i64) -> Option<LogEntry> {
        *self.point_reads.lock().unwrap() += 1;
        self.rows.range(..=li).next_back().map(|(_, e)| e.clone())
    }

    fn first_in(&self, start: i64, end: i64, limit: usize) -> Vec<LogEntry> {
        let rows = self.rows.range(start..=end).take(limit);
        let entries: Vec<LogEntry> = rows.map(|(_, e)| e.clone()).collect();
        *self.scanned_rows.lock().unwrap() += entries.len();
        entries
    }

    fn last_in(&self, start: i64, end: i64, limit: usize) -> Vec<LogEntry> {
        let rows = self.rows.range(start..=end).rev().take(limit);
        let mut entries: Vec<LogEntry> = rows.map(|(_, e)| e.clone()).collect();
        entries.reverse();
        *self.scanned_rows.lock().unwrap() += entries.len();
        entries
    }

    fn position_of(&self, event_id: &EventId) -> Option<i64> {
        *self.position_reads.lock().unwrap() += 1;
        self.rows
            .values()
            .find(|entry| &entry.event_id == event_id)
            .map(|entry| entry.li.get())
    }
}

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

/// A linear room of `events` message events over a create, and the fake
/// store holding every entry, as the server's commits would have left it.
///
/// The table is the caller's to share: state roots are addressed within
/// a table's id space, so two logs whose answers are compared must be
/// built on the one table.
fn room(events: usize, table: Arc<dyn StateKeyTable>) -> (RoomLog, Arc<FakeStore>) {
    let mut log = RoomLog::new(table);
    let mut store = FakeStore::default();
    let create = log
        .append_local("$create", Some(StateKey::new("m.room.create", "")))
        .unwrap()
        .clone();
    store.commit(&create);
    for number in 0..events {
        let entry = log
            .append_local(format!("$event-{number}"), None)
            .unwrap()
            .clone();
        store.commit(&entry);
    }
    (log, Arc::new(store))
}

/// The window binds: however long the room, the resident index holds
/// the newest `window` entries and no more.
#[test]
fn the_resident_index_stays_at_the_window() {
    let (mut log, store) = room(500, MemStateKeyTable::shared());
    log.attach_reader(store, 32);
    assert_eq!(log.resident_index_len(), 32);
    assert_eq!(log.len(), 501, "the log's length is not the window's");
    assert!(!log.is_empty());
}

/// Entries outside the window answer exactly as resident ones do, by
/// index and by event id, and the newest-at-or-before seek crosses the
/// boundary without noticing it.
#[test]
fn non_resident_entries_answer_like_resident_ones() {
    let table = MemStateKeyTable::shared();
    let (mut windowed, store) = room(200, table.clone());
    let (reference, _) = room(200, table);
    windowed.attach_reader(store.clone(), 16);

    for li in [1_i64, 2, 57, 100, 184, 185, 200, 201] {
        let expected = reference.entry_at(li).unwrap();
        let actual = windowed.entry_at(li).unwrap();
        same(&actual, &expected);
        let by_id = windowed.get(&expected.event_id).unwrap();
        same(&by_id, &expected);
    }
    assert!(windowed.entry_at(202).is_none());
    assert!(windowed.get(&EventId::new("$never")).is_none());

    // At-or-before inside the cold stretch, at the boundary, and in the
    // resident tail.
    for probe in [1_i64, 90, 185, 186, 201, 10_000] {
        let expected = reference.entry_at_or_before(probe);
        let actual = windowed.entry_at_or_before(probe);
        match (actual, expected) {
            (Some(actual), Some(expected)) => same(&actual, &expected),
            (None, None) => {}
            (actual, expected) => {
                panic!("at-or-before {probe}: {actual:?} vs {expected:?}")
            }
        }
    }
    assert!(
        store.point_reads() > 0,
        "the cold answers came from the reader, not from memory"
    );
}

/// A full walk, forward and backward, and bounded walks across the
/// boundary, yield the whole log in order -- the same entries the
/// unwindowed log yields.
#[test]
fn walks_cross_the_boundary_without_a_seam() {
    let table = MemStateKeyTable::shared();
    let (mut windowed, store) = room(120, table.clone());
    let (reference, _) = room(120, table);
    windowed.attach_reader(store, 10);

    let forward: Vec<LogEntry> = windowed.entries().collect();
    let expected: Vec<LogEntry> = reference.entries().collect();
    assert_eq!(forward.len(), expected.len());
    for (actual, expected) in forward.iter().zip(&expected) {
        same(actual, expected);
    }

    let backward: Vec<LogEntry> = windowed.entries().rev().collect();
    assert_eq!(backward.len(), expected.len());
    for (actual, expected) in backward.iter().zip(expected.iter().rev()) {
        same(actual, expected);
    }

    // A range straddling the boundary, walked both ways.
    let straddle: Vec<LogEntry> = windowed.entries_in(100..115).collect();
    let expected_straddle: Vec<LogEntry> = reference.entries_in(100..115).collect();
    assert_eq!(straddle.len(), expected_straddle.len());
    for (actual, expected) in straddle.iter().zip(&expected_straddle) {
        same(actual, expected);
    }
    let straddle_back: Vec<LogEntry> = windowed.entries_in(100..115).rev().collect();
    for (actual, expected) in straddle_back.iter().zip(expected_straddle.iter().rev()) {
        same(actual, expected);
    }

    // A range wholly inside the cold stretch.
    let cold: Vec<LogEntry> = windowed.entries_in(5..9).collect();
    assert_eq!(cold.len(), 4);
    assert_eq!(cold[0].li.get(), 5);
}

/// The hot walk -- recent history from the back, in small takes -- never
/// scans the store: the reader is probed for its newest index in range
/// and nothing more.
#[test]
fn a_backward_take_from_the_head_reads_no_rows() {
    let (mut windowed, store) = room(300, MemStateKeyTable::shared());
    windowed.attach_reader(store.clone(), 16);

    let tail: Vec<LogEntry> = windowed.entries().rev().take(4).collect();
    assert_eq!(tail.len(), 4);
    assert_eq!(tail[0].li.get(), 301);
    assert_eq!(
        store.scanned_rows(),
        0,
        "a tail take must not scan the cold stretch"
    );

    // A page wholly inside the resident tail, from the back, the same.
    let page: Vec<LogEntry> = windowed.entries_in(290..302).rev().collect();
    assert_eq!(page.len(), 12);
    assert_eq!(store.scanned_rows(), 0);
}

/// A log shorter than its window has trimmed nothing, so the reader has
/// nothing to add to any answer and is never asked (#1160). It used to
/// be asked anyway: every forward walk scanned the room's whole stored
/// log and dropped every row as resident, and a backward walk probed the
/// store once per entry, which made the benchmark's long-room cells
/// several times slower with every entry in memory.
#[test]
fn a_log_shorter_than_its_window_never_asks_the_reader() {
    let (mut log, store) = room(300, MemStateKeyTable::shared());
    log.attach_reader(store.clone(), 1024);

    assert_eq!(log.entries().count(), 301);
    assert_eq!(log.entries().rev().count(), 301);
    assert_eq!(log.entries_in(100..200).count(), 100);
    assert_eq!(log.entries_in(100..200).rev().count(), 100);
    assert_eq!(log.entries().rev().take(20).count(), 20);
    assert_eq!(log.entry_at(57).unwrap().li.get(), 57);
    assert!(log.entry_at(302).is_none());
    assert_eq!(log.entry_at_or_before(150).unwrap().li.get(), 150);
    assert_eq!(log.entry_at_or_before(10_000).unwrap().li.get(), 301);
    assert!(log.entry_at_or_before(0).is_none());
    assert!(log.get(&EventId::new("$never")).is_none());
    assert!(!log.holds(&EventId::new("$never")));

    assert_eq!(
        (
            store.point_reads(),
            store.scanned_rows(),
            store.position_reads()
        ),
        (0, 0, 0),
        "every entry is resident, so no answer may come from the store"
    );
}

/// Once the window has trimmed, the reader is asked about the trimmed
/// stretch and nothing above it: a forward walk scans the cold rows
/// only, a walk inside the resident tail scans none, and a backward walk
/// probes the store a fixed number of times rather than once per
/// resident entry it passes.
#[test]
fn a_windowed_walk_reads_only_the_trimmed_stretch() {
    let (mut log, store) = room(300, MemStateKeyTable::shared());
    // 301 entries; the newest 32 (270..=301) stay, 1..=269 are cold.
    log.attach_reader(store.clone(), 32);

    assert_eq!(log.entries_in(280..).count(), 22);
    assert_eq!(log.entry_at_or_before(10_000).unwrap().li.get(), 301);
    assert_eq!(log.entry_at(290).unwrap().li.get(), 290);
    assert!(log.entry_at(302).is_none());
    assert_eq!(
        (store.point_reads(), store.scanned_rows()),
        (0, 0),
        "nothing in the resident tail is read back"
    );

    assert_eq!(log.entries().count(), 301);
    assert_eq!(
        store.scanned_rows(),
        269,
        "a whole walk scans the cold stretch and not the resident tail"
    );

    let probes = store.point_reads();
    assert_eq!(log.entries().rev().count(), 301);
    assert!(
        store.point_reads() - probes <= 2,
        "a backward walk probed the store {} times; it needs its ceiling \
         and one look below the resident bottom, not a probe per entry",
        store.point_reads() - probes
    );
}

/// Appends after the window is attached keep appending: the index stays
/// bounded, the chain continues unbroken, and a remote event naming a
/// non-resident parent resolves its depth and state through the reader.
#[test]
fn appends_continue_across_the_boundary() {
    let table = MemStateKeyTable::shared();
    let (mut windowed, store) = room(100, table.clone());
    let (mut reference, _) = room(100, table);
    windowed.attach_reader(store, 8);

    for number in 0..50 {
        let id = format!("$more-{number}");
        let entry = windowed.append_local(id.clone(), None).unwrap().clone();
        reference.append_local(id, None).unwrap();
        assert!(windowed.resident_index_len() <= 8);
        same(&entry, &reference.entry_at(entry.li.get()).unwrap());
    }
    assert_eq!(windowed.len(), reference.len());
    assert_eq!(windowed.head_chain(), reference.head_chain());

    // A remote event on an old, non-resident parent: its depth comes
    // from the parent's entry, read back, and its state from the
    // parent's root.
    let old = reference.entry_at(20).unwrap();
    let placed = windowed
        .append_remote(EventInput::new("$on-old", vec![old.event_id.clone()]))
        .unwrap()
        .clone();
    assert_eq!(placed.depth, old.depth + 1);
    assert_eq!(placed.state_root, old.state_root);
}

/// `state_before` for an event whose parent has fallen out of the index
/// window: the parent's entry is read back, and the state it names is
/// the state the unwindowed log computes.
#[test]
fn state_before_a_parent_outside_the_window() {
    let table = MemStateKeyTable::shared();
    let mut windowed = RoomLog::new(table.clone());
    let mut reference = RoomLog::new(table);
    let mut store = FakeStore::default();
    for log in [&mut windowed, &mut reference] {
        log.append_local("$create", Some(StateKey::new("m.room.create", "")))
            .unwrap();
    }
    store.commit(&windowed.entry_at(1).unwrap());
    for number in 0..80 {
        let key = (number % 3 == 0).then(|| StateKey::new("m.room.topic", ""));
        let id = format!("$event-{number}");
        let entry = windowed
            .append_local(id.clone(), key.clone())
            .unwrap()
            .clone();
        reference.append_local(id, key).unwrap();
        store.commit(&entry);
    }
    let store = Arc::new(store);
    windowed.attach_reader(store, 8);

    // Event 40's parent is entry 40, long out of the window; the state
    // before it is the state after entry 40, whose snapshot residency is
    // a separate window and still holds it.
    let target = reference.entry_at(41).unwrap();
    let load = &mut |_: &StateRoot| None;
    let before = windowed
        .state_before(&target.event_id, &mut spindle_core::Strict, load)
        .unwrap();
    let expected = reference
        .state_before(
            &target.event_id,
            &mut spindle_core::Strict,
            &mut |_: &StateRoot| None,
        )
        .unwrap();
    assert_eq!(before.root(), expected.root());
    assert_eq!(
        before.get(&StateKey::new("m.room.create", "")),
        Some("$create")
    );
}

/// A fork whose divergent stretch is older than the window resolves to
/// the same window -- ancestor, divergent events, visited count -- as
/// the unwindowed log's.
#[test]
fn fork_window_over_non_resident_entries() {
    let build = |windowed: bool| -> (RoomLog, Option<Arc<FakeStore>>) {
        let mut log = RoomLog::new(MemStateKeyTable::shared());
        let mut store = FakeStore::default();
        let commit = |store: &mut FakeStore, entry: &LogEntry| store.commit(entry);
        let create = log
            .append_local("$create", Some(StateKey::new("m.room.create", "")))
            .unwrap()
            .clone();
        commit(&mut store, &create);
        let mut head_a = create.event_id.clone();
        for number in 0..60 {
            let entry = log
                .append_remote(EventInput::new(
                    format!("$a-{number}"),
                    vec![head_a.clone()],
                ))
                .unwrap()
                .clone();
            head_a = entry.event_id.clone();
            commit(&mut store, &entry);
        }
        let mut head_b = create.event_id.clone();
        for number in 0..60 {
            let entry = log
                .append_remote(EventInput::new(
                    format!("$b-{number}"),
                    vec![head_b.clone()],
                ))
                .unwrap()
                .clone();
            head_b = entry.event_id.clone();
            commit(&mut store, &entry);
        }
        if windowed {
            let store = Arc::new(store);
            log.attach_reader(store.clone(), 8);
            (log, Some(store))
        } else {
            (log, None)
        }
    };

    let (windowed, _) = build(true);
    let (reference, _) = build(false);
    let tips: Vec<EventId> = windowed.forward_extremities().iter().cloned().collect();
    assert_eq!(tips.len(), 2);
    let actual = windowed.fork_window(&tips, 1_000).unwrap();
    let expected = reference.fork_window(&tips, 1_000).unwrap();
    assert_eq!(
        actual.nearest_common_ancestor,
        expected.nearest_common_ancestor
    );
    assert_eq!(actual.events, expected.events);
    assert_eq!(actual.visited, expected.visited);
    assert_eq!(actual.events.len(), 120);
}

/// Truncation on a windowed log removes what the unwindowed log removes
/// -- including entries only the store held -- keeps what it keeps, and
/// the kept entries stay answerable below the floor afterwards, from
/// the resident index the truncation left them in.
#[test]
fn truncation_matches_the_unwindowed_log() {
    let table = MemStateKeyTable::shared();
    let (mut windowed, store) = room(100, table.clone());
    let (mut reference, _) = room(100, table);
    windowed.attach_reader(store, 8);

    let floor = 60;
    let keep: std::collections::BTreeSet<spindle_core::LinearIndex> = [3, 41]
        .into_iter()
        .map(spindle_core::LinearIndex::from_raw)
        .collect();
    let chain_windowed = windowed.chain_before(floor);
    let chain_reference = reference.chain_before(floor);
    assert_eq!(chain_windowed, chain_reference);

    let actual = windowed.truncate_below(floor, &keep).unwrap();
    let expected = reference.truncate_below(floor, &keep).unwrap();
    assert_eq!(actual.checkpoint, expected.checkpoint);
    assert_eq!(actual.removed.len(), expected.removed.len());
    for (a, e) in actual.removed.iter().zip(&expected.removed) {
        same(a, e);
    }
    assert_eq!(actual.kept.len(), expected.kept.len());
    for (a, e) in actual.kept.iter().zip(&expected.kept) {
        same(a, e);
    }

    assert_eq!(windowed.len(), reference.len());
    // Removed entries are gone by index and by id; kept ones still
    // answer below the floor, and at-or-before seeks across the floor
    // land on them.
    for entry in &expected.removed {
        assert!(windowed.entry_at(entry.li.get()).is_none());
        assert!(windowed.get(&entry.event_id).is_none());
    }
    // Positions follow the entries: a kept entry below the floor keeps
    // its position in the resident index (the floor rule spares both),
    // and an entry above the floor keeps its position, resident or
    // read back, exactly as the unwindowed log answers it.
    for entry in &expected.kept {
        assert_eq!(
            windowed.position_of(&entry.event_id),
            reference.position_of(&entry.event_id),
            "kept entry {} lost its position",
            entry.event_id.as_str()
        );
    }
    let head = reference.entry_at(101).unwrap();
    assert_eq!(
        windowed.position_of(&head.event_id),
        reference.position_of(&head.event_id)
    );
    for entry in &expected.kept {
        let served = windowed.entry_at(entry.li.get()).unwrap();
        same(&served, entry);
    }
    let seek = windowed.entry_at_or_before(50).unwrap();
    assert_eq!(seek.li.get(), 41);
    let head = windowed.entry_at(101).unwrap();
    assert_eq!(head.li.get(), 101);
}

/// The positions window down with the entries: the resident index
/// holds the positions of the entries it holds and no more, the count
/// is still the log's length, and a position outside the window is the
/// reader's to answer -- identically to the unwindowed log's.
#[test]
fn positions_window_down_with_the_entries() {
    let table = MemStateKeyTable::shared();
    let (mut windowed, store) = room(500, table.clone());
    let (reference, _) = room(500, table);
    windowed.attach_reader(store.clone(), 32);

    assert_eq!(windowed.resident_index_len(), 32);
    assert_eq!(
        windowed.resident_position_len(),
        32,
        "the resident positions are not the window's"
    );
    assert_eq!(windowed.len(), 501, "the log's length is not the window's");

    // Every event, oldest first: the position the windowed log answers
    // is the unwindowed log's, and the entry it names is the same.
    for entry in reference.entries() {
        assert_eq!(
            windowed.position_of(&entry.event_id),
            reference.position_of(&entry.event_id),
            "position of {}",
            entry.event_id.as_str()
        );
        assert!(windowed.holds(&entry.event_id));
        same(&windowed.get(&entry.event_id).unwrap(), &entry);
    }
    assert!(
        store.position_reads() > 0,
        "the cold positions came from the reader, not from memory"
    );
    assert_eq!(
        windowed.position_of(&EventId::new("$never")),
        None,
        "an event the room does not hold has no position"
    );
    assert!(!windowed.holds(&EventId::new("$never")));
}

/// Appends after the window is attached trim positions as they trim
/// entries: however long the room grows, the resident positions stay
/// at the window, in step with the resident entries.
#[test]
fn positions_stay_bounded_as_the_room_grows() {
    let (mut windowed, store) = room(100, MemStateKeyTable::shared());
    windowed.attach_reader(store, 8);
    assert_eq!(windowed.resident_position_len(), 8);

    for number in 0..50 {
        windowed
            .append_local(format!("$more-{number}"), None)
            .unwrap();
        assert!(
            windowed.resident_position_len() <= 8,
            "the positions grew past the window at append {number}"
        );
        assert_eq!(
            windowed.resident_position_len(),
            windowed.resident_index_len(),
            "positions and entries fell out of step at append {number}"
        );
    }
    assert_eq!(windowed.len(), 151);
    // The oldest event of all is long out of the window; its position
    // is still the reader's to answer, and it names the create.
    assert_eq!(windowed.position_of(&EventId::new("$create")), Some(1));
    assert_eq!(windowed.get(&EventId::new("$create")).unwrap().li.get(), 1);
}

/// Across a fork, the windowed log's positions are the unwindowed
/// log's: both branches, the shared trunk, and the tips the next
/// append will name.
#[test]
fn positions_match_across_a_fork() {
    let table = MemStateKeyTable::shared();
    let build = |windowed: bool| -> RoomLog {
        let mut log = RoomLog::new(table.clone());
        let mut store = FakeStore::default();
        let create = log
            .append_local("$create", Some(StateKey::new("m.room.create", "")))
            .unwrap()
            .clone();
        store.commit(&create);
        for branch in ["a", "b"] {
            let mut head = create.event_id.clone();
            for number in 0..60 {
                let entry = log
                    .append_remote(EventInput::new(
                        format!("${branch}-{number}"),
                        vec![head.clone()],
                    ))
                    .unwrap()
                    .clone();
                head = entry.event_id.clone();
                store.commit(&entry);
            }
        }
        if windowed {
            log.attach_reader(Arc::new(store), 8);
        }
        log
    };

    let windowed = build(true);
    let reference = build(false);
    assert_eq!(windowed.len(), reference.len());
    assert_eq!(windowed.resident_position_len(), 8);
    for entry in reference.entries() {
        assert_eq!(
            windowed.position_of(&entry.event_id),
            reference.position_of(&entry.event_id),
            "position of {}",
            entry.event_id.as_str()
        );
        assert_eq!(
            windowed.holds(&entry.event_id),
            reference.holds(&entry.event_id)
        );
    }
    let windowed_tips: Vec<EventId> = windowed.authoring_extremities().cloned().collect();
    let reference_tips: Vec<EventId> = reference.authoring_extremities().cloned().collect();
    assert_eq!(windowed_tips, reference_tips);
}

/// Backfilled history takes descending indices below everything held;
/// its positions window and answer like any other's.
#[test]
fn backfilled_positions_window_and_answer() {
    let table = MemStateKeyTable::shared();
    let mut log = RoomLog::new(table);
    let mut store = FakeStore::default();
    let create = log
        .append_local("$create", Some(StateKey::new("m.room.create", "")))
        .unwrap()
        .clone();
    store.commit(&create);
    for number in 0..10 {
        let entry = log
            .append_local(format!("$event-{number}"), None)
            .unwrap()
            .clone();
        store.commit(&entry);
    }
    // Each prepend committed as it lands, the way the server's
    // backfill commits: the state is the head's, which is what a
    // backfill chunk folded forward carries.
    let head = log.entry_at(11).unwrap();
    let state = log.state_after(head.li).unwrap().clone();
    let first = log
        .prepend_remote(
            EventInput::new("$old-1", vec![EventId::new("$older-still")]),
            state.clone(),
            1,
        )
        .unwrap()
        .clone();
    store.commit(&first);
    let second = log
        .prepend_remote(
            EventInput::new("$old-2", vec![EventId::new("$old-1")]),
            state,
            2,
        )
        .unwrap()
        .clone();
    store.commit(&second);
    assert_eq!(log.len(), 13);

    log.attach_reader(Arc::new(store), 4);
    assert_eq!(log.len(), 13);
    assert_eq!(log.resident_position_len(), 4);
    assert_eq!(log.position_of(&EventId::new("$old-1")), Some(0));
    assert_eq!(log.position_of(&EventId::new("$old-2")), Some(-1));
    assert_eq!(log.get(&EventId::new("$old-2")).unwrap().li.get(), -1);
    assert!(log.holds(&EventId::new("$old-1")));
    // A duplicate of a backfilled event is still a duplicate, though
    // its position is out of the window: the reader answers for it.
    let head = log.entry_at(11).unwrap();
    let state = log.state_after(head.li).unwrap().clone();
    assert!(matches!(
        log.prepend_remote(
            EventInput::new("$old-1", vec![EventId::new("$older-still")]),
            state,
            1,
        ),
        Err(spindle_core::AppendError::DuplicateEvent(_))
    ));
}

/// After a truncation and the store's paired deletion of the removed
/// entries' rows (retention's second step), a removed event's position
/// resolves nowhere: not resident, and not from the reader either.
#[test]
fn truncated_positions_stop_resolving_once_the_store_drops_them() {
    let table = MemStateKeyTable::shared();
    let (mut windowed, store) = room(100, table.clone());
    let (mut reference, _) = room(100, table);
    windowed.attach_reader(store, 8);

    let floor = 60;
    let keep: std::collections::BTreeSet<spindle_core::LinearIndex> = [3, 41]
        .into_iter()
        .map(spindle_core::LinearIndex::from_raw)
        .collect();
    let actual = windowed.truncate_below(floor, &keep).unwrap();
    let expected = reference.truncate_below(floor, &keep).unwrap();
    assert_eq!(actual.removed.len(), expected.removed.len());

    // The store retention leaves behind: every entry the log still
    // holds, and none of the ones it dropped.
    let mut retained = FakeStore::default();
    for entry in reference.entries() {
        retained.commit(&entry);
    }
    windowed.attach_reader(Arc::new(retained), 8);

    assert_eq!(windowed.len(), reference.len());
    for entry in &expected.removed {
        assert_eq!(
            windowed.position_of(&entry.event_id),
            None,
            "removed entry {} still resolves",
            entry.event_id.as_str()
        );
        assert!(!windowed.holds(&entry.event_id));
        assert!(windowed.get(&entry.event_id).is_none());
    }
    for entry in reference.entries() {
        assert_eq!(
            windowed.position_of(&entry.event_id),
            reference.position_of(&entry.event_id),
            "held entry {} lost its position",
            entry.event_id.as_str()
        );
    }
}

/// A cold walk reads in batches: a page from either end of a long cold
/// range costs about the page (#1313), and a walk that takes from both
/// ends across batches still sees every entry once.
#[test]
fn a_cold_walk_reads_no_further_than_it_is_taken() {
    let (mut log, store) = room(5_000, MemStateKeyTable::shared());
    log.attach_reader(Arc::clone(&store) as Arc<dyn LogReader>, 32);

    assert_eq!(log.entries_in(100..4_000).take(10).count(), 10);
    assert_eq!(log.entries_in(100..4_000).rev().take(10).count(), 10);
    assert!(
        store.scanned_rows() <= 64,
        "two pages of ten scanned {} rows",
        store.scanned_rows()
    );

    let mut walk = log.entries();
    let (mut front, mut back) = (Vec::new(), Vec::new());
    loop {
        let Some(entry) = walk.next() else { break };
        front.push(entry.li.get());
        back.extend(walk.by_ref().rev().take(3).map(|entry| entry.li.get()));
    }
    front.extend(back.into_iter().rev());
    assert_eq!(front, (1..=5_001).collect::<Vec<_>>());
}

/// A windowed restore fed `ids` in order, with a `window` it overflows.
fn windowed_restore(ids: impl Iterator<Item = String>) -> Result<LogRestore, RestoreError> {
    let table = MemStateKeyTable::shared();
    let mut restore = LogRestore::new(i64::MAX, i64::MIN, [], 0, table)
        .with_window(Arc::new(FakeStore::default()), 1);
    for (li, id) in (1..).zip(ids) {
        restore.push(RestoredEntry {
            li: LinearIndex::from_raw(li),
            event_id: EventId::new(id),
            prev_events: Vec::new(),
            depth: 1,
            state_key: None,
            expected_state_root: [0; 32],
            chain: None,
        })?;
    }
    Ok(restore)
}

/// More entries than a restore holds, whatever window it was asked for.
const OVERFLOW: usize = spindle_core::DEFAULT_RESIDENT_WINDOW + 8;

/// An exhaustive restoration verifies every root, so one that has let
/// entries go must say so rather than report the rest as verified.
#[test]
fn an_exhaustive_restore_refuses_a_window_that_let_entries_go() {
    let restore = windowed_restore((0..OVERFLOW).map(|n| format!("$e{n}"))).unwrap();
    assert_eq!(
        restore.finish_exhaustive(&mut |_| None).unwrap_err(),
        RestoreError::WindowTooNarrow
    );
}

/// The position of an entry the window let go is forgotten, and a repeat
/// of that event is still refused.
#[test]
fn a_windowed_restore_refuses_an_event_repeated_past_the_window() {
    let ids = (0..OVERFLOW)
        .map(|n| format!("$e{n}"))
        .chain(["$e0".to_owned()]);
    assert_eq!(
        windowed_restore(ids).unwrap_err(),
        RestoreError::DuplicateEvent(EventId::new("$e0"))
    );
}

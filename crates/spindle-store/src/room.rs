//! [`RoomStore`]: one room's log, persisted through any [`Store`].

use crate::codec::{
    ChainCheckpointRecord, CodecError, CurrentStateRecord, EntryRecord,
    PeriodicChainCheckpointRecord, RoomRecord, SidelinedRecord,
};
use crate::error::StoreError;
use crate::interface::{Durability, ReadView, Record, Store};
use spindle_core::{
    ChainCheckpoint, EventId, LogReader, LogRestore, PeriodicChainCheckpoint, RestoreError,
    RestoredEntry, RestoredLog, RoomLog, RuntimeRestoredLog, StateRoot,
    keys::{Keyspace, content_addressed, room_li, room_prefix},
};
use std::sync::Arc;

/// Rows above which a restore reads and checks on two threads.
const PIPELINE_ROWS: usize = 16_384;

/// Sequenced entries between two periodic chain checkpoints (#816).
///
/// The value trades one small row per stretch of appends against the
/// hashes a cold load can skip: at this spacing a load re-checks at most
/// this many entries past the newest checkpoint, and the row itself is
/// 41 bytes against a log row's several hundred.
const CHAIN_CHECKPOINT_EVERY: i64 = 1024;

/// Rows handed from the reading thread to the checking one at a time.
const PIPELINE_BATCH: usize = 4_096;

/// Stream `prefix` into `restore` on two threads: this one reads and
/// decodes rows, a scoped worker checks and accepts them, in order.
///
/// Reading a row (the store's iteration, the decode, the allocations) and
/// accepting it (the chain hash, the event index) cost about the same, and
/// on a large room each is most of a second, so overlapping them is most of
/// the remaining win. Nothing about the checks changes: every row still
/// passes through [`LogRestore::push`], one at a time, in ascending order,
/// on one thread. Bounded: at most a few batches are in flight.
///
/// The error reported is the one a single-threaded restore would report.
/// A row is only decoded after every row before it was, and every decoded
/// row is handed over before the scan's own error is: so a check failing
/// on an earlier row wins over a decode failing on a later one.
fn pipelined(
    view: &dyn ReadView,
    prefix: &[u8],
    restore: LogRestore,
    profile: &mut RestoreProfile,
) -> Result<LogRestore, StoreError> {
    std::thread::scope(|scope| {
        let (send, receive) = std::sync::mpsc::sync_channel::<Vec<RestoredEntry>>(4);
        let worker = std::thread::Builder::new()
            .name("spindle-restore".to_owned())
            .spawn_scoped(scope, move || {
                let mut restore = restore;
                for batch in receive {
                    for entry in batch {
                        restore.push(entry)?;
                    }
                }
                Ok::<_, RestoreError>(restore)
            })
            .map_err(|error| StoreError::Backend(format!("cannot start a restore: {error}")))?;
        let mut batch = Vec::with_capacity(PIPELINE_BATCH);
        let scanned = view.visit_prefix(prefix, &mut |_, value| {
            profile.row_bytes += value.len() as u64;
            batch.push(EntryRecord::decode_restored(value)?);
            if batch.len() == PIPELINE_BATCH {
                let full = std::mem::replace(&mut batch, Vec::with_capacity(PIPELINE_BATCH));
                // The worker has stopped on an error of its own, which is
                // reported below; there is no point reading further.
                send.send(full)
                    .map_err(|_| StoreError::Backend("restore stopped".to_owned()))?;
            }
            Ok(())
        });
        if !batch.is_empty() {
            let _ = send.send(batch);
        }
        drop(send);
        let checked = match worker.join() {
            Ok(checked) => checked,
            Err(panic) => std::panic::resume_unwind(panic),
        };
        let restore = checked?;
        scanned?;
        Ok(restore)
    })
}

/// Where one room restore spent its time ([`RoomStore::load_runtime_profiled`]).
///
/// Reported by the server for slow cold loads, so a slow one says which
/// part was slow instead of only that it was.
#[derive(Clone, Copy, Debug, Default)]
pub struct RestoreProfile {
    /// Log rows read.
    pub rows: usize,
    /// Their encoded size, in bytes.
    pub row_bytes: u64,
    /// Reading, decoding and checking every row: order, uniqueness, chain.
    pub records: std::time::Duration,
    /// Hydrating and verifying the resident window's and every tip's
    /// state, and the recorded resolution of an open fork.
    pub roots: std::time::Duration,
    /// Restoring soft-failed and rejected events' records. Their states
    /// are read when something names one, not here.
    pub sidelined: std::time::Duration,
    /// Restoring imported historical rejection markers.
    pub rejections: std::time::Duration,
    /// State-trie nodes read from the store. A count rather than a time,
    /// so a test can say what a load reads without a clock.
    pub node_reads: u64,
    /// A windowed load ([`RoomStore::load_runtime_windowed`]) failed and the
    /// room was restored whole, holding every entry while it did.
    pub window_fallback: bool,
}

/// A state-node lookup for a restore.
///
/// The restore machinery asks for `Option<node>`, so a failed read has no
/// way to say so and used to count as "node missing". That made an I/O error
/// look like a damaged store, or worse, like a harmless gap. This keeps the
/// first failure, and [`Self::finish`] returns it ahead of whatever the
/// restore concluded from the `None`.
struct NodeReader<'a, S: Store> {
    store: &'a S,
    reads: std::cell::Cell<u64>,
    failure: std::cell::RefCell<Option<StoreError>>,
}

impl<'a, S: Store> NodeReader<'a, S> {
    fn new(store: &'a S) -> Self {
        Self {
            store,
            reads: std::cell::Cell::new(0),
            failure: std::cell::RefCell::new(None),
        }
    }

    fn load(&self, address: &StateRoot) -> Option<Vec<u8>> {
        self.reads.set(self.reads.get() + 1);
        match self
            .store
            .get(&content_addressed(Keyspace::StateNode, address.as_bytes()))
        {
            Ok(node) => node,
            Err(error) => {
                self.failure.borrow_mut().get_or_insert(error);
                None
            }
        }
    }

    fn reads(&self) -> u64 {
        self.reads.get()
    }

    /// The failed read, if there was one. Takes it, so call it once.
    fn failure(&self) -> Option<StoreError> {
        self.failure.borrow_mut().take()
    }

    /// `result`, unless a read failed: the failure is the real cause.
    fn finish<T, E: Into<StoreError>>(&self, result: Result<T, E>) -> Result<T, StoreError> {
        match self.failure() {
            Some(error) => Err(error),
            None => result.map_err(Into::into),
        }
    }
}

/// Persist a room's log, and read it back.
pub struct RoomStore<'a, S: Store> {
    store: &'a S,
    room_id: String,
}

impl<'a, S: Store> RoomStore<'a, S> {
    pub fn new(store: &'a S, room_id: impl Into<String>) -> Self {
        Self {
            store,
            room_id: room_id.into(),
        }
    }

    /// Commit one newly appended entry together with the room's metadata.
    ///
    /// This is the write path a server uses: a single atomic batch per event,
    /// proportional to the event rather than to the room. The entry, the
    /// counters and the extremity set move together, so a reader never sees a
    /// room whose head disagrees with its log.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the commit fails.
    pub fn commit_entry(
        &self,
        entry: &spindle_core::LogEntry,
        log: &RoomLog,
        durability: Durability,
    ) -> Result<(), StoreError> {
        self.commit_entry_with(entry, log, &[], durability)
    }

    /// [`Self::commit_entry_with`] without the fsync.
    ///
    /// The entry and its records are journalled atomically, exactly as the
    /// durable form does; only the sync is left to the caller, which must
    /// follow with [`Store::sync`] before telling anyone the write happened.
    /// Splitting them lets the append path hold its lock across the ordering
    /// and release it before the disk barrier -- see [`Store::commit_deferred`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the batch cannot be journalled, or
    /// [`StoreError::StateNotResident`] if the entry's state has been evicted.
    pub fn journal_entry_with(
        &self,
        entry: &spindle_core::LogEntry,
        log: &RoomLog,
        extra: &[Record],
    ) -> Result<(), StoreError> {
        self.write_entry(entry, log, extra, None)
    }

    /// As [`Self::commit_entry`], with extra records in the *same* batch.
    ///
    /// The caller's records land if and only if the entry does. That matters
    /// for anything derived from the entry existing -- the global stream index
    /// above all: a stream id written after the commit is lost to a crash in
    /// between, and the event becomes one `/sync` will never deliver, while a
    /// stream id written before points at an entry that may never arrive.
    /// Neither ordering is safe, so there is no ordering, only one batch.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the batch cannot be committed, or
    /// [`StoreError::StateNotResident`] if the entry's state has been evicted.
    pub fn commit_entry_with(
        &self,
        entry: &spindle_core::LogEntry,
        log: &RoomLog,
        extra: &[Record],
        durability: Durability,
    ) -> Result<(), StoreError> {
        self.write_entry(entry, log, extra, Some(durability))
    }

    /// The position row for one entry (#816): written wherever the
    /// entry's `Log` row is written, in the same batch, so the stored
    /// event-to-position index holds a position exactly while the store
    /// holds the entry. Retention deletes it with the entry.
    fn position_row(room_id: &str, entry: &spindle_core::LogEntry) -> Record {
        crate::position_index::row(room_id, entry.event_id.as_str(), entry.li.get())
    }

    /// The batch both forms build. `durability` of `None` journals without
    /// syncing.
    fn write_entry(
        &self,
        entry: &spindle_core::LogEntry,
        log: &RoomLog,
        extra: &[Record],
        durability: Option<Durability>,
    ) -> Result<(), StoreError> {
        // Only the nodes this entry actually created. Path copying means an
        // unchanged subtree keeps its content address, so the walk stops as
        // soon as it reaches something the previous state already held --
        // O(log n) nodes per state change rather than O(state).
        // The entry before this one, sought rather than walked: on a
        // windowed log the walk back from the head would read the cold
        // entries it passes out of the store, per commit (#816).
        let previous = entry
            .li
            .get()
            .checked_sub(1)
            .and_then(|before| log.entry_at_or_before(before))
            .and_then(|candidate| log.state_after(candidate.li));
        let state = log
            .state_after(entry.li)
            .ok_or(StoreError::StateNotResident { li: entry.li.get() })?;
        self.check_state_table(state)?;

        let mut writes = vec![
            (
                room_li(Keyspace::Log, &self.room_id, entry.li),
                EntryRecord::from_entry(entry).encode(),
            ),
            Self::position_row(&self.room_id, entry),
            (
                room_prefix(Keyspace::RoomMeta, &self.room_id),
                Self::meta(log).encode(),
            ),
        ];
        for (address, node) in state.delta_nodes(previous) {
            writes.push((
                content_addressed(Keyspace::StateNode, address.as_bytes()),
                node,
            ));
        }
        // Every so often the batch also records the chain value it ends
        // at, so a later load can start its checking there instead of at
        // the first entry (#816). The record rides the entry's own batch
        // or is not written: a checkpoint for an entry a crash kept out
        // of the log would name a value the rows do not hold. A load
        // survives meeting one -- a point that disagrees with the rows
        // is ignored -- but there is no reason to write one on purpose.
        if let Some(chain) = entry.chain
            && entry.li.get() > 0
            && entry.li.get() % CHAIN_CHECKPOINT_EVERY == 0
        {
            writes.push((
                spindle_core::keys::periodic_chain_checkpoint(&self.room_id),
                PeriodicChainCheckpointRecord {
                    at: entry.li.get(),
                    chain: *chain.as_bytes(),
                }
                .encode(),
            ));
        }
        writes.extend_from_slice(extra);
        self.store.commit_state_deferred(&writes, state.table())?;
        if let Some(durability) = durability {
            self.store.sync(durability)?;
        }
        Ok(())
    }

    /// Journal a soft-failed or rejected event: its record, the state
    /// nodes its state adds over `previous` (a parent's state, which is
    /// already stored), the room's metadata and the caller's records, in
    /// one batch. Like [`Self::journal_entry_with`], the sync is the
    /// caller's.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the batch cannot be journalled.
    pub fn journal_sidelined(
        &self,
        entry: &spindle_core::SidelinedEntry,
        state: &spindle_core::StateSnapshot,
        previous: Option<&spindle_core::StateSnapshot>,
        log: &RoomLog,
        extra: &[Record],
    ) -> Result<(), StoreError> {
        let mut writes = vec![
            (
                spindle_core::keys::sidelined(&self.room_id, entry.event_id.as_str()),
                SidelinedRecord::from_entry(entry).encode(),
            ),
            (
                room_prefix(Keyspace::RoomMeta, &self.room_id),
                Self::meta(log).encode(),
            ),
        ];
        self.check_state_table(state)?;
        for (address, node) in state.delta_nodes(previous) {
            writes.push((
                content_addressed(Keyspace::StateNode, address.as_bytes()),
                node,
            ));
        }
        writes.extend_from_slice(extra);
        self.store.commit_state_deferred(&writes, state.table())
    }

    /// Persist what [`RoomLog::fill_partial_state`] changed, with the
    /// caller's records, as one durable batch: every rewritten entry and
    /// sidelined record, the trie nodes each filled state adds over the
    /// state it replaced, and the room's metadata.
    ///
    /// One batch because a restore trusts each record's root: a crash that
    /// kept some rewritten records and not others would leave a room whose
    /// state jumps between full and partial along its history, with nothing
    /// left to say which records are which.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the batch cannot be committed.
    pub fn commit_filled(
        &self,
        filled: &spindle_core::FilledStates,
        log: &RoomLog,
        extra: &[Record],
    ) -> Result<(), StoreError> {
        let mut writes = vec![(
            room_prefix(Keyspace::RoomMeta, &self.room_id),
            Self::meta(log).encode(),
        )];
        for filled in &filled.entries {
            self.check_state_table(&filled.state)?;
            writes.push((
                room_li(Keyspace::Log, &self.room_id, filled.entry.li),
                EntryRecord::from_entry(&filled.entry).encode(),
            ));
            writes.push(Self::position_row(&self.room_id, &filled.entry));
            for (address, node) in filled.state.delta_nodes(Some(&filled.replaced)) {
                writes.push((
                    content_addressed(Keyspace::StateNode, address.as_bytes()),
                    node,
                ));
            }
        }
        for filled in &filled.sidelined {
            self.check_state_table(&filled.state)?;
            writes.push((
                spindle_core::keys::sidelined(&self.room_id, filled.entry.event_id.as_str()),
                SidelinedRecord::from_entry(&filled.entry).encode(),
            ));
            for (address, node) in filled.state.delta_nodes(Some(&filled.replaced)) {
                writes.push((
                    content_addressed(Keyspace::StateNode, address.as_bytes()),
                    node,
                ));
            }
        }
        writes.extend_from_slice(extra);
        // Every snapshot the fill made shares the log's table, so its
        // newly interned keys ride this batch with the nodes that use them.
        self.store.commit_state_deferred(&writes, log.table())?;
        self.store.sync(Durability::Strict)
    }

    /// Put the room's sidelined events back into a restored log, each with
    /// its state rehydrated from the stored trie.
    fn restore_sidelined(&self, log: &mut RoomLog) -> Result<(), StoreError> {
        let prefix = room_prefix(Keyspace::Sidelined, &self.room_id);
        let reader = NodeReader::new(self.store);
        let mut load_node = |address: &StateRoot| reader.load(address);
        for (_, value) in self.store.scan_prefix(&prefix)? {
            let entry = SidelinedRecord::decode(&value)?.to_entry()?;
            let state = spindle_core::StateSnapshot::rehydrate(
                entry.state_root,
                &mut load_node,
                log.table().clone(),
            )
            .unwrap_or_else(|_| spindle_core::StateSnapshot::new(log.table().clone()));
            log.restore_sidelined(entry, state);
        }
        reader.finish(Ok::<(), StoreError>(()))
    }

    /// [`Self::restore_sidelined`] for the exhaustive check: every
    /// sidelined state must read back verified.
    fn restore_sidelined_checked(&self, log: &mut RoomLog) -> Result<(), StoreError> {
        let prefix = room_prefix(Keyspace::Sidelined, &self.room_id);
        let reader = NodeReader::new(self.store);
        let mut load_node = |address: &StateRoot| reader.load(address);
        for (_, value) in self.store.scan_prefix(&prefix)? {
            let entry = SidelinedRecord::decode(&value)?.to_entry()?;
            let state = spindle_core::StateSnapshot::rehydrate(
                entry.state_root,
                &mut load_node,
                log.table().clone(),
            )
            .map_err(|_| {
                // A failed read is not a damaged state: say which.
                reader.failure().unwrap_or_else(|| {
                    RestoreError::UnreadableSidelined(entry.event_id.clone()).into()
                })
            })?;
            log.restore_sidelined(entry, state);
        }
        reader.finish(Ok::<(), StoreError>(()))
    }

    /// The runtime form: each sidelined record, without its state (see
    /// [`RoomLog::restore_sidelined_entry`]).
    fn restore_sidelined_entries(&self, restore: &mut LogRestore) -> Result<(), StoreError> {
        let prefix = room_prefix(Keyspace::Sidelined, &self.room_id);
        self.store.visit_prefix(&prefix, &mut |_, value| {
            restore.sideline(SidelinedRecord::decode(value)?.to_entry()?);
            Ok(())
        })
    }

    /// Commit imported historical rejection decisions and their PDU records.
    ///
    /// The markers never become timeline entries. In-memory decisions are
    /// published only after the atomic durable write succeeds.
    ///
    /// # Errors
    ///
    /// Returns a storage error, or refuses an ID already in the accepted log.
    pub fn commit_historical_rejections(
        &self,
        log: &mut RoomLog,
        ids: &[EventId],
        extra: &[Record],
        durability: Durability,
    ) -> Result<(), StoreError> {
        let mut writes = extra.to_vec();
        for id in ids {
            if log.get(id).is_some() {
                return Err(StoreError::Backend(
                    "historical rejection is already in the accepted log".into(),
                ));
            }
            writes.push((
                spindle_core::keys::historical_rejection(&self.room_id, id.as_str()),
                vec![1],
            ));
        }
        self.store.commit(&writes, durability)?;
        for id in ids {
            log.preserve_historical_rejection(id.clone());
        }
        Ok(())
    }

    /// Restore imported rejection markers without treating them as timeline entries.
    fn restore_historical_rejections(&self, log: &mut RoomLog) -> Result<(), StoreError> {
        self.visit_historical_rejections(|id| {
            if log.get(&id).is_some() {
                return Err(Self::rejection_overlaps());
            }
            log.preserve_historical_rejection(id);
            Ok(())
        })
    }

    /// [`Self::restore_historical_rejections`], into a restore in progress.
    fn restore_historical_rejections_into(
        &self,
        restore: &mut LogRestore,
    ) -> Result<(), StoreError> {
        self.visit_historical_rejections(|id| {
            if restore.holds_entry(&id) {
                return Err(Self::rejection_overlaps());
            }
            restore.preserve_historical_rejection(id);
            Ok(())
        })
    }

    fn rejection_overlaps() -> StoreError {
        StoreError::Backend("historical rejection overlaps accepted log".into())
    }

    fn visit_historical_rejections(
        &self,
        mut each: impl FnMut(EventId) -> Result<(), StoreError>,
    ) -> Result<(), StoreError> {
        let prefix = room_prefix(Keyspace::HistoricalRejection, &self.room_id);
        for (key, value) in self.store.scan_prefix(&prefix)? {
            if value != [1] {
                return Err(CodecError::Malformed(value.first().copied().unwrap_or(0)).into());
            }
            let id = key.get(prefix.len()..).ok_or(CodecError::Truncated)?;
            let id = std::str::from_utf8(id).map_err(|_| CodecError::NotUtf8)?;
            if id.is_empty() {
                return Err(CodecError::Truncated.into());
            }
            each(EventId::new(id))?;
        }
        Ok(())
    }

    /// Journal the room's recorded fork resolution, if it has one: the
    /// digest of what it resolved, its root, and the trie nodes the
    /// resolution created over the state of the tip it was built on. Like
    /// [`Self::journal_entry_with`], the sync is the caller's.
    ///
    /// Returns whether anything was journalled: nothing is for a linear
    /// room, or a fork nobody has resolved yet.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the batch cannot be journalled, or
    /// [`StoreError::ForeignStateTable`] for a state of another table.
    pub fn journal_current(&self, log: &RoomLog) -> Result<bool, StoreError> {
        let (Some(inputs), Some(state)) = (log.current_inputs(), log.resolved_current()) else {
            return Ok(false);
        };
        self.check_state_table(state)?;
        // The resolver builds its answer on the first distinct tip state,
        // so against any tip only the contested paths are new; nodes the
        // store already holds are rewritten as the same bytes at worst.
        let base = log
            .forward_extremities()
            .iter()
            .find_map(|tip| log.state_after_event(tip));
        let mut writes = vec![(
            room_prefix(Keyspace::CurrentState, &self.room_id),
            CurrentStateRecord {
                inputs,
                root: *state.root().as_bytes(),
            }
            .encode(),
        )];
        for (address, node) in state.delta_nodes(base) {
            writes.push((
                content_addressed(Keyspace::StateNode, address.as_bytes()),
                node,
            ));
        }
        self.store.commit_state_deferred(&writes, state.table())?;
        Ok(true)
    }

    fn meta(log: &RoomLog) -> RoomRecord {
        RoomRecord {
            next_forward: log.next_forward(),
            next_backward: log.next_backward(),
            forward_extremities: log
                .forward_extremities()
                .iter()
                .map(|id| id.as_str().to_owned())
                .collect(),
        }
    }

    /// Write every entry and the room's metadata.
    ///
    /// Rewrites the whole room, so it is for seeding and tests rather than the
    /// serving path; use [`RoomStore::commit_entry`] for an append.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if any write fails.
    /// Refuse a state built against another table than this store's.
    ///
    /// The check is identity, not compatibility: two tables can hold the
    /// same pairs under different ids, and persisting the wrong numbering
    /// overwrites the right one slot by slot without a single error to
    /// show for it. The one exception needs no check: a `previous` state
    /// used only for delta computation is never persisted, and a foreign
    /// numbering there only writes more nodes, never wrong ones.
    fn check_state_table(&self, state: &spindle_core::StateSnapshot) -> Result<(), StoreError> {
        if Arc::ptr_eq(state.table(), &self.store.key_table()) {
            Ok(())
        } else {
            Err(StoreError::ForeignStateTable)
        }
    }

    /// Write every entry, its state trie and the intern rows the trie needs.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::StateNotResident`] for a room long enough to
    /// have evicted state this is asked to rewrite wholesale, or
    /// [`StoreError::ForeignStateTable`] for a log built against another
    /// table than this store's, which no row count could persist correctly.
    pub fn save(&self, log: &RoomLog) -> Result<(), StoreError> {
        let mut previous: Option<&spindle_core::StateSnapshot> = None;
        let mut newest: Option<i64> = None;
        for entry in log.entries() {
            newest = Some(entry.li.get());
            // Persist the state trie here too, so both write paths restore
            // identically. A seeding path that produced a differently
            // restorable room would be a trap for whoever hit it first.
            // This is why `save` is a seeding path and not a serving one: it
            // needs every entry's materialized state at once, and a room long
            // enough to have evicted some cannot supply that. Such a room is
            // already persisted incrementally by `commit_entry`, which needs
            // only the entry in hand.
            let state = log
                .state_after(entry.li)
                .ok_or(StoreError::StateNotResident { li: entry.li.get() })?;
            // Before the first write, not after it: a refused log leaves
            // no entry record behind for the next open to trip over.
            self.check_state_table(state)?;
            let key = room_li(Keyspace::Log, &self.room_id, entry.li);
            let mut writes = vec![
                (key, EntryRecord::from_entry(&entry).encode()),
                Self::position_row(&self.room_id, &entry),
            ];
            for (address, node) in state.delta_nodes(previous) {
                writes.push((
                    content_addressed(Keyspace::StateNode, address.as_bytes()),
                    node,
                ));
            }
            self.store.commit_state_deferred(&writes, state.table())?;
            previous = Some(state);
        }
        if let Some(point) = log.chain_checkpoint() {
            self.store.put(
                &spindle_core::keys::chain_checkpoint(&self.room_id),
                &ChainCheckpointRecord {
                    floor: point.floor,
                    chain: *point.chain.as_bytes(),
                }
                .encode(),
            )?;
        }
        // A room persisted whole -- an import, a rehearsal -- starts its
        // loads from its head rather than its first entry (#816): the
        // newest chain value the log holds, recorded as a periodic
        // checkpoint. The appends' spacing takes over from there.
        if let Some((at, chain)) = log
            .entries()
            .rev()
            .find_map(|entry| entry.chain.map(|chain| (entry.li.get(), chain)))
        {
            self.store.put(
                &spindle_core::keys::periodic_chain_checkpoint(&self.room_id),
                &PeriodicChainCheckpointRecord {
                    at,
                    chain: *chain.as_bytes(),
                }
                .encode(),
            )?;
        }
        self.store.put(
            &room_prefix(Keyspace::RoomMeta, &self.room_id),
            &Self::meta(log).encode(),
        )?;
        // The room is persisted whole, so its position index is born
        // complete: every entry above wrote its row with its `Log` row.
        // The marker says so, at the newest entry's index, and spares
        // the first load the fill a store written before the index
        // existed needs (#816).
        if let Some(newest) = newest {
            self.store.put(
                &spindle_core::keys::position_marker(&self.room_id),
                &newest.to_be_bytes(),
            )?;
        }
        for id in log.historical_rejections() {
            self.store.put(
                &spindle_core::keys::historical_rejection(&self.room_id, id.as_str()),
                &[1],
            )?;
        }
        self.store.flush()
    }

    /// Rebuild the log by refolding state from the log alone, ignoring the
    /// stored state trie.
    ///
    /// The log is the authoritative record and the trie is derived from it, so
    /// this is the recovery path when the trie is lost or unreadable — and the
    /// baseline for judging whether persisting the trie earns its cost.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on a backend failure or an unreadable record.
    pub fn load_refolding(&self) -> Result<Option<RestoredLog>, StoreError> {
        let Some((meta, entries, checkpoint)) = self.read_records()? else {
            return Ok(None);
        };
        let extremities = meta
            .forward_extremities
            .into_iter()
            .map(|id| EventId::new(id.as_str()));
        let mut restored = match checkpoint {
            Some(checkpoint) => RoomLog::restore_from_checkpoint(
                entries,
                meta.next_forward,
                meta.next_backward,
                extremities,
                None,
                checkpoint,
                self.store.key_table(),
            )?,
            None => RoomLog::restore(
                entries,
                meta.next_forward,
                meta.next_backward,
                extremities,
                self.store.key_table(),
            )?,
        };
        self.restore_historical_rejections(&mut restored.log)?;
        Ok(Some(restored))
    }

    /// The room's chain restart point, if retention has truncated it.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the row cannot be read or decoded. A row
    /// that does not decode is an error, not an absence: loading without
    /// it would break the chain at the first retained entry.
    pub fn chain_checkpoint(&self) -> Result<Option<ChainCheckpoint>, StoreError> {
        Self::checkpoint_in(self.store, &self.room_id)
    }

    /// The room's periodic chain checkpoint (#816), if one is recorded.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the row cannot be read. A row that does
    /// not decode is reported as absent rather than an error, unlike the
    /// truncation checkpoint above: that record is load-bearing, while
    /// this one is a hint about the log rows, and a load that cannot use
    /// it falls back to checking them all, which is always correct.
    pub fn periodic_checkpoint(&self) -> Result<Option<PeriodicChainCheckpoint>, StoreError> {
        Self::periodic_checkpoint_in(self.store, &self.room_id)
    }

    fn periodic_checkpoint_in(
        view: &dyn ReadView,
        room_id: &str,
    ) -> Result<Option<PeriodicChainCheckpoint>, StoreError> {
        let Some(raw) = view.get(&spindle_core::keys::periodic_chain_checkpoint(room_id))? else {
            return Ok(None);
        };
        let Ok(record) = PeriodicChainCheckpointRecord::decode(&raw) else {
            return Ok(None);
        };
        Ok(Some(PeriodicChainCheckpoint {
            at: record.at,
            chain: spindle_core::ChainHash::from_bytes(record.chain),
        }))
    }

    fn checkpoint_in(
        view: &dyn ReadView,
        room_id: &str,
    ) -> Result<Option<ChainCheckpoint>, StoreError> {
        let Some(raw) = view.get(&spindle_core::keys::chain_checkpoint(room_id))? else {
            return Ok(None);
        };
        let record = ChainCheckpointRecord::decode(&raw)?;
        Ok(Some(ChainCheckpoint {
            floor: record.floor,
            chain: spindle_core::ChainHash::from_bytes(record.chain),
        }))
    }

    #[allow(
        clippy::type_complexity,
        reason = "the record, its rows and the chain seed"
    )]
    fn read_records(
        &self,
    ) -> Result<Option<(RoomRecord, Vec<RestoredEntry>, Option<ChainCheckpoint>)>, StoreError> {
        // Read metadata and log through one frozen view. Rebuilding a room
        // takes two reads, and a commit landing between them yields a room
        // whose counters and log disagree -- metadata trailing the log being
        // the dangerous direction, because the next append then reissues an
        // index the log already holds. Backends without snapshot isolation fall
        // back to live reads and are correspondingly unsafe to read under
        // concurrent writes; that is a property of the backend, not something
        // this function can paper over.
        let snapshot = self.store.snapshot();
        let view: &dyn ReadView = snapshot.as_deref().unwrap_or(self.store);

        let Some(raw_meta) = view.get(&room_prefix(Keyspace::RoomMeta, &self.room_id))? else {
            return Ok(None);
        };
        let meta = RoomRecord::decode(&raw_meta)?;
        let checkpoint = Self::checkpoint_in(view, &self.room_id)?;

        // The scan is already in `li` order because the key encoding is
        // order-preserving across the sign boundary; backfilled history sorts
        // first without any sorting here.
        let prefix = room_prefix(Keyspace::Log, &self.room_id);
        let mut entries = Vec::new();
        for (_, value) in view.scan_prefix(&prefix)? {
            let record = EntryRecord::decode(&value)?;
            entries.push(RestoredEntry {
                li: record.linear_index(),
                event_id: record.event(),
                prev_events: record.parents(),
                depth: record.depth,
                state_key: record.slot(),
                expected_state_root: record.state_root,
                chain: record.chain,
            });
        }
        Ok(Some((meta, entries, checkpoint)))
    }

    /// Read the room's metadata and stream its log into a [`LogRestore`],
    /// through one frozen view (see [`Self::read_records`] for why one).
    ///
    /// Each row is decoded as the scan reaches it and handed straight to
    /// the restore, which checks its order, its uniqueness and its chain
    /// link before the next row is read. Nothing holds the room's rows as
    /// rows: the only copy of the log this builds is the log.
    ///
    /// `fast_forward` lets the restore take the room's periodic chain
    /// checkpoint (#816). Only runtime loads pass it: the exhaustive
    /// load exists to check every chain value there is, so it never
    /// takes the shortcut.
    fn stream_records(
        &self,
        fast_forward: bool,
        window: Option<(Arc<dyn LogReader>, usize)>,
    ) -> Result<Option<(LogRestore, RestoreProfile)>, StoreError> {
        let started = std::time::Instant::now();
        let snapshot = self.store.snapshot();
        let view: &dyn ReadView = snapshot.as_deref().unwrap_or(self.store);
        let Some(raw_meta) = view.get(&room_prefix(Keyspace::RoomMeta, &self.room_id))? else {
            return Ok(None);
        };
        let meta = RoomRecord::decode(&raw_meta)?;
        let checkpoint = Self::checkpoint_in(view, &self.room_id)?;
        // The occupied positions are contiguous, so the counters bound the
        // row count. Only a reservation hint: `LogRestore` caps it.
        let expected = usize::try_from(
            meta.next_forward
                .saturating_sub(meta.next_backward)
                .saturating_sub(1),
        )
        .unwrap_or(0);
        let restore = LogRestore::new(
            meta.next_forward,
            meta.next_backward,
            meta.forward_extremities
                .into_iter()
                .map(|id| EventId::new(id.as_str())),
            expected,
            view.key_table(),
        );
        let mut restore = match checkpoint {
            Some(checkpoint) => restore.with_chain_checkpoint(checkpoint),
            None => restore,
        };
        if fast_forward && let Some(point) = Self::periodic_checkpoint_in(view, &self.room_id)? {
            restore = restore.with_periodic_checkpoint(point);
        }
        // Only where the position index is complete: the reader answers
        // for what the window lets go.
        if let Some((reader, window)) = window
            && crate::position_index::marker(view, &self.room_id)?.is_some()
        {
            restore = restore.with_window(reader, window);
        }
        let mut profile = RestoreProfile::default();
        let prefix = room_prefix(Keyspace::Log, &self.room_id);
        let restore = if expected >= PIPELINE_ROWS {
            pipelined(view, &prefix, restore, &mut profile)?
        } else {
            view.visit_prefix(&prefix, &mut |_, value| {
                profile.row_bytes += value.len() as u64;
                restore.push(EntryRecord::decode_restored(value)?)?;
                Ok(())
            })?;
            restore
        };
        // An unreadable record is a stale cache, not a damaged room: the
        // restore goes ahead without it, and the fork is resolved afresh.
        let restore = match view.get(&room_prefix(Keyspace::CurrentState, &self.room_id))? {
            Some(raw) => match CurrentStateRecord::decode(&raw) {
                Ok(record) => {
                    restore.with_current(record.inputs, StateRoot::from_bytes(record.root))
                }
                Err(_) => restore,
            },
            None => restore,
        };
        profile.rows = restore.len();
        profile.records = started.elapsed();
        Ok(Some((restore, profile)))
    }

    /// Put the sidelined records and imported rejections into a restore
    /// in progress: before its roots, because whether a recorded fork
    /// resolution still holds depends on the rejections among them.
    fn stream_outside_records(
        &self,
        restore: &mut LogRestore,
        profile: &mut RestoreProfile,
    ) -> Result<(), StoreError> {
        let started = std::time::Instant::now();
        self.restore_sidelined_entries(restore)?;
        profile.sidelined = started.elapsed();
        let started = std::time::Instant::now();
        self.restore_historical_rejections_into(restore)?;
        profile.rejections = started.elapsed();
        Ok(())
    }

    /// Runtime restoration checks all ordered metadata/chain and selected
    /// roots only. Older roots are checked on demand, not declared verified.
    ///
    /// # Errors
    /// Returns an error for unreadable records, chain, tips or selected roots.
    pub fn load_runtime(&self) -> Result<Option<RuntimeRestoredLog>, StoreError> {
        Ok(self.load_runtime_profiled()?.map(|(restored, _)| restored))
    }

    /// [`Self::load_runtime`], reporting where the time went.
    ///
    /// # Errors
    /// As [`Self::load_runtime`].
    pub fn load_runtime_profiled(
        &self,
    ) -> Result<Option<(RuntimeRestoredLog, RestoreProfile)>, StoreError> {
        self.restore_runtime(None)
    }

    /// [`Self::load_runtime_profiled`], holding no more than a `window` of
    /// entries while it reads, with `reader` answering for the rest. A
    /// room without a complete position index, or a `window` of 0, is
    /// restored whole.
    ///
    /// # Errors
    /// As [`Self::load_runtime`].
    pub fn load_runtime_windowed(
        &self,
        reader: Arc<dyn LogReader>,
        window: usize,
    ) -> Result<Option<(RuntimeRestoredLog, RestoreProfile)>, StoreError> {
        match self.restore_runtime(Some((reader, window))) {
            // The window is an optimisation: whatever stopped it, the whole
            // restore is the authority on whether the room is readable.
            Err(_) => Ok(self.restore_runtime(None)?.map(|(restored, mut profile)| {
                profile.window_fallback = true;
                (restored, profile)
            })),
            restored => restored,
        }
    }

    fn restore_runtime(
        &self,
        window: Option<(Arc<dyn LogReader>, usize)>,
    ) -> Result<Option<(RuntimeRestoredLog, RestoreProfile)>, StoreError> {
        let Some((mut restore, mut profile)) = self.stream_records(true, window)? else {
            return Ok(None);
        };
        self.stream_outside_records(&mut restore, &mut profile)?;
        let reader = NodeReader::new(self.store);
        let mut load_node = |address: &StateRoot| reader.load(address);
        let started = std::time::Instant::now();
        let restored = restore.finish_runtime(&mut load_node);
        profile.roots = started.elapsed();
        profile.node_reads = reader.reads();
        let restored = reader.finish(restored)?;
        Ok(Some((restored, profile)))
    }

    /// Validate every persisted root and chain, including historical roots
    /// that runtime restoration deliberately leaves unmaterialized.
    ///
    /// # Errors
    /// Returns an error for unreadable records, chain, tips or any state root.
    pub fn load_exhaustive(&self) -> Result<Option<RestoredLog>, StoreError> {
        let Some((mut restore, mut profile)) = self.stream_records(false, None)? else {
            return Ok(None);
        };
        self.stream_outside_records(&mut restore, &mut profile)?;
        let reader = NodeReader::new(self.store);
        let mut load_node = |address: &StateRoot| reader.load(address);
        let restored = restore.finish_exhaustive(&mut load_node);
        let mut restored = reader.finish(restored)?;
        // The records are in already; this reads and verifies each state.
        self.restore_sidelined_checked(&mut restored.log)?;
        Ok(Some(restored))
    }

    /// Rebuild the log from storage.
    ///
    /// Returns `Ok(None)` when the room has no metadata, which is how an unknown
    /// room is distinguished from an empty one.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on a backend failure, an unreadable record, or
    /// records that cannot be replayed in order.
    pub fn load(&self) -> Result<Option<RestoredLog>, StoreError> {
        let Some((meta, entries, checkpoint)) = self.read_records()? else {
            return Ok(None);
        };

        let reader = NodeReader::new(self.store);
        let mut load_node = |address: &StateRoot| reader.load(address);

        let extremities = meta
            .forward_extremities
            .into_iter()
            .map(|id| EventId::new(id.as_str()));
        let restored = match checkpoint {
            Some(checkpoint) => RoomLog::restore_from_checkpoint(
                entries,
                meta.next_forward,
                meta.next_backward,
                extremities,
                Some(&mut load_node),
                checkpoint,
                self.store.key_table(),
            ),
            None => RoomLog::restore_with_state(
                entries,
                meta.next_forward,
                meta.next_backward,
                extremities,
                &mut load_node,
                self.store.key_table(),
            ),
        };
        let mut restored = reader.finish(restored)?;
        self.restore_sidelined(&mut restored.log)?;
        self.restore_historical_rejections(&mut restored.log)?;
        Ok(Some(restored))
    }
}

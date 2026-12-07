//! Durable storage for the Spindle linear log.
//!
//! Kept in its own crate so `spindle-core` stays free of a storage dependency,
//! per ADR 0002: the linear log and the state trie are the parts that are
//! actually ours, and they remain independently testable and benchmarkable.

// The parse-path lints #266 asks for on "the storage and event-parsing
// crates specifically". A homeserver that panics on a malformed PDU or a
// corrupt row is a remote denial of service, and the parse path is exactly
// where an index is tempting. `not(test)` because a Cargo `[lints]` table
// applies per crate rather than per target, and a unit test that cannot
// `unwrap` is a test nobody writes; integration tests are their own crates
// and never inherit this. Declared here rather than in `[lints]` for the
// same reason -- a lint table cannot say "except in tests".
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic
    )
)]

pub mod backup;
pub mod codec;
pub mod disk_guard;
pub mod gc;
pub mod log_reader;
pub mod maintain;
pub mod migrate;
pub mod snapshots;
pub mod stats;
pub mod verify;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};

// fjall 3 renamed the two levels: what was a `Keyspace` (the whole store) is
// now a `Database`, and what was a `PartitionHandle` (one namespace inside
// it) is now a `Keyspace`. The aliases below keep this file's own vocabulary
// -- `db` for the store, `partition` for the namespace -- so the rename does
// not read as a change of design.
use fjall::{
    Config, Database as FjallDatabase, Keyspace as FjallPartition,
    KeyspaceCreateOptions as PartitionCreateOptions, PersistMode, Readable,
};
use spindle_core::{
    CONTENT_DIGEST_VERSION, ChainCheckpoint, EventId, LogReader, LogRestore, MemStateKeyTable,
    PeriodicChainCheckpoint, RestoreError, RestoredEntry, RestoredLog, RoomLog, RuntimeRestoredLog,
    StateKeyTable, StateRoot, StateSnapshot,
    keys::{
        KEY_SCHEMA_VERSION, Keyspace, content_addressed, room_li, room_prefix, state_key_intern,
        state_key_intern_prefix, store_marker,
    },
};

use crate::codec::{
    ChainCheckpointRecord, CodecError, CurrentStateRecord, EntryRecord,
    PeriodicChainCheckpointRecord, RECORD_VERSION, RoomRecord, SidelinedRecord, decode_intern_pair,
    encode_intern_pair,
};
use crate::disk_guard::DiskGuard;

pub use crate::disk_guard::DiskPressure;

/// How hard a commit tries to be on disk before it is acknowledged.
///
/// Maps SPEC §8.3's three modes onto the engine. Ordering is decided before
/// durability in every mode, so a crash can only ever lose a *suffix* of the
/// log — never reorder it, never fork it.
///
/// # Is `Strict` actually stronger than `Group`?
///
/// Yes, and #84 was right to ask, because measurement alone said otherwise.
/// Timing 400 commits found `Strict` at 223.5 µs and `Group` at 226.3 µs —
/// `Strict` marginally *faster*, i.e. indistinguishable — and observed that
/// "a mode that claims stronger durability and costs nothing is either free
/// or not doing what its documentation says, and we currently cannot tell
/// which."
///
/// The two candidate explanations were that this filesystem collapses the
/// modes, or that `fjall` does. **`fjall` does not.** Its journal writer
/// dispatches to genuinely different syscalls:
///
/// ```text
/// PersistMode::SyncAll  => file.sync_all()    // fsync(2):     data + metadata
/// PersistMode::SyncData => file.sync_data()   // fdatasync(2): data, and only
///                                             // the metadata needed to
///                                             // retrieve it
/// ```
///
/// So the request really is different, and the equal timings are a property
/// of the workload rather than of the mode. The journal is **append-only**,
/// and appending changes the file's size — which `fdatasync` is obliged to
/// flush anyway, because without the new size the data cannot be found.
/// For a growing file the two calls therefore do nearly the same work, which
/// is exactly the shape of the measurement.
///
/// The conclusion is that `Strict` is a real request that happens to be
/// almost free *here*, not a mode that quietly does nothing. That distinction
/// matters for the "regulated deployments" row in SPEC §8.3: an operator
/// choosing `strict` gets `fsync`, and on a filesystem or workload where the
/// two diverge they will pay for it and receive it.
///
/// `durability_modes_map_to_distinct_syscalls`, below, pins the mapping so
/// it cannot drift back into ambiguity silently.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Durability {
    /// `strict`: data and metadata are fsynced before the commit returns.
    Strict,
    /// `group`: data is fsynced before the commit returns; file metadata is
    /// left to the OS.
    ///
    /// Concurrent commits share one fsync: `GroupCommit` below is SPEC §8.3's
    /// batch, with no `N`/`T` constants -- the first writer syncs at once and
    /// those who arrive meanwhile ride the next sync.
    #[default]
    Group,
    /// `relaxed`: the write reaches the OS page cache and is fsynced later.
    Relaxed,
}

impl Durability {
    const fn to_bits(self) -> u8 {
        match self {
            Self::Strict => 0,
            Self::Group => 1,
            Self::Relaxed => 2,
        }
    }

    const fn from_bits(bits: u8) -> Self {
        match bits {
            0 => Self::Strict,
            2 => Self::Relaxed,
            _ => Self::Group,
        }
    }

    fn persist_mode(self) -> PersistMode {
        match self {
            Self::Strict => PersistMode::SyncAll,
            Self::Group => PersistMode::SyncData,
            Self::Relaxed => PersistMode::Buffer,
        }
    }
}

#[cfg(test)]
mod durability_tests {
    use super::{Durability, PersistMode};

    /// Each mode asks the engine for a different syscall.
    ///
    /// This is the assertion #84 wanted and could not get from a stopwatch:
    /// `Strict` and `Group` time identically on an append-only journal, so
    /// timing cannot distinguish "stronger" from "a no-op that happens to be
    /// spelled differently". The mapping can be asserted; the timing cannot.
    ///
    /// If a future change collapses two modes onto one `PersistMode`, this
    /// fails — which is the point. Silently serving `fdatasync` to an
    /// operator who configured `strict` is the failure mode worth a test,
    /// because nothing about the running system would look wrong.
    #[test]
    fn durability_modes_map_to_distinct_syscalls() {
        assert_eq!(Durability::Strict.persist_mode(), PersistMode::SyncAll);
        assert_eq!(Durability::Group.persist_mode(), PersistMode::SyncData);
        assert_eq!(Durability::Relaxed.persist_mode(), PersistMode::Buffer);

        // And they are three modes, not two wearing three names.
        let modes = [
            Durability::Strict.persist_mode(),
            Durability::Group.persist_mode(),
            Durability::Relaxed.persist_mode(),
        ];
        for (i, left) in modes.iter().enumerate() {
            for right in &modes[i + 1..] {
                assert_ne!(left, right, "two durability modes collapsed onto {left:?}");
            }
        }
    }
}

/// One key and its value, as read back from a scan.
pub type Record = (Vec<u8>, Vec<u8>);

/// One operation in an atomic batch: a write or a delete.
///
/// [`Record`] can only put, so a path that must remove rows together with
/// writing others (or removing several together) could not use a batch and
/// fell back to one unsynced delete per key. A tombstone is journalled in
/// the same batch as the puts around it, so a crash shows all of them or
/// none (#810).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BatchOp {
    /// Write `value` under the key.
    Put(Vec<u8>, Vec<u8>),
    /// Remove the key. Removing an absent key is not an error.
    Delete(Vec<u8>),
}

impl From<Record> for BatchOp {
    fn from((key, value): Record) -> Self {
        Self::Put(key, value)
    }
}

/// What [`ReadView::visit_prefix`] calls with each key and value; an error
/// stops the scan and is returned from it.
pub type RowVisitor<'a> = dyn FnMut(&[u8], &[u8]) -> Result<(), StoreError> + 'a;

/// The ordered key-value operations the log needs.
///
/// Narrow on purpose: every hot operation is a point lookup or a sorted range
/// scan, so nothing here needs a query planner and a second backend has little
/// to implement.
pub trait ReadView {
    /// # Errors
    ///
    /// Returns a backend error if the read fails.
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError>;

    /// Entries whose key starts with `prefix`, in key order.
    ///
    /// # Errors
    ///
    /// Returns a backend error if the scan fails.
    fn scan_prefix(&self, prefix: &[u8]) -> Result<Vec<Record>, StoreError>;

    /// Visit every entry whose key starts with `prefix`, in key order,
    /// without collecting them.
    ///
    /// [`Self::scan_prefix`] copies the whole range into memory before the
    /// caller sees its first row. For a room restore that is the room's
    /// entire log, held twice -- once as rows, once decoded -- at the
    /// moment memory is scarcest. A visitor sees each row while the backend
    /// still owns it and stops the scan by returning an error.
    ///
    /// The default collects through [`Self::scan_prefix`], so a backend
    /// gets the semantics for free and the memory saving by overriding it.
    ///
    /// # Errors
    ///
    /// Returns a backend error if the scan fails, or the visitor's error.
    fn visit_prefix(&self, prefix: &[u8], visit: &mut RowVisitor<'_>) -> Result<(), StoreError> {
        for (key, value) in self.scan_prefix(prefix)? {
            visit(&key, &value)?;
        }
        Ok(())
    }

    /// Entries whose key starts with `prefix` *and* sorts at or after
    /// `start`, in key order.
    ///
    /// [`Self::scan_prefix`] with a filter would read the same rows and throw
    /// most of them away; this reads only the tail. That is the whole point
    /// wherever a key ends in a position the caller already holds -- a client
    /// asking what happened since its sync token wants the rows after the
    /// token, and the number of rows before it is the size of the history it
    /// is not asking about.
    ///
    /// `start` need not itself be a stored key, and need not share `prefix`:
    /// a start below the prefix yields the whole prefix, and one above it
    /// yields nothing.
    ///
    /// # Errors
    ///
    /// Returns a backend error if the scan fails.
    fn scan_from(&self, prefix: &[u8], start: &[u8]) -> Result<Vec<Record>, StoreError>;

    /// Entries whose key starts with `prefix`, sorts at or after `start`,
    /// and sorts *before* `end`.
    ///
    /// [`Self::scan_from`]'s bounded sibling, for the case where the
    /// boundary the caller cares about lies *inside* the prefix rather
    /// than at its end. Running to the end of the prefix and stopping at
    /// the first row past the boundary reads every later row first, which
    /// is only free when there are none: the delayed-event queue is keyed
    /// by deadline, so "everything due now" is a range whose end is a
    /// deadline, and scanning to the end of the prefix meant reading every
    /// *pending* delay on a tick that had nothing to do (#348).
    ///
    /// The table restored snapshots intern against.
    ///
    /// A state restored without the store's table replays the same rows
    /// and -- on any restart that lands between the state and keyspace
    /// migrations -- the same missing rows, only against a table that
    /// forgets at drop. Every lookup after that misses, every node decodes
    /// to empty, and the room's state is gone while its rows insist it is
    /// there. The table is the store's, so the store hands it out.
    fn key_table(&self) -> Arc<dyn StateKeyTable>;

    /// `end` is exclusive, and neither bound need be a stored key.
    ///
    /// # Errors
    ///
    /// Returns a backend error if the scan fails.
    fn scan_until(
        &self,
        prefix: &[u8],
        start: &[u8],
        end: &[u8],
    ) -> Result<Vec<Record>, StoreError>;

    /// The last entry whose key starts with `prefix` and sorts *before*
    /// `end`, or `None` when there is none.
    ///
    /// The nearest-at-or-below lookup: "which stored position is the last
    /// one at or before this point". Reading the whole range with
    /// [`Self::scan_until`] and keeping its last row costs every row below
    /// the point, which for a position near the end of a large room is the
    /// room. The default does exactly that, for a backend with no reverse
    /// iteration; the Fjall store walks one step back from `end`.
    ///
    /// # Errors
    ///
    /// Returns a backend error if the read fails.
    fn last_before(&self, prefix: &[u8], end: &[u8]) -> Result<Option<Record>, StoreError> {
        if end <= prefix {
            return Ok(None);
        }
        Ok(self.scan_until(prefix, prefix, end)?.pop())
    }
}

pub trait Store: ReadView {
    /// # Errors
    ///
    /// Returns a backend error if the write fails.
    fn put(&self, key: &[u8], value: &[u8]) -> Result<(), StoreError>;

    /// A read view frozen at this moment, if the backend can provide one.
    ///
    /// Rebuilding a room takes two reads — the metadata, then the log — and a
    /// commit landing between them yields a room whose head and counters
    /// disagree. Metadata that trails the log is the dangerous direction: the
    /// next append reissues an index the log already holds, which is precisely
    /// the fork that ordering is supposed to make impossible.
    ///
    /// `None` means the backend has no snapshot isolation and reads are live.
    /// That is honest rather than silently unsafe: a backend without this
    /// cannot be backed up under concurrent writes, and callers can tell.
    /// Remove one key, if it is there.
    ///
    /// Deleting a key that does not exist is not an error: the caller wanted it
    /// gone, and it is gone. Logging out twice is the ordinary case, not a
    /// fault.
    ///
    /// # Errors
    ///
    /// Returns a backend error if the delete fails.
    fn delete(&self, key: &[u8]) -> Result<(), StoreError>;

    /// Remove every key in one write, if they are there.
    ///
    /// The default deletes one by one; a backend with batches overrides it
    /// so a sweep of a million keys is thousands of writes, not a million.
    /// Not durable until [`Store::flush`], like [`Store::delete`].
    ///
    /// # Errors
    ///
    /// Returns a backend error if the delete fails.
    fn delete_batch(&self, keys: &[Vec<u8>]) -> Result<(), StoreError> {
        for key in keys {
            self.delete(key)?;
        }
        Ok(())
    }

    fn snapshot(&self) -> Option<Box<dyn ReadView + '_>> {
        None
    }

    /// Move buffered writes into the backend's on-disk segments, if it has
    /// that distinction.
    ///
    /// Not [`Self::flush`], which makes writes *durable* by persisting the
    /// journal. This makes them *resident in the segment format* — a
    /// different file layout, written on the backend's own schedule and not
    /// otherwise reachable from here.
    ///
    /// It exists for compatibility fixtures. `tests/backend_compatibility.rs`
    /// checks that a store one `fjall` version wrote opens under the next,
    /// and could only cover the journal, because at fixture size `fjall` had
    /// never rotated a memtable and nothing here could make it. That left the
    /// segment format — the half a major version of an LSM engine is most
    /// likely to change — untested, which is exactly the gap that made the
    /// `fjall` 3 upgrade unanswerable in #193.
    ///
    /// Default no-op: a backend without segments has nothing to do, and
    /// saying so is better than pretending the concept is universal.
    ///
    /// # Errors
    ///
    /// Returns a backend error if the flush fails.
    fn flush_to_segments(&self) -> Result<(), StoreError> {
        Ok(())
    }

    /// Reload persisted intern rows after an offline restore into a fresh store.
    /// Existing ids must keep their meaning; writes must be stopped while
    /// this runs. The restored rows have already been flushed.
    ///
    /// # Errors
    ///
    /// Refuses malformed, sparse or conflicting intern rows.
    fn reload_key_table(&self) -> Result<(), StoreError> {
        let table = self.key_table();
        let mut expected = 1_u64;
        for (key, value) in self.scan_prefix(&state_key_intern_prefix())? {
            let id = key
                .get(2..10)
                .and_then(|bytes| bytes.try_into().ok())
                .map(u64::from_be_bytes)
                .ok_or(CodecError::Truncated)?;
            if key.len() != 10 || id != expected {
                return Err(StoreError::Backend(
                    "invalid restored intern id sequence".to_owned(),
                ));
            }
            let (event_type, state_key) = decode_intern_pair(&value)?;
            if table.intern(&event_type, &state_key) != id {
                return Err(StoreError::ForeignStateTable);
            }
            expected += 1;
        }
        // Every row just loaded is already durable, so none is pending.
        table.take_allocated();
        Ok(())
    }

    /// Journal state nodes and newly allocated intern rows together.
    ///
    /// Concurrent backends must hold their drain lock until the batch has
    /// reached the journal. Sync may follow outside that lock.
    ///
    /// # Errors
    ///
    /// Returns a backend error if the batch fails.
    fn commit_state_deferred(
        &self,
        writes: &[Record],
        table: &Arc<dyn StateKeyTable>,
    ) -> Result<(), StoreError> {
        let mut batch = writes.to_vec();
        batch.extend(encode_intern_rows(&table.take_allocated()));
        self.commit_deferred(&batch)
    }

    /// Apply every write together, or none of them.
    ///
    /// Atomicity is the point: an appended event, its room metadata and its
    /// extremities describe one state of the room, and a reader must never see
    /// half of them.
    ///
    /// # Errors
    ///
    /// Returns a backend error if the commit fails.
    fn commit(&self, writes: &[Record], durability: Durability) -> Result<(), StoreError>;

    /// [`Store::commit`]'s first half: journal `writes` atomically, without
    /// making them durable.
    ///
    /// Pairs with [`Store::sync`], and exists so a caller holding a lock can
    /// keep the *ordering* inside it and leave the *fsync* outside. Writing
    /// under a lock is microseconds of memory work; syncing under it is a
    /// disk barrier, and a lock that spans one serializes every writer behind
    /// the slowest thing a machine does.
    ///
    /// A caller that does not pair this with a sync has written to the page
    /// cache and told nobody, so a crash loses it silently. Every use should
    /// read as one unit with the sync that follows.
    ///
    /// # Errors
    ///
    /// Returns a backend error if the write fails.
    fn commit_deferred(&self, writes: &[Record]) -> Result<(), StoreError>;

    /// [`Store::commit_deferred`] for a batch that may delete: journal every
    /// operation atomically, without making them durable.
    ///
    /// # Errors
    ///
    /// Returns a backend error if the write fails.
    fn commit_ops_deferred(&self, ops: &[BatchOp]) -> Result<(), StoreError>;

    /// [`Store::commit`] for a batch that may delete. All operations are
    /// visible together or not at all, and count as one write batch.
    ///
    /// # Errors
    ///
    /// Returns a backend error if the commit fails.
    fn commit_ops(&self, ops: &[BatchOp], durability: Durability) -> Result<(), StoreError> {
        self.commit_ops_deferred(ops)?;
        self.sync(durability)
    }

    /// [`Store::commit`]'s second half: make everything journalled so far
    /// durable, to the standard `durability` asks for.
    ///
    /// Cumulative rather than per-write, which is what makes it safe to call
    /// after releasing the lock that ordered the writes: a later writer's sync
    /// also covers an earlier writer's bytes, so durability cannot invert even
    /// though the syncs race.
    ///
    /// # Errors
    ///
    /// Returns a backend error if the sync fails.
    fn sync(&self, durability: Durability) -> Result<(), StoreError>;

    /// Whether this store can still accept a write.
    ///
    /// False from the first write or sync the backend refused, because the
    /// backend then refuses every later one: the way back is to free the
    /// space (or replace the disk) and reopen the directory, which for a
    /// server is a restart. One-way on purpose. A probe that flapped back
    /// to ready would route clients to a server whose next write fails.
    ///
    /// Read paths consult this before a write they can do without -- a
    /// lazily initialized marker, a cache fill -- so a degraded store
    /// takes writes out of rotation without taking reads down with them.
    #[must_use]
    fn accepts_writes(&self) -> bool;

    /// # Errors
    ///
    /// Returns a backend error if the flush fails.
    fn flush(&self) -> Result<(), StoreError>;
}

/// A Fjall-backed store.
/// Coalesces [`Durability::Group`]'s fsyncs across concurrent commits.
///
/// SPEC §8.3 describes the batch as "flushed on whichever comes first of `N`
/// pending entries or `T` microseconds". This is the same coalescing with
/// **neither constant**, and the absence is the design rather than a
/// simplification of it: a timer buys throughput under load by adding latency
/// when there is none to trade, so a server that is quiet pays `T` for
/// nothing. Here the first writer to arrive syncs immediately and everyone
/// who piles up behind it rides that sync — so the window is exactly as long
/// as one fsync takes, which is the shortest it could correctly be, and there
/// is no number to tune per deployment.
///
/// The correctness argument is a ticket:
///
/// - A writer's bytes reach the journal *before* it asks for a sync, so any
///   sync that **starts** after that point covers it. `next` names that sync.
/// - The leader seals the ticket it is about to satisfy and bumps `next`, so
///   a writer arriving mid-sync claims the *following* one — never the sync
///   already in flight, which may have started before its bytes landed.
/// - `done` only moves on success. A failed sync therefore wakes its
///   followers without satisfying them, and each retries as its own leader:
///   a broken disk fsyncs per writer and reports the error to every one of
///   them, rather than one failure being silently ridden as a success.
#[derive(Debug, Default)]
struct GroupCommit {
    state: Mutex<GroupState>,
    woken: Condvar,
}

/// `next` starts at 1 and `done` at 0, which is the encoding of "no sync has
/// happened yet". Starting both at 0 makes the *first* commit after startup
/// find `done >= ticket` and return durable without ever having fsynced —
/// the one commit whose loss a reader would have no way to detect, since
/// there is no later entry to expose the gap.
#[derive(Debug)]
struct GroupState {
    /// The sync that will cover a writer arriving now.
    next: u64,
    /// The highest sync that has completed successfully.
    done: u64,
    /// Whether a sync is in flight.
    running: bool,
    /// Syncs actually performed.
    led: u64,
    /// Commits that returned on a sync somebody else performed.
    joined: u64,
}

impl Default for GroupState {
    fn default() -> Self {
        Self {
            next: 1,
            done: 0,
            running: false,
            led: 0,
            joined: 0,
        }
    }
}

impl GroupCommit {
    /// Return once a sync covering the caller's already-journalled bytes has
    /// completed — leading that sync if nobody else is.
    fn sync(&self, db: &FjallDatabase, mode: PersistMode) -> Result<(), StoreError> {
        self.sync_with(|| db.persist(mode).map_err(StoreError::from))
    }

    /// [`Self::sync`] with the fsync itself supplied.
    ///
    /// Split out so the ticket protocol can be tested against a `persist`
    /// that blocks on command. The property that matters — a writer arriving
    /// mid-sync does not ride that sync — is unobservable against a real
    /// fsync, which is over before a test can arrange to be inside it.
    fn sync_with(
        &self,
        persist: impl FnOnce() -> Result<(), StoreError>,
    ) -> Result<(), StoreError> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let ticket = state.next;
        let mut persist = Some(persist);
        loop {
            if state.done >= ticket {
                return Ok(());
            }
            if state.running {
                // Counted here, under the lock and before parking, so a
                // reader that observes the count knows the waiter is
                // committed to waiting rather than about to lead.
                state.joined += 1;
                state = self
                    .woken
                    .wait(state)
                    .unwrap_or_else(PoisonError::into_inner);
                continue;
            }
            // Nobody is syncing, so lead one. Everything buffered up to this
            // instant rides along, which is where the coalescing comes from:
            // the followers do no I/O at all.
            let sealed = state.next;
            state.running = true;
            state.next = sealed + 1;
            state.led += 1;
            drop(state);

            // The leader runs the persist exactly once: a failed persist
            // returns below rather than looping, so a second lead cannot
            // happen. Said as an error rather than assumed, because the
            // alternative is a panic under the commit lock.
            let Some(persist) = persist.take() else {
                return Err(StoreError::Backend(
                    "group commit tried to lead twice".to_owned(),
                ));
            };
            let result = persist();

            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.running = false;
            if result.is_ok() {
                state.done = state.done.max(sealed);
            }
            self.woken.notify_all();
            return result;
        }
    }

    /// `(syncs performed, commits that rode somebody else's)`.
    ///
    /// The second over the first is the coalescing factor, and it is the
    /// number that says whether group commit is doing anything on a given
    /// workload: it is 0 at concurrency 1, by design and not by failure.
    fn counters(&self) -> (u64, u64) {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        (state.led, state.joined)
    }
}

/// When [`FjallStore::inject_fault`] starts to refuse writes.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fault {
    /// The next write or sync, and everything after it.
    Now,
    /// The next sync, and everything after it. Batches journalled before
    /// that sync stay journalled: the send whose batch landed and whose
    /// sync then failed.
    AtNextSync,
}

const NO_FAULT: u8 = 0;
const FAULT_AT_SYNC: u8 = 1;
const FAULT_REFUSING: u8 = 2;

pub struct FjallStore {
    db: FjallDatabase,
    partition: FjallPartition,
    /// Point reads and scanned rows served since this store was opened.
    ///
    /// Here so that "how much work does this request do" can be *asserted*
    /// rather than timed. Every performance defect this project has actually
    /// shipped was algorithmic -- a read per member where a point lookup
    /// would do -- and a count catches that deterministically, on any
    /// machine, in a unit test, where a wall clock on a shared CI runner
    /// could not tell the regression from the runner's mood.
    ///
    /// Two relaxed atomics on the read path. They are always compiled in
    /// rather than hidden behind a feature, because a counter that only
    /// exists in test builds cannot be read from a running server, and the
    /// increment is far cheaper than the read it is counting.
    reads: AtomicU64,
    scanned: AtomicU64,
    written: AtomicU64,
    /// Rows written *outside* a batch -- by [`Store::put`] or
    /// [`Store::delete`] -- since open.
    ///
    /// A row written this way is not atomic with anything. That is fine
    /// for a setting or a key; it is the defect for anything an event
    /// needs, which is why the append path is held to writing none (#84).
    unbatched: AtomicU64,
    /// Ungrouped fsyncs -- `Durability::Strict` and [`Store::flush`] --
    /// performed since open. With the group's own count, every disk
    /// barrier this store has paid: see [`FjallStore::barriers`].
    ungrouped_syncs: AtomicU64,
    /// Batches journalled but not necessarily synced, ever, since open.
    ///
    /// Exists so a caller can ask "did anything get written while I held
    /// that lock?" by comparing two readings. It is deliberately *global*
    /// rather than per-caller: a reading that changed because some other
    /// thread wrote causes one extra sync, and a reading that changed
    /// because *this* thread wrote can never be missed. The failure mode is
    /// a wasted fsync, never a lost one, which is the only direction worth
    /// being wrong in.
    journalled: AtomicU64,
    /// Shared by every writer, which is what lets their fsyncs become one.
    group: GroupCommit,
    /// The operator's `[storage] durability`, as [`Durability::to_bits`].
    ///
    /// Set once after open by [`FjallStore::set_durability`]. See
    /// [`FjallStore::effective`] for how it combines with what a call site
    /// asks for.
    configured: AtomicU8,
    /// The `journalled` reading the last periodic persist covered.
    periodic_seen: AtomicU64,
    /// Set by the first write or sync the engine refuses, and never cleared.
    ///
    /// fjall poisons its database on a failed journal write or sync -- a
    /// full disk is the ordinary way to get one -- and refuses every write
    /// after it until the directory is reopened. Its public API has no way
    /// to ask, short of attempting a write, so the store remembers, and the
    /// server's readiness probe reads it (#21's disk-full drill).
    write_refused: AtomicBool,
    /// What [`Self::inject_fault`] armed: [`NO_FAULT`], [`FAULT_AT_SYNC`]
    /// or [`FAULT_REFUSING`].
    fault: AtomicU8,
    /// The intern table every snapshot in this process shares (#79).
    ///
    /// Loaded whole from [`Keyspace::StateKeyIntern`] at open: a room's
    /// distinct keys number in the thousands, and every hot path needs
    /// allocation-free lookup, so the rows live here and fjall is only
    /// touched for the rows a batch newly allocates.
    state_table: Arc<MemStateKeyTable>,
    /// Holds a drain through journal insertion so another room cannot
    /// persist nodes before the batch carrying their intern rows.
    intern_drain: Mutex<()>,
    /// The directory the store was opened at.
    ///
    /// Kept because the disk-pressure guard measures the filesystem
    /// that holds the store, and the engine does not hand its path back.
    path: PathBuf,
    /// The disk-pressure guard (#891): the free-space levels the server
    /// set after open, and the last reading taken against them.
    disk_guard: DiskGuard,
}

/// Guard for the thread [`FjallStore::spawn_periodic_sync`] starts.
///
/// Dropping it stops the thread and syncs once more, so a clean shutdown
/// under `relaxed` loses nothing.
pub struct PeriodicSync {
    stop: Option<std::sync::mpsc::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
    store: std::sync::Weak<FjallStore>,
}

impl Drop for PeriodicSync {
    fn drop(&mut self) {
        drop(self.stop.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        if let Some(store) = self.store.upgrade() {
            let _ = store.relaxed_tick();
        }
    }
}

/// Newly allocated intern-table pairs as batch rows (#79).
///
/// Pure: the drain already happened in [`Store::commit_state_deferred`], and
/// this only encodes. One row per pair, keyed by
/// [`spindle_core::keys::state_key_intern`].
#[must_use]
pub fn encode_intern_rows(pairs: &[spindle_core::AllocRecord]) -> Vec<Record> {
    pairs
        .iter()
        .map(|(id, (event_type, state_key))| {
            (
                state_key_intern(*id),
                encode_intern_pair(event_type, state_key),
            )
        })
        .collect()
}

impl FjallStore {
    /// A [`LogReader`] over this store for one room: how a windowed
    /// [`RoomLog`] reads back the entries its resident index no longer
    /// holds (#816).
    #[must_use]
    pub fn log_reader(self: &Arc<Self>, room_id: &str) -> Arc<dyn LogReader> {
        Arc::new(crate::log_reader::StoreLogReader::new(
            Arc::clone(self),
            room_id.to_owned(),
        ))
    }

    /// `(fsyncs performed, commits that rode somebody else's fsync)` in
    /// `Durability::Group`.
    ///
    /// The second over the first is the coalescing factor. It is 0 whenever
    /// commits never overlap — which is a fact about the caller's
    /// concurrency, not about this store, and the only way to tell a server
    /// that cannot coalesce from a workload that has nothing to coalesce.
    #[must_use]
    pub fn group_commits(&self) -> (u64, u64) {
        self.group.counters()
    }

    /// Batches journalled since this store was opened.
    ///
    /// Monotonic. Two readings that differ mean a write landed in between,
    /// which is how an append path knows a sync is owed -- see the field.
    #[must_use]
    pub fn journalled(&self) -> u64 {
        self.journalled.load(Ordering::Relaxed)
    }

    /// Point reads served since this store was opened.
    ///
    /// Monotonic and never reset: a caller measures a span by subtracting
    /// two readings, which composes under concurrency in a way a resettable
    /// counter does not.
    #[must_use]
    pub fn reads(&self) -> u64 {
        self.reads.load(Ordering::Relaxed)
    }

    /// Rows returned by prefix scans since this store was opened.
    ///
    /// Counted as rows rather than scans because that is the cost: one scan
    /// returning ten thousand rows is not one unit of work.
    #[must_use]
    pub fn scanned(&self) -> u64 {
        self.scanned.load(Ordering::Relaxed)
    }

    /// Rows written since this store was opened, counting a delete as a
    /// write because that is what it is on an LSM tree: a tombstone is a
    /// row, and it is merged and compacted like any other.
    ///
    /// The counterpart to [`Self::reads`], and for the same reason -- a
    /// claim about how much a path writes is testable by subtracting two
    /// readings, where a claim about how long it takes is not (#33).
    #[must_use]
    pub fn written(&self) -> u64 {
        self.written.load(Ordering::Relaxed)
    }

    /// Disk barriers -- fsyncs -- this store has performed since open, of
    /// every durability: the grouped ones counted once per sync led, not
    /// once per commit that rode it.
    ///
    /// A barrier costs more than anything else a request can do, and on a
    /// shared runner's disk it is the cost a benchmark sees. A path that
    /// should pay none, like a `/sync`, is held to that by subtracting two
    /// readings (#701).
    #[must_use]
    pub fn barriers(&self) -> u64 {
        self.ungrouped_syncs.load(Ordering::Relaxed) + self.group.counters().0
    }

    /// Choose the durability of the operator's `[storage] durability`.
    ///
    /// Call once after open, before serving. Room commits ask for
    /// [`Self::durability`]; every other call site asks for `Group` or
    /// stronger and is held to [`Self::effective`].
    pub fn set_durability(&self, durability: Durability) {
        self.configured
            .store(durability.to_bits(), Ordering::Release);
    }

    /// The configured durability: what a room commit should ask for.
    #[must_use]
    pub fn durability(&self) -> Durability {
        Durability::from_bits(self.configured.load(Ordering::Acquire))
    }

    /// What a call site asking for `requested` actually gets.
    ///
    /// The rule: configuration can strengthen a request, never weaken it.
    /// Under `strict` a `Group` request (tokens, accounts, the signing key,
    /// one-time keys, purge watermarks) becomes `Strict`. Under `relaxed`
    /// that request stays `Group`, because a lost token or key is not a
    /// lost message suffix a client retries. Only a caller that asks for
    /// `Relaxed` itself (room commits under `relaxed`, presence) gets none.
    #[must_use]
    pub fn effective(&self, requested: Durability) -> Durability {
        match (requested, self.durability()) {
            (Durability::Group, Durability::Strict) => Durability::Strict,
            _ => requested,
        }
    }

    /// Bytes the store's files hold on disk: the segments of every
    /// keyspace and the journals.
    ///
    /// The number an operator watches. It falls only when a compaction
    /// rewrites the segments a delete left tombstones in, which is why
    /// [`crate::maintain`] reads it before and after.
    ///
    /// # Errors
    ///
    /// Returns a backend error if the engine cannot total its files.
    pub fn disk_space(&self) -> Result<u64, StoreError> {
        self.db.disk_space().map_err(StoreError::from)
    }

    /// Set the disk-pressure guard's levels (#891): the free bytes on
    /// the disk holding the store below which the guard warns, and
    /// below which it refuses a write before the write reaches the
    /// journal. Zero turns a level off.
    ///
    /// Call once after open, before serving, like
    /// [`Self::set_durability`]. A store nobody calls this on is
    /// unguarded, which is what the offline commands want: `spindle
    /// maintain` runs against a disk that may already be under the
    /// floor, and the space its run returns is the way back over it.
    pub fn set_disk_guard(&self, warn_below_free: u64, refuse_below_free: u64) {
        self.disk_guard
            .set_levels(warn_below_free, refuse_below_free);
    }

    /// The disk pressure of the last measurement the guard took: on a
    /// write, or from [`Self::measure_disk_pressure`].
    #[must_use]
    pub fn disk_pressure(&self) -> DiskPressure {
        self.disk_guard.pressure()
    }

    /// Measure the store's disk now, record the reading, and return
    /// the pressure it puts the store under.
    ///
    /// For a watcher that reports pressure while the server is quiet:
    /// a reading taken only on writes says nothing about a disk that
    /// filled while nothing was writing, which is when the operator
    /// most needs to hear it.
    #[must_use]
    pub fn measure_disk_pressure(&self) -> DiskPressure {
        self.disk_guard.measure(&self.path)
    }

    /// Refuse the write that is about to journal when the guard's
    /// reading is under its floor. See [`crate::disk_guard`].
    fn check_disk_guard(&self) -> Result<(), StoreError> {
        self.disk_guard.check(&self.path)
    }

    /// Merge every segment into as few as the engine makes them,
    /// dropping the tombstones deletes left behind, so the bytes they
    /// held return to the filesystem in this call.
    ///
    /// fjall marks `major_compact` `#[doc(hidden)]`. Depending on it is
    /// not the risk [`Self::open_unchecked`] refuses in
    /// `Database::create_or_recover`: that one would change how the
    /// server runs if a patch release altered it, silently, while a
    /// compaction entry point that changed would fail this build before
    /// it could change a store. It blocks until the merge is done. A
    /// serving path may not wait for that, so this is for the offline
    /// commands, and [`crate::maintain`] is the caller.
    ///
    /// # Errors
    ///
    /// Returns a backend error if the compaction fails.
    pub fn compact(&self) -> Result<(), StoreError> {
        self.injected(false)?;
        self.latch(self.partition.major_compact().map_err(StoreError::from))?;
        Ok(())
    }

    /// Journal a finished batch of `rows` operations without syncing it.
    fn finish_batch(&self, batch: fjall::OwnedWriteBatch, rows: usize) -> Result<(), StoreError> {
        // Always `Buffer`: the bytes reach the journal and nothing is synced.
        // Which sync they get -- if any -- is `sync`'s decision.
        self.latch(
            batch
                .durability(Some(PersistMode::Buffer))
                .commit()
                .map_err(StoreError::from),
        )?;
        // Rows, not batches: a batch of a hundred is a hundred rows to
        // merge and compact, and counting it as one would let a path claim
        // it writes less by bundling the same work.
        self.written.fetch_add(rows as u64, Ordering::Relaxed);
        // After the write, so an observer that sees the count move knows the
        // bytes are already journalled and a sync will cover them.
        self.journalled.fetch_add(1, Ordering::Release);
        Ok(())
    }

    /// One tick of the periodic persist `relaxed` relies on: fsync if
    /// anything was journalled since the last tick. Returns whether it did.
    ///
    /// Goes through the group, so a tick that lands beside a commit's sync
    /// shares it. Public so a test can drive a tick without sleeping.
    ///
    /// # Errors
    ///
    /// Returns a backend error if the sync fails.
    pub fn relaxed_tick(&self) -> Result<bool, StoreError> {
        // Read before the sync: a write landing during it is left for the
        // next tick rather than marked covered.
        let seen = self.journalled.load(Ordering::Acquire);
        if seen == self.periodic_seen.load(Ordering::Acquire) {
            return Ok(false);
        }
        self.injected(true)?;
        self.latch(self.group.sync(&self.db, Durability::Group.persist_mode()))?;
        self.periodic_seen.store(seen, Ordering::Release);
        Ok(true)
    }

    /// Run [`Self::relaxed_tick`] every `interval` on a background thread,
    /// so a crash under `relaxed` loses at most that window.
    ///
    /// The thread holds the store weakly: it never keeps a store open. The
    /// returned guard stops the thread when dropped, after one last tick.
    #[must_use]
    pub fn spawn_periodic_sync(self: &Arc<Self>, interval: std::time::Duration) -> PeriodicSync {
        let (stop, wake) = std::sync::mpsc::channel::<()>();
        let store = Arc::downgrade(self);
        let thread = std::thread::Builder::new()
            .name("store-periodic-sync".to_owned())
            .spawn({
                let store = store.clone();
                move || {
                    // Only a timeout means "tick"; a message or a dropped
                    // sender both mean "stop".
                    while let Err(std::sync::mpsc::RecvTimeoutError::Timeout) =
                        wake.recv_timeout(interval)
                    {
                        let Some(store) = store.upgrade() else { break };
                        // A failed sync has latched `accepts_writes` off, which
                        // is where the readiness probe looks.
                        let _ = store.relaxed_tick();
                    }
                }
            })
            .ok();
        PeriodicSync {
            stop: Some(stop),
            thread,
            store,
        }
    }

    /// Pass `result` through, and latch [`Store::accepts_writes`] off if it
    /// is an error.
    fn latch<T>(&self, result: Result<T, StoreError>) -> Result<T, StoreError> {
        if result.is_err() {
            self.write_refused.store(true, Ordering::Release);
        }
        result
    }

    /// Refuse writes from now on, or from the next sync, as a full disk does
    /// once fjall is poisoned. For tests only.
    ///
    /// From the trigger on, every write and every sync fails and latches
    /// [`Store::accepts_writes`] off. That is what fjall does after a write
    /// or a sync fails. A real full disk refuses whichever write does not
    /// fit, and the server tests for #779 and #780 must choose the write.
    #[doc(hidden)]
    pub fn inject_fault(&self, fault: Fault) {
        let state = match fault {
            Fault::Now => FAULT_REFUSING,
            Fault::AtNextSync => FAULT_AT_SYNC,
        };
        self.fault.store(state, Ordering::Release);
    }

    /// Fail, and latch, if [`Self::inject_fault`] refuses this write or
    /// sync. `sync` says whether the caller is a sync, which is what
    /// [`Fault::AtNextSync`] waits for.
    fn injected(&self, sync: bool) -> Result<(), StoreError> {
        let refused = match self.fault.load(Ordering::Acquire) {
            NO_FAULT => false,
            // Whichever sync swaps the state is the first refused one, and
            // a sync that lost the swap is refused after it.
            FAULT_AT_SYNC => {
                sync && self
                    .fault
                    .compare_exchange(
                        FAULT_AT_SYNC,
                        FAULT_REFUSING,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .map_or_else(|now| now == FAULT_REFUSING, |_| true)
            }
            _ => true,
        };
        if refused {
            return self.latch(Err(StoreError::Backend("injected fault".to_owned())));
        }
        Ok(())
    }

    /// Rows written outside any batch since this store was opened.
    ///
    /// The append path's own gate: an event's body, its stream row, its
    /// indexes and its state nodes must land in the entry's batch or not
    /// at all, and a test holds that by asserting this counter does not
    /// move across an append (#84 §4). A row that slips out of the batch
    /// is a row a crash can separate from the entry it belongs to.
    #[must_use]
    pub fn unbatched(&self) -> u64 {
        self.unbatched.load(Ordering::Relaxed)
    }

    /// Open or create a store at `path`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the keyspace cannot be opened.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let store = Self::open_unchecked(path)?;
        store.check_schema()?;
        Ok(store)
    }

    /// Open without checking the schema marker.
    ///
    /// For `spindle migrate` and nothing else. Migration has to read a store
    /// this binary has just refused — that is the situation it exists for —
    /// so it cannot go through the door that does the refusing.
    ///
    /// Every other caller wants [`Self::open`]. Reading a store at an
    /// unknown schema through the ordinary keyspaces is the silent misread
    /// the marker was added to prevent (see [`Self::check_schema`]): a
    /// prefix scan under the wrong version finds nothing and reports an
    /// empty store.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the keyspace cannot be opened.
    pub fn open_unchecked(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        // `Database::open`, not `create_or_recover`: the latter is
        // `#[doc(hidden)]` and documented as fjall's own no-background-threads
        // variant for testing. It happens to be what `open` calls today, and
        // depending on that would make a patch release of the engine a
        // silent change to how this server runs.
        let db = FjallDatabase::open(Config::new(path.as_ref())).map_err(|error| {
            // fjall 3 refuses a store written by fjall 2 outright: the on-disk
            // format changed and there is no in-process upgrade. Its own error
            // says `InvalidVersion(Some(V2))`, which tells an operator that
            // something is wrong and nothing about what to do -- and the thing
            // to do exists, so it is said here.
            if matches!(
                error,
                fjall::Error::InvalidVersion(Some(fjall::FormatVersion::V2))
            ) {
                return StoreError::Backend(format!(
                    "this data directory was written by Spindle's previous \
                     storage engine (fjall 2) and cannot be opened by this \
                     build: the on-disk format changed in fjall 3 and there is \
                     no automatic upgrade. Migrate it with \
                     https://github.com/fjall-rs/migrate-v2-v3 first, or point \
                     [storage] path at an empty directory to start fresh. \
                     ({error})"
                ));
            }
            // fjall 3 also takes an exclusive lock on the directory, which
            // fjall 2 did not. `Locked` therefore has a meaning an operator
            // can act on -- something else already has this store open --
            // and saying so beats the bare word.
            if matches!(error, fjall::Error::Locked) {
                return StoreError::Backend(format!(
                    "this data directory is already open by another process: \
                     Spindle's storage engine allows one writer at a time, so \
                     a command that opens the store directly (backup, restore, \
                     verify-media) cannot run against a directory a server is \
                     serving from. Stop the server first. ({error})"
                ));
            }
            StoreError::from(error)
        })?;
        let partition = db.keyspace("spindle", PartitionCreateOptions::default)?;
        let state_table = Arc::new(Self::load_intern_table(&partition)?);
        Ok(Self {
            reads: AtomicU64::new(0),
            scanned: AtomicU64::new(0),
            written: AtomicU64::new(0),
            unbatched: AtomicU64::new(0),
            ungrouped_syncs: AtomicU64::new(0),
            journalled: AtomicU64::new(0),
            group: GroupCommit::default(),
            configured: AtomicU8::new(Durability::Group.to_bits()),
            periodic_seen: AtomicU64::new(0),
            write_refused: AtomicBool::new(false),
            fault: AtomicU8::new(NO_FAULT),
            db,
            partition,
            state_table,
            intern_drain: Mutex::new(()),
            path: path.as_ref().to_path_buf(),
            disk_guard: DiskGuard::default(),
        })
    }

    /// Read every intern-table row into memory (#79).
    ///
    /// Rows scan in id order, and [`MemStateKeyTable::from_pairs`] refuses
    /// a gap rather than opening onto repointed ids. An undecodable row
    /// refuses the open for the same reason a bad node would: the table
    /// is load-bearing for every state read, and a corrupt entry is a
    /// corrupt trie.
    fn load_intern_table(partition: &FjallPartition) -> Result<MemStateKeyTable, StoreError> {
        let mut pairs = Vec::new();
        for pair in partition.prefix(state_key_intern_prefix()) {
            let (key, value) = pair.into_inner()?;
            let id = key
                .get(2..10)
                .and_then(|bytes| bytes.try_into().ok())
                .map(u64::from_be_bytes)
                .ok_or(CodecError::Truncated)?;
            if id == 0 {
                return Err(StoreError::Codec(CodecError::Malformed(0)));
            }
            pairs.push((id, decode_intern_pair(&value)?));
        }
        MemStateKeyTable::from_pairs(pairs).map_err(StoreError::Backend)
    }

    /// The intern table every snapshot built by this store shares.
    ///
    /// Hand this to [`StateSnapshot::new`](spindle_core::StateSnapshot::new)
    /// wherever a snapshot is built: rooms, import, backfill, tests. A
    /// snapshot built against any other table has different ids for the
    /// same keys, and persisting it here would write nodes this table
    /// cannot resolve.
    #[must_use]
    pub fn state_table(&self) -> Arc<dyn StateKeyTable> {
        Arc::clone(&self.state_table) as Arc<dyn StateKeyTable>
    }

    /// An empty snapshot against this store's table: the one-line form of
    /// `StateSnapshot::new(store.state_table())` at the 20-odd build sites.
    #[must_use]
    pub fn new_state(&self) -> StateSnapshot {
        StateSnapshot::new(self.state_table())
    }

    /// Refuse a store this binary cannot read, and stamp one that has no mark.
    ///
    /// This is the whole reason the marker exists. Every other key carries the
    /// key-schema version in its first byte, which means a binary reading a
    /// store written under a different one scans a prefix that holds nothing
    /// and concludes the store is empty. An empty store is a plausible thing to
    /// find, so nothing about that is reported as an error, and the deployment
    /// starts serving a room whose entire history it simply cannot see. The
    /// marker turns that silence into a refusal.
    fn check_schema(&self) -> Result<(), StoreError> {
        // Before the marker: a restore that did not finish has a valid marker
        // and part of the rows, which is the state that must not be served.
        if self
            .get(&spindle_core::keys::restore_in_progress())?
            .is_some()
        {
            return Err(StoreError::Backend(
                "this store holds the remains of a restore that did not finish; move \
                 the directory aside and restore the backup into an empty one"
                    .to_owned(),
            ));
        }
        let key = store_marker();
        if let Some(raw) = self.get(&key)? {
            let found = SchemaMarker::decode(&raw)?;
            let supported = SchemaMarker::current();
            if found != supported {
                return Err(StoreError::UnsupportedSchema { found, supported });
            }
            return Ok(());
        }
        // No mark: a fresh store, or one written before the marker existed.
        // While there was one derivation, stamping either was correct; since
        // the digest moved to version 2 (#77) the two must be told apart,
        // because a pre-marker store holds node addresses derived the old
        // way and would be misread, not refused, by the check above. A
        // store with any row at all is the old kind, and is refused as the
        // version it can only be.
        if self.holds_anything()? {
            return Err(StoreError::UnsupportedSchema {
                found: SchemaMarker {
                    key_schema: KEY_SCHEMA_VERSION,
                    record: SchemaMarker::current().record,
                    content_digest: 1,
                },
                supported: SchemaMarker::current(),
            });
        }
        self.put(&key, &SchemaMarker::current().encode())
    }

    /// Whether any row at all is stored under the current key schema.
    fn holds_anything(&self) -> Result<bool, StoreError> {
        if let Some(pair) = self.partition.prefix([KEY_SCHEMA_VERSION]).next() {
            let _ = pair.into_inner()?;
            return Ok(true);
        }
        Ok(false)
    }
}

/// The schema versions a store was written under.
///
/// Read before anything else, so it cannot use the record encoding it
/// describes: a fixed few bytes, and those bytes are frozen forever.
///
/// Three versions, because there are three independent ways the stored bytes
/// can change meaning:
///
/// | field | what moving it means |
/// |---|---|
/// | `key_schema` | keys are laid out differently |
/// | `record` | records are encoded differently |
/// | `content_digest` | content addresses are *derived* differently |
///
/// The third was missing until #78. A digest change leaves the key layout and
/// the record encoding untouched, so the marker matched, the store opened, and
/// every node address was wrong — `state_nodes` lookups missing and each
/// entry's recorded `state_root` disagreeing with what recomputing produces,
/// both surfacing far from the cause.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SchemaMarker {
    pub key_schema: u8,
    pub record: u8,
    pub content_digest: u8,
}

impl SchemaMarker {
    #[must_use]
    pub fn current() -> Self {
        Self {
            key_schema: KEY_SCHEMA_VERSION,
            record: RECORD_VERSION,
            content_digest: CONTENT_DIGEST_VERSION,
        }
    }

    #[must_use]
    pub fn encode(self) -> Vec<u8> {
        // A marker version of its own, so even this can change shape -- which
        // is exactly what it was for: adding `content_digest` moved it to 2.
        vec![
            MARKER_VERSION,
            self.key_schema,
            self.record,
            self.content_digest,
        ]
    }

    /// # Errors
    ///
    /// Returns [`CodecError`] if the marker is truncated or of an unknown
    /// marker version.
    pub fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        match bytes {
            [MARKER_VERSION, key_schema, record, content_digest] => Ok(Self {
                key_schema: *key_schema,
                record: *record,
                content_digest: *content_digest,
            }),
            // A marker written before `content_digest` existed. It is read,
            // not refused, because refusing would make this change reject
            // every store already on disk -- the precise outcome the marker
            // exists to prevent, inflicted by the fix for it.
            //
            // Reading it as digest version 1 is sound for the same reason
            // the unmarked arm below stamps rather than guesses: there has
            // only ever been one derivation, so a store written under the
            // old marker was written under that one. The moment a second
            // exists, `current()` names it, this decodes to 1, and the
            // comparison in `check_schema` refuses -- which is the whole
            // point, and it works without rewriting anyone's marker.
            [MARKER_V1, key_schema, record] => Ok(Self {
                key_schema: *key_schema,
                record: *record,
                content_digest: 1,
            }),
            [version, ..] => Err(CodecError::UnsupportedVersion(*version)),
            [] => Err(CodecError::Truncated),
        }
    }
}

/// Version of the marker's own encoding.
///
/// 2 since #78 added `content_digest`. A binary older than that reads a
/// four-byte marker, sees a marker version it does not know, and refuses --
/// which is correct: it cannot check a derivation it has no field for.
const MARKER_VERSION: u8 = 2;

/// The three-byte marker, still readable. See [`SchemaMarker::decode`].
const MARKER_V1: u8 = 1;

fn prefix_ceiling(prefix: &[u8]) -> Option<Vec<u8>> {
    let mut ceiling = prefix.to_vec();
    while let Some(last) = ceiling.pop() {
        if last != u8::MAX {
            ceiling.push(last + 1);
            return Some(ceiling);
        }
    }
    None
}

impl ReadView for FjallStore {
    fn key_table(&self) -> Arc<dyn StateKeyTable> {
        self.state_table.clone()
    }

    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        Ok(self.partition.get(key)?.map(|slice| slice.to_vec()))
    }

    fn scan_prefix(&self, prefix: &[u8]) -> Result<Vec<Record>, StoreError> {
        let mut out = Vec::new();
        for pair in self.partition.prefix(prefix) {
            let (key, value) = pair.into_inner()?;
            out.push((key.to_vec(), value.to_vec()));
        }
        self.scanned.fetch_add(out.len() as u64, Ordering::Relaxed);
        Ok(out)
    }

    fn visit_prefix(&self, prefix: &[u8], visit: &mut RowVisitor<'_>) -> Result<(), StoreError> {
        let mut visited = 0_u64;
        let result = self.partition.prefix(prefix).try_for_each(|pair| {
            let (key, value) = pair.into_inner()?;
            visited += 1;
            visit(&key, &value)
        });
        self.scanned.fetch_add(visited, Ordering::Relaxed);
        result
    }

    fn scan_from(&self, prefix: &[u8], start: &[u8]) -> Result<Vec<Record>, StoreError> {
        let mut out = Vec::new();
        for pair in self.partition.range(start.to_vec()..) {
            let (key, value) = pair.into_inner()?;
            // The range runs to the end of the keyspace, so leaving the
            // prefix is the terminator. Breaking rather than filtering is
            // what makes this cost the tail and not the partition.
            if !key.starts_with(prefix) {
                break;
            }
            out.push((key.to_vec(), value.to_vec()));
        }
        self.scanned.fetch_add(out.len() as u64, Ordering::Relaxed);
        Ok(out)
    }

    fn scan_until(
        &self,
        prefix: &[u8],
        start: &[u8],
        end: &[u8],
    ) -> Result<Vec<Record>, StoreError> {
        let mut out = Vec::new();
        for pair in self.partition.range(start.to_vec()..end.to_vec()) {
            let (key, value) = pair.into_inner()?;
            // The range already stops at `end`; the prefix check is what
            // keeps an `end` above the prefix from walking into the next
            // keyspace.
            if !key.starts_with(prefix) {
                break;
            }
            out.push((key.to_vec(), value.to_vec()));
        }
        self.scanned.fetch_add(out.len() as u64, Ordering::Relaxed);
        Ok(out)
    }

    fn last_before(&self, prefix: &[u8], end: &[u8]) -> Result<Option<Record>, StoreError> {
        if end <= prefix {
            return Ok(None);
        }
        let end = prefix_ceiling(prefix)
            .map_or_else(|| end.to_vec(), |ceiling| ceiling.min(end.to_vec()));
        let Some(pair) = self.partition.range(prefix.to_vec()..end).next_back() else {
            return Ok(None);
        };
        let (key, value) = pair.into_inner()?;
        self.scanned.fetch_add(1, Ordering::Relaxed);
        Ok(key
            .starts_with(prefix)
            .then(|| (key.to_vec(), value.to_vec())))
    }
}

/// A Fjall read snapshot: every read sees the partition as of the sequence
/// number current when it was taken, whatever lands afterwards.
///
/// It carries the partition as well as the snapshot because in fjall 3 a
/// snapshot spans the whole database and each read names the namespace it is
/// reading -- where in fjall 2 the snapshot was taken *from* the partition
/// and remembered it.
pub struct FjallCheckpoint(fjall::Snapshot, FjallPartition, Arc<dyn StateKeyTable>);

impl ReadView for FjallCheckpoint {
    fn key_table(&self) -> Arc<dyn StateKeyTable> {
        self.2.clone()
    }
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self
            .0
            .get(&self.1, key)
            .map_err(|error| StoreError::Backend(error.to_string()))?
            .map(|value| value.to_vec()))
    }

    fn scan_prefix(&self, prefix: &[u8]) -> Result<Vec<Record>, StoreError> {
        let mut out = Vec::new();
        for pair in self.0.prefix(&self.1, prefix) {
            let (key, value) = pair
                .into_inner()
                .map_err(|error| StoreError::Backend(error.to_string()))?;
            out.push((key.to_vec(), value.to_vec()));
        }
        Ok(out)
    }

    fn visit_prefix(&self, prefix: &[u8], visit: &mut RowVisitor<'_>) -> Result<(), StoreError> {
        self.0.prefix(&self.1, prefix).try_for_each(|pair| {
            let (key, value) = pair
                .into_inner()
                .map_err(|error| StoreError::Backend(error.to_string()))?;
            visit(&key, &value)
        })
    }

    fn scan_from(&self, prefix: &[u8], start: &[u8]) -> Result<Vec<Record>, StoreError> {
        let mut out = Vec::new();
        for pair in self.0.range(&self.1, start.to_vec()..) {
            let (key, value) = pair
                .into_inner()
                .map_err(|error| StoreError::Backend(error.to_string()))?;
            if !key.starts_with(prefix) {
                break;
            }
            out.push((key.to_vec(), value.to_vec()));
        }
        Ok(out)
    }

    fn scan_until(
        &self,
        prefix: &[u8],
        start: &[u8],
        end: &[u8],
    ) -> Result<Vec<Record>, StoreError> {
        let mut out = Vec::new();
        for pair in self.0.range(&self.1, start.to_vec()..end.to_vec()) {
            let (key, value) = pair
                .into_inner()
                .map_err(|error| StoreError::Backend(error.to_string()))?;
            if !key.starts_with(prefix) {
                break;
            }
            out.push((key.to_vec(), value.to_vec()));
        }
        Ok(out)
    }

    fn last_before(&self, prefix: &[u8], end: &[u8]) -> Result<Option<Record>, StoreError> {
        if end <= prefix {
            return Ok(None);
        }
        let end = prefix_ceiling(prefix)
            .map_or_else(|| end.to_vec(), |ceiling| ceiling.min(end.to_vec()));
        let Some(pair) = self.0.range(&self.1, prefix.to_vec()..end).next_back() else {
            return Ok(None);
        };
        let (key, value) = pair
            .into_inner()
            .map_err(|error| StoreError::Backend(error.to_string()))?;
        Ok(key
            .starts_with(prefix)
            .then(|| (key.to_vec(), value.to_vec())))
    }
}

impl Store for FjallStore {
    fn accepts_writes(&self) -> bool {
        !self.write_refused.load(Ordering::Acquire)
    }

    fn commit_state_deferred(
        &self,
        writes: &[Record],
        table: &Arc<dyn StateKeyTable>,
    ) -> Result<(), StoreError> {
        if !Arc::ptr_eq(table, &self.key_table()) {
            return Err(StoreError::ForeignStateTable);
        }
        let _guard = self
            .intern_drain
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut batch = writes.to_vec();
        batch.extend(encode_intern_rows(&table.take_allocated()));
        self.commit_deferred(&batch)
    }

    fn put(&self, key: &[u8], value: &[u8]) -> Result<(), StoreError> {
        self.injected(false)?;
        self.check_disk_guard()?;
        self.latch(self.partition.insert(key, value).map_err(StoreError::from))?;
        self.written.fetch_add(1, Ordering::Relaxed);
        self.unbatched.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn flush_to_segments(&self) -> Result<(), StoreError> {
        // `_and_wait`: the point is that the segment exists when this
        // returns. The non-waiting variant queues the rotation, which for a
        // fixture generator means writing the directory before the segment
        // it is supposed to contain.
        self.injected(false)?;
        self.latch(
            self.partition
                .rotate_memtable_and_wait()
                .map_err(StoreError::from),
        )?;
        Ok(())
    }

    fn delete(&self, key: &[u8]) -> Result<(), StoreError> {
        self.injected(false)?;
        self.check_disk_guard()?;
        self.latch(self.partition.remove(key).map_err(StoreError::from))?;
        self.written.fetch_add(1, Ordering::Relaxed);
        self.unbatched.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn delete_batch(&self, keys: &[Vec<u8>]) -> Result<(), StoreError> {
        self.injected(false)?;
        self.check_disk_guard()?;
        let mut batch = self.db.batch();
        for key in keys {
            batch.remove(&self.partition, key.as_slice());
        }
        self.latch(
            batch
                .durability(Some(PersistMode::Buffer))
                .commit()
                .map_err(StoreError::from),
        )?;
        self.written.fetch_add(keys.len() as u64, Ordering::Relaxed);
        // A journalled write nobody has synced: `flush` owes the barrier.
        self.journalled.fetch_add(1, Ordering::Release);
        Ok(())
    }

    fn snapshot(&self) -> Option<Box<dyn ReadView + '_>> {
        // `Keyspace::instant`, not `Partition::snapshot`. The latter reads the
        // raw sequence counter, which a batch commit bumps *before* inserting
        // its items; a snapshot taken in that window sees the batch half
        // applied. `instant` returns `visible_seqno`, which is published only
        // once every item has landed, so a batch is all-or-nothing to a reader
        // exactly as it is to a crash.
        Some(Box::new(FjallCheckpoint(
            self.db.snapshot(),
            self.partition.clone(),
            self.state_table.clone(),
        )))
    }

    fn commit(&self, writes: &[Record], durability: Durability) -> Result<(), StoreError> {
        self.commit_deferred(writes)?;
        self.sync(durability)
    }

    fn commit_deferred(&self, writes: &[Record]) -> Result<(), StoreError> {
        self.injected(false)?;
        self.check_disk_guard()?;
        let mut batch = self.db.batch();
        for (key, value) in writes {
            batch.insert(&self.partition, key.as_slice(), value.as_slice());
        }
        self.finish_batch(batch, writes.len())
    }

    fn commit_ops_deferred(&self, ops: &[BatchOp]) -> Result<(), StoreError> {
        self.injected(false)?;
        self.check_disk_guard()?;
        let mut batch = self.db.batch();
        for op in ops {
            match op {
                BatchOp::Put(key, value) => {
                    batch.insert(&self.partition, key.as_slice(), value.as_slice());
                }
                BatchOp::Delete(key) => batch.remove(&self.partition, key.as_slice()),
            }
        }
        self.finish_batch(batch, ops.len())
    }

    fn sync(&self, durability: Durability) -> Result<(), StoreError> {
        let durability = self.effective(durability);
        // Every arm takes its syscall from `persist_mode`, so that mapping
        // stays the one place the modes are defined and
        // `durability_modes_map_to_distinct_syscalls` keeps pinning
        // something real.
        let mode = durability.persist_mode();
        self.injected(true)?;
        match durability {
            // `Buffer` is the absence of a barrier, and the bytes are already
            // in the journal. A promise not to sync now, kept.
            Durability::Relaxed => Ok(()),
            // Not coalesced: `strict` exists for deployments that want the
            // barrier they asked for, not the cheapest correct one.
            Durability::Strict => {
                self.ungrouped_syncs.fetch_add(1, Ordering::Relaxed);
                self.latch(self.db.persist(mode).map_err(StoreError::from))
            }
            // Take the next sync going -- ours to lead if nobody else is
            // already running one. The group hands the leader's failure to
            // every follower, so each of them latches too.
            Durability::Group => self.latch(self.group.sync(&self.db, mode)),
        }
    }

    fn flush(&self) -> Result<(), StoreError> {
        self.injected(true)?;
        self.ungrouped_syncs.fetch_add(1, Ordering::Relaxed);
        self.latch(
            self.db
                .persist(PersistMode::SyncAll)
                .map_err(StoreError::from),
        )
    }
}

#[cfg(test)]
mod group_commit_tests {
    use std::sync::Arc;
    use std::sync::mpsc;

    use super::{GroupCommit, StoreError};

    /// At concurrency 1 there is nothing to coalesce, so the writer syncs on
    /// arrival. This is the property a timer-based window would destroy: it
    /// would make a quiet server wait `T` for company that never comes.
    #[test]
    fn a_lone_writer_syncs_immediately() {
        let group = GroupCommit::default();
        group.sync_with(|| Ok(())).unwrap();
        assert_eq!(group.counters(), (1, 0), "one sync led, nobody rode it");
    }

    /// Sequential writers each get their own sync: the second writer's bytes
    /// reached the journal after the first sync finished, so that sync cannot
    /// have covered them.
    #[test]
    fn sequential_writers_do_not_share_a_sync() {
        let group = GroupCommit::default();
        group.sync_with(|| Ok(())).unwrap();
        group.sync_with(|| Ok(())).unwrap();
        assert_eq!(group.counters(), (2, 0));
    }

    /// The win: writers that pile up during one sync are satisfied by a
    /// single sync between them, not one each.
    ///
    /// They cannot ride the sync already running -- it may have started
    /// before their bytes reached the journal -- so they share the *next*
    /// ticket, one of them leads it, and the rest return on that. Five
    /// writers therefore cost one fsync, and the ratio only improves as more
    /// arrive within a sync's duration. That is the whole mechanism: without
    /// it these six commits are six fsyncs.
    #[test]
    fn writers_piling_up_during_a_sync_share_one() {
        let group = Arc::new(GroupCommit::default());
        let (entered, inside) = mpsc::channel();
        let (release, held) = mpsc::channel::<()>();

        let leader = {
            let group = Arc::clone(&group);
            std::thread::spawn(move || {
                group
                    .sync_with(|| {
                        entered.send(()).unwrap();
                        held.recv().unwrap();
                        Ok(())
                    })
                    .unwrap();
            })
        };
        // The leader is now inside the fsync with `running` set.
        inside.recv().unwrap();

        let waiting: Vec<_> = (0..5)
            .map(|_| {
                let group = Arc::clone(&group);
                std::thread::spawn(move || group.sync_with(|| Ok(())).unwrap())
            })
            .collect();

        // `joined` is incremented under the lock immediately before parking,
        // and the waiter holds the lock until `wait` releases it -- so
        // observing 5 proves all five are parked rather than about to lead.
        while group.counters().1 < 5 {
            std::thread::yield_now();
        }
        release.send(()).unwrap();

        leader.join().unwrap();
        for writer in waiting {
            writer.join().unwrap();
        }
        assert_eq!(
            group.counters().0,
            2,
            "six commits cost two fsyncs: the leader's, and one shared by \
             the five that arrived while it ran"
        );
    }

    /// The safety property, and the reason `next` is bumped when the leader
    /// seals rather than when it finishes: a writer whose bytes landed
    /// *during* a sync must not be told that sync made them durable.
    ///
    /// Unobservable against a real fsync, which is over before a test can
    /// arrange to be inside it -- which is why `sync_with` exists.
    #[test]
    fn a_writer_arriving_mid_sync_waits_for_the_next_one() {
        let group = Arc::new(GroupCommit::default());
        let (entered, inside) = mpsc::channel();
        let (release, held) = mpsc::channel::<()>();

        let leader = {
            let group = Arc::clone(&group);
            std::thread::spawn(move || {
                group
                    .sync_with(|| {
                        entered.send(()).unwrap();
                        held.recv().unwrap();
                        Ok(())
                    })
                    .unwrap();
            })
        };
        inside.recv().unwrap();

        // A writer arriving now claims the *following* sync, so once the
        // leader's completes it still has to lead one of its own.
        let latecomer = {
            let group = Arc::clone(&group);
            std::thread::spawn(move || group.sync_with(|| Ok(())).unwrap())
        };
        while group.counters().1 < 1 {
            std::thread::yield_now();
        }
        release.send(()).unwrap();

        leader.join().unwrap();
        latecomer.join().unwrap();
        assert_eq!(
            group.counters().0,
            2,
            "the latecomer led its own sync rather than riding one that \
             started before its bytes were in the journal"
        );
    }

    /// A failed sync satisfies nobody. The next writer performs a real one
    /// rather than reading a success off the failure.
    #[test]
    fn a_failed_sync_does_not_count_as_done() {
        let group = GroupCommit::default();
        let failed = group.sync_with(|| Err(StoreError::Backend("disk".to_owned())));
        assert!(failed.is_err());

        let mut ran = false;
        group
            .sync_with(|| {
                ran = true;
                Ok(())
            })
            .unwrap();
        assert!(ran, "the next writer must fsync rather than inherit an Ok");
    }
}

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
        (
            spindle_core::keys::event_position(room_id, entry.event_id.as_str()),
            entry.li.get().to_be_bytes().to_vec(),
        )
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
        let Some((mut restore, mut profile)) = self.stream_records(true)? else {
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
        let Some((mut restore, mut profile)) = self.stream_records(false)? else {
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

/// A storage failure.
#[derive(Debug)]
pub enum StoreError {
    /// The backend failed.
    Backend(String),
    /// A record could not be read.
    Codec(CodecError),
    /// Records could not be replayed into a log.
    Restore(RestoreError),
    /// The store was written under a schema this binary does not speak.
    ///
    /// Refusing is the point: the alternative is scanning a prefix that holds
    /// nothing and reporting an empty store.
    UnsupportedSchema {
        found: SchemaMarker,
        supported: SchemaMarker,
    },
    /// The entry's materialized state is no longer held in memory.
    ///
    /// Only [`RoomStore::save`] can raise this, and only for a room long enough
    /// to have evicted state it is being asked to rewrite wholesale. Use
    /// [`RoomStore::commit_entry`] per append instead, which is the serving
    /// path and never needs more than the entry it is writing.
    StateNotResident { li: i64 },
    /// The log was built against a different intern table than this store.
    ///
    /// Persisting it would write nodes whose ids name the log's numbering
    /// into a keyspace numbered by the store's: same ids, different pairs,
    /// and whichever row lands last wins while the other state silently
    /// loses slots. Refusing is the whole fix -- build the log against
    /// [`ReadView::key_table`] of the store it will be saved to, or rebase
    /// it with [`StateSnapshot::with_table`] at the handoff.
    ForeignStateTable,
    /// The disk holding the store is under the free-space floor the
    /// disk-pressure guard was set with (#891), so the write was
    /// refused before it reached the journal.
    ///
    /// Deliberately not the engine's refusal: nothing failed and
    /// nothing latched, so this is not the state
    /// [`Store::accepts_writes`] reports. Freeing space is the whole
    /// remedy, and the next write after it succeeds in this process.
    DiskPressure {
        /// Free bytes the guard's measurement found.
        free_bytes: u64,
        /// The floor the measurement was under.
        floor_bytes: u64,
    },
}

impl From<fjall::Error> for StoreError {
    fn from(error: fjall::Error) -> Self {
        Self::Backend(error.to_string())
    }
}

impl From<CodecError> for StoreError {
    fn from(error: CodecError) -> Self {
        Self::Codec(error)
    }
}

impl From<RestoreError> for StoreError {
    fn from(error: RestoreError) -> Self {
        Self::Restore(error)
    }
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Backend(message) => write!(formatter, "storage backend failed: {message}"),
            Self::Codec(error) => write!(formatter, "unreadable record: {error:?}"),
            Self::Restore(error) => write!(formatter, "could not replay log: {error:?}"),
            // All three versions, not two. A `content_digest`-only
            // mismatch printed through the old two-field message showed the
            // operator two identical-looking version pairs and no reason for
            // the refusal -- and that field is the one whose mismatch is
            // hardest to diagnose from anywhere else (#78).
            //
            // The remedy is named here rather than left to the reader: this
            // string is the entire interface between a store that will not
            // open and the person who has to decide what to do about it.
            Self::UnsupportedSchema { found, supported } => {
                write!(
                    formatter,
                    "store was written at key schema {}/record {}/digest {}, \
                     this binary speaks {}/{}/{}",
                    found.key_schema,
                    found.record,
                    found.content_digest,
                    supported.key_schema,
                    supported.record,
                    supported.content_digest,
                )?;
                // A digest change moves every content address, and nothing
                // rewrites those in place: the remedy is a different one and
                // saying `spindle migrate` would send the operator somewhere
                // that cannot help.
                if found.content_digest == supported.content_digest {
                    write!(
                        formatter,
                        "; run `spindle migrate <config>` to move the store \
                         forward, after taking a backup"
                    )
                } else {
                    write!(
                        formatter,
                        "; content addresses are derived differently under \
                         digest {}, and there is no in-place migration for \
                         that: keep this store for a binary of its own \
                         version, and start a new one",
                        supported.content_digest
                    )
                }
            }
            Self::StateNotResident { li } => write!(
                formatter,
                "state for li {li} has been evicted; use commit_entry per append"
            ),
            Self::ForeignStateTable => write!(
                formatter,
                "log was built against another store's intern table; save it to its own store"
            ),
            Self::DiskPressure {
                free_bytes,
                floor_bytes,
            } => write!(
                formatter,
                "the disk holding the store has {free_bytes} bytes free, under the \
                 {floor_bytes}-byte floor of the disk-pressure guard: the write was \
                 refused before it reached the journal; free space on that disk (or \
                 lower [storage] disk_refuse_free_bytes) and writes resume; reads \
                 are unaffected"
            ),
        }
    }
}

impl std::error::Error for StoreError {}

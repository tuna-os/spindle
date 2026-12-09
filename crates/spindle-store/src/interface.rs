//! The storage contract: [`ReadView`], [`Store`] and their support types.
//!
//! Nothing here names a backend.

use crate::codec::{CodecError, decode_intern_pair};
use crate::error::StoreError;
use crate::fjall_store::encode_intern_rows;
use fjall::PersistMode;
use spindle_core::{StateKeyTable, keys::state_key_intern_prefix};
use std::sync::Arc;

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
    /// Concurrent commits share one fsync: `GroupCommit` (in the `group_commit` module) is SPEC §8.3's
    /// batch, with no `N`/`T` constants -- the first writer syncs at once and
    /// those who arrive meanwhile ride the next sync.
    #[default]
    Group,
    /// `relaxed`: the write reaches the OS page cache and is fsynced later.
    Relaxed,
}

impl Durability {
    pub(crate) const fn to_bits(self) -> u8 {
        match self {
            Self::Strict => 0,
            Self::Group => 1,
            Self::Relaxed => 2,
        }
    }

    pub(crate) const fn from_bits(bits: u8) -> Self {
        match bits {
            0 => Self::Strict,
            2 => Self::Relaxed,
            _ => Self::Group,
        }
    }

    pub(crate) fn persist_mode(self) -> PersistMode {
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

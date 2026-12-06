//! `spindle maintain`: the collection and the compaction, in one run
//! (#891).
//!
//! [`crate::gc`] frees the state-trie nodes no stored root reaches, but
//! freeing a row is not returning its bytes. A delete leaves a tombstone
//! in the segment that holds the row, and the segment keeps its size
//! until a compaction rewrites it without the dead rows. The engine
//! compacts on its own schedule while a server runs, so a store that is
//! only ever collected offline and then left alone can hold its freed
//! bytes for as long as it stays stopped -- and an operator who runs
//! `spindle gc` and then measures the directory sees a command that
//! changed nothing.
//!
//! A maintenance run is the whole sequence, in order: measure the disk,
//! collect with the caller's options, move what the sweep wrote into
//! segments ([`Store::flush_to_segments`]), compact
//! ([`FjallStore::compact`]), and measure again. The report carries both
//! measurements and the collection's own, so one run says what it freed
//! and what that returned.
//!
//! **Offline, like the collection.** The run opens the store directly
//! and the engine's directory lock is what guarantees no server is
//! writing; the collector's module docs give the race that makes that
//! non-negotiable. Nothing here is a background task, and nothing here
//! runs on a serving path: a compaction blocks until it is done.

use crate::gc::{GcError, GcOptions, GcReport, collect_state_nodes_with};
use crate::{FjallStore, Store, StoreError};

/// What one maintenance run found, removed and returned.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MaintainReport {
    /// The collection's report: what it marked and what it swept.
    pub gc: GcReport,
    /// Bytes the store's files held when the run opened it.
    pub disk_before: u64,
    /// Bytes the store's files held when the run finished. On a dry run
    /// nothing was deleted or compacted, so this equals
    /// [`Self::disk_before`] as measured -- the second reading of an
    /// unchanged store.
    pub disk_after: u64,
}

impl MaintainReport {
    /// Bytes the run returned to the filesystem: what the second
    /// measurement is short of the first. Never negative -- a store
    /// whose journals grew during the run reports zero, not a debt.
    #[must_use]
    pub fn returned(&self) -> u64 {
        self.disk_before.saturating_sub(self.disk_after)
    }
}

/// Why a maintenance run stopped.
#[derive(Debug)]
pub enum MaintainError {
    /// The collection stopped before sweeping; the store is as it was,
    /// and no compaction ran.
    Gc(GcError),
    /// The backend failed outside the collection: measuring the disk,
    /// flushing the sweep into segments, or compacting.
    Store(StoreError),
}

impl std::fmt::Display for MaintainError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Gc(error) => write!(formatter, "{error}"),
            Self::Store(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for MaintainError {}

impl From<GcError> for MaintainError {
    fn from(error: GcError) -> Self {
        Self::Gc(error)
    }
}

impl From<StoreError> for MaintainError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

/// Collect the store's unreachable state nodes, then compact so the
/// freed bytes return in the same run.
///
/// With `dry_run` the collection counts what it would sweep and the run
/// stops there: nothing is deleted, nothing is flushed or compacted,
/// and the report's two disk measurements are of the unchanged store.
///
/// The caller must hold the store exclusively (see the module docs).
///
/// # Errors
///
/// [`MaintainError::Gc`] when the collection refuses or fails -- the
/// store is untouched and no compaction ran. [`MaintainError::Store`]
/// when measuring, flushing or compacting fails; the collection may
/// already have swept in that case, which is safe to leave: the swept
/// rows were unreachable, and a later run compacts again.
pub fn maintain(
    store: &FjallStore,
    dry_run: bool,
    options: &GcOptions,
) -> Result<MaintainReport, MaintainError> {
    let disk_before = store.disk_space()?;
    let gc = collect_state_nodes_with(store, dry_run, options)?;
    if !dry_run {
        // The sweep's deletes sit in the journal and the memtable.
        // Segments are all a compaction can rewrite, so the deletes have
        // to become segments first or the compaction merges a store
        // that does not yet show them.
        Store::flush_to_segments(store)?;
        store.compact()?;
    }
    let disk_after = store.disk_space()?;
    Ok(MaintainReport {
        gc,
        disk_before,
        disk_after,
    })
}

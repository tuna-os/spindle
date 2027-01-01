//! The fjall backend: [`FjallStore`], [`FjallCheckpoint`] and [`SchemaMarker`].

use crate::DiskPressure;
use crate::codec::{CodecError, RECORD_VERSION, decode_intern_pair, encode_intern_pair};
use crate::disk_guard::DiskGuard;
use crate::error::StoreError;
use crate::group_commit::GroupCommit;
use crate::interface::{BatchOp, Durability, ReadView, Record, RowVisitor, Store};
use crate::journal_sync::JournalSync;
use fjall::{
    Database as FjallDatabase, Keyspace as FjallPartition,
    KeyspaceCreateOptions as PartitionCreateOptions, PersistMode, Readable,
};
use spindle_core::{
    CONTENT_DIGEST_VERSION, LogReader, MemStateKeyTable, StateKeyTable, StateSnapshot,
    keys::{KEY_SCHEMA_VERSION, state_key_intern, state_key_intern_prefix, store_marker},
};
use std::ops::Bound;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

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
    /// Everything after this many more writes, a batch being one write. The
    /// process that was killed between two of them.
    AfterWrites(u64),
}

/// Journal bytes past which a flush also deletes the journal.
///
/// The engine starts a new journal, and so can delete the old one, on a flush
/// that finds it longer than 64 MB. A new journal is allocated at 64 MiB, so
/// a file larger than that is one that was written past both.
const JOURNAL_ROTATES_BYTES: u64 = 64 * 1024 * 1024;

/// Unmerged segments at which the engine starts a compaction (its default,
/// which [`FjallStore`] does not change).
const COMPACTION_TRIGGER: usize = 4;

const NO_FAULT: u8 = 0;
const FAULT_AT_SYNC: u8 = 1;
const FAULT_REFUSING: u8 = 2;
const FAULT_AFTER_WRITES: u8 = 3;

/// A Fjall-backed store.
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
    /// Prefix scans opened, whatever they returned. Apart from `scanned`,
    /// because a scan that finds nothing still seeks every level of the
    /// tree, and counts as no rows at all.
    scans: AtomicU64,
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
    /// What [`Self::inject_fault`] armed: [`NO_FAULT`], [`FAULT_AT_SYNC`],
    /// [`FAULT_AFTER_WRITES`] or [`FAULT_REFUSING`].
    fault: AtomicU8,
    /// The writes [`FAULT_AFTER_WRITES`] still lets through. Signed, so that
    /// two writes that race past the last one are both refused.
    fault_after: AtomicI64,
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
    /// How to run a sync. See [`FjallStore::run_waits_in`].
    waits: OnceLock<RunWait>,
    /// How a grouped sync reaches the disk.
    journal: JournalSync,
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

/// Runs a sync for the store: [`FjallStore::run_waits_in`].
pub type RunWait = fn(&mut dyn FnMut());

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

    /// Scans opened since this store was opened, of a prefix or of a range
    /// in one, those that found nothing included.
    #[must_use]
    pub fn scans(&self) -> u64 {
        self.scans.load(Ordering::Relaxed)
    }

    /// The first `limit` rows whose key starts with `prefix` and sorts at or
    /// after `start`, in key order.
    ///
    /// [`ReadView::scan_from`] that stops at a page. For a queue read from
    /// the front: a scan from the start of its prefix steps over the marker
    /// of every row ever deleted there, until a compaction removes them, and
    /// a caller who knows where the first row left is can start at it.
    ///
    /// # Errors
    ///
    /// Returns a backend error if the read fails.
    pub fn page_from(
        &self,
        prefix: &[u8],
        start: &[u8],
        limit: usize,
    ) -> Result<Vec<Record>, StoreError> {
        self.scans.fetch_add(1, Ordering::Relaxed);
        // Ended at the prefix's own end, not at the first row past it: with
        // nothing left here that row can be behind the markers of every
        // queue that sorts after this one.
        let start = start.max(prefix).to_vec();
        let end = match prefix_ceiling(prefix) {
            Some(end) if end <= start => return Ok(Vec::new()),
            Some(end) => Bound::Excluded(end),
            None => Bound::Unbounded,
        };
        let mut out = Vec::new();
        for pair in self
            .partition
            .range((Bound::Included(start), end))
            .take(limit)
        {
            let (key, value) = pair.into_inner()?;
            if !key.starts_with(prefix) {
                break;
            }
            out.push((key.to_vec(), value.to_vec()));
        }
        self.scanned.fetch_add(out.len() as u64, Ordering::Relaxed);
        Ok(out)
    }

    /// Up to `limit` rows with keys in `start..=end`, from `start`
    /// upwards, or from `end` downwards when `reverse` is set.
    ///
    /// Both keys must share the caller's prefix; the range then cannot
    /// leave it.
    pub(crate) fn scan_limited(
        &self,
        start: &[u8],
        end: &[u8],
        limit: usize,
        reverse: bool,
    ) -> Result<Vec<Record>, StoreError> {
        let mut range = self.partition.range(start.to_vec()..=end.to_vec());
        let mut out = Vec::new();
        while out.len() < limit {
            let next = if reverse {
                range.next_back()
            } else {
                range.next()
            };
            let Some(pair) = next else {
                break;
            };
            let (key, value) = pair.into_inner()?;
            out.push((key.to_vec(), value.to_vec()));
        }
        self.scanned.fetch_add(out.len() as u64, Ordering::Relaxed);
        Ok(out)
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

    /// Refuse a key the engine cannot hold, before the engine sees it.
    ///
    /// fjall journals a single write before its memtable checks the key,
    /// and that check is an assertion made with the journal locked. A key
    /// that failed it would leave a misshapen record behind and poison the
    /// lock, so every later write in the process would fail. Keys carry
    /// identifiers that peers and clients choose, so this is input.
    fn check_key(key: &[u8]) -> Result<(), StoreError> {
        if key.is_empty() || u16::try_from(key.len()).is_err() {
            return Err(StoreError::KeyLength { len: key.len() });
        }
        Ok(())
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

    /// Bytes the journal files take on disk.
    ///
    /// # Errors
    ///
    /// Returns a backend error if a file cannot be measured.
    pub fn journal_bytes(&self) -> Result<u64, StoreError> {
        Ok(self.db.journal_disk_space()?)
    }

    /// Turn a long journal into a segment, so the next open does not replay
    /// it. Returns whether it did.
    ///
    /// An open replays the journal row by row before the server can answer
    /// anything. Rows already in a segment are read and looked up too, only
    /// not inserted, which is most of the cost: what helps is the journal
    /// being deleted. The engine does that by itself on the first memtable
    /// flush past 64 MB, and one that comes just short of it leaves the
    /// journal to grow to twice that. This brings the flush forward.
    ///
    /// It does nothing when the journal is too short to be deleted
    /// ([`JOURNAL_ROTATES_BYTES`]), or when one more segment would start a
    /// compaction: the close would have to wait for that, and it can rewrite
    /// hundreds of megabytes. The next flush while serving starts it
    /// instead, in the background.
    ///
    /// Only ever an optimisation. The engine deletes the journal after the
    /// segment that replaces it is durable, so a process killed in here, a
    /// full disk or a `false` leaves a store that opens as it does without
    /// this call.
    ///
    /// It waits for the segment for `limit` at most, and polls rather than
    /// calling the engine's own wait: that one never returns if the thread
    /// writing the segment has failed. Call it with no other writer left.
    ///
    /// # Errors
    ///
    /// Returns a backend error, or the disk guard's refusal, if the flush
    /// cannot start.
    pub fn flush_for_close(&self, limit: std::time::Duration) -> Result<bool, StoreError> {
        if self.journal_bytes()? <= JOURNAL_ROTATES_BYTES
            || !self.accepts_writes()
            || self.partition.l0_table_count() + 1 >= COMPACTION_TRIGGER
        {
            return Ok(false);
        }
        // The engine takes the journal's length from the file's offset, and
        // the offset of a journal it reopened is zero until something is
        // appended. So append something: the marker, unchanged. Going
        // through `put` also asks the disk guard for the room.
        self.put(&store_marker(), &SchemaMarker::current().encode())?;
        self.latch(self.partition.rotate_memtable().map_err(StoreError::from))?;
        let deadline = std::time::Instant::now() + limit;
        while self.partition.sealed_memtable_count() > 0 {
            if std::time::Instant::now() >= deadline {
                return Ok(false);
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        Ok(true)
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
        self.latch(self.group_sync())?;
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

    /// Run every sync inside `runner`.
    ///
    /// A sync takes as long as the disk does and happens on whatever thread
    /// asked, which in a server is an async worker, and there are only as
    /// many of those as cores. The store has no runtime to tell, so whoever
    /// owns one says here how to tell it. `runner` must call its argument
    /// exactly once, on the calling thread, before it returns.
    ///
    /// The first call wins. A store nobody calls this on waits in place,
    /// which is right for an offline command and for a plain thread.
    pub fn run_waits_in(&self, runner: RunWait) {
        let _ = self.waits.set(runner);
    }

    /// Run `work`, a sync, as [`Self::run_waits_in`] said to.
    fn waiting<T>(&self, work: impl FnOnce() -> Result<T, StoreError>) -> Result<T, StoreError> {
        let Some(runner) = self.waits.get() else {
            return work();
        };
        let mut work = Some(work);
        let mut done = None;
        runner(&mut || {
            if let Some(work) = work.take() {
                done = Some(work());
            }
        });
        // Said as an error rather than a panic: a runner that never called
        // its argument did not write anything.
        done.unwrap_or_else(|| Err(StoreError::Backend("the wait was never run".to_owned())))
    }

    /// Make everything journalled so far durable, sharing the sync with
    /// whoever else is asking.
    ///
    /// Not `self.db.persist`, which would hold off every other writer until
    /// the disk answered: see [`JournalSync`].
    fn group_sync(&self) -> Result<(), StoreError> {
        self.group.sync_with(|| {
            // Hands any bytes the engine still buffers to the kernel, and
            // refuses if an earlier failure has poisoned it.
            self.db.persist(PersistMode::Buffer)?;
            match self.journal.sync() {
                Ok(true) => {}
                // It could not tell which file to sync, so the engine does.
                Ok(false) => self.db.persist(Durability::Group.persist_mode())?,
                // Final, whatever the engine's own sync says: a kernel may
                // report a failed write-back once and then success. Asked
                // all the same, because where every handle is told, as on
                // Linux, this is what makes the engine refuse further work.
                Err(failed) => {
                    let _ = self.db.persist(Durability::Group.persist_mode());
                    return Err(StoreError::Backend(format!("journal sync: {failed}")));
                }
            }
            // A journal rotation that failed meanwhile poisons the engine.
            self.db.persist(PersistMode::Buffer)?;
            Ok(())
        })
    }

    /// Pass `result` through, and latch [`Store::accepts_writes`] off if it
    /// is an error.
    fn latch<T>(&self, result: Result<T, StoreError>) -> Result<T, StoreError> {
        if result.is_err() {
            self.write_refused.store(true, Ordering::Release);
        }
        result
    }

    /// Refuse writes from now on, or from a later point, as a full disk does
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
            Fault::AfterWrites(writes) => {
                self.fault_after
                    .store(i64::try_from(writes).unwrap_or(i64::MAX), Ordering::Release);
                FAULT_AFTER_WRITES
            }
        };
        self.fault.store(state, Ordering::Release);
    }

    /// Run `before` ahead of every grouped sync, where the wait for a slow
    /// disk would be. For tests only. The first call wins.
    #[doc(hidden)]
    pub fn before_each_sync(&self, before: impl Fn() + Send + Sync + 'static) {
        let _ = self.journal.before.set(Box::new(before));
    }

    #[cfg(test)]
    pub(crate) fn own_journal_sync(&self) -> std::io::Result<bool> {
        self.journal.sync()
    }

    #[cfg(test)]
    pub(crate) fn spared_by_each_sync(
        &self,
        told: impl Fn(Option<(u64, Vec<u8>)>) + Send + Sync + 'static,
    ) {
        self.journal.spared(told);
    }

    /// Make the engine start its next journal.
    #[cfg(test)]
    pub(crate) fn rotate_journal(&self) {
        self.partition.rotate_memtable_and_wait().unwrap();
    }

    #[cfg(test)]
    pub(crate) fn fail_next_own_sync(&self) {
        self.journal.fail_next();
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
            FAULT_AFTER_WRITES => {
                let spent = !sync && self.fault_after.fetch_sub(1, Ordering::AcqRel) <= 0;
                if spent {
                    self.fault.store(FAULT_REFUSING, Ordering::Release);
                }
                spent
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

    /// [`Self::open`] with a block cache of up to `cache_bytes`, where
    /// [`Self::open`] sizes it from the memory available.
    ///
    /// The server opens its store this way, with `[storage]
    /// block_cache_bytes`. See [`crate::cache_size`] for why the size
    /// matters and how it is chosen.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the keyspace cannot be opened.
    pub fn open_with_cache(path: impl AsRef<Path>, cache_bytes: u64) -> Result<Self, StoreError> {
        let store = Self::open_unchecked_with_cache(path, cache_bytes)?;
        store.check_schema()?;
        Ok(store)
    }

    /// The most bytes of blocks this store's cache will hold.
    #[must_use]
    pub fn cache_capacity(&self) -> u64 {
        self.db.cache_capacity()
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
        Self::open_unchecked_with_cache(path, crate::cache_size::automatic())
    }

    fn open_unchecked_with_cache(
        path: impl AsRef<Path>,
        cache_bytes: u64,
    ) -> Result<Self, StoreError> {
        // `Database::open`, not `create_or_recover`: the latter is
        // `#[doc(hidden)]` and documented as fjall's own no-background-threads
        // variant for testing. It happens to be what `open` calls today, and
        // depending on that would make a patch release of the engine a
        // silent change to how this server runs.
        let opened = FjallDatabase::builder(path.as_ref())
            .cache_size(cache_bytes)
            .open();
        let db = opened.map_err(|error| {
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
            scans: AtomicU64::new(0),
            written: AtomicU64::new(0),
            unbatched: AtomicU64::new(0),
            ungrouped_syncs: AtomicU64::new(0),
            journalled: AtomicU64::new(0),
            group: GroupCommit::default(),
            configured: AtomicU8::new(Durability::Group.to_bits()),
            periodic_seen: AtomicU64::new(0),
            write_refused: AtomicBool::new(false),
            fault: AtomicU8::new(NO_FAULT),
            fault_after: AtomicI64::new(0),
            db,
            partition,
            state_table,
            intern_drain: Mutex::new(()),
            waits: OnceLock::new(),
            journal: JournalSync::new(path.as_ref().to_path_buf()),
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
        // Never stored, so absent; the engine would panic on the look-up.
        if Self::check_key(key).is_err() {
            return Ok(None);
        }
        Ok(self.partition.get(key)?.map(|slice| slice.to_vec()))
    }

    fn scan_prefix(&self, prefix: &[u8]) -> Result<Vec<Record>, StoreError> {
        self.scans.fetch_add(1, Ordering::Relaxed);
        let mut out = Vec::new();
        for pair in self.partition.prefix(prefix) {
            let (key, value) = pair.into_inner()?;
            out.push((key.to_vec(), value.to_vec()));
        }
        self.scanned.fetch_add(out.len() as u64, Ordering::Relaxed);
        Ok(out)
    }

    fn visit_prefix(&self, prefix: &[u8], visit: &mut RowVisitor<'_>) -> Result<(), StoreError> {
        self.scans.fetch_add(1, Ordering::Relaxed);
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
        self.scans.fetch_add(1, Ordering::Relaxed);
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
        self.scans.fetch_add(1, Ordering::Relaxed);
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
        if FjallStore::check_key(key).is_err() {
            return Ok(None);
        }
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
        Self::check_key(key)?;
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
        Self::check_key(key)?;
        self.injected(false)?;
        self.check_disk_guard()?;
        self.latch(self.partition.remove(key).map_err(StoreError::from))?;
        self.written.fetch_add(1, Ordering::Relaxed);
        self.unbatched.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn delete_batch(&self, keys: &[Vec<u8>]) -> Result<(), StoreError> {
        keys.iter().try_for_each(|key| Self::check_key(key))?;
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
        writes
            .iter()
            .try_for_each(|(key, _)| Self::check_key(key))?;
        self.injected(false)?;
        self.check_disk_guard()?;
        let mut batch = self.db.batch();
        for (key, value) in writes {
            batch.insert(&self.partition, key.as_slice(), value.as_slice());
        }
        self.finish_batch(batch, writes.len())
    }

    fn commit_ops_deferred(&self, ops: &[BatchOp]) -> Result<(), StoreError> {
        ops.iter().try_for_each(|op| match op {
            BatchOp::Put(key, _) | BatchOp::Delete(key) => Self::check_key(key),
        })?;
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
                self.latch(self.waiting(|| self.db.persist(mode).map_err(StoreError::from)))
            }
            // Take the next sync going -- ours to lead if nobody else is
            // already running one. The group hands the leader's failure to
            // every follower, so each of them latches too.
            Durability::Group => self.latch(self.waiting(|| self.group_sync())),
        }
    }

    fn flush(&self) -> Result<(), StoreError> {
        self.injected(true)?;
        self.ungrouped_syncs.fetch_add(1, Ordering::Relaxed);
        self.latch(self.waiting(|| {
            self.db
                .persist(PersistMode::SyncAll)
                .map_err(StoreError::from)
        }))
    }
}

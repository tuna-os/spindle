//! Which destinations have PDUs queued, and how many (#821).
//!
//! The delivery loop used to read the whole outbox on every pass -- twice a
//! second, and after every delivery -- and copy every queued body, to find
//! the few destinations it could send to. With thousands of dead peers
//! that is the whole backlog, read again and again. This index is kept in
//! memory instead: built from one scan when the server starts, raised by
//! each enqueue and lowered by each delivery or drop. A pass reads rows
//! only for the destinations it is about to send to, and only the first
//! page of each ([`OutboxIndex::head`]).
//!
//! The index is a hint about where rows are, never the rows themselves:
//! every row stays in the store, so a restart loses nothing. A destination
//! with rows written through [`OutboxIndex::enqueue`] is always listed: it
//! is listed before its row is put, and forgotten only when a read that no
//! enqueue overlapped found nothing ([`OutboxIndex::found_empty`]). Its
//! count is only a count, and does not decide that.
//!
//! The loop rescans the store every [`RESCAN_EVERY`] all the same
//! ([`OutboxIndex::rescan`]), and after a scan that failed. It does not
//! rescan because the index is empty: that is what a server with nothing to
//! send looks like, and the scan costs what the server ever delivered, since
//! the engine steps over the marker of every deleted row until a compaction
//! removes it. No other process can write the store while a server has it
//! open, so rows put by an offline tool are found by the scan at start-up.
//!
//! It also keeps, for each destination, a sequence that no row of its queue
//! sorts before, and a read starts there. Rows leave from the front, and
//! each leaves a marker behind: a read from the start of the queue steps
//! over one for every event ever delivered to that destination, on every
//! send. Sequences are handed out before their rows are put, so rows can
//! arrive out of order. The position therefore goes down with every enqueue
//! below it, before the row is put, and goes up only after a read that no
//! enqueue overlapped, to the first row that read found.
//!
//! A row holds a reference to the event, not a copy of it ([`reference`]):
//! the room already stores the body once, with the event, and a pass reads
//! it from there when it builds a transaction ([`resolve`]). One message
//! into a room of thousands of servers writes thousands of small rows in
//! one batch. Rows from before that hold the whole PDU and are sent as
//! they are.
//!
//! It also bounds the queue of a destination that has been down a long
//! time. [`super::retry`] cuts such a queue once, when the outage turns
//! long, but the rows queued after that grew without limit until the next
//! attempt, up to a day away. Past [`MAX_QUEUED_PER_DESTINATION`] the
//! oldest are dropped as new ones arrive; the peer fetches what it misses
//! through `prev_events` and backfill when it returns, as it does after a
//! catch-up.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use spindle_core::keys;
use spindle_store::{BatchOp, Durability, FjallStore, ReadView, Store, StoreError};
use tokio::sync::Notify;

use super::OutboxRow;
use crate::metrics::Metrics;

/// The most PDUs queued for a destination that is in a long backoff and
/// has no patience setting. Past it the oldest are dropped.
pub const MAX_QUEUED_PER_DESTINATION: usize = 5_000;

/// How often the loop looks for rows the index was not told about.
pub(super) const RESCAN_EVERY: Duration = Duration::from_secs(300);

/// The two lists a pass picks destinations from, each with its own place
/// to start so that neither favours the names that sort first.
#[derive(Clone, Copy)]
pub(super) enum Turn {
    /// Destinations that answered last time.
    Healthy,
    /// Destinations due a retry.
    Retry,
}

/// What the index knows of one destination's queue.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct Queue {
    /// Rows queued, as far as the index knows.
    pub rows: u64,
    /// Changes whenever a row is queued or found by a scan, to a number not
    /// used before, so a read can tell that nothing was added since.
    pub generation: u64,
    /// Enqueues that have counted their row and may not have put it yet: a
    /// read meanwhile can miss it.
    pub writing: u32,
}

#[derive(Default)]
struct State {
    queues: BTreeMap<String, Queue>,
    /// The last [`Queue::generation`] given out.
    generation: u64,
    /// Per destination, a sequence that no row sorts before. Outlives the
    /// entry in `queues`: the next event queued needs it.
    first: HashMap<String, u64>,
    /// Whether the scan at start-up read the whole outbox. A destination
    /// that `first` does not name then had no rows and has been given none
    /// since.
    complete: bool,
    /// Destinations whose queue is bounded: down a long time, and not
    /// marked patient by the operator.
    shedding: HashSet<String>,
    /// Where the last pass stopped, per [`Turn`].
    cursors: [Option<String>; 2],
    /// When a scan last read the whole outbox; `None` until one has.
    scanned: Option<Instant>,
    /// Enqueues that have begun and may not have put their rows yet.
    putting: u64,
    /// Enqueues that have put their rows.
    put: u64,
    /// How many of those a sync that has ended covers. Counted, and not one
    /// flag that whoever starts a sync takes: a row is not safe while that
    /// sync runs, nor after it failed, and everyone else has to see that.
    synced: u64,
}

impl State {
    /// Whether rows that can be read might not be on disk.
    fn unsynced(&self) -> bool {
        self.putting > 0 || self.put > self.synced
    }
}

/// See the module documentation.
pub struct OutboxIndex {
    state: Mutex<State>,
    cap: usize,
    /// Signalled once queued rows are on disk, so the delivery loop need not
    /// wait for its poll to find them.
    wake: Notify,
}

/// The sequence an outbox key ends in.
fn sequence(key: &[u8]) -> Option<u64> {
    key.last_chunk().copied().map(u64::from_be_bytes)
}

/// Per destination, how many rows the store holds and the first one's
/// sequence.
fn scan(store: &FjallStore) -> Result<BTreeMap<String, (u64, u64)>, StoreError> {
    let mut found: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    // Borrowed: the rows name the same destinations over and over -- a dead
    // peer's queue is thousands of rows for one name. A destination is owned
    // once, the first time it is seen.
    ReadView::visit_prefix(store, &keys::federation_outbox_all(), &mut |key, _| {
        if let Some(destination) = keys::federation_outbox_destination_ref(key) {
            if let Some((rows, _)) = found.get_mut(destination) {
                *rows += 1;
            } else {
                let first = sequence(key).unwrap_or(0);
                found.insert(destination.to_owned(), (1, first));
            }
        }
        Ok(())
    })?;
    Ok(found)
}

/// The first byte of a row that refers to a stored event. A row from
/// before #821 holds the whole PDU, a JSON object, which starts with `{`
/// (0x7b); no JSON document starts with 0x00, so the two shapes cannot be
/// mistaken for one another.
const REFERENCE: u8 = 0x00;

/// The value of a row that names an event the room already stores: the tag,
/// the room ID's length as two bytes, the room ID, then the event ID. The
/// event body is stored once with the event; every destination's row is
/// this small.
#[must_use]
pub fn reference(room_id: &str, event_id: &str) -> Vec<u8> {
    let room = room_id.as_bytes();
    let length = u16::try_from(room.len()).unwrap_or(u16::MAX);
    let mut row = Vec::with_capacity(3 + room.len() + event_id.len());
    row.push(REFERENCE);
    row.extend_from_slice(&length.to_be_bytes());
    row.extend_from_slice(&room[..usize::from(length)]);
    row.extend_from_slice(event_id.as_bytes());
    row
}

/// The room and event a [`reference`] row names; `None` for a row that
/// holds a whole PDU.
fn parse_reference(value: &[u8]) -> Option<(&str, &str)> {
    let rest = value.strip_prefix(&[REFERENCE])?;
    let length = usize::from(u16::from_be_bytes(rest.get(..2)?.try_into().ok()?));
    let room = std::str::from_utf8(rest.get(2..2 + length)?).ok()?;
    let event = std::str::from_utf8(rest.get(2 + length..)?).ok()?;
    Some((room, event))
}

/// The room a queued row is for, in either shape.
pub(super) fn room_of(value: &[u8]) -> Option<String> {
    #[derive(serde::Deserialize)]
    struct Room<'a> {
        #[serde(borrow)]
        room_id: Option<std::borrow::Cow<'a, str>>,
    }
    if let Some((room, _)) = parse_reference(value) {
        return Some(room.to_owned());
    }
    serde_json::from_slice::<Room<'_>>(value)
        .ok()?
        .room_id
        .map(std::borrow::Cow::into_owned)
}

/// `rows` with each [`reference`] replaced by the body it names, as the
/// room stores it now -- the redacted form for a redacted event, which is
/// what federation sends. A row that holds a whole PDU passes through.
///
/// A row whose body is gone (an admin purge) can never be sent: it is
/// deleted and counted, and the second return value says how many were. A
/// body that cannot be read for another reason leaves its row for the next
/// pass.
pub(super) fn resolve(
    store: &FjallStore,
    index: &OutboxIndex,
    metrics: &Metrics,
    destination: &str,
    rows: Vec<OutboxRow>,
) -> (Vec<OutboxRow>, u64) {
    let mut sendable = Vec::with_capacity(rows.len());
    let mut purged = 0_u64;
    for (key, value) in rows {
        let Some((room, event)) = parse_reference(&value) else {
            sendable.push((key, value));
            continue;
        };
        match ReadView::get(store, &keys::event_body(room, event)) {
            Ok(Some(body)) => sendable.push((key, body)),
            Ok(None) => {
                if Store::delete(store, &key).is_ok() {
                    purged += 1;
                }
            }
            Err(error) => tracing::warn!(destination, "cannot read a queued event: {error}"),
        }
    }
    if purged > 0 {
        index.release(destination, purged);
        metrics.record_outbox_body_missing(purged);
        tracing::warn!(
            destination,
            purged,
            "queued events whose bodies were purged were dropped from the queue"
        );
    }
    (sendable, purged)
}

impl OutboxIndex {
    /// An index of what `store` holds now, bounding queues at
    /// [`MAX_QUEUED_PER_DESTINATION`].
    #[must_use]
    pub fn load(store: &FjallStore) -> Self {
        Self::with_cap(store, MAX_QUEUED_PER_DESTINATION)
    }

    /// As [`Self::load`] with another bound.
    #[must_use]
    pub fn with_cap(store: &FjallStore, cap: usize) -> Self {
        let index = Self {
            state: Mutex::new(State::default()),
            cap,
            wake: Notify::new(),
        };
        // Nobody can enqueue yet, so what a whole scan did not find is not
        // there.
        index.lock().complete = true;
        if !index.rescan(store) {
            index.lock().complete = false;
        }
        index
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Count the rows in the store and raise the index to match. Never
    /// lowers a count: one that is too high corrects itself when its
    /// destination is next read and found empty, and lowering here could
    /// race an enqueue. Returns whether the store could be read.
    pub(super) fn rescan(&self, store: &FjallStore) -> bool {
        let found = match scan(store) {
            Ok(found) => found,
            Err(error) => {
                tracing::warn!("cannot scan the outbox: {error}");
                return false;
            }
        };
        let mut state = self.lock();
        let state = &mut *state;
        state.scanned = Some(Instant::now());
        let mut raised = false;
        for (destination, (rows, first)) in found {
            // A row below the position was put behind the index's back.
            // Unknown and not `complete` stays unknown: a row queued during
            // the scan may be lower than what the scan saw.
            let below = match state.first.get_mut(&destination) {
                Some(known) if first < *known => {
                    *known = first;
                    true
                }
                Some(_) => false,
                None => {
                    if state.complete {
                        state.first.insert(destination.clone(), first);
                    }
                    false
                }
            };
            let queue = state.queues.entry(destination).or_default();
            if rows > queue.rows || below {
                queue.rows = queue.rows.max(rows);
                state.generation += 1;
                queue.generation = state.generation;
                raised = true;
            }
        }
        if raised {
            self.wake.notify_one();
        }
        true
    }

    /// The first `limit` rows queued for `destination`, oldest first. Reads
    /// only those, and starts at the first there can be, however long the
    /// queue is or was. `None` when the store could not be read, which says
    /// nothing about whether there are rows.
    pub(super) fn head(
        &self,
        store: &FjallStore,
        destination: &str,
        limit: usize,
    ) -> Option<Vec<OutboxRow>> {
        let (seen, start) = {
            let state = self.lock();
            (
                state.queues.get(destination).copied(),
                state.first.get(destination).copied().unwrap_or(0),
            )
        };
        let read = store.page_from(
            &keys::federation_outbox_prefix(destination),
            &keys::federation_outbox(destination, start),
            limit,
        );
        let rows = match read {
            Ok(rows) => rows,
            Err(error) => {
                tracing::warn!(destination, "cannot read the outbox: {error}");
                return None;
            }
        };
        if let Some(first) = rows.first().and_then(|(key, _)| sequence(key))
            && first > start
            && let Some(seen) = seen
            && seen.writing == 0
        {
            let mut state = self.lock();
            // The same generation, so nothing was queued since before the
            // read: every row there is, the read could see.
            if state
                .queues
                .get(destination)
                .is_some_and(|queue| queue.writing == 0 && queue.generation == seen.generation)
            {
                match state.first.get_mut(destination) {
                    Some(known) => *known = first.max(*known),
                    None => {
                        state.first.insert(destination.to_owned(), first);
                    }
                }
            }
        }
        Some(rows)
    }

    /// Whether the store is due another scan: [`RESCAN_EVERY`] after the
    /// last, or at once when the last could not read it all.
    pub(super) fn rescan_due(&self) -> bool {
        self.lock()
            .scanned
            .is_none_or(|scanned| scanned.elapsed() >= RESCAN_EVERY)
    }

    /// Wait until rows are queued. An enqueue that happened while nobody
    /// was waiting is remembered, so one that lands while the delivery loop
    /// is planning ends its next wait.
    pub(super) async fn enqueued(&self) {
        self.wake.notified().await;
    }

    /// Whether no destination has rows.
    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.lock().queues.is_empty()
    }

    /// Queue one event for each of `queued` -- `(destination, seq)` pairs --
    /// as a reference to the room's stored body ([`reference`]), in one
    /// batch: a crash leaves every destination with the event or none.
    ///
    /// The counts are raised before the rows are put, so a pass that runs
    /// between the two finds the destination and not a hole. When a
    /// destination's queue is bounded and now past the bound, the oldest
    /// rows go, down to a tenth under the bound so that the cost of finding
    /// them is paid once for many enqueues.
    ///
    /// Neither syncs nor wakes the delivery loop: the caller owes a
    /// [`Self::sync_with`]. An event is queued under its room's lock, and a
    /// sync in here held everyone in the room, readers too, for as long as
    /// the disk took, so no two messages to a room could share one.
    ///
    /// # Errors
    ///
    /// Returns the store's error if the rows cannot be written, and the
    /// counts are undone.
    pub fn enqueue(
        &self,
        store: &FjallStore,
        metrics: &Metrics,
        queued: &[(&str, u64)],
        row: &[u8],
    ) -> Result<(), StoreError> {
        let excess = self.announce(queued);
        let ops: Vec<BatchOp> = queued
            .iter()
            .map(|(destination, seq)| {
                BatchOp::Put(keys::federation_outbox(destination, *seq), row.to_vec())
            })
            .collect();
        let put = Store::commit_ops_deferred(store, &ops);
        // Every read from here on sees the rows, synced or not.
        self.written(queued);
        if let Err(error) = put {
            for (destination, _) in queued {
                self.release(destination, 1);
            }
            return Err(error);
        }
        // The journal keeps its order over a crash, so the new rows are
        // never lost with the old ones already gone.
        for (destination, excess) in excess {
            self.shed(store, metrics, destination, excess);
        }
        Ok(())
    }

    /// Run `sync`, which makes what was journalled before it durable, and
    /// wake the delivery loop if that included queued rows. `sync` is told
    /// whether there are any that no finished sync covers, whoever put them
    /// and even if another sync is running for them: it may fail.
    ///
    /// What it covers is read before it starts: rows put during it wake the
    /// loop after a sync of their own.
    ///
    /// # Errors
    ///
    /// Returns what `sync` does.
    pub fn sync_with<E>(&self, sync: impl FnOnce(bool) -> Result<(), E>) -> Result<(), E> {
        let (put, queued) = {
            let state = self.lock();
            (state.put, state.put > state.synced)
        };
        sync(queued)?;
        if queued {
            {
                let mut state = self.lock();
                state.synced = state.synced.max(put);
            }
            // `notify_one` and not `notify_waiters`: it keeps a permit when
            // the loop is not waiting.
            self.wake.notify_one();
        }
        Ok(())
    }

    /// Whether rows that can be read might not be on disk.
    pub(crate) fn unsynced(&self) -> bool {
        self.lock().unsynced()
    }

    /// For the delivery loop, between reading rows and sending them: return
    /// once what it read is on disk. The loop also runs on its poll and after
    /// each delivery, so it finds rows before their writer has synced them,
    /// and a peer must not be sent an event this server could still lose.
    pub(super) fn sync_queued(&self, store: &FjallStore) -> Result<(), StoreError> {
        if !self.unsynced() {
            return Ok(());
        }
        self.sync_with(|_| Store::sync(store, Durability::Group))
    }

    /// Count the rows about to be put and list their destinations. Returns
    /// how many of the oldest to drop for each queue now past its bound.
    fn announce<'a>(&self, queued: &[(&'a str, u64)]) -> Vec<(&'a str, usize)> {
        let mut state = self.lock();
        let state = &mut *state;
        state.putting += 1;
        let mut excess = Vec::new();
        for (destination, seq) in queued {
            match state.first.get_mut(*destination) {
                Some(first) => *first = (*first).min(*seq),
                None if state.complete => {
                    state.first.insert((*destination).to_owned(), *seq);
                }
                None => {}
            }
            let bounded = state.shedding.contains(*destination);
            let queue = state.queues.entry((*destination).to_owned()).or_default();
            queue.rows += 1;
            state.generation += 1;
            queue.generation = state.generation;
            queue.writing += 1;
            let rows = usize::try_from(queue.rows).unwrap_or(usize::MAX);
            if bounded && rows > self.cap {
                excess.push((*destination, rows - self.cap + self.cap / 10));
            }
        }
        excess
    }

    /// The rows [`Self::enqueue`] counted for `queued` are put, or never will
    /// be.
    fn written(&self, queued: &[(&str, u64)]) {
        let mut state = self.lock();
        state.putting -= 1;
        state.put += 1;
        for (destination, _) in queued {
            if let Some(queue) = state.queues.get_mut(*destination) {
                queue.writing = queue.writing.saturating_sub(1);
            }
        }
    }

    /// Drop the oldest `excess` rows of `destination`'s queue and count
    /// them.
    fn shed(&self, store: &FjallStore, metrics: &Metrics, destination: &str, excess: usize) {
        let mut dropped = 0_u64;
        for (key, _) in self.head(store, destination, excess).unwrap_or_default() {
            if Store::delete(store, &key).is_ok() {
                dropped += 1;
            }
        }
        if dropped == 0 {
            return;
        }
        self.release(destination, dropped);
        metrics.record_outbox_capped(dropped);
        tracing::warn!(
            destination,
            dropped,
            cap = self.cap,
            "the queue for a long-unreachable server is full: oldest queued events dropped"
        );
    }

    /// `rows` rows of `destination` are gone: delivered or dropped.
    ///
    /// At zero the destination stays listed until a read finds it empty. A
    /// count can be short of the rows: when a full queue drops its oldest
    /// while a transaction carries the same ones, both release them.
    pub(super) fn release(&self, destination: &str, rows: u64) {
        if let Some(queue) = self.lock().queues.get_mut(destination) {
            queue.rows = queue.rows.saturating_sub(rows);
        }
    }

    /// [`Self::release`] after a delivery, and forget `destination` if that
    /// was the last of its queue, so that the next pass does not spend a
    /// slot on finding out.
    pub(super) fn delivered(&self, store: &FjallStore, destination: &str, rows: u64) {
        self.release(destination, rows);
        let seen = self.lock().queues.get(destination).copied();
        if let Some(seen) = seen
            && seen.rows == 0
            && seen.writing == 0
            && let Some(rows) = self.head(store, destination, 1)
            && rows.is_empty()
        {
            self.found_empty(destination, seen);
        }
    }

    /// A read of `destination` found no rows. Forget it, unless a row was
    /// queued since `seen` was taken, or was counted before that and may
    /// have been put after the read.
    pub(super) fn found_empty(&self, destination: &str, seen: Queue) {
        let mut state = self.lock();
        if seen.writing == 0 && state.queues.get(destination) == Some(&seen) {
            state.queues.remove(destination);
        }
    }

    /// Every destination with rows, and its queue.
    pub(super) fn snapshot(&self) -> BTreeMap<String, Queue> {
        self.lock().queues.clone()
    }

    /// Bound the queues of exactly these destinations.
    pub(super) fn set_shedding(&self, destinations: impl IntoIterator<Item = String>) {
        self.lock().shedding = destinations.into_iter().collect();
    }

    /// `destinations`, sorted, starting after where the last pass for
    /// `turn` stopped and wrapping around.
    pub(super) fn rotate(&self, turn: Turn, destinations: Vec<String>) -> Vec<String> {
        let state = self.lock();
        rotated(destinations, state.cursors[turn as usize].as_deref())
    }

    /// The last pass for `turn` ended at `last`.
    pub(super) fn stopped_at(&self, turn: Turn, last: &str) {
        self.lock().cursors[turn as usize] = Some(last.to_owned());
    }

    /// Rows queued for `destination`, for tests.
    #[must_use]
    pub fn queued(&self, destination: &str) -> u64 {
        self.lock()
            .queues
            .get(destination)
            .map_or(0, |queue| queue.rows)
    }
}

/// `sorted` turned so that it starts with the first name after `after`.
fn rotated(sorted: Vec<String>, after: Option<&str>) -> Vec<String> {
    let start = after.map_or(0, |after| {
        sorted.partition_point(|name| name.as_str() <= after)
    });
    let mut out = sorted;
    let start = start.min(out.len());
    out.rotate_left(start);
    out
}

#[cfg(test)]
mod tests {
    use std::future::Future as _;

    use super::*;

    fn store() -> (tempfile::TempDir, FjallStore) {
        let directory = tempfile::TempDir::new().unwrap();
        let store = FjallStore::open(directory.path()).unwrap();
        (directory, store)
    }

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|name| (*name).to_owned()).collect()
    }

    /// Whether the delivery loop has been woken, taking the wake.
    fn woken(index: &OutboxIndex) -> bool {
        let mut waits = std::pin::pin!(index.enqueued());
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        waits.as_mut().poll(&mut context).is_ready()
    }

    /// The caller syncs, without the room locked, and only then is the
    /// delivery loop woken. A row put while that sync ran may not be covered
    /// by it, so it must not ride its wake: it gets a sync of its own.
    #[test]
    fn a_queued_row_wakes_the_loop_after_a_sync_that_covers_it() {
        let (_directory, store) = store();
        let metrics = Metrics::default();
        let index = OutboxIndex::load(&store);
        let queue = |seq| {
            index
                .enqueue(&store, &metrics, &[("peer", seq)], b"{}")
                .unwrap();
        };
        let barriers = store.barriers();

        queue(1);
        assert_eq!(store.barriers(), barriers, "queuing leaves the sync");
        assert!(!woken(&index), "and wakes nobody before it");

        let mut told = Vec::new();
        for during in [true, false, false] {
            index
                .sync_with(|queued| {
                    told.push(queued);
                    assert!(!woken(&index), "not before the sync is over");
                    if during {
                        queue(2);
                    }
                    store.sync(Durability::Group)
                })
                .unwrap();
            assert_eq!(woken(&index), *told.last().unwrap());
        }
        assert_eq!(told, [true, true, false]);

        queue(3);
        let failed = index.sync_with(|_| Err(StoreError::Backend("disk".to_owned())));
        assert!(failed.is_err() && !woken(&index), "nor after a failed one");
        let barriers = store.barriers();
        index.sync_queued(&store).unwrap();
        assert_eq!(
            store.barriers() - barriers,
            1,
            "a failed sync leaves the row to be synced"
        );
    }

    /// Who finds a sync already running for the rows still has to wait for
    /// one. Under `relaxed` a message is answered without a sync unless it
    /// is told that rows are queued, so being told "no" here would answer it
    /// before the row it queued is on disk.
    #[test]
    fn a_row_is_unsynced_until_its_sync_has_ended() {
        let (_directory, store) = store();
        let index = OutboxIndex::load(&store);
        index
            .enqueue(&store, &Metrics::default(), &[("peer", 1)], b"{}")
            .unwrap();
        index
            .sync_with(|_| {
                let barriers = store.barriers();
                index.sync_queued(&store)?;
                assert_eq!(store.barriers() - barriers, 1, "the loop waits");
                Ok::<_, StoreError>(())
            })
            .unwrap();

        index
            .enqueue(&store, &Metrics::default(), &[("peer", 2)], b"{}")
            .unwrap();
        let mut told = None;
        index
            .sync_with(|_| {
                index.sync_with(|queued| {
                    told = Some(queued);
                    store.sync(Durability::Group)
                })
            })
            .unwrap();
        assert_eq!(told, Some(true), "and so does another writer");
    }

    /// The loop also runs on its poll, and may find a row before its writer
    /// has synced it.
    #[test]
    fn the_loop_syncs_what_nobody_has_before_it_sends() {
        let (_directory, store) = store();
        let index = OutboxIndex::load(&store);
        index
            .enqueue(&store, &Metrics::default(), &[("peer", 1)], b"{}")
            .unwrap();
        let barriers = store.barriers();
        index.sync_queued(&store).unwrap();
        assert_eq!(store.barriers() - barriers, 1);
        index.sync_queued(&store).unwrap();
        assert_eq!(store.barriers() - barriers, 1, "once");
    }

    #[test]
    fn the_two_row_shapes_cannot_be_mistaken_for_each_other() {
        let new = reference("!room:x", "$event");
        assert_eq!(parse_reference(&new), Some(("!room:x", "$event")));
        assert_eq!(room_of(&new).as_deref(), Some("!room:x"));
        let old = br#"{"room_id":"!room:x","type":"m.room.message"}"#;
        assert_eq!(parse_reference(old), None);
        assert_eq!(room_of(old).as_deref(), Some("!room:x"));
        assert_eq!(parse_reference(&[REFERENCE, 0xff]), None);
    }

    #[test]
    fn rotation_starts_after_the_cursor_and_wraps() {
        let all = names(&["a", "b", "c", "d"]);
        assert_eq!(rotated(all.clone(), None), all);
        assert_eq!(
            rotated(all.clone(), Some("b")),
            names(&["c", "d", "a", "b"])
        );
        assert_eq!(rotated(all.clone(), Some("d")), all);
        // A cursor that is no longer in the list still marks a place.
        assert_eq!(rotated(all, Some("bb")), names(&["c", "d", "a", "b"]));
    }

    #[test]
    fn the_index_is_rebuilt_from_the_store() {
        let (_dir, store) = store();
        for seq in 1..=3 {
            Store::put(&store, &keys::federation_outbox("a.example", seq), b"{}").unwrap();
        }
        Store::put(&store, &keys::federation_outbox("b.example", 4), b"{}").unwrap();
        let index = OutboxIndex::load(&store);
        assert_eq!(index.queued("a.example"), 3);
        assert_eq!(index.queued("b.example"), 1);
        assert_eq!(index.queued("c.example"), 0);
    }

    #[test]
    fn a_row_written_outside_the_index_is_found_by_a_rescan() {
        let (_dir, store) = store();
        let index = OutboxIndex::load(&store);
        assert!(index.is_empty());
        Store::put(&store, &keys::federation_outbox("late.example", 1), b"{}").unwrap();
        index.rescan(&store);
        assert_eq!(index.queued("late.example"), 1);
    }

    #[test]
    fn a_page_reads_only_its_own_rows() {
        let (_dir, store) = store();
        for seq in 1..=200 {
            Store::put(&store, &keys::federation_outbox("a.example", seq), b"{}").unwrap();
        }
        Store::put(&store, &keys::federation_outbox("b.example", 1), b"{}").unwrap();
        let index = OutboxIndex::load(&store);
        let before = store.scanned();
        let page = index.head(&store, "a.example", 50).unwrap();
        assert_eq!(page.len(), 50);
        assert_eq!(store.scanned() - before, 50);
        assert_eq!(
            keys::federation_outbox("a.example", 1),
            page.first().unwrap().0
        );
    }

    #[test]
    fn a_count_that_ran_ahead_of_the_store_is_forgotten_unless_something_was_queued() {
        let (_dir, store) = store();
        let metrics = Metrics::default();
        let index = OutboxIndex::load(&store);
        index
            .enqueue(&store, &metrics, &[("a.example", 1)], b"{}")
            .unwrap();
        let seen = index.snapshot()["a.example"];
        // The row is gone behind the index's back.
        Store::delete(&store, &keys::federation_outbox("a.example", 1)).unwrap();
        index
            .enqueue(&store, &metrics, &[("a.example", 2)], b"{}")
            .unwrap();
        index.found_empty("a.example", seen);
        assert_eq!(index.queued("a.example"), 2, "a newer enqueue keeps it");
        let seen = index.snapshot()["a.example"];
        index.found_empty("a.example", seen);
        assert_eq!(index.queued("a.example"), 0);
    }

    /// Send everything listed for "peer", the way passes and deliveries do,
    /// and say how many rows that was.
    fn send_all(store: &FjallStore, index: &OutboxIndex) -> usize {
        let mut sent = 0;
        while let Some(seen) = index.snapshot().get("peer").copied() {
            let rows = index.head(store, "peer", 50).unwrap();
            if rows.is_empty() {
                index.found_empty("peer", seen);
                continue;
            }
            for (key, _) in &rows {
                Store::delete(store, key).unwrap();
            }
            sent += rows.len();
            index.delivered(store, "peer", rows.len() as u64);
        }
        sent
    }

    /// A pass can look between the count and the row, and find nothing. The
    /// row must stay listed, since nothing else looks for it.
    #[test]
    fn a_row_counted_but_not_yet_put_is_not_forgotten() {
        let (_dir, store) = store();
        let index = OutboxIndex::load(&store);
        let queued = [("peer", 1)];
        index.announce(&queued);
        let seen = index.snapshot()["peer"];
        assert!(index.head(&store, "peer", 50).unwrap().is_empty());
        index.found_empty("peer", seen);
        Store::put(&store, &keys::federation_outbox("peer", 1), b"{}").unwrap();
        index.written(&queued);
        // Nor by that same look, arriving late.
        index.found_empty("peer", seen);
        assert_eq!(send_all(&store, &index), 1);
        assert!(index.is_empty());
    }

    /// Nor does a read then start past it: the sequence was handed out before
    /// that of a row already there.
    #[test]
    fn a_read_during_an_enqueue_does_not_move_the_start_past_it() {
        let (_dir, store) = store();
        let metrics = Metrics::default();
        let index = OutboxIndex::load(&store);
        index
            .enqueue(&store, &metrics, &[("peer", 2)], b"{}")
            .unwrap();
        let queued = [("peer", 1)];
        index.announce(&queued);
        assert_eq!(index.head(&store, "peer", 50).unwrap().len(), 1);
        Store::put(&store, &keys::federation_outbox("peer", 1), b"{}").unwrap();
        index.written(&queued);
        assert_eq!(index.head(&store, "peer", 50).unwrap().len(), 2);
    }

    /// The same from threads: queueing races passes and deliveries.
    #[test]
    fn a_row_queued_while_a_pass_looks_is_never_left_unlisted() {
        let (_dir, store) = store();
        let metrics = Metrics::default();
        let index = OutboxIndex::load(&store);
        let sent = std::thread::scope(|scope| {
            let queueing: Vec<_> = (0..4_u64)
                .map(|writer| {
                    let (store, index, metrics) = (&store, &index, &metrics);
                    scope.spawn(move || {
                        for number in 0..500 {
                            let seq = number * 4 + writer;
                            index
                                .enqueue(store, metrics, &[("peer", seq)], b"{}")
                                .unwrap();
                        }
                    })
                })
                .collect();
            let mut sent = 0;
            loop {
                let last = queueing
                    .iter()
                    .all(std::thread::ScopedJoinHandle::is_finished);
                sent += send_all(&store, &index);
                if last {
                    return sent;
                }
            }
        });
        assert_eq!(sent, 2_000);
        assert!(index.is_empty());
    }

    /// A full queue drops its oldest rows while a transaction carries the
    /// same ones: they are released twice, and the rest are still sent.
    #[test]
    fn a_count_short_of_the_rows_does_not_hide_them() {
        let (_dir, store) = store();
        let metrics = Metrics::default();
        let index = OutboxIndex::with_cap(&store, 60);
        for seq in 1..=60 {
            index
                .enqueue(&store, &metrics, &[("peer", seq)], b"{}")
                .unwrap();
        }
        let in_flight = index.head(&store, "peer", 50).unwrap();
        index.set_shedding(["peer".to_owned()]);
        for seq in 61..=70 {
            index
                .enqueue(&store, &metrics, &[("peer", seq)], b"{}")
                .unwrap();
        }
        for (key, _) in &in_flight {
            Store::delete(&store, key).unwrap();
        }
        index.delivered(&store, "peer", in_flight.len() as u64);
        // More of the same, until the count is spent.
        index.delivered(&store, "peer", index.queued("peer"));
        assert_eq!(index.queued("peer"), 0);
        assert_eq!(send_all(&store, &index), 20);
        assert!(index.is_empty());
    }

    /// Each delivery leaves a marker, and a read must not step over all of
    /// them again.
    #[test]
    fn a_read_does_not_start_behind_what_was_delivered() {
        let (_dir, store) = store();
        let metrics = Metrics::default();
        let mut index = OutboxIndex::load(&store);
        // Another destination's queue, so that sequences have gaps.
        for seq in 1..=1_000 {
            let peer = if seq % 3 == 0 { "other" } else { "peer" };
            index
                .enqueue(&store, &metrics, &[(peer, seq)], b"{}")
                .unwrap();
            if peer == "peer" {
                assert_eq!(send_all(&store, &index), 1);
            }
        }
        // What the next read steps over, of the 667 delivered.
        let behind = |index: &OutboxIndex| {
            let start = index.lock().first.get("peer").copied().unwrap_or(0);
            (1..=1_000)
                .filter(|seq| seq % 3 != 0 && *seq >= start)
                .count()
        };
        assert_eq!(behind(&index), 1);
        // After a restart the first event queued says where to start.
        index = OutboxIndex::load(&store);
        index
            .enqueue(&store, &metrics, &[("peer", 1_001)], b"{}")
            .unwrap();
        assert_eq!(behind(&index), 0);
        assert_eq!(send_all(&store, &index), 1);
        assert_eq!(index.queued("other"), 333);
    }

    /// Many steps in a mixed order, with sequences put out of order: a read
    /// always finds exactly the rows the store holds, and a destination with
    /// rows is always listed.
    #[test]
    fn a_read_finds_every_row_after_any_order_of_steps() {
        const PEERS: [&str; 3] = ["a", "ab", "b.example:8448"];
        let (_dir, store) = store();
        let metrics = Metrics::default();
        let mut index = OutboxIndex::load(&store);
        let mut random = 11_u64;
        let mut below = |bound: u64| {
            random = random
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (random >> 33) % bound
        };
        let mut next = 0_u64;
        // Handed out and not yet put.
        let mut reserved: Vec<(&str, u64)> = Vec::new();
        for step in 0..4_000 {
            let peer = PEERS[usize::try_from(below(3)).unwrap()];
            match below(10) {
                0..3 => {
                    next += 1;
                    reserved.push((peer, next));
                }
                3..6 if !reserved.is_empty() => {
                    let at = usize::try_from(below(reserved.len() as u64)).unwrap();
                    let queued = [reserved.swap_remove(at)];
                    index.enqueue(&store, &metrics, &queued, b"{}").unwrap();
                }
                6..9 => {
                    let limit = usize::try_from(below(4)).unwrap();
                    let seen = index.snapshot().get(peer).copied();
                    let rows = index.head(&store, peer, limit).unwrap();
                    for (key, _) in &rows {
                        Store::delete(&store, key).unwrap();
                    }
                    if limit > 0
                        && rows.is_empty()
                        && let Some(seen) = seen
                    {
                        index.found_empty(peer, seen);
                    }
                    index.delivered(&store, peer, rows.len() as u64);
                }
                9 if below(20) == 0 => index = OutboxIndex::load(&store),
                9 if below(10) == 0 => {
                    // Behind the index's back, then found by a scan.
                    let key = keys::federation_outbox(peer, below(next + 1));
                    Store::put(&store, &key, b"{}").unwrap();
                    assert!(index.rescan(&store));
                }
                _ => {}
            }
            for peer in PEERS {
                let held =
                    ReadView::scan_prefix(&store, &keys::federation_outbox_prefix(peer)).unwrap();
                assert!(
                    held.is_empty() || index.snapshot().contains_key(peer),
                    "step {step}: {peer} has rows and is not listed"
                );
                assert_eq!(
                    index.head(&store, peer, usize::MAX).unwrap(),
                    held,
                    "step {step}: {peer}"
                );
            }
        }
    }

    #[test]
    fn a_scan_that_finds_a_row_wakes_the_loop_and_is_not_due_again() {
        let (_dir, store) = store();
        let index = OutboxIndex::load(&store);
        assert!(!index.rescan_due(), "the scan at start-up counts");
        index.lock().scanned = None;
        assert!(index.rescan_due(), "a scan that failed is tried again");
        Store::put(&store, &keys::federation_outbox("late.example", 1), b"{}").unwrap();
        index.rescan(&store);
        assert!(!index.rescan_due());
        let mut woken = std::pin::pin!(index.enqueued());
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(woken.as_mut().poll(&mut context).is_ready());
    }

    #[test]
    fn a_full_queue_drops_the_oldest_and_counts_them() {
        let (_dir, store) = store();
        let metrics = Metrics::default();
        let index = OutboxIndex::with_cap(&store, 20);
        index.set_shedding(["dead.example".to_owned()]);
        for seq in 1..=25 {
            index
                .enqueue(&store, &metrics, &[("dead.example", seq)], b"{}")
                .unwrap();
        }
        let left = index.head(&store, "dead.example", 100).unwrap();
        assert!(left.len() <= 20, "{} rows left", left.len());
        assert_eq!(left.len() as u64, index.queued("dead.example"));
        assert_eq!(
            left.last().unwrap().0,
            keys::federation_outbox("dead.example", 25),
            "the newest is kept"
        );
        assert!(
            !left
                .iter()
                .any(|(key, _)| *key == keys::federation_outbox("dead.example", 1)),
            "the oldest is dropped"
        );
        assert_eq!(metrics.outbox_capped(), 25 - left.len() as u64);
    }

    #[test]
    fn a_destination_that_is_not_down_long_is_not_bounded() {
        let (_dir, store) = store();
        let metrics = Metrics::default();
        let index = OutboxIndex::with_cap(&store, 5);
        for seq in 1..=30 {
            index
                .enqueue(&store, &metrics, &[("busy.example", seq)], b"{}")
                .unwrap();
        }
        assert_eq!(index.queued("busy.example"), 30);
        assert_eq!(metrics.outbox_capped(), 0);
    }
}

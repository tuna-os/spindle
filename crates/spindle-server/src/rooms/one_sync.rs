//! One disk sync for all the room writes of one piece of work.
//!
//! [`Rooms::with_room`] ends in a sync, so that whoever called it may say
//! at once that the write is safe. A federation transaction says it once,
//! in its answer, for up to fifty events: fifty syncs for one promise,
//! which is most of the transaction on a disk where a sync takes
//! milliseconds.
//!
//! Inside [`Rooms::share_sync`] a room write leaves its sync to the work
//! around it, which runs one before it hands its result over. What makes
//! that the same promise:
//!
//! - **Nothing is answered early.** The result does not leave `share_sync`
//!   until a sync that started after the last write has succeeded; if one
//!   failed, the result is that failure.
//! - **A crash halfway leaves nothing new.** The journal is one file in
//!   write order and a crash keeps a prefix of it. Which prefixes there are
//!   does not depend on when the syncs run, so what a restart finds is what
//!   it could find before: some first events of the transaction, each whole,
//!   which the sender's retry walks over to the rest.
//! - **A write does not wait long.** An event is visible to clients from
//!   the moment it is appended, before its sync, held or not. So that
//!   holding does not stretch this over a wait for another server, the sync
//!   runs whenever the work stops to wait for anything, and after
//!   [`LONGEST_HELD`] in any case.

use std::cell::Cell;
use std::future::Future;
use std::sync::atomic::Ordering;
use std::task::Poll;
use std::time::{Duration, Instant};

use spindle_store::Durability;

use super::{RoomError, Rooms};

/// How long a journalled write may wait for its sync while the work goes
/// on. Far above what fifty ordinary events take, so it is only met by
/// events that are slow each, where the sync is not what costs.
const LONGEST_HELD: Duration = Duration::from_secs(1);

/// How many room writes of one request share a sync: as many as a
/// federation transaction holds. A request that writes to more rooms than
/// that syncs in between, which also lets its worker do something else.
pub(crate) const WRITES_A_SYNC: usize = 50;

tokio::task_local! {
    /// Set while [`Rooms::share_sync`] polls its work.
    static HELD: Held;
}

#[derive(Default)]
struct Held {
    /// When the oldest write that still waits for its sync was made.
    since: Cell<Option<Instant>>,
    /// A sync failed. Later ones say nothing about the writes it was for.
    failed: Cell<bool>,
}

/// Runs the sync a panic in the work would skip: what was written before it
/// is in the log, and the sender's retry is answered from there.
struct OnPanic<'a>(&'a Rooms);

impl Drop for OnPanic<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            let _ = HELD.try_with(|held| self.0.sync_held(held));
        }
    }
}

impl Rooms {
    /// Make a room write durable: now, or with the rest of the work of the
    /// [`Self::share_sync`] it is part of.
    pub(super) fn sync_or_hold(&self) -> Result<(), RoomError> {
        HELD.try_with(|held| {
            if held.since.get().is_none() {
                held.since.set(Some(Instant::now()));
                self.held_syncs.fetch_add(1, Ordering::AcqRel);
            }
            if held
                .since
                .get()
                .is_some_and(|since| since.elapsed() < LONGEST_HELD)
            {
                return Ok(());
            }
            self.sync_held(held)
        })
        .unwrap_or_else(|_| self.sync_now())
    }

    /// Sync, and wake the federation delivery loop if that covered events
    /// queued for other servers.
    pub(super) fn sync_now(&self) -> Result<(), RoomError> {
        self.outbox
            .sync_with(|queued| {
                let durability = match self.store.durability() {
                    // `relaxed` accepts losing an event, but not one that
                    // other servers have been sent.
                    Durability::Relaxed if queued => Durability::Group,
                    configured => configured,
                };
                spindle_store::Store::sync(self.store.as_ref(), durability)
            })
            .map_err(RoomError::from)
    }

    /// Run the sync that `held` waits for, if it waits for one.
    fn sync_held(&self, held: &Held) -> Result<(), RoomError> {
        if held.since.take().is_none() {
            return Ok(());
        }
        let synced = self.sync_now();
        self.held_syncs.fetch_sub(1, Ordering::AcqRel);
        if synced.is_err() {
            held.failed.set(true);
        }
        synced
    }

    /// Run `work` with one sync for all its room writes, rather than one
    /// each, and return its result once they are durable.
    ///
    /// Only writes `work` makes itself are held. A task it spawns syncs its
    /// own.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if a sync failed: nothing `work` wrote may
    /// then be reported as stored.
    pub(crate) async fn share_sync<T>(
        &self,
        work: impl Future<Output = T>,
    ) -> Result<T, RoomError> {
        let mut work = std::pin::pin!(work);
        let mut failed = false;
        std::future::poll_fn(|context| {
            HELD.sync_scope(Held::default(), || {
                let _on_panic = OnPanic(self);
                let polled = work.as_mut().poll(context);
                HELD.with(|held| {
                    let wrote = held.since.get().is_some();
                    let mut synced = self.sync_held(held);
                    failed |= held.failed.get();
                    let Poll::Ready(result) = polled else {
                        return Poll::Pending;
                    };
                    // An event this work found already stored can be another
                    // transaction's, still waiting for that one's sync, or
                    // one made here and queued for other servers, whose sync
                    // runs after its room is unlocked. The answer vouches for
                    // it too. A sync that just ran covers the second kind.
                    if synced.is_ok()
                        && (self.held_syncs.load(Ordering::Acquire) > 0
                            || (!wrote && self.outbox.unsynced()))
                    {
                        synced = self.sync_now();
                    }
                    Poll::Ready(match synced {
                        Err(error) => Err(error),
                        Ok(()) if failed => Err(RoomError::Storage(
                            spindle_store::StoreError::Backend("a disk sync failed".to_owned()),
                        )),
                        Ok(()) => Ok(result),
                    })
                })
            })
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use spindle_store::{Fault, FjallStore};

    use super::Rooms;

    fn rooms() -> (tempfile::TempDir, Arc<FjallStore>, Rooms) {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(FjallStore::open(dir.path()).unwrap());
        let rooms = Rooms::new(Arc::clone(&store), "test");
        (dir, store, rooms)
    }

    #[tokio::test]
    async fn writes_share_one_sync_which_runs_before_the_result_is_out() {
        let (_dir, store, rooms) = rooms();
        let before = store.barriers();
        let inside = rooms
            .share_sync(async {
                for _ in 0..50 {
                    rooms.sync_or_hold().unwrap();
                }
                store.barriers()
            })
            .await
            .unwrap();
        assert_eq!(inside, before, "the writes held their syncs");
        assert_eq!(store.barriers(), before + 1, "and one ran for all of them");

        rooms.sync_or_hold().unwrap();
        assert_eq!(
            store.barriers(),
            before + 2,
            "outside, a write syncs itself"
        );
    }

    /// Whatever the work waits for, another server's answer above all, it
    /// does not wait with a write that clients can see and a crash can lose.
    #[tokio::test]
    async fn work_that_stops_to_wait_syncs_what_it_wrote_first() {
        let (_dir, store, rooms) = rooms();
        let before = store.barriers();
        let (resume, waiting) = tokio::sync::oneshot::channel::<()>();
        let work = rooms.share_sync(async {
            rooms.sync_or_hold().unwrap();
            waiting.await.unwrap();
        });
        let watch = async {
            assert_eq!(store.barriers(), before + 1, "synced before it waits");
            resume.send(()).unwrap();
        };
        // `biased` order: the work is polled first, and stops at its wait.
        let (done, ()) = futures_util::future::join(work, watch).await;
        done.unwrap();
        assert_eq!(store.barriers(), before + 1, "nothing was left to sync");
    }

    /// An event sent in two transactions at once is stored by one and found
    /// by the other, whose answer must not come before the event is on disk.
    #[tokio::test]
    async fn an_answer_waits_for_what_another_transaction_still_holds() {
        let (_dir, store, rooms) = rooms();
        let before = store.barriers();
        rooms
            .share_sync(async {
                rooms.sync_or_hold().unwrap();
                // Another task's transaction, which writes nothing.
                std::thread::scope(|scope| {
                    scope.spawn(|| {
                        tokio::runtime::Builder::new_current_thread()
                            .build()
                            .unwrap()
                            .block_on(rooms.share_sync(async {}))
                            .unwrap();
                    });
                });
                assert_eq!(store.barriers(), before + 1, "it synced before it answered");
            })
            .await
            .unwrap();
        rooms.share_sync(async {}).await.unwrap();
        assert_eq!(
            store.barriers(),
            before + 2,
            "with nothing held, work that writes nothing syncs nothing"
        );
    }

    /// An event made here is found in its room as soon as the room is
    /// unlocked, which is before its sync.
    #[tokio::test]
    async fn an_answer_waits_for_what_is_queued_and_not_synced() {
        let (_dir, store, rooms) = rooms();
        let metrics = crate::metrics::Metrics::default();
        rooms
            .outbox()
            .enqueue(&store, &metrics, &[("peer", 1)], b"{}")
            .unwrap();
        let before = store.barriers();
        rooms.share_sync(async {}).await.unwrap();
        assert_eq!(store.barriers(), before + 1, "it synced before it answered");
        rooms.share_sync(async {}).await.unwrap();
        assert_eq!(store.barriers(), before + 1, "once");
    }

    /// A peer that repeats a `send_join` is answered from the event its first
    /// request stored, which may still wait for the disk.
    #[test]
    fn a_repeated_handshake_waits_for_the_first_ones_sync() {
        let (_dir, store, rooms) = rooms();
        let key = crate::signing::ServerKey::load_or_create(store.as_ref()).unwrap();
        let extra = serde_json::Map::new();
        let room = rooms
            .create(
                "@a:test",
                key.pair(),
                None,
                None,
                None,
                &[],
                &[],
                None,
                None,
                None,
                &extra,
            )
            .unwrap();
        let stored = rooms.state_event_full(&room, "m.room.create", "").unwrap();
        let stored = stored["event_id"].as_str().unwrap();
        let metrics = crate::metrics::Metrics::default();
        rooms
            .outbox()
            .enqueue(&store, &metrics, &[("other", 1)], b"{}")
            .unwrap();
        for (syncs, which) in [(1, "the first"), (0, "nothing is left to sync")] {
            let before = store.barriers();
            rooms
                .receive_brokered("peer", &room, stored, &serde_json::json!({}))
                .unwrap();
            assert_eq!(store.barriers() - before, syncs, "{which}");
        }
    }

    #[tokio::test]
    async fn a_sync_that_fails_is_the_result() {
        let (_dir, store, rooms) = rooms();
        store.inject_fault(Fault::AtNextSync);
        let result = rooms
            .share_sync(async {
                rooms.sync_or_hold().unwrap();
                tokio::task::yield_now().await;
            })
            .await;
        assert!(result.is_err(), "the sync before the wait failed");
    }
}

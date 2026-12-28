//! What each wake of the long polls was for, so a poll it is not for goes
//! back to sleep.
//!
//! Every waiting `/sync` sleeps on one signal. A sync that wakes reads its
//! user's rooms and assembles an answer to find out whether there is news,
//! so one message in a two-person room cost that work once for every client
//! connected to the server.
//!
//! A wake that can only matter to one room says so here. A waiter reads
//! what it slept through and, when all of it was in rooms its user has
//! nothing to do with, sleeps on. **Everything else is for everyone**: a
//! writer that says nothing about whom its news is for wakes every sync,
//! as all of them did before. The mistake that is left to make is then a
//! wake too many, which costs time, and not one too few, which would lose
//! somebody's message.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::Notify;
use tokio::sync::futures::Notified;

/// How many room wakes are kept. A waiter that slept through more is told
/// to look at everything.
const MAX_ROOM_WAKES: usize = 1024;

/// A signal, and the record of what it was given for.
#[derive(Debug, Default)]
pub struct Wakes {
    signal: Notify,
    log: Mutex<Log>,
}

#[derive(Debug, Default)]
struct Log {
    /// How many wakes there have been: the number of the newest.
    newest: u64,
    /// The newest wake that every waiter must act on: one for everyone, or
    /// the newest one dropped from `rooms`.
    everyone: u64,
    /// Newer wakes, each for one room, oldest first.
    rooms: VecDeque<(u64, Arc<str>)>,
}

/// How far into the wakes a waiter has looked.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Cursor(u64);

/// What a waiter slept through.
#[derive(Debug, Eq, PartialEq)]
pub enum Missed {
    /// No wake at all.
    Nothing,
    /// A wake that may concern anybody.
    Everyone,
    /// Wakes for these rooms and no others, up to the cursor.
    Rooms(Vec<Arc<str>>, Cursor),
}

impl Wakes {
    /// Wake every waiter, for news that may be anybody's.
    pub fn everyone(&self) {
        {
            let mut log = self.lock();
            log.newest += 1;
            log.everyone = log.newest;
            log.rooms.clear();
        }
        self.signal.notify_waiters();
    }

    /// Wake for news that only the users `room_id` is filed under can be
    /// told of. Call it once everything they are to be told is readable,
    /// the filing included.
    pub fn room(&self, room_id: &str) {
        {
            let mut log = self.lock();
            log.newest += 1;
            let number = log.newest;
            // A busy room holds one entry and not a thousand: whoever has
            // not seen the older wake has not seen this one either.
            match log.rooms.back_mut() {
                Some((newest, room)) if **room == *room_id => *newest = number,
                _ => log.rooms.push_back((number, Arc::from(room_id))),
            }
            if log.rooms.len() > MAX_ROOM_WAKES
                && let Some((dropped, _)) = log.rooms.pop_front()
            {
                log.everyone = dropped;
            }
        }
        self.signal.notify_waiters();
    }

    /// Where the wakes stand now. Take it **before** the read whose empty
    /// answer is the reason to wait: a wake the read was too early for is
    /// then one the wait still sees.
    #[must_use]
    pub fn cursor(&self) -> Cursor {
        Cursor(self.lock().newest)
    }

    /// The wakes after `seen`.
    #[must_use]
    pub fn missed(&self, seen: Cursor) -> Missed {
        let log = self.lock();
        if log.newest <= seen.0 {
            return Missed::Nothing;
        }
        if log.everyone > seen.0 {
            return Missed::Everyone;
        }
        let mut rooms: Vec<Arc<str>> = Vec::new();
        for (_, room) in log.rooms.iter().rev().take_while(|(at, _)| *at > seen.0) {
            if !rooms.contains(room) {
                rooms.push(Arc::clone(room));
            }
        }
        Missed::Rooms(rooms, Cursor(log.newest))
    }

    /// The next wake. It completes on every wake after this *call*, so one
    /// between the call and the `await` is not lost.
    pub fn next(&self) -> Notified<'_> {
        self.signal.notified()
    }

    /// Sleep until a wake after `seen` that is for everyone or for a room
    /// `concerns` says yes to. Never ends otherwise: the caller bounds it.
    pub async fn wait(&self, mut seen: Cursor, concerns: impl Fn(&str) -> bool) {
        loop {
            // Created before the record is read, or a wake in between is
            // in neither.
            let next = self.next();
            match self.missed(seen) {
                Missed::Nothing => next.await,
                Missed::Everyone => return,
                Missed::Rooms(rooms, upto) => {
                    if rooms.iter().any(|room| concerns(room)) {
                        return;
                    }
                    seen = upto;
                }
            }
        }
    }

    fn lock(&self) -> MutexGuard<'_, Log> {
        self.log.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn rooms(missed: Missed) -> Vec<String> {
        match missed {
            Missed::Rooms(rooms, _) => rooms.iter().map(ToString::to_string).collect(),
            other => panic!("not rooms alone: {other:?}"),
        }
    }

    #[test]
    fn a_waiter_is_told_each_room_it_missed_once() {
        let wakes = Wakes::default();
        wakes.room("!before");
        let seen = wakes.cursor();
        assert_eq!(wakes.missed(seen), Missed::Nothing);
        for room in ["!a", "!b", "!b", "!a"] {
            wakes.room(room);
        }
        assert_eq!(rooms(wakes.missed(seen)), ["!a", "!b"]);
    }

    /// A repeated wake for one room shares an entry, and the waiter that
    /// saw only the first of the two must still be told of the second.
    #[test]
    fn a_shared_entry_still_reaches_whoever_saw_the_older_wake() {
        let wakes = Wakes::default();
        wakes.room("!a");
        let seen = wakes.cursor();
        wakes.room("!a");
        assert_eq!(rooms(wakes.missed(seen)), ["!a"]);
    }

    #[test]
    fn a_wake_for_everyone_outranks_the_rooms_around_it() {
        let wakes = Wakes::default();
        let seen = wakes.cursor();
        wakes.room("!a");
        wakes.everyone();
        let after = wakes.cursor();
        wakes.room("!b");
        assert_eq!(wakes.missed(seen), Missed::Everyone);
        assert_eq!(rooms(wakes.missed(after)), ["!b"]);
    }

    /// The record is bounded, and what falls out of it is for everyone.
    #[test]
    fn a_waiter_behind_the_record_is_told_to_look_at_everything() {
        let wakes = Wakes::default();
        let behind = wakes.cursor();
        wakes.room("!first");
        let current = wakes.cursor();
        for index in 0..MAX_ROOM_WAKES {
            wakes.room(&format!("!{index}"));
        }
        assert_eq!(wakes.missed(behind), Missed::Everyone);
        assert_eq!(rooms(wakes.missed(current)).len(), MAX_ROOM_WAKES);
    }

    #[tokio::test(start_paused = true)]
    async fn a_wait_sleeps_through_other_rooms_and_ends_on_its_own() {
        let wakes = Arc::new(Wakes::default());
        let seen = wakes.cursor();
        let waiter = tokio::spawn({
            let wakes = Arc::clone(&wakes);
            async move { wakes.wait(seen, |room| room == "!mine").await }
        });
        for _ in 0..3 {
            wakes.room("!other");
            tokio::time::sleep(Duration::from_millis(1)).await;
            assert!(!waiter.is_finished(), "another room's news is not ours");
        }
        wakes.room("!mine");
        waiter.await.expect("the wait ends");
    }

    /// The settle pattern: a room wakes a waiter who is not filed under
    /// it yet, so the wait sleeps on; the writer files them and wakes
    /// the same room again. The second wake shares the first's entry
    /// when nothing intervenes, and must still end the wait.
    #[tokio::test(start_paused = true)]
    async fn a_second_wake_for_a_room_slept_through_still_ends_the_wait() {
        let wakes = Arc::new(Wakes::default());
        let filed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let seen = wakes.cursor();
        let waiter = tokio::spawn({
            let wakes = Arc::clone(&wakes);
            let filed = Arc::clone(&filed);
            async move {
                wakes
                    .wait(seen, |room| {
                        room == "!mine" && filed.load(std::sync::atomic::Ordering::Relaxed)
                    })
                    .await;
            }
        });
        wakes.room("!mine");
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert!(!waiter.is_finished(), "not filed under the room yet");
        filed.store(true, std::sync::atomic::Ordering::Relaxed);
        wakes.room("!mine");
        tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("the second wake ends the wait")
            .expect("the wait ends");
    }

    /// A wake for everyone after room wakes a waiter slept through is
    /// not hidden behind them.
    #[tokio::test(start_paused = true)]
    async fn an_everyone_wake_after_slept_through_rooms_ends_the_wait() {
        let wakes = Arc::new(Wakes::default());
        let seen = wakes.cursor();
        let waiter = tokio::spawn({
            let wakes = Arc::clone(&wakes);
            async move { wakes.wait(seen, |room| room == "!mine").await }
        });
        for room in ["!a", "!b", "!a"] {
            wakes.room(room);
            tokio::time::sleep(Duration::from_millis(1)).await;
            assert!(!waiter.is_finished());
        }
        wakes.everyone();
        tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("the everyone wake ends the wait")
            .expect("the wait ends");
    }

    /// A wake between the read and the wait is in the record, though no
    /// one was asleep to hear the signal.
    #[tokio::test(start_paused = true)]
    async fn a_wake_before_the_wait_starts_is_not_lost() {
        let wakes = Wakes::default();
        let seen = wakes.cursor();
        wakes.room("!mine");
        wakes.room("!other");
        tokio::time::timeout(
            Duration::from_secs(1),
            wakes.wait(seen, |room| room == "!mine"),
        )
        .await
        .expect("the record holds it");
    }
}

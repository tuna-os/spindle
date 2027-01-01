//! Who is typing, right now, in each room.
//!
//! Typing is the clearest case in the whole API of state that is **not** an
//! event: it has no linear index, never enters a room's log, and is worthless
//! a minute after it is set. So it lives in memory and nowhere else. A restart
//! forgets who was typing, which is correct — anyone still typing says so
//! again within seconds, and a typing notification restored from disk would be
//! a lie about the present.
//!
//! Entries expire by being *read* rather than by a timer. There is no sweeper
//! task and no clock thread: a notification that has outlived its timeout is
//! simply not returned, so a stale entry can never be observed. The cost is
//! that expired rows sit in the map until the room is next read, which is
//! bounded by the number of users who have ever typed in it.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::wakes::Missed;

/// The longest a client may claim to be typing.
///
/// A client that asks for longer is clamped rather than refused: the number is
/// a hint about a person's hands, not a protocol invariant, and a client
/// sending `timeout: 3600000` means "a long time" rather than an hour.
pub const MAX_TIMEOUT: Duration = Duration::from_secs(120);

/// The default when a client sends no timeout.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// Who is typing where.
pub struct Typing {
    active: Mutex<HashMap<String, HashMap<String, Instant>>>,
    changed: Arc<crate::wakes::Wakes>,
    max_timeout: Duration,
}

impl Default for Typing {
    fn default() -> Self {
        Self::new()
    }
}

impl Typing {
    #[must_use]
    pub fn new() -> Self {
        Self::with_max_timeout(MAX_TIMEOUT)
    }

    /// A store whose cap is not [`MAX_TIMEOUT`].
    ///
    /// Exists so the clamp can be tested at all. Observing it at two minutes
    /// means a two-minute test, so the only alternative to this seam is a
    /// test that asserts the clamp compiles rather than that it bounds
    /// anything -- which is what a mutant flipping `min` to a plain
    /// assignment survived.
    #[must_use]
    pub fn with_max_timeout(max_timeout: Duration) -> Self {
        Self {
            active: Mutex::new(HashMap::new()),
            changed: Arc::default(),
            max_timeout,
        }
    }

    /// Start or stop `user_id` typing in `room_id`.
    ///
    /// Notifies waiters only when the set of typists actually changed, which
    /// is what keeps a long-polling `/sync` from spinning: a client that
    /// re-sends `typing: true` every few seconds -- as clients do, to refresh
    /// the timeout -- must not wake every other client in the room each time.
    pub fn set(&self, room_id: &str, user_id: &str, typing: bool, timeout: Duration) {
        self.set_at(room_id, user_id, typing, timeout, Instant::now());
    }

    /// [`Self::set`] at a stated time.
    ///
    /// The clock is an argument so that expiry can be tested at its exact
    /// boundary. A test that sets a 50 ms timeout and then reads in real time
    /// races its own first read on a loaded runner (#793).
    pub fn set_at(
        &self,
        room_id: &str,
        user_id: &str,
        typing: bool,
        timeout: Duration,
        now: Instant,
    ) {
        let changed = {
            let mut active = self
                .active
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let room = active.entry(room_id.to_owned()).or_default();
            let was_typing = room.get(user_id).is_some_and(|expiry| *expiry > now);
            if typing {
                room.insert(user_id.to_owned(), now + timeout.min(self.max_timeout));
                !was_typing
            } else {
                room.remove(user_id);
                was_typing
            }
        };
        if changed {
            self.changed.room(room_id);
        }
    }

    /// Everyone still typing in `room_id`, sorted.
    ///
    /// Sorted because a client diffs this list against the one it holds, and
    /// a `HashMap`'s order would make an unchanged set look changed on every
    /// read.
    #[must_use]
    pub fn active(&self, room_id: &str) -> Vec<String> {
        self.active_at(room_id, Instant::now())
    }

    /// [`Self::active`] at a stated time, for the reason [`Self::set_at`] gives.
    #[must_use]
    pub fn active_at(&self, room_id: &str, now: Instant) -> Vec<String> {
        let mut active = self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(room) = active.get_mut(room_id) else {
            return Vec::new();
        };
        room.retain(|_, expiry| *expiry > now);
        let mut users: Vec<String> = room.keys().cloned().collect();
        users.sort();
        users
    }

    /// The signal behind [`Self::wait`], for a loop that reads this weakly.
    #[must_use]
    pub fn wakes(&self) -> Arc<crate::wakes::Wakes> {
        Arc::clone(&self.changed)
    }

    /// Where the changes stand, for [`Self::wait`]. Take it before the read
    /// whose empty answer is the reason to wait.
    #[must_use]
    pub fn cursor(&self) -> crate::wakes::Cursor {
        self.changed.cursor()
    }

    /// Wait until the set of typists changes after `seen` in a room that
    /// `concerns` the waiter, or `timeout` elapses.
    ///
    /// Only a *change* wakes a waiter, never the mere fact that someone is
    /// typing. A `/sync` that returned early whenever anyone was mid-sentence
    /// would answer instantly, be re-issued instantly, and burn a client's
    /// battery for as long as the conversation lasted.
    pub async fn wait(
        &self,
        seen: crate::wakes::Cursor,
        timeout: Duration,
        concerns: impl Fn(&str) -> bool,
    ) {
        let _ = tokio::time::timeout(timeout, self.changed.wait(seen, concerns)).await;
    }

    /// [`Self::wait`], but also until the next notice runs out.
    ///
    /// A notice expires by being read, with no timer and so no wake. A
    /// long poll that sends a room's typists when they change must hear
    /// of an expiry too, or the client shows the typist until the poll's
    /// own timeout (#902). Only a notice not yet expired can end the wait,
    /// so one that has run out does not wake it again and again.
    pub async fn wait_or_expiry(
        &self,
        mut seen: crate::wakes::Cursor,
        timeout: Duration,
        concerns: impl Fn(&str) -> bool,
    ) {
        let deadline = Instant::now() + timeout;
        loop {
            // Before the record is read, as `Wakes::wait` does it.
            let next = self.changed.next();
            match self.changed.missed(seen) {
                Missed::Nothing => {}
                Missed::Everyone => return,
                Missed::Rooms(rooms, upto) => {
                    if rooms.iter().any(|room| concerns(room)) {
                        return;
                    }
                    seen = upto;
                }
            }
            // Read again after every change, whichever room it was in: a
            // new notice can be the next to run out.
            let now = Instant::now();
            let until = self
                .next_expiry(now)
                .map_or(deadline, |at| deadline.min(at));
            if tokio::time::timeout(until.saturating_duration_since(now), next)
                .await
                .is_err()
            {
                return;
            }
        }
    }

    /// The soonest moment after `now` at which a notice runs out.
    fn next_expiry(&self, now: Instant) -> Option<Instant> {
        let active = self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        active
            .values()
            .flat_map(HashMap::values)
            .copied()
            .filter(|expiry| *expiry > now)
            .min()
    }

    /// Every room with someone still typing, each with its sorted typists.
    ///
    /// The whole-map read the appservice ephemeral push needs: it cannot
    /// know which rooms to ask about, and the map holds only rooms where
    /// someone has typed, so this is bounded by conversations actually in
    /// motion rather than by rooms that exist.
    #[must_use]
    pub fn rooms_active(&self) -> Vec<(String, Vec<String>)> {
        let now = Instant::now();
        let mut active = self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut out = Vec::new();
        for (room_id, room) in active.iter_mut() {
            room.retain(|_, expiry| *expiry > now);
            if room.is_empty() {
                continue;
            }
            let mut users: Vec<String> = room.keys().cloned().collect();
            users.sort();
            out.push((room_id.clone(), users));
        }
        out.sort();
        out
    }

    /// The `m.typing` event for a room, or `None` when nobody is typing.
    ///
    /// `None` rather than an event with an empty list, so a caller can leave
    /// the room out of a sync response entirely. An empty `user_ids` is still
    /// meaningful to *send* -- it is how "everyone stopped" is expressed -- so
    /// the decision of which to use belongs to the caller that knows whether
    /// the room is in the response for another reason.
    #[must_use]
    pub fn event(&self, room_id: &str) -> Option<serde_json::Value> {
        let users = self.active(room_id);
        if users.is_empty() {
            return None;
        }
        Some(serde_json::json!({
            "type": "m.typing",
            "content": { "user_ids": users },
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #793: expiry at its exact boundary, on a clock the test holds. No
    /// sleep, so there is nothing for a loaded runner to race.
    #[test]
    fn a_notice_expires_exactly_at_its_timeout() {
        let typing = Typing::new();
        let start = Instant::now();
        typing.set_at(
            "!room:example.org",
            "@alice:example.org",
            true,
            Duration::from_millis(50),
            start,
        );

        let before = start + Duration::from_millis(49);
        assert_eq!(
            typing.active_at("!room:example.org", before),
            vec!["@alice:example.org"],
            "still typing one millisecond before the timeout"
        );
        let at = start + Duration::from_millis(50);
        assert!(
            typing.active_at("!room:example.org", at).is_empty(),
            "a notice whose time has come is not reported"
        );
    }

    #[test]
    fn typing_again_moves_the_expiry_and_stopping_ends_it() {
        let typing = Typing::new();
        let start = Instant::now();
        let room = "!room:example.org";
        let alice = "@alice:example.org";
        typing.set_at(room, alice, true, Duration::from_millis(100), start);
        // A refresh at 80 ms keeps her typing past the first deadline.
        typing.set_at(
            room,
            alice,
            true,
            Duration::from_millis(100),
            start + Duration::from_millis(80),
        );
        assert_eq!(
            typing.active_at(room, start + Duration::from_millis(150)),
            vec![alice]
        );
        typing.set_at(
            room,
            alice,
            false,
            Duration::ZERO,
            start + Duration::from_millis(160),
        );
        assert!(
            typing
                .active_at(room, start + Duration::from_millis(161))
                .is_empty()
        );
    }
}

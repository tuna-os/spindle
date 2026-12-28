//! The newest device-list changes, kept in memory in stream order.
//!
//! The store holds one row for each user whose device list ever changed,
//! under the user's name and with the stream position of the latest change.
//! `/sync` asks who changed since its token, which that order cannot
//! answer without reading every row, and it asks on every request: a server
//! that shares rooms with twenty thousand remote users read twenty thousand
//! rows to tell an idle client nothing. A client that is keeping up asks
//! about the last few seconds, so the newest changes are enough to answer it
//! from here, and the store still answers for whoever has been away longer.

use std::collections::{BTreeSet, HashMap};
use std::ops::Bound;
use std::sync::Arc;

/// How many changes are kept: hundreds of kilobytes at the most.
const MAX_RECENT_CHANGES: usize = 4_096;

/// The latest change of each user, for the users who changed last.
#[derive(Debug)]
pub struct RecentChanges {
    kept: usize,
    /// Whether the rows that were in the store at the start are in.
    loaded: bool,
    /// The highest position dropped to make room. Above it nothing is
    /// missing.
    floor: u64,
    in_order: BTreeSet<(u64, Arc<str>)>,
    latest: HashMap<Arc<str>, u64>,
}

impl Default for RecentChanges {
    fn default() -> Self {
        Self::keeping(MAX_RECENT_CHANGES)
    }
}

impl RecentChanges {
    fn keeping(kept: usize) -> Self {
        Self {
            kept,
            loaded: false,
            floor: 0,
            in_order: BTreeSet::new(),
            latest: HashMap::new(),
        }
    }

    /// Record that `user_id` changed at `seq`. An older change than the one
    /// held for them says nothing new: the latest is the one that counts.
    pub fn note(&mut self, user_id: &str, seq: u64) {
        let user: Arc<str> = match self.latest.get_key_value(user_id) {
            Some((_, held)) if *held >= seq => return,
            Some((user, held)) => {
                let user = Arc::clone(user);
                self.in_order.remove(&(*held, Arc::clone(&user)));
                user
            }
            None => Arc::from(user_id),
        };
        self.in_order.insert((seq, Arc::clone(&user)));
        self.latest.insert(user, seq);
        if self.in_order.len() > self.kept
            && let Some((dropped, user)) = self.in_order.pop_first()
        {
            self.floor = self.floor.max(dropped);
            self.latest.remove(&user);
        }
    }

    /// Take in every row the store holds, once. Changes noted before this
    /// are in the store as well, or newer than what it answered.
    pub fn load(&mut self, rows: impl IntoIterator<Item = (String, u64)>) {
        for (user_id, seq) in rows {
            self.note(&user_id, seq);
        }
        self.loaded = true;
    }

    #[must_use]
    pub fn is_loaded(&self) -> bool {
        self.loaded
    }

    /// Everyone whose latest change is in `(since, until]`, by name, or
    /// `None` when `since` is too long ago to answer from here.
    #[must_use]
    pub fn between(&self, since: u64, until: Option<u64>) -> Option<Vec<String>> {
        if !self.loaded || since < self.floor {
            return None;
        }
        if since == u64::MAX {
            // Nothing is after the last position; the range below would
            // saturate and answer with the changes at it.
            return Some(Vec::new());
        }
        let after = Bound::Excluded((since.saturating_add(1), Arc::from("")));
        let mut users: Vec<String> = self
            .in_order
            .range((after, Bound::Unbounded))
            .take_while(|(seq, _)| until.is_none_or(|until| *seq <= until))
            .map(|(_, user)| user.to_string())
            .collect();
        users.sort_unstable();
        Some(users)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the store's rows would answer: the reference.
    fn scan(rows: &HashMap<String, u64>, since: u64, until: Option<u64>) -> Vec<String> {
        let mut users: Vec<String> = rows
            .iter()
            .filter(|(_, seq)| **seq > since && until.is_none_or(|until| **seq <= until))
            .map(|(user, _)| user.clone())
            .collect();
        users.sort_unstable();
        users
    }

    /// Whatever the order of the changes and however many were dropped, an
    /// answer is the one the store would give, and there is always one for
    /// a reader who is near the head.
    #[test]
    fn it_answers_as_the_store_does_or_not_at_all() {
        for seed in 1..=20_u64 {
            let mut state = seed;
            let mut random = |below: u64| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state % below
            };
            let mut rows: HashMap<String, u64> = HashMap::new();
            for index in 0..random(60) {
                rows.insert(format!("@old{index}:example.org"), 1 + random(40));
            }
            let mut recent = RecentChanges::keeping(16);
            recent.load(rows.clone());
            for seq in 41..=200 {
                let user = format!("@u{}:example.org", random(40));
                rows.insert(user.clone(), seq);
                recent.note(&user, seq);
                let since = random(seq + 1);
                let until = Some(since + random(seq + 1 - since));
                for until in [until, None] {
                    if let Some(users) = recent.between(since, until) {
                        assert_eq!(
                            users,
                            scan(&rows, since, until),
                            "seed {seed}: ({since}, {until:?}] at {seq}"
                        );
                    }
                }
                assert!(recent.between(seq - 1, None).is_some(), "near the head");
                assert!(recent.in_order.len() <= 16 && recent.latest.len() <= 16);
            }
        }
    }

    /// The ends of the window, and the floor the record was cut at: a
    /// reader at the floor is answered from here, one below it is not.
    #[test]
    fn the_window_ends_and_the_floor_are_exact() {
        let mut recent = RecentChanges::keeping(2);
        recent.load([
            ("@a:example.org".to_owned(), 5),
            ("@b:example.org".to_owned(), 6),
            ("@c:example.org".to_owned(), 7),
        ]);
        // @a was dropped to make room, so the floor is its position.
        assert_eq!(recent.between(4, None), None);
        assert_eq!(
            recent.between(5, None).unwrap(),
            ["@b:example.org", "@c:example.org"]
        );
        assert_eq!(recent.between(5, Some(6)).unwrap(), ["@b:example.org"]);
        assert!(recent.between(6, Some(6)).unwrap().is_empty());
        assert!(recent.between(7, Some(5)).unwrap().is_empty());
        assert!(recent.between(u64::MAX, None).unwrap().is_empty());
        // A dropped user who changes again is held again.
        recent.note("@a:example.org", 8);
        assert_eq!(recent.between(7, None).unwrap(), ["@a:example.org"]);
    }

    #[test]
    fn a_change_that_arrives_late_does_not_undo_a_later_one() {
        let mut recent = RecentChanges::default();
        recent.note("@a:example.org", 9);
        recent.note("@a:example.org", 7);
        assert_eq!(recent.between(8, None), None, "not loaded yet");
        recent.load([("@a:example.org".to_owned(), 7)]);
        assert_eq!(recent.between(8, None).unwrap(), ["@a:example.org"]);
        assert!(recent.between(6, Some(8)).unwrap().is_empty());
    }
}

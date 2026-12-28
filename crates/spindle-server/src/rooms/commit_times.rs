//! When each recently appended event was committed, so push delivery can
//! say how long a notification took from there (#1314).
//!
//! Held in memory and bounded: the figure is for a histogram, and an event
//! old enough to have fallen out is left unmeasured rather than persisted.
//! That leaves out the slowest deliveries, so `docs/metrics.md` says so.

use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, PoisonError};
use std::time::Instant;

/// Events remembered. Push reads 256 a pass, so this covers a backlog of
/// sixteen passes.
const CAP: usize = 4096;

#[derive(Default)]
pub(super) struct CommitTimes(Mutex<(HashMap<String, Instant>, VecDeque<String>)>);

impl CommitTimes {
    pub(super) fn record(&self, event_id: &str) {
        let mut held = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let (times, order) = &mut *held;
        if times.insert(event_id.to_owned(), Instant::now()).is_none() {
            order.push_back(event_id.to_owned());
        }
        if order.len() > CAP
            && let Some(oldest) = order.pop_front()
        {
            times.remove(&oldest);
        }
    }

    pub(super) fn get(&self, event_id: &str) -> Option<Instant> {
        let held = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        held.0.get(event_id).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::{CAP, CommitTimes};

    #[test]
    fn the_oldest_event_is_forgotten_past_the_cap() {
        let times = CommitTimes::default();
        for n in 0..CAP {
            times.record(&format!("${n}"));
        }
        assert!(times.get("$0").is_some());
        times.record("$next");
        assert!(times.get("$0").is_none());
        assert!(times.get("$1").is_some());
        assert!(times.get("$next").is_some());
    }
}

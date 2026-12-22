//! Sticky events (spec v1.20, MSC4354) as a client is shown them.
//!
//! An event is sticky by a top-level `sticky` object. The proposal spelled
//! it `msc4354_sticky`, which is what the clients and servers that shipped
//! before v1.20 read. Spindle writes both on the events it makes and reads
//! either on the events it receives, so a call spans both generations.

use std::collections::HashMap;

use serde_json::{Value, json};

use super::{RoomError, Rooms, now_ms};

/// The event's sticky key as the spec names it.
pub const STICKY_KEY: &str = "sticky";
/// The same key under its proposal's name.
pub const UNSTABLE_STICKY_KEY: &str = "msc4354_sticky";

/// The duration an event asks to be sticky for, if it asks at all. The
/// spec's key wins; "an event without a positive `sticky.duration_ms` is
/// never sticky".
pub(super) fn duration_of(event: &Value) -> Option<u64> {
    [STICKY_KEY, UNSTABLE_STICKY_KEY]
        .into_iter()
        .find_map(|key| event.get(key))
        .and_then(|sticky| sticky["duration_ms"].as_u64())
        .filter(|duration| *duration > 0)
}

/// Write the time an event has left into its `unsigned`, under both names.
pub(crate) fn mark(event: &mut Value, left: u64) {
    event["unsigned"]["sticky_duration_remaining_ms"] = json!(left);
    event["unsigned"]["msc4354_sticky_duration_ttl_ms"] = json!(left);
}

impl Rooms {
    /// Mark each unexpired sticky event in `events` with the time it has
    /// left. The spec wants this on every Client-Server endpoint, because
    /// the expiry turns on when *this server* received the event, which a
    /// client cannot know. Reads nothing when no event here is sticky.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the sticky index cannot be read.
    pub(crate) fn mark_sticky<'a>(
        &self,
        room_id: &str,
        events: impl IntoIterator<Item = (&'a str, &'a mut Value)>,
    ) -> Result<(), RoomError> {
        let mut events = events
            .into_iter()
            .filter(|(_, event)| duration_of(event).is_some())
            .peekable();
        if events.peek().is_none() {
            return Ok(());
        }
        let now = now_ms();
        let left: HashMap<String, u64> = spindle_store::ReadView::scan_prefix(
            self.store.as_ref(),
            &spindle_core::keys::sticky_prefix(room_id),
        )?
        .into_iter()
        .filter_map(|(key, _)| spindle_core::keys::sticky_parts(&key, room_id))
        .filter(|(expires, _)| *expires > now)
        .map(|(expires, id)| (id, expires - now))
        .collect();
        for (id, event) in events {
            if let Some(left) = left.get(id) {
                mark(event, *left);
            }
        }
        Ok(())
    }

    /// [`Self::mark_sticky`] over events that carry their own `event_id`.
    ///
    /// # Errors
    ///
    /// As [`Self::mark_sticky`].
    pub(crate) fn mark_sticky_events(
        &self,
        room_id: &str,
        events: &mut [Value],
    ) -> Result<(), RoomError> {
        let ids: Vec<String> = events
            .iter()
            .map(|event| event["event_id"].as_str().unwrap_or_default().to_owned())
            .collect();
        self.mark_sticky(room_id, ids.iter().map(String::as_str).zip(events))
    }
}

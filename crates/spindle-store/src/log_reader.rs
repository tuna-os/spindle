//! The [`LogReader`] a windowed [`RoomLog`] reads its cold entries
//! back through (#816): the room's `Log` rows in this store, and the
//! `EventPosition` rows that say where each event sits among them.
//!
//! Every read collapses failure into absence, which is the trait's
//! contract: a row that cannot be read or decoded is answered as not
//! there, and the log surfaces that as the missing entry it is. A
//! decode failure inside a range ends the scan rather than skipping
//! the row, because a skipped row would invent a hole in the room's
//! history that the log would then answer around.

use std::ops::Bound;
use std::sync::Arc;

use spindle_core::{
    EventId, LinearIndex, LogEntry, LogReader,
    keys::{Keyspace, event_position, room_li, room_prefix},
};

use crate::FjallStore;
use crate::ReadView;
use crate::codec::EntryRecord;

/// One room's persisted log rows, read on demand.
pub struct StoreLogReader {
    store: Arc<FjallStore>,
    room_id: String,
}

impl std::fmt::Debug for StoreLogReader {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The store itself is not `Debug`; the room is what identifies
        // a reader in a log's debug output.
        formatter
            .debug_struct("StoreLogReader")
            .field("room_id", &self.room_id)
            .finish_non_exhaustive()
    }
}

impl StoreLogReader {
    #[must_use]
    pub fn new(store: Arc<FjallStore>, room_id: String) -> Self {
        Self { store, room_id }
    }

    fn key(&self, li: i64) -> Vec<u8> {
        room_li(Keyspace::Log, &self.room_id, LinearIndex::from_raw(li))
    }

    fn prefix(&self) -> Vec<u8> {
        room_prefix(Keyspace::Log, &self.room_id)
    }

    fn decode(bytes: &[u8]) -> Option<LogEntry> {
        EntryRecord::decode(bytes)
            .ok()
            .map(|record| record.to_log_entry())
    }

    fn position_key(&self, event_id: &EventId) -> Vec<u8> {
        event_position(&self.room_id, event_id.as_str())
    }
}

impl LogReader for StoreLogReader {
    fn entry_at(&self, li: i64) -> Option<LogEntry> {
        let bytes = self.store.get(&self.key(li)).ok()??;
        Self::decode(&bytes)
    }

    fn entry_at_or_before(&self, li: i64) -> Option<LogEntry> {
        // `last_before` takes an exclusive end, so the point asked for
        // is the key after `li`. At the very top of the index space
        // there is no key after, and the prefix's last row is the
        // answer instead.
        let record = match li.checked_add(1) {
            Some(next) => self
                .store
                .last_before(&self.prefix(), &self.key(next))
                .ok()??,
            None => self.store.scan_prefix(&self.prefix()).ok()?.pop()?,
        };
        Self::decode(&record.1)
    }

    fn entries_in(&self, range: (Bound<i64>, Bound<i64>)) -> Vec<LogEntry> {
        let prefix = self.prefix();
        let start = match range.0 {
            Bound::Included(li) => self.key(li),
            Bound::Excluded(li) => match li.checked_add(1) {
                Some(next) => self.key(next),
                None => return Vec::new(),
            },
            Bound::Unbounded => prefix.clone(),
        };
        let records = match range.1 {
            Bound::Included(li) => match li.checked_add(1) {
                Some(next) => self.store.scan_until(&prefix, &start, &self.key(next)),
                None => self.store.scan_from(&prefix, &start),
            },
            Bound::Excluded(li) => self.store.scan_until(&prefix, &start, &self.key(li)),
            Bound::Unbounded => self.store.scan_from(&prefix, &start),
        };
        let Ok(records) = records else {
            return Vec::new();
        };
        let mut entries = Vec::with_capacity(records.len());
        for (_, bytes) in records {
            let Some(entry) = Self::decode(&bytes) else {
                break;
            };
            entries.push(entry);
        }
        entries
    }

    fn position_of(&self, event_id: &EventId) -> Option<i64> {
        // The row is eight big-endian bytes, written with the entry and
        // deleted with it. Anything else -- no row, a short row -- is
        // answered as no position, as every read here answers failure
        // as absence.
        let bytes = self.store.get(&self.position_key(event_id)).ok()??;
        let raw: [u8; 8] = bytes.as_slice().try_into().ok()?;
        Some(i64::from_be_bytes(raw))
    }
}

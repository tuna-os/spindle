//! The rooms `spindle recover-synapse-rooms apply` put back, and which stream
//! positions their history took (#1310).
//!
//! The recovery writes a room through the ordinary append, so each event
//! takes a new position in the global stream. Push and the application
//! services walk that stream from a cursor, and would deliver the history as
//! news on the next start. The cursors cannot be moved past it instead: they
//! can still owe events from before the recovery. So the row that journals
//! the recovery also says where the history is, and the walks pass over it.

use std::collections::HashMap;
#[cfg(feature = "synapse-import")]
use std::sync::{Mutex, PoisonError};

use serde::{Deserialize, Serialize};
use spindle_core::keys::{self, Keyspace};
use spindle_store::{ReadView, Record, StoreError};

/// How far the recovery of one room got.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Row {
    /// A digest of the evidence the room is recovered from. Only the same
    /// evidence may resume it.
    pub evidence_sha256: String,
    /// The stream position before the first event of the room.
    pub after: u64,
    /// The stream position of the last event the recovery wrote, moved in
    /// that event's own batch. Not left open while the room is unfinished: an
    /// unfinished room can stay so, and what is said in it later is news.
    pub through: u64,
    /// The room is whole and passed its last check.
    pub complete: bool,
}

impl Row {
    /// The row of `room_id`, if a recovery started on it.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the row cannot be read. One that does not
    /// parse is an error too: taken as absent, it would let a finished room
    /// be written again.
    pub fn read(store: &dyn ReadView, room_id: &str) -> Result<Option<Self>, StoreError> {
        store
            .get(&keys::recovered_room(room_id))?
            .map(|raw| Self::decode(&raw))
            .transpose()
    }

    fn decode(raw: &[u8]) -> Result<Self, StoreError> {
        serde_json::from_slice(raw)
            .map_err(|_| StoreError::Backend("a recovered-room row does not parse".to_owned()))
    }

    /// The row once the event at `stream_id` is written.
    pub(super) fn reaching(&self, stream_id: u64) -> Self {
        Self {
            through: stream_id,
            ..self.clone()
        }
    }

    /// The row as the store holds it.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if it cannot be encoded.
    pub fn record(&self, room_id: &str) -> Result<Record, StoreError> {
        let value = serde_json::to_vec(self)
            .map_err(|_| StoreError::Backend("a recovered-room row does not encode".to_owned()))?;
        Ok((keys::recovered_room(room_id), value))
    }
}

/// The recovered rooms, as the store had them when it was opened, and the
/// room this process recovers.
pub(super) struct Recovered {
    /// Every room's stream range. Read once: only an offline command writes
    /// the rows.
    ranges: HashMap<String, (u64, u64)>,
    #[cfg(feature = "synapse-import")]
    writing: Mutex<Option<(String, Row)>>,
}

impl Recovered {
    pub(super) fn load(store: &dyn ReadView) -> Result<Self, StoreError> {
        let mut ranges = HashMap::new();
        for (key, value) in store.scan_prefix(&keys::keyspace_prefix(Keyspace::RecoveredRoom))? {
            let row = Row::decode(&value)?;
            if let Some(room_id) = keys::room_from_prefixed(&key) {
                ranges.insert(room_id.to_owned(), (row.after, row.through));
            }
        }
        Ok(Self {
            ranges,
            #[cfg(feature = "synapse-import")]
            writing: Mutex::default(),
        })
    }

    /// From now on the import writes `room_id` for the recovery of `row`.
    #[cfg(feature = "synapse-import")]
    pub(super) fn write(&self, room_id: &str, row: Row) {
        *self.writing.lock().unwrap_or_else(PoisonError::into_inner) =
            Some((room_id.to_owned(), row));
    }

    /// The row of the recovery that writes `room_id`, if one does.
    #[cfg(feature = "synapse-import")]
    pub(super) fn writing(&self, room_id: &str) -> Option<Row> {
        self.writing
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .filter(|(room, _)| room == room_id)
            .map(|(_, row)| row.clone())
    }

    /// Whether `room_id`'s event at `stream_id` is recovered history.
    pub(super) fn holds(&self, room_id: &str, stream_id: u64) -> bool {
        self.ranges
            .get(room_id)
            .is_some_and(|(after, through)| (after + 1..=*through).contains(&stream_id))
    }

    /// Whether any of `room_id`'s recovered history is in `(since, until]`.
    pub(super) fn overlaps(&self, room_id: &str, since: u64, until: u64) -> bool {
        self.ranges
            .get(room_id)
            .is_some_and(|(after, through)| since < *through && *after < until)
    }
}

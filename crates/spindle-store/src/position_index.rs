//! The stored event-to-position index behind a windowed log (#816).
//!
//! A room's `Log` rows are keyed by position, so an event's position
//! cannot be read off them: until this index existed, the resident log
//! held every event's position because nothing stored could serve it,
//! and per-room memory grew with the room however small the entry
//! window was. The store now writes a position row in the entry's own
//! batch and retention deletes it with the entry, so a row is there
//! exactly while the entry is, and a windowed log reads the positions
//! of the entries it no longer holds from these rows.
//!
//! A store written before the index existed holds no rows. The first
//! load that windows such a room fills them, from the log the load just
//! restored, and writes the room's marker last: the fill is a one-time
//! cost per room, paid on a load that already read every entry, and
//! nothing consults the index before the marker lands. A fill
//! interrupted anywhere before the marker is repeated by the next
//! load, and its rows rewrite the values they already hold.

use spindle_core::{RoomLog, keys};

use crate::{Durability, ReadView, Record, Store, StoreError};

/// Rows per fill batch, the size the search index's rebuild uses: big
/// enough that a large room is a handful of commits, small enough
/// that an interrupted fill has little to repeat.
const FILL_BATCH: usize = 2000;

/// The position row for one entry of a room: eight big-endian bytes.
///
/// The one encoder of the row. The store's entry writes and the fill
/// below both build it here, and [`position`] is its one decoder, so
/// the format cannot drift between the writer and the reader.
#[must_use]
pub fn row(room_id: &str, event_id: &str, li: i64) -> Record {
    (
        keys::event_position(room_id, event_id),
        li.to_be_bytes().to_vec(),
    )
}

/// The position a row's value holds, or `None` for a value that is not
/// eight bytes.
#[must_use]
pub fn position(bytes: &[u8]) -> Option<i64> {
    bytes.try_into().ok().map(i64::from_be_bytes)
}

/// How far a room's position fill reached, if it reached the end.
///
/// # Errors
///
/// Returns [`StoreError`] if the read fails.
pub fn marker<S: ReadView>(store: &S, room_id: &str) -> Result<Option<i64>, StoreError> {
    Ok(store
        .get(&keys::position_marker(room_id))?
        .and_then(|bytes| position(&bytes)))
}

/// The marker row that records a room's index as filled through `li`.
#[must_use]
pub fn marker_row(room_id: &str, li: i64) -> Record {
    (keys::position_marker(room_id), li.to_be_bytes().to_vec())
}

/// Fill a room's position index from its restored log, unless the
/// marker says it is already filled. Returns whether it filled.
///
/// Called on the load path, before the reader is attached: the log is
/// wholly resident there, so the fill walks entries the load already
/// paid to read, and once it lands, every position the window drops is
/// one the store answers for. The marker rides the last batch, so a
/// crash anywhere before it leaves a room the next load fills again.
///
/// # Errors
///
/// Returns [`StoreError`] if a read or a write fails.
pub fn fill<S: Store>(store: &S, room_id: &str, log: &RoomLog) -> Result<bool, StoreError> {
    if marker(store, room_id)?.is_some() {
        return Ok(false);
    }
    let mut batch: Vec<Record> = Vec::new();
    let mut newest: Option<i64> = None;
    for entry in log.entries() {
        newest = Some(newest.map_or(entry.li.get(), |seen: i64| seen.max(entry.li.get())));
        batch.push(row(room_id, entry.event_id.as_str(), entry.li.get()));
        if batch.len() >= FILL_BATCH {
            store.commit(&std::mem::take(&mut batch), Durability::Relaxed)?;
        }
    }
    if let Some(newest) = newest {
        batch.push(marker_row(room_id, newest));
    }
    store.commit(&batch, Durability::Strict)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_row_decodes_to_the_position_it_was_written_with() {
        let (_, value) = row("!room:example.org", "$event", -7);
        assert_eq!(position(&value), Some(-7));
        let (_, value) = marker_row("!room:example.org", 42);
        assert_eq!(position(&value), Some(42));
    }

    #[test]
    fn a_short_row_has_no_position() {
        assert_eq!(position(&[0, 1, 2]), None);
        assert_eq!(position(&[]), None);
    }
}

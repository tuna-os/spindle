//! Room classes and where a room changed class (SPEC section 4.1, #22).
//!
//! A room's class says who serializes it, and it changes as servers join
//! and leave. Each change is a row keyed by `(room, li)` in this server's
//! own store, written under the room lock by the append that caused it.
//! The row is not an event: a state event would reach every peer, Synapse
//! included, and an ordinary room must stay an ordinary Matrix room. So
//! the record is local, and the class at any `li` is the newest row at or
//! below it.
//!
//! Class D, a room with a legacy peer that authors its own `prev_events`,
//! is not modelled. Nothing here can tell a legacy peer from any other,
//! and hub mode is an overlay on an ordinary room (SPEC section 12.6), so
//! a room with remote members and no hub is [`RoomClass::Remote`].

use spindle_core::keys::{self, Keyspace};
use spindle_core::{EventId, LogEntry, StateKey};

use super::{RoomError, Rooms};

/// The state event that names a room's hub. Spindle's namespace, not the
/// MSC's `m.room.hub`: MSC3995 defines that type only inside its own room
/// version, and hub mode is an overlay on the ordinary ones, where that
/// name is ordinary state.
pub const HUB_EVENT_TYPE: &str = "org.spindle.msc3995.hub";

/// The class of a room at some position in its log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoomClass {
    /// L: every live member is local.
    Local,
    /// H: this server is the room's hub and has remote participants.
    Hub,
    /// P: another server is the room's hub.
    Participant,
    /// A room with live remote members and no [`HUB_EVENT_TYPE`]: ordinary
    /// federation, which includes what the SPEC calls class D.
    Remote,
}

impl RoomClass {
    fn tag(self) -> u8 {
        match self {
            Self::Local => 0,
            Self::Hub => 1,
            Self::Participant => 2,
            Self::Remote => 3,
        }
    }

    fn from_tag(tag: u8) -> Option<Self> {
        Some(match tag {
            0 => Self::Local,
            1 => Self::Hub,
            2 => Self::Participant,
            3 => Self::Remote,
            _ => return None,
        })
    }
}

impl Rooms {
    /// Every class change of a room, oldest first, as `(li, class)`: the
    /// class the room entered at that position. A room that has always
    /// been local has none.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the store cannot be read.
    pub fn room_class_transitions(
        &self,
        room_id: &str,
    ) -> Result<Vec<(i64, RoomClass)>, RoomError> {
        let prefix = keys::room_prefix(Keyspace::RoomClassTransition, room_id);
        let rows = spindle_store::ReadView::scan_prefix(self.store.as_ref(), &prefix)?;
        Ok(rows
            .into_iter()
            .filter_map(|(key, value)| {
                let li = keys::from_order_preserving(
                    key.strip_prefix(prefix.as_slice())?.try_into().ok()?,
                );
                Some((li, RoomClass::from_tag(*value.first()?)?))
            })
            .collect())
    }

    /// The room's class as of position `li`.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the store cannot be read.
    pub fn room_class_at(&self, room_id: &str, li: i64) -> Result<RoomClass, RoomError> {
        Ok(self
            .room_class_transitions(room_id)?
            .into_iter()
            .take_while(|(at, _)| *at <= li)
            .last()
            .map_or(RoomClass::Local, |(_, class)| class))
    }

    /// Record a class change caused by `entry`, if it made one. Called
    /// under the room lock after the entry's membership index is current,
    /// by the local and the federation append alike.
    pub(super) fn note_class(
        &self,
        log: &spindle_core::RoomLog,
        room_id: &str,
        entry: &LogEntry,
        resolved: bool,
    ) -> Result<(), RoomError> {
        // Only a membership or hub change can move the class; a fork's
        // resolution can move either without being one.
        let relevant = resolved
            || entry.state_key.as_ref().is_some_and(|key| {
                matches!(key.event_type().as_str(), "m.room.member" | HUB_EVENT_TYPE)
            });
        if !relevant || entry.li.get() <= 0 {
            return Ok(());
        }
        let now = self.derive_class(log, room_id)?;
        let before = self
            .room_class_transitions(room_id)?
            .last()
            .map_or(RoomClass::Local, |(_, class)| *class);
        if now != before {
            spindle_store::Store::put(
                self.store.as_ref(),
                &keys::room_li(Keyspace::RoomClassTransition, room_id, entry.li),
                &[now.tag()],
            )?;
        }
        Ok(())
    }

    fn derive_class(
        &self,
        log: &spindle_core::RoomLog,
        room_id: &str,
    ) -> Result<RoomClass, RoomError> {
        if self.destinations_in(log, room_id)?.is_empty() {
            return Ok(RoomClass::Local);
        }
        let Some(hub_id) = super::current_state_id(log, &StateKey::new(HUB_EVENT_TYPE, "")) else {
            return Ok(RoomClass::Remote);
        };
        let hub = self.read_event(room_id, &EventId::new(hub_id.as_str()))?;
        let hub_server = hub["sender"]
            .as_str()
            .and_then(|sender| sender.split_once(':'))
            .map(|(_, domain)| domain);
        Ok(if hub_server == Some(self.server_name.as_str()) {
            RoomClass::Hub
        } else {
            RoomClass::Participant
        })
    }
}

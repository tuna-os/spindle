//! History visibility for another server: what `/event`, `/backfill`
//! and `/get_missing_events` hand a peer.
//!
//! The rule is Synapse's (`filter_events_for_server` in
//! `synapse/visibility.py`) and is per event: under `joined` the event goes in full when one of the server's
//! users was joined at it, under `invited` when one was invited or joined,
//! and under `shared` and `world_readable` always. Otherwise the server is
//! sent the redacted form, which keeps the event's hashes, signatures and
//! ID, so the DAG still links and the content is gone.

use std::collections::HashMap;

use ruma::CanonicalJsonValue;
use serde_json::Value;
use spindle_core::{EventId, StateKey, StateSnapshot};

use super::{IdentifiedEvent, RoomError, Rooms, canonical_to_json};

#[allow(
    clippy::needless_pass_by_value,
    reason = "a `map_err` argument receives the error by value"
)]
fn build_error(error: impl ToString) -> RoomError {
    RoomError::Build(error.to_string())
}

/// The stints of one server's users in a room, read once per request and
/// only when an event needs them.
#[derive(Default)]
struct ServerStints {
    joined: Option<Vec<(i64, i64)>>,
    invited: Option<Vec<(i64, i64)>>,
}

impl Rooms {
    /// `pdus` as server `origin` may see them: in full, or redacted where
    /// the room's history visibility at the event hides it from every user
    /// of `origin`.
    ///
    /// A backfilled gap event is judged at its gap, as a member's read of
    /// it is: a user of `origin` must have been there on both sides. An
    /// event this room holds only outside its timeline (an auth or state
    /// event fetched on its own) has no place to judge it by and goes as it
    /// is.
    ///
    /// # Errors
    ///
    /// Returns a storage error, or a build error when a PDU cannot be
    /// redacted under the room's version.
    pub(crate) fn filter_pdus_for_server(
        &self,
        room_id: &str,
        origin: &str,
        pdus: Vec<IdentifiedEvent>,
    ) -> Result<Vec<Value>, RoomError> {
        let table = self.with_room_read(room_id, |_, log| Ok(log.table().clone()))?;
        let visibility_key = StateKey::new("m.room.history_visibility", "");
        let mut visibility_of: HashMap<String, String> = HashMap::new();
        let mut stints = ServerStints::default();
        let mut version = None;
        let mut out = Vec::with_capacity(pdus.len());
        for (event_id, pdu) in pdus {
            let placed = self.with_room_read(room_id, |_, log| {
                Ok(log
                    .get(&EventId::new(event_id.as_str()))
                    .map(|entry| (entry.li.get(), entry.li.get(), entry.state_root)))
            })?;
            let placed = match placed {
                Some(placed) => Some(placed),
                None => self
                    .gap_placement(room_id, &event_id)?
                    .map(|(anchor, root)| (anchor.saturating_sub(1), anchor, root)),
            };
            let Some((below, at, root)) = placed else {
                out.push(pdu);
                continue;
            };
            let visibility_id = StateSnapshot::get_persisted(
                root,
                &visibility_key,
                &mut |root| self.load_node(root),
                &table,
            )
            .map_err(|error| build_error(format!("cannot read visibility at event: {error:?}")))?;
            let visibility = match visibility_id {
                None => "shared".to_owned(),
                Some(id) => {
                    if let Some(known) = visibility_of.get(&id) {
                        known.clone()
                    } else {
                        let content = self.read_event(room_id, &EventId::new(id.as_str()))?;
                        let visibility = content["content"]["history_visibility"]
                            .as_str()
                            .unwrap_or("shared")
                            .to_owned();
                        visibility_of.insert(id, visibility.clone());
                        visibility
                    }
                }
            };
            let from_invite = match visibility.as_str() {
                "joined" => false,
                "invited" => true,
                _ => {
                    out.push(pdu);
                    continue;
                }
            };
            let held = if from_invite {
                &mut stints.invited
            } else {
                &mut stints.joined
            };
            if held.is_none() {
                *held = Some(self.server_stints(room_id, origin, from_invite)?);
            }
            let within = |li: i64| {
                held.iter()
                    .flatten()
                    .any(|(first, last)| (*first..=*last).contains(&li))
            };
            let visible = within(below) && within(at);
            if visible {
                out.push(pdu);
                continue;
            }
            let version = match &version {
                Some(version) => version,
                None => version.insert(self.room_version(room_id)?),
            };
            let CanonicalJsonValue::Object(object) =
                CanonicalJsonValue::try_from(pdu).map_err(build_error)?
            else {
                return Err(build_error("PDU is not an object"));
            };
            let redacted = spindle_core::version::redact(&object, version).map_err(build_error)?;
            out.push(canonical_to_json(&redacted));
        }
        Ok(out)
    }

    /// Every stint, across all of `origin`'s users who ever had a
    /// membership in `room_id`, during which one of them was joined (or,
    /// with `from_invite`, invited or joined).
    ///
    /// Every user who ever had a membership still has a member key in the
    /// current state, so the current roster names all the candidates.
    fn server_stints(
        &self,
        room_id: &str,
        origin: &str,
        from_invite: bool,
    ) -> Result<Vec<(i64, i64)>, RoomError> {
        let users: Vec<String> = self
            .with_room_read(room_id, |_, log| Ok(super::current_state(log)))?
            .into_iter()
            .filter(|(key, _)| key.event_type().as_str() == "m.room.member")
            .map(|(key, _)| key.state_key().to_owned())
            .filter(|user| {
                user.split_once(':')
                    .is_some_and(|(_, domain)| domain == origin)
            })
            .collect();
        let mut out = Vec::new();
        for user in users {
            out.extend(self.membership_intervals(room_id, &user, from_invite)?);
        }
        Ok(out)
    }
}

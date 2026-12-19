//! Authorization: ruma's predicate, our state.
//!
//! `docs/divergence.md` calls the row this module implements "the project's
//! thesis in one row" — both sibling homeservers call ruma's auth check on
//! their local send path, and so do we. **The rules are not a divergence and
//! must not become one.** What differs is the cost of reaching the rules'
//! inputs: a DAG server computes or looks up the state to check against, while
//! here it is already materialized as a snapshot hanging off the previous log
//! entry.
//!
//! So this module deliberately contains no authorization logic. It converts a
//! stored event into the shape `ruma-state-res` reads, resolves state lookups
//! through the linear snapshot, and hands both to ruma. Anything here that
//! started deciding *whether* an event is allowed would be a bug.

use ruma::state_res::check_state_dependent_auth_rules;
use ruma::state_res::events::Event;
use ruma::{
    MilliSecondsSinceUnixEpoch, OwnedEventId, OwnedRoomId, OwnedUserId, RoomId, UInt, UserId,
    events::{StateEventType, TimelineEventType},
    room_version_rules::AuthorizationRules,
};
use serde_json::{Value, value::RawValue as RawJsonValue};

/// A stored event in the shape `ruma-state-res` reads.
///
/// Built from the persisted JSON rather than from the log entry: the log holds
/// ordering and state, and the authorization rules read content — membership,
/// power levels, join rules — which only the event body carries.
#[derive(Clone, Debug)]
pub struct StoredEvent {
    event_id: OwnedEventId,
    room_id: OwnedRoomId,
    sender: OwnedUserId,
    origin_server_ts: MilliSecondsSinceUnixEpoch,
    event_type: TimelineEventType,
    content: Box<RawJsonValue>,
    state_key: Option<String>,
    prev_events: Vec<OwnedEventId>,
    auth_events: Vec<OwnedEventId>,
    redacts: Option<OwnedEventId>,
    depth: i64,
    rejected: bool,
    preserved_rejection: bool,
}

impl StoredEvent {
    /// Parse an event whose room ID the caller already knows.
    ///
    /// MSC4291: a v12 create event carries no `room_id` field, because the
    /// room's ID is that event's hash. The ID is still a property of the
    /// event -- it just lives outside the bytes, so the caller supplies it
    /// and the field, where present, wins. Only a create event gets that
    /// fallback. For any other event a missing `room_id` is an error, so an
    /// auth event cannot be silently placed in the candidate's room and slip
    /// past the MSC4307 same-room check.
    ///
    /// # Errors
    ///
    /// Returns a description of the first field that is missing or the
    /// wrong shape.
    pub fn parse_in(event_id: &str, room_id: &str, json: &Value) -> Result<Self, String> {
        let named = match json["room_id"].as_str() {
            Some(named) => named,
            None if json["type"] == "m.room.create" && json["state_key"] == "" => room_id,
            None => return Err("`room_id` is missing or not a string".to_owned()),
        };
        Self::parse_with_room_id(event_id, named, json)
    }

    /// Parse an existing auth event containing legacy power-level user IDs.
    ///
    /// Synapse has persisted power-level maps with IDs that ruma cannot parse
    /// (for example a bridge ID on `*`). Keep their levels and equality in an
    /// authorization-only copy so one such entry does not invalidate every
    /// other user's authorization. Signed JSON is never changed. Newly received
    /// candidates continue to use `parse_in`, including its original content.
    ///
    /// # Errors
    ///
    /// Returns a parse error, or refuses a compatibility-ID collision.
    pub fn parse_auth_in(event_id: &str, room_id: &str, json: &Value) -> Result<Self, String> {
        let mut event = Self::parse_in(event_id, room_id, json)?;
        if event.event_type != TimelineEventType::RoomPowerLevels {
            return Ok(event);
        }
        let Some(users) = json["content"]["users"].as_object() else {
            return Ok(event);
        };
        let invalid: Vec<_> = users
            .keys()
            .filter(|id| OwnedUserId::try_from(id.as_str()).is_err())
            .collect();
        if invalid.is_empty() {
            return Ok(event);
        }
        let mut content = json["content"].clone();
        let Some(mapped) = content["users"].as_object_mut() else {
            return Err("power-level users changed shape".into());
        };
        for id in invalid {
            let substitute = legacy_power_user_id(id);
            if mapped.contains_key(&substitute) {
                return Err("legacy power-level compatibility ID collision".into());
            }
            if let Some(level) = mapped.remove(id) {
                mapped.insert(substitute, level);
            }
        }
        event.content = serde_json::value::to_raw_value(&content)
            .map_err(|error| format!("content: {error}"))?;
        Ok(event)
    }

    /// Parse persisted event JSON.
    ///
    /// The event ID is passed separately because a v11 event does not carry
    /// one: it *is* the reference hash of these bytes.
    ///
    /// # Errors
    ///
    /// Returns a description of the first field that is missing or malformed.
    /// A stored event that cannot be parsed is a corrupt event, and refusing to
    /// authorize against it is the only safe answer — treating it as absent
    /// would silently widen what the rules allow.
    pub fn parse(event_id: &str, json: &Value) -> Result<Self, String> {
        let named = json["room_id"]
            .as_str()
            .ok_or_else(|| "`room_id` is missing or not a string".to_owned())?;
        Self::parse_with_room_id(event_id, named, json)
    }

    fn parse_with_room_id(event_id: &str, room_id: &str, json: &Value) -> Result<Self, String> {
        let string = |field: &str| -> Result<&str, String> {
            json[field]
                .as_str()
                .ok_or_else(|| format!("`{field}` is missing or not a string"))
        };
        let ids = |field: &str| -> Result<Vec<OwnedEventId>, String> {
            json[field]
                .as_array()
                .ok_or_else(|| format!("`{field}` is missing or not an array"))?
                .iter()
                .map(|id| {
                    // A bare ID from v3; an `[id, hashes]` pair in v1/v2.
                    let id = match id {
                        Value::Array(pair) => pair.first().and_then(Value::as_str),
                        other => other.as_str(),
                    }
                    .ok_or_else(|| format!("`{field}` holds a non-reference"))?;
                    OwnedEventId::try_from(id).map_err(|error| format!("`{field}`: {error}"))
                })
                .collect()
        };
        // The redaction target: top level before v11, in content from v11
        // (MSC2174). The v1/v2 rules read it -- a redaction is allowed when
        // its target's ID names the redacter's own server -- so a stored
        // event that hid it would refuse a redaction those rules admit.
        let redacts = json["redacts"]
            .as_str()
            .or_else(|| json["content"]["redacts"].as_str())
            .map(OwnedEventId::try_from)
            .transpose()
            .map_err(|error| format!("redacts: {error}"))?;

        Ok(Self {
            event_id: OwnedEventId::try_from(event_id)
                .map_err(|error| format!("event ID: {error}"))?,
            room_id: OwnedRoomId::try_from(room_id).map_err(|error| format!("room ID: {error}"))?,
            sender: OwnedUserId::try_from(string("sender")?)
                .map_err(|error| format!("sender: {error}"))?,
            origin_server_ts: MilliSecondsSinceUnixEpoch(
                json["origin_server_ts"]
                    .as_u64()
                    .and_then(|ts| UInt::try_from(ts).ok())
                    .ok_or_else(|| "`origin_server_ts` is missing or out of range".to_owned())?,
            ),
            event_type: string("type")?.into(),
            content: serde_json::value::to_raw_value(&json["content"])
                .map_err(|error| format!("content: {error}"))?,
            state_key: json["state_key"].as_str().map(ToOwned::to_owned),
            prev_events: ids("prev_events")?,
            // MSC4242 takes `auth_events` off the wire: a state-DAG event
            // has none, and the rules run here read state, not the list.
            auth_events: if json.get("auth_events").is_some() {
                ids("auth_events")?
            } else {
                Vec::new()
            },
            redacts,
            depth: json["depth"].as_i64().unwrap_or(0),
            rejected: false,
            preserved_rejection: false,
        })
    }

    /// The event's signed `depth`, which only room version 1's state
    /// resolution reads (it orders conflicted events by it).
    #[must_use]
    pub fn depth(&self) -> i64 {
        self.depth
    }

    /// Preserve a former homeserver's imported rejection decision.
    #[must_use]
    pub fn with_preserved_rejection(mut self, preserved: bool) -> Self {
        self.preserved_rejection = preserved;
        self
    }

    /// Whether operator-selected historical rejection policy skips this candidate.
    #[must_use]
    pub fn preserved_rejection(&self) -> bool {
        self.preserved_rejection
    }

    /// The same event, marked rejected or not.
    ///
    /// A rejected event is still stored -- a later event may name it -- but
    /// the auth rules must not count it: state resolution's iterative auth
    /// checks skip a rejected auth event, and an event whose auth events
    /// include a rejected one is itself rejected.
    #[must_use]
    pub fn with_rejected(mut self, rejected: bool) -> Self {
        self.rejected = rejected;
        self
    }

    /// The event's `auth_events`, as stored.
    #[must_use]
    pub fn auth_event_ids(&self) -> &[OwnedEventId] {
        &self.auth_events
    }
}

impl Event for StoredEvent {
    type Id = OwnedEventId;

    fn event_id(&self) -> &Self::Id {
        &self.event_id
    }
    fn room_id(&self) -> Option<&RoomId> {
        Some(&self.room_id)
    }
    fn sender(&self) -> &UserId {
        &self.sender
    }
    fn origin_server_ts(&self) -> MilliSecondsSinceUnixEpoch {
        self.origin_server_ts
    }
    fn event_type(&self) -> &TimelineEventType {
        &self.event_type
    }
    fn content(&self) -> &RawJsonValue {
        &self.content
    }
    fn state_key(&self) -> Option<&str> {
        self.state_key.as_deref()
    }
    fn prev_events(&self) -> Box<dyn DoubleEndedIterator<Item = &Self::Id> + '_> {
        Box::new(self.prev_events.iter())
    }
    fn auth_events(&self) -> Box<dyn DoubleEndedIterator<Item = &Self::Id> + '_> {
        Box::new(self.auth_events.iter())
    }
    fn redacts(&self) -> Option<&Self::Id> {
        self.redacts.as_ref()
    }
    fn rejected(&self) -> bool {
        self.rejected || self.preserved_rejection
    }
}

/// Run the authorization predicate over `candidate`.
///
/// `by_state` resolves a `(type, state_key)` against the room state the
/// candidate is being sent into — for us, a point query on the materialized
/// snapshot plus one read of the event body. `None` means the room does not
/// have that state, which the rules treat as absent rather than as an error.
///
/// **Only the state-dependent rules run here.** ruma also offers
/// `check_state_independent_auth_rules`, which inspects the `auth_events` list
/// itself; a receiving peer runs it because the list arrived from somebody
/// else. On the local send path the list is one we just built, so running it
/// would cost up to five extra keyed reads per event to re-check our own
/// arithmetic — and no reachable input can make it fire. That property is
/// worth verifying, so `tests/federation_auth.rs` runs it over every event the
/// server produces, where it costs nothing on the write path. A check that
/// cannot fail in production does not belong in production.
///
/// # Errors
///
/// Returns the rule that refused, verbatim from ruma. The wording is ruma's on
/// purpose: it is the same explanation a peer would give.
pub fn authorize(
    rules: &AuthorizationRules,
    candidate: &StoredEvent,
    by_state: impl Fn(&StateEventType, &str) -> Option<StoredEvent>,
) -> Result<(), String> {
    check_state_dependent_auth_rules(rules, candidate.clone(), by_state)
}

/// Same stable representation used by the Synapse importer for legacy IDs.
fn legacy_power_user_id(id: &str) -> String {
    use sha2::{Digest, Sha256};
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(id.as_bytes());
    let hex: String = digest
        .iter()
        .take(10)
        .flat_map(|byte| {
            [
                char::from(HEX[usize::from(byte >> 4)]),
                char::from(HEX[usize::from(byte & 15)]),
            ]
        })
        .collect();
    let server = id
        .split_once(':')
        .map(|(_, server)| server)
        .filter(|server| <&ruma::ServerName>::try_from(*server).is_ok())
        .unwrap_or("compat.invalid");
    format!("@spindle-compat-{hex}:{server}")
}

#[cfg(test)]
mod legacy_power_tests {
    use super::*;
    use serde_json::json;

    fn body(kind: &str, sender: &str, key: &str, content: Value) -> Value {
        let mut event = json!({"room_id":"!room:example.org", "type":kind, "sender":sender,
            "state_key":key, "origin_server_ts":1,
            "prev_events":[], "auth_events":[]});
        event["content"] = content;
        event
    }

    #[test]
    fn legacy_power_entry_preserves_auth_without_changing_signed_json() {
        for version in ["10", "11"] {
            let create = body(
                "m.room.create",
                "@admin:example.org",
                "",
                json!({"creator":"@admin:example.org", "room_version":version}),
            );
            let member = body(
                "m.room.member",
                "@admin:example.org",
                "@admin:example.org",
                json!({"membership":"join"}),
            );
            let powers = body(
                "m.room.power_levels",
                "@admin:example.org",
                "",
                json!({"users":{"@admin:example.org":100,"@bridge:*":50}}),
            );
            let original = powers.clone();
            let candidate = StoredEvent::parse_in(
                "$acl",
                "!room:example.org",
                &body(
                    "m.room.server_acl",
                    "@admin:example.org",
                    "",
                    json!({"allow":["*"]}),
                ),
            )
            .unwrap();
            let rules = ruma::RoomVersionId::try_from(version)
                .unwrap()
                .rules()
                .unwrap();
            let check = |compat| {
                authorize(&rules.authorization, &candidate, |kind, _key| {
                    let (id, value) = match kind {
                        StateEventType::RoomCreate => ("$create", &create),
                        StateEventType::RoomMember => ("$member", &member),
                        StateEventType::RoomPowerLevels => ("$powers", &powers),
                        _ => return None,
                    };
                    if compat {
                        StoredEvent::parse_auth_in(id, "!room:example.org", value).ok()
                    } else {
                        StoredEvent::parse_in(id, "!room:example.org", value).ok()
                    }
                })
            };
            assert!(check(false).is_err());
            assert!(check(true).is_ok());
            assert_eq!(powers, original);
            // Receiving a new malformed power event still checks its original map.
            let malformed =
                StoredEvent::parse_in("$newpowers", "!room:example.org", &powers).unwrap();
            assert!(
                authorize(&rules.authorization, &malformed, |kind, _key| {
                    let (id, value) = match kind {
                        StateEventType::RoomCreate => ("$create", &create),
                        StateEventType::RoomMember => ("$member", &member),
                        StateEventType::RoomPowerLevels => ("$powers", &powers),
                        _ => return None,
                    };
                    StoredEvent::parse_auth_in(id, "!room:example.org", value).ok()
                })
                .is_err()
            );
        }
    }

    #[test]
    fn legacy_entries_still_protect_higher_power_levels() {
        let create = body(
            "m.room.create",
            "@owner:example.org",
            "",
            json!({"creator":"@owner:example.org", "room_version":"11"}),
        );
        let member = body(
            "m.room.member",
            "@admin:example.org",
            "@admin:example.org",
            json!({"membership":"join"}),
        );
        let powers = body(
            "m.room.power_levels",
            "@owner:example.org",
            "",
            json!({"users":{"@admin:example.org":50,"@bridge:*":100},
                "events":{"m.room.power_levels":50}}),
        );
        let proposed = body(
            "m.room.power_levels",
            "@admin:example.org",
            "",
            json!({"users":{"@admin:example.org":50},
                "events":{"m.room.power_levels":50}}),
        );
        let candidate =
            StoredEvent::parse_in("$newpowers", "!room:example.org", &proposed).unwrap();
        let rules = ruma::RoomVersionId::try_from("11")
            .unwrap()
            .rules()
            .unwrap();
        assert!(
            authorize(&rules.authorization, &candidate, |kind, _key| {
                let (id, value) = match kind {
                    StateEventType::RoomCreate => ("$create", &create),
                    StateEventType::RoomMember => ("$member", &member),
                    StateEventType::RoomPowerLevels => ("$powers", &powers),
                    _ => return None,
                };
                StoredEvent::parse_auth_in(id, "!room:example.org", value).ok()
            })
            .is_err()
        );
    }

    #[test]
    fn a_collision_is_refused_instead_of_overwriting_a_power_level() {
        let substitute = legacy_power_user_id("@bridge:*");
        let powers = body(
            "m.room.power_levels",
            "@admin:example.org",
            "",
            json!({"users":{"@bridge:*":100, substitute:0}}),
        );
        assert!(StoredEvent::parse_auth_in("$powers", "!room:example.org", &powers).is_err());
    }
}

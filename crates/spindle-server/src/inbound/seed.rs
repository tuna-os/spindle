//! Check the answer to `send_join` before a room is seeded from it.
//!
//! The answer is one server's word, and the client can name that server
//! (`server_name`). Everything the room will be here starts from it: who
//! is in it, who may do what, and which local users this server counts as
//! members. So each event is held to what an event received any other way
//! is held to: the signatures its room version requires, its content hash,
//! the room it names, and the authorization rules against the events it
//! cites.
//!
//! An event that fails is left out, with what it authorized, because real
//! rooms carry events of servers that are gone and whose keys nobody
//! serves. A room without its create event, power levels or join rules is
//! not that room, so if one of those is left out the answer is refused.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::Duration;

use ruma::RoomVersionId;
use ruma::events::StateEventType;
use ruma::state_res::Event as _;
use serde_json::Value;

use super::recovery::{Peers, check_signed, identify, signing_keys};
use super::resync::{MAX_STATE_IDS, auth_event_ids, on_every_core, signers};
use crate::AppState;
use crate::authorize::StoredEvent;

/// The longest a join waits for its answer to be checked. The time goes to
/// the keys of servers that do not answer.
const DEADLINE: Duration = Duration::from_secs(300);

/// The answer's events by the ID each hashes to.
type Named = BTreeMap<String, (ruma::CanonicalJsonObject, Value)>;

/// A `send_join` answer, checked: what becomes the room's state, and the
/// auth chain, timeline and sticky events beside it.
pub(crate) struct Seed {
    pub(crate) state: Vec<Value>,
    pub(crate) rest: Vec<Value>,
}

/// Check the events a resident answered `send_join` with for a room this
/// server does not hold, and the `join` against what they leave.
///
/// # Errors
///
/// What makes the answer unusable as a whole.
pub(crate) async fn verify_seed(
    state: &AppState,
    room_id: &str,
    version: &RoomVersionId,
    seed_state: Vec<Value>,
    seed_rest: Vec<Value>,
    join: &Value,
) -> Result<Seed, String> {
    let checked = check(state, room_id, version, seed_state, seed_rest, join);
    tokio::time::timeout(DEADLINE, checked)
        .await
        .map_err(|_| "the answer took too long to check".to_owned())?
}

async fn check(
    state: &AppState,
    room_id: &str,
    version: &RoomVersionId,
    seed_state: Vec<Value>,
    seed_rest: Vec<Value>,
    join: &Value,
) -> Result<Seed, String> {
    let state_len = seed_state.len();
    if state_len.saturating_add(seed_rest.len()) > MAX_STATE_IDS {
        return Err(format!("the answer has more than {MAX_STATE_IDS} events"));
    }
    let named = {
        let version = version.clone();
        on_every_core(
            seed_state.into_iter().chain(seed_rest).collect(),
            move |body| identify(&version, &body).map(|(id, canonical)| (id, canonical, body)),
        )
        .await
        .map_err(|failure| failure.message())?
    };
    let mut order = Vec::with_capacity(named.len());
    let mut events = BTreeMap::new();
    for (index, event) in named.into_iter().enumerate() {
        let (id, canonical, body) = event?;
        let role = match (index < state_len, needed(&body)) {
            (true, true) => Role::Needed,
            (true, false) => Role::State,
            (false, _) => Role::Beside,
        };
        order.push((id.clone(), role));
        events.insert(id, (canonical, body));
    }
    let create_id = the_create_event(room_id, version, &events)?;

    let answered = events.len();
    let mut verified = signed(state, room_id, version, events).await?;
    let unsigned = answered - verified.len();

    // MSC4242 rooms do not cite auth events on the wire: each server works
    // them out from the state DAG, which the seeding builds.
    let mut unauthorized = 0;
    if !spindle_core::is_state_dag(version) {
        let before = verified.len();
        let (room, version, create) = (room_id.to_owned(), version.clone(), create_id.clone());
        let join = join.clone();
        verified = tokio::task::spawn_blocking(move || {
            authorized(&room, &version, &create, verified, &join)
        })
        .await
        .map_err(|error| format!("the authorization check stopped: {error}"))??;
        unauthorized = before - verified.len();
    }
    if unsigned > 0 || unauthorized > 0 {
        tracing::info!(
            room = room_id,
            unsigned,
            unauthorized,
            "a join leaves out events of the answer that do not verify"
        );
    }
    if !verified.contains_key(&create_id) {
        return Err("the create event does not verify".to_owned());
    }
    let mut seed = Seed {
        state: Vec::new(),
        rest: Vec::new(),
    };
    for (id, role) in order {
        match (verified.get(&id), role) {
            (Some(body), Role::Needed | Role::State) => seed.state.push(body.clone()),
            (Some(body), Role::Beside) => seed.rest.push(body.clone()),
            (None, Role::Needed) => {
                return Err(format!(
                    "{id}, which the room cannot do without, does not verify"
                ));
            }
            (None, _) => {}
        }
    }
    Ok(seed)
}

/// The events that carry every signature the room version requires, with
/// a body whose content hash does not match redacted.
async fn signed(
    state: &AppState,
    room_id: &str,
    version: &RoomVersionId,
    events: Named,
) -> Result<BTreeMap<String, Value>, String> {
    let peers = Peers::of(state);
    let signers = signers(
        version,
        events.values().map(|(canonical, body)| (canonical, body)),
    )?;
    peers.federation.prefetch_keys(&signers).await;
    let mut keys = HashMap::new();
    let mut wanted = Vec::with_capacity(events.len());
    for (id, (canonical, body)) in events {
        if let Ok(public_keys) = signing_keys(&peers, version, &canonical, &body, &mut keys).await {
            wanted.push((id, canonical, body, public_keys));
        }
    }
    let judged = {
        let (room_id, version) = (room_id.to_owned(), version.clone());
        on_every_core(wanted, move |(id, canonical, body, public_keys)| {
            let verdict = check_signed(&room_id, &version, &canonical, &id, &body, &public_keys);
            (id, verdict)
        })
        .await
        .map_err(|failure| failure.message())?
    };
    Ok(judged
        .into_iter()
        .filter_map(|(id, verdict)| Some((id, verdict.ok()?)))
        .collect())
}

/// What an event of the answer is there for.
#[derive(Clone, Copy)]
enum Role {
    /// State the room is not itself without.
    Needed,
    State,
    /// The auth chain, the timeline, and sticky events.
    Beside,
}

fn needed(body: &Value) -> bool {
    body["state_key"] == ""
        && matches!(
            body["type"].as_str(),
            Some("m.room.create" | "m.room.power_levels" | "m.room.join_rules")
        )
}

/// The ID of the one create event, which must be this room's: it states the
/// version the join was made under, and from version 12 its hash is the
/// room ID. Every other event must name the room.
fn the_create_event(
    room_id: &str,
    version: &RoomVersionId,
    events: &Named,
) -> Result<String, String> {
    let rules = spindle_core::rules_of(version).ok_or_else(|| "unknown room version".to_owned())?;
    let hash_is_room = rules.authorization.room_create_event_id_as_room_id;
    let mut create = None;
    for (id, (_, body)) in events {
        let is_create = body["type"] == "m.room.create" && body["state_key"] == "";
        match body["room_id"].as_str() {
            Some(named) if named == room_id && !(is_create && hash_is_room) => {}
            None if is_create && hash_is_room => {}
            _ => return Err(format!("{id} does not belong to {room_id}")),
        }
        if !is_create {
            continue;
        }
        if hash_is_room && id.strip_prefix('$') != room_id.strip_prefix('!') {
            return Err(format!("{id} is not the event that created {room_id}"));
        }
        if crate::rooms::version_in(&body["content"]).ok().as_ref() != Some(version) {
            return Err(format!("{id} does not create a version {version} room"));
        }
        if create.replace(id.clone()).is_some() {
            return Err("the answer has two create events".to_owned());
        }
    }
    create.ok_or_else(|| "the answer has no create event".to_owned())
}

/// The events of `verified` that the authorization rules allow, each judged
/// against the events it cites, and those judged first. The join is judged
/// the same way: the resident says it accepted it, and that is a claim too.
fn authorized(
    room_id: &str,
    version: &RoomVersionId,
    create_id: &str,
    verified: BTreeMap<String, Value>,
    join: &Value,
) -> Result<BTreeMap<String, Value>, String> {
    let rules = spindle_core::rules_of(version).ok_or_else(|| "unknown room version".to_owned())?;
    let hash_is_room = rules.authorization.room_create_event_id_as_room_id;
    let judge = |accepted: &HashMap<String, StoredEvent>, event: &StoredEvent| {
        let mut named = HashMap::new();
        // From version 12 every event rests on the create event without
        // citing it.
        let create = hash_is_room.then_some(create_id);
        for id in event
            .auth_event_ids()
            .iter()
            .map(|id| id.as_str())
            .chain(create)
        {
            let cited = accepted
                .get(id)
                .ok_or_else(|| format!("it cites {id}, which the answer does not vouch for"))?;
            if let Some(key) = cited.state_key() {
                let kind = StateEventType::from(cited.event_type().to_string());
                named.insert((kind, key.to_owned()), cited.clone());
            }
        }
        ruma::state_res::check_state_independent_auth_rules(
            &rules.authorization,
            event.clone(),
            |id: &ruma::EventId| accepted.get(id.as_str()).cloned(),
        )?;
        crate::authorize::authorize(&rules.authorization, event, |kind, key| {
            named.get(&(kind.clone(), key.to_owned())).cloned()
        })
    };

    // Cited before citing, each event visited once however long the chain:
    // the answer sets its length.
    let mut waiting: HashMap<&str, usize> = HashMap::new();
    let mut cited_by: HashMap<&str, Vec<&str>> = HashMap::new();
    for (id, body) in &verified {
        let cites: BTreeSet<&str> = auth_event_ids(body)
            .filter_map(|cited| verified.get_key_value(cited))
            .map(|(cited, _)| cited.as_str())
            .collect();
        waiting.insert(id, cites.len());
        for cited in cites {
            cited_by.entry(cited).or_default().push(id);
        }
    }
    // The create event first: from version 12 everything rests on it and
    // nothing cites it.
    let mut ready: Vec<&str> = waiting
        .iter()
        .filter(|(id, waits)| **waits == 0 && **id != create_id)
        .map(|(id, _)| *id)
        .collect();
    ready.push(create_id);
    let mut accepted: HashMap<String, StoredEvent> = HashMap::new();
    while let Some(id) = ready.pop() {
        for citing in cited_by.remove(id).into_iter().flatten() {
            if let Some(waits) = waiting.get_mut(citing) {
                *waits -= 1;
                if *waits == 0 {
                    ready.push(citing);
                }
            }
        }
        let Some(body) = verified.get(id) else {
            continue;
        };
        let verdict = StoredEvent::parse_auth_in(id, room_id, body).and_then(|event| {
            // From version 12 the create event is this room's because the
            // room is named by its hash (`the_create_event`), and nothing
            // comes before it. The rules cannot be asked: they want it to
            // name no room, and a parsed event always does.
            if id == create_id && hash_is_room {
                return match body["prev_events"].as_array() {
                    Some(prev) if prev.is_empty() => Ok(event),
                    _ => Err("a create event has nothing before it".to_owned()),
                };
            }
            judge(&accepted, &event).map(|()| event)
        });
        match verdict {
            Ok(event) => {
                accepted.insert(id.to_owned(), event);
            }
            Err(why) => tracing::debug!(room = room_id, event = id, "left out: {why}"),
        }
    }

    let (join_id, _) = identify(version, join)?;
    StoredEvent::parse_in(&join_id, room_id, join)
        .and_then(|event| judge(&accepted, &event))
        .map_err(|why| format!("the join is not allowed: {why}"))?;

    let mut verified = verified;
    verified.retain(|id, body| {
        // Not state, so nothing here rests on it, and it can cite a
        // membership that has since been replaced and is not in the answer.
        accepted.contains_key(id) || body.get("state_key").is_none()
    });
    Ok(verified)
}

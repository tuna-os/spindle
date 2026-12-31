//! Harder forks for the live resolver than `state_res_tests` makes.
//!
//! The resolver hands ruma only the slots a fork contests and those their
//! auth checks look up. What could make that differ from handing over whole
//! states is an event that reaches the resolution some other way, so these
//! rooms are full of them: auth events that are stale, dropped or taken
//! from another branch, bodies this server does not hold, events it
//! rejected, slots one branch lacks, third-party invites, restricted joins
//! and knocks. A room is forked and merged several times over one auth
//! graph, since the graph remembers the state it was last asked about.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::{Arc, Mutex};

use ruma::room_version_rules::StateResolutionVersion;
use ruma::state_res::StateMap;
use ruma::state_res::utils::event_id_set::EventIdSet;
use ruma::{OwnedEventId, RoomVersionId};
use serde_json::{Value, json};
use spindle_core::{
    EventId, MemStateKeyTable, RoomLog, StateKey, StateKeyTable, StateResolver, StateSnapshot,
};

use super::tests::{Key, Rng, Room, ours};
use super::{AuthGraph, ResolutionCache, RoomResolver};
use crate::authorize::StoredEvent;

const USERS: [&str; 6] = [
    "@alice:example.org",
    "@bob:example.org",
    "@carol:example.org",
    "@dan:a.example",
    "@erin:b.example",
    "@frank:b.example",
];
const TOKENS: [&str; 2] = ["token0", "token1"];

fn pick<'a>(rng: &mut Rng, from: &[&'a str]) -> &'a str {
    from[usize::try_from(rng.below(from.len() as u64)).unwrap_or(0)]
}

/// The identity server that vouches for third-party invites.
fn invite_key() -> ruma::signatures::Ed25519KeyPair {
    let der = ruma::signatures::Ed25519KeyPair::generate();
    ruma::signatures::Ed25519KeyPair::from_der(&der, "0".to_owned()).expect("a fresh key parses")
}

fn signed_invite(key: &ruma::signatures::Ed25519KeyPair, target: &str, token: &str) -> Value {
    let ruma::CanonicalJsonValue::Object(mut signed) =
        ruma::CanonicalJsonValue::try_from(json!({ "mxid": target, "token": token }))
            .expect("canonical")
    else {
        unreachable!("an object was given")
    };
    ruma::signatures::sign_json("id.example", key, &mut signed).expect("signs");
    json!({ "display_name": "friend", "signed": signed })
}

fn power_levels(branch: &Room, rng: &mut Rng) -> Value {
    let mut users = serde_json::Map::new();
    let v12 = branch.rules().authorization.room_create_event_id_as_room_id;
    for user in USERS {
        // Room version 12 refuses its creator in the map.
        if v12 && user == USERS[0] {
            continue;
        }
        if user == USERS[0] || rng.below(2) == 0 {
            let level = [0, 25, 50, 75, 100][usize::try_from(rng.below(5)).unwrap_or(0)];
            users.insert(
                user.to_owned(),
                json!(if user == USERS[0] { 100 } else { level }),
            );
        }
    }
    json!({
        "users": users,
        "users_default": rng.below(2) * 25,
        "events_default": 0,
        "state_default": 25 + rng.below(2) * 25,
        "events": { "m.room.name": rng.below(3) * 50, "m.room.join_rules": 50 },
        "invite": rng.below(3) * 25,
        "ban": 50,
        "kick": 25 + rng.below(2) * 25,
    })
}

/// One state change by some user, allowed or not.
#[allow(clippy::too_many_lines, reason = "one arm for each kind of change")]
fn change(
    branch: &mut Room,
    rng: &mut Rng,
    clock: &mut u64,
    key: &ruma::signatures::Ed25519KeyPair,
) {
    *clock = clock
        .saturating_add(rng.below(40))
        .saturating_sub(15)
        .max(10);
    let ts = *clock;
    let sender = pick(rng, &USERS);
    let target = pick(rng, &USERS);
    let (sender, kind, state_key, content) = match rng.below(13) {
        0 => (
            sender,
            "m.room.topic",
            String::new(),
            json!({ "topic": ts }),
        ),
        1 => (sender, "m.room.name", String::new(), json!({ "name": ts })),
        2 | 3 => {
            let content = power_levels(branch, rng);
            (
                pick(rng, &USERS[..3]),
                "m.room.power_levels",
                String::new(),
                content,
            )
        }
        4 => (
            sender,
            "m.room.member",
            target.to_owned(),
            json!({ "membership": pick(rng, &["ban", "leave"]) }),
        ),
        5 => {
            let rule = pick(
                rng,
                &[
                    "public",
                    "invite",
                    "knock",
                    "restricted",
                    "knock_restricted",
                ],
            );
            let allow = json!([{ "type": "m.room_membership", "room_id": "!other:example.org" }]);
            (
                pick(rng, &USERS[..3]),
                "m.room.join_rules",
                String::new(),
                json!({ "join_rule": rule, "allow": allow }),
            )
        }
        6 | 7 => (
            sender,
            "m.room.member",
            sender.to_owned(),
            json!({ "membership": "join" }),
        ),
        8 => {
            // Someone from outside, let in by a member's server. The rule
            // is only put in place some of the time, by its creator.
            if rng.below(2) == 0 {
                let rule = json!({ "join_rule": "restricted",
                    "allow": [{ "type": "m.room_membership", "room_id": "!other:example.org" }] });
                branch.add(USERS[0], "m.room.join_rules", Some(""), &rule, ts);
            }
            let joined = |user: &str| {
                let slot = ("m.room.member".to_owned(), user.to_owned());
                branch
                    .state
                    .get(&slot)
                    .is_some_and(|id| branch.bodies[id]["content"]["membership"] == "join")
            };
            let outside = USERS.into_iter().find(|user| !joined(user));
            let newcomer = outside.unwrap_or(sender);
            (
                newcomer,
                "m.room.member",
                newcomer.to_owned(),
                json!({ "membership": "join",
                    "join_authorised_via_users_server": pick(rng, &[USERS[0], target]) }),
            )
        }
        9 => (
            sender,
            "m.room.member",
            target.to_owned(),
            json!({ "membership": "invite" }),
        ),
        10 => {
            let token = pick(rng, &TOKENS);
            // The sender of the invite it answers, most of the time.
            let named = ("m.room.third_party_invite".to_owned(), token.to_owned());
            let inviter = branch
                .state
                .get(&named)
                .and_then(|id| branch.bodies[id]["sender"].as_str())
                .and_then(|sender| USERS.into_iter().find(|user| *user == sender))
                .unwrap_or(sender);
            (
                inviter,
                "m.room.member",
                target.to_owned(),
                json!({ "membership": "invite",
                    "third_party_invite": signed_invite(key, target, token) }),
            )
        }
        11 => {
            let public = ruma::serde::Base64::<ruma::serde::base64::Standard, _>::new(
                key.public_key().to_vec(),
            )
            .encode();
            (
                sender,
                "m.room.third_party_invite",
                pick(rng, &TOKENS).to_owned(),
                json!({ "display_name": "friend", "public_key": public,
                    "key_validity_url": "https://id.example/valid",
                    "public_keys": [{ "public_key": public }] }),
            )
        }
        _ => (
            sender,
            "m.room.member",
            sender.to_owned(),
            json!({ "membership": "knock" }),
        ),
    };
    let id = branch.add(sender, kind, Some(&state_key), &content, ts);
    match rng.below(8) {
        // A slot goes missing from this branch, or goes back to an event it
        // held before.
        0 => {
            let keys: Vec<Key> = branch
                .state
                .keys()
                .filter(|(kind, _)| kind != "m.room.create")
                .cloned()
                .collect();
            if let Some(key) = keys.get(usize::try_from(rng.below(keys.len() as u64)).unwrap_or(0))
            {
                branch.state.remove(key);
            }
        }
        1 => {
            if let Some(older) = older(branch, rng, &id) {
                let body = &branch.bodies[&older];
                let slot = (
                    body["type"].as_str().unwrap_or_default().to_owned(),
                    body["state_key"].as_str().unwrap_or_default().to_owned(),
                );
                branch.state.insert(slot, older);
            }
        }
        // An event cites something else than the state it was sent in. It
        // always cites the create event, as every accepted event does.
        2 | 3 => {
            let mut cited = branch.auth_of(&id);
            if rng.below(2) == 0 {
                let dropped = usize::try_from(rng.below(cited.len().max(1) as u64)).unwrap_or(0);
                let create = |id: &String| branch.bodies[id]["type"] == "m.room.create";
                if cited.get(dropped).is_some_and(|id| !create(id)) {
                    cited.remove(dropped);
                }
            }
            if let Some(older) = older(branch, rng, &id) {
                cited.push(older);
            }
            let cited: Vec<Value> = cited.iter().map(|id| branch.reference(id)).collect();
            if let Some(body) = branch.bodies.get_mut(&id) {
                body["auth_events"] = json!(cited);
            }
        }
        _ => {}
    }
}

/// Some auth-relevant event this branch already had when it made `newest`.
fn older(branch: &Room, rng: &mut Rng, newest: &str) -> Option<String> {
    let mut held: Vec<&String> = branch
        .bodies
        .iter()
        .filter(|(id, body)| {
            id.as_str() != newest
                && matches!(
                    body["type"].as_str(),
                    Some(
                        "m.room.power_levels"
                            | "m.room.member"
                            | "m.room.join_rules"
                            | "m.room.third_party_invite"
                    )
                )
        })
        .map(|(id, _)| id)
        .collect();
    held.sort_unstable();
    held.get(usize::try_from(rng.below(held.len().max(1) as u64)).unwrap_or(0))
        .map(|id| (*id).clone())
}

/// What the reference had to weigh, so a sweep can say that it was hard.
#[derive(Debug, Default)]
struct Seen {
    forks: u64,
    /// Forks whose answer is no branch's own state.
    mixed: u64,
    /// Forks with an auth difference beyond the contested events.
    beyond: u64,
    /// Forks decided over a body this server lacks.
    missing: u64,
    /// Forks decided over an event it rejected.
    rejected: u64,
    /// Forks ruma could not resolve, from the whole states or the slots.
    refused: u64,
}

/// ruma's whole algorithm over the whole states: every slot, full auth
/// chains, and the conflicted subgraph found by looking at every event.
fn whole(
    graph: &Room,
    absent: &HashSet<String>,
    states: &[BTreeMap<Key, String>],
    fetch: &dyn Fn(&ruma::EventId) -> Option<StoredEvent>,
    seen: &mut Seen,
) -> Result<BTreeMap<Key, String>, String> {
    let rules = graph.rules();
    let StateResolutionVersion::V2(v2) = &rules.state_res else {
        panic!("room version 1 has no shortcut to check")
    };
    let id_of = |id: &str| OwnedEventId::try_from(id).expect("fixture IDs parse");
    let auth_of = |id: &str| {
        if absent.contains(id) {
            Vec::new()
        } else {
            graph.auth_of(id)
        }
    };
    let ancestors = |from: &str| {
        let mut out: BTreeSet<String> = BTreeSet::new();
        let mut frontier = auth_of(from);
        while let Some(next) = frontier.pop() {
            if out.insert(next.clone()) {
                frontier.extend(auth_of(&next));
            }
        }
        out
    };
    let maps: Vec<StateMap<OwnedEventId>> = states
        .iter()
        .map(|state| {
            state
                .iter()
                .map(|((kind, key), id)| ((kind.as_str().into(), key.clone()), id_of(id)))
                .collect()
        })
        .collect();
    let chains: Vec<BTreeSet<String>> = states
        .iter()
        .map(|state| {
            let mut chain: BTreeSet<String> = state.values().cloned().collect();
            for id in state.values() {
                chain.extend(ancestors(id));
            }
            chain
        })
        .collect();
    let conflicted: BTreeSet<&String> = states
        .iter()
        .flatten()
        .filter(|(key, id)| states.iter().any(|state| state.get(*key) != Some(id)))
        .map(|(_, id)| id)
        .collect();
    let difference: Vec<&String> = chains
        .iter()
        .flatten()
        .filter(|id| chains.iter().any(|chain| !chain.contains(*id)))
        .collect();
    seen.beyond += u64::from(difference.iter().any(|id| !conflicted.contains(*id)));
    seen.missing += u64::from(difference.iter().any(|id| absent.contains(*id)));
    seen.rejected += u64::from(difference.iter().any(|id| {
        fetch(&id_of(id)).is_some_and(|event| {
            use ruma::state_res::Event as _;
            event.rejected()
        })
    }));
    let subgraph = |conflicted: &StateMap<Vec<OwnedEventId>>| {
        let conflicted: BTreeSet<&str> = conflicted
            .values()
            .flatten()
            .map(|id| id.as_str())
            .collect();
        let below: BTreeSet<String> = conflicted.iter().flat_map(|id| ancestors(id)).collect();
        let mut out: EventIdSet<OwnedEventId> = conflicted.iter().map(|id| id_of(id)).collect();
        out.extend(
            below
                .iter()
                .filter(|id| {
                    ancestors(id)
                        .iter()
                        .any(|above| conflicted.contains(above.as_str()))
                })
                .map(|id| id_of(id)),
        );
        Some(out)
    };
    let resolved = ruma::state_res::resolve_with_candidate_policy(
        &rules.authorization,
        v2,
        maps.iter(),
        chains
            .iter()
            .map(|chain| chain.iter().map(|id| id_of(id)).collect())
            .collect(),
        fetch,
        subgraph,
        |event| !event.preserved_rejection(),
    )
    .map_err(|error| error.to_string())?;
    Ok(resolved
        .into_iter()
        .map(|((kind, key), id)| ((kind.to_string(), key), id.as_str().to_owned()))
        .collect())
}

/// One room, forked and merged `rounds` times with up to `most` branches.
#[allow(clippy::too_many_lines, reason = "one room's life, in order")]
fn live(version: &RoomVersionId, room_number: u64, rounds: u64, most: u64, seen: &mut Seen) {
    let mut rng = Rng(room_number.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let identity = invite_key();
    let table: Arc<dyn StateKeyTable> = MemStateKeyTable::shared();
    let snapshot = |state: &BTreeMap<Key, String>| {
        state.iter().fold(
            StateSnapshot::new(Arc::clone(&table)),
            |out, ((kind, key), id)| {
                out.apply(&StateKey::new(kind.as_str(), key.as_str()), id.as_str())
            },
        )
    };
    let mut trunk = Room::new(version.clone());
    let mut clock = 20;
    for _ in 0..rng.below(20) {
        change(&mut trunk, &mut rng, &mut clock, &identity);
    }
    let auth_graph = Mutex::new(AuthGraph::default());
    let mut log = RoomLog::new(Arc::clone(&table));
    let mut absent: HashSet<String> = HashSet::new();
    let mut judged: HashSet<String> = trunk.bodies.keys().cloned().collect();
    for round in 0..rounds {
        let mut branches: Vec<Room> = Vec::new();
        for index in 0..2 + rng.below(most - 1) {
            let mut branch = trunk.fork(&format!("r{round}b{index}"));
            // Sometimes a branch heard some of an earlier one.
            if !branches.is_empty() && rng.below(3) == 0 {
                let other = usize::try_from(rng.below(branches.len() as u64)).unwrap_or(0);
                let other = &branches[other];
                branch.absorb(other);
                for (slot, id) in &other.state {
                    if rng.below(2) == 0 {
                        branch.state.insert(slot.clone(), id.clone());
                    }
                }
            }
            let mut own = clock + rng.below(30);
            for _ in 0..=rng.below(5) {
                change(&mut branch, &mut rng, &mut own, &identity);
            }
            branches.push(branch);
        }
        for branch in &branches {
            trunk.absorb(branch);
        }
        clock += 25;

        // Some of the new events are rejected here, some never arrived, and
        // some that were missing have come since.
        let mut fresh: Vec<String> = trunk
            .bodies
            .keys()
            .filter(|id| !judged.contains(*id))
            .cloned()
            .collect();
        fresh.sort_unstable();
        let mut waiting: Vec<String> = absent.iter().cloned().collect();
        waiting.sort_unstable();
        for id in waiting {
            if rng.below(3) == 0 {
                absent.remove(&id);
            }
        }
        for id in fresh {
            match rng.below(16) {
                0 => {
                    absent.insert(id.clone());
                }
                1 => log.restore_sidelined(
                    spindle_core::SidelinedEntry {
                        event_id: EventId::new(id.as_str()),
                        prev_events: Vec::new(),
                        depth: 1,
                        state_key: None,
                        kind: spindle_core::Sideline::Rejected,
                        state_root: StateSnapshot::new(Arc::clone(&table)).root(),
                    },
                    StateSnapshot::new(Arc::clone(&table)),
                ),
                2 if rng.below(2) == 0 => {
                    log.preserve_historical_rejection(EventId::new(id.as_str()));
                }
                _ => {}
            }
            judged.insert(id);
        }

        let mut states: Vec<BTreeMap<Key, String>> = Vec::new();
        for branch in &branches {
            if !states.contains(&branch.state) {
                states.push(branch.state.clone());
            }
        }
        if states.len() < 2 {
            continue;
        }
        let rules = trunk.rules();
        let body = |id: &str| {
            (!absent.contains(id))
                .then(|| trunk.bodies.get(id).cloned())
                .flatten()
        };
        let snapshots: Vec<StateSnapshot> = states.iter().map(snapshot).collect();
        let cache = ResolutionCache::default();
        let mut resolver = RoomResolver::new(&rules, &trunk.id, &log, &body, &auth_graph, &cache);
        let expected = whole(
            &trunk,
            &absent,
            &states,
            &|id| resolver.stored(id.as_str()),
            seen,
        );
        let actual = resolver.resolve(&snapshots, &table);
        // The mainline is walked from the power levels, and ruma gives up on
        // one it cannot fetch. Then both do.
        let (actual, expected) = match (actual, expected) {
            (Ok(actual), Ok(expected)) => (actual, expected),
            (Err(_), Err(_)) => {
                seen.refused += 1;
                trunk.state = states.swap_remove(0);
                continue;
            }
            (actual, expected) => panic!(
                "room v{version}, number {room_number}, round {round}: {actual:?} against {expected:?}"
            ),
        };
        assert_eq!(
            ours(&actual),
            expected,
            "room v{version}, number {room_number}, round {round}, {} states",
            states.len()
        );
        assert_eq!(
            actual.root(),
            snapshot(&expected).root(),
            "room v{version}, number {room_number}, round {round}: another trie for the same state"
        );
        seen.forks += 1;
        seen.mixed += u64::from(!states.contains(&expected));
        trunk.state = expected;
    }
}

/// `SPINDLE_STATE_RES_ROOMS` rooms for each version, for a longer look than
/// the suite has time for.
fn rooms(usual: u64) -> u64 {
    std::env::var("SPINDLE_STATE_RES_ROOMS")
        .ok()
        .and_then(|rooms| rooms.parse().ok())
        .unwrap_or(usual)
}

#[test]
fn a_hard_fork_resolves_as_the_whole_states_would() {
    for version in 2_u8..=12 {
        let version = RoomVersionId::try_from(version.to_string()).expect("a room version");
        let mut seen = Seen::default();
        for number in 1..=rooms(15) {
            live(&version, number, 5, 5, &mut seen);
        }
        println!("room v{version}: {seen:?}");
        // The rooms are only worth resolving if they are hard.
        assert!(
            seen.mixed > 0 && seen.beyond > 0 && seen.missing > 0 && seen.rejected > 0,
            "room v{version}: {seen:?}"
        );
    }
}

/// More branches than a machine word has bits, where the auth difference is
/// counted instead of marked.
#[test]
fn a_fork_of_many_branches_resolves_as_the_whole_states_would() {
    for version in [
        RoomVersionId::V2,
        RoomVersionId::V10,
        RoomVersionId::V11,
        RoomVersionId::V12,
    ] {
        let mut seen = Seen::default();
        for number in 1..=rooms(15) / 15 {
            live(&version, number, 2, 90, &mut seen);
        }
        println!("room v{version}: {seen:?}");
        assert!(seen.forks > 0);
    }
}

/// A restricted join is judged by the membership of the user whose server
/// let it in, a slot that no branch contests and that the join need not cite.
#[test]
fn a_restricted_join_is_judged_by_the_agreed_membership_of_its_authoriser() {
    let dan = USERS[3];
    let erin = USERS[4];
    let member = |membership: &str| json!({ "membership": membership });
    for version in [RoomVersionId::V8, RoomVersionId::V10, RoomVersionId::V11] {
        for dan_stays in [true, false] {
            let mut trunk = Room::new(version.clone());
            trunk.add(dan, "m.room.member", Some(dan), &member("join"), 8);
            if !dan_stays {
                trunk.add(dan, "m.room.member", Some(dan), &member("leave"), 9);
            }
            let rule = json!({ "join_rule": "restricted", "allow": [] });
            trunk.add(USERS[0], "m.room.join_rules", Some(""), &rule, 10);
            let mut left = trunk.fork("l");
            let mut content = member("join");
            content["join_authorised_via_users_server"] = json!(dan);
            let join = left.add(erin, "m.room.member", Some(erin), &content, 20);
            let mut right = trunk.fork("r");
            let topic = json!({ "topic": "right" });
            right.add(USERS[0], "m.room.topic", Some(""), &topic, 21);
            trunk.absorb(&left);
            trunk.absorb(&right);

            let rules = trunk.rules();
            let table: Arc<dyn StateKeyTable> = MemStateKeyTable::shared();
            let log = RoomLog::new(Arc::clone(&table));
            let body = |id: &str| trunk.bodies.get(id).cloned();
            let graph = Mutex::new(AuthGraph::default());
            let cache = ResolutionCache::default();
            let states = [left.state.clone(), right.state.clone()];
            let snapshots: Vec<StateSnapshot> = states
                .iter()
                .map(|state| {
                    state.iter().fold(
                        StateSnapshot::new(Arc::clone(&table)),
                        |out, ((kind, key), id)| {
                            out.apply(&StateKey::new(kind.as_str(), key.as_str()), id.as_str())
                        },
                    )
                })
                .collect();
            let mut resolver = RoomResolver::new(&rules, &trunk.id, &log, &body, &graph, &cache);
            let actual = ours(&resolver.resolve(&snapshots, &table).expect("resolves"));
            let fetch = |id: &ruma::EventId| resolver.stored(id.as_str());
            let nothing = HashSet::new();
            let expected = whole(&trunk, &nothing, &states, &fetch, &mut Seen::default());
            assert_eq!(Ok(&actual), expected.as_ref(), "room v{version}");
            let slot = ("m.room.member".to_owned(), erin.to_owned());
            assert_eq!(actual.get(&slot), dan_stays.then_some(&join));
        }
    }
}

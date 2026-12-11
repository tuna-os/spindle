//! MSC4297, state resolution v2.1 (spec v1.16, room version 12).
//!
//! v2.1 changes two things about v2: the first phase of iterative auth
//! checks starts from an empty state map instead of the unconflicted state,
//! and the full conflicted set also holds the conflicted state subgraph (the
//! events on auth paths between conflicted state events). The unconflicted
//! state is still laid over the result at the end.
//!
//! Both scenarios run through `RoomResolver`, the resolver that the server
//! uses, so the test covers the wiring from `difference_and_subgraph` to
//! ruma as well as the algorithm. Each runs three ways: with the rules of
//! room version 12 (v2.1), with room version 12 rules whose resolution
//! flags are set back to v2.0 (the ablation that shows what v2.1 changes),
//! and with room version 11 (the flags are per version, so v11 stays v2.0).

use std::collections::HashMap;
use std::sync::Mutex;

use ruma::room_version_rules::{RoomVersionRules, StateResolutionV2Rules, StateResolutionVersion};
use serde_json::{Value, json};
use spindle_core::{MemStateKeyTable, RoomLog, StateKey, StateResolver, StateSnapshot};
use spindle_server::state_res::{AuthGraph, ResolutionCache, RoomResolver};

const ALICE: &str = "@alice:example.org";
const BOB: &str = "@bob:example.org";
const CHARLIE: &str = "@charlie:example.org";
const DAVE: &str = "@dave:example.org";

/// Which resolution rules a run uses.
#[derive(Clone, Copy, Debug)]
enum Rules {
    /// Room version 12 as it is: v2.1.
    V12,
    /// Room version 12 with the v2.0 flags: the ablation.
    V12WithV20Flags,
    /// Room version 11: v2.0 by the version's own rules.
    V11,
}

/// The events of one scenario, keyed by the short names the test uses.
struct Scenario {
    room_id: &'static str,
    rules: RoomVersionRules,
    bodies: HashMap<String, Value>,
}

impl Scenario {
    fn new(which: Rules) -> Self {
        let v12 = !matches!(which, Rules::V11);
        let version = if v12 { "12" } else { "11" };
        let mut rules = spindle_core::rules_of(&version.parse().unwrap()).expect("known version");
        if matches!(which, Rules::V12WithV20Flags) {
            rules.state_res = StateResolutionVersion::V2(StateResolutionV2Rules::V2_0);
        }
        let mut scenario = Self {
            room_id: if v12 { "!create" } else { "!room:example.org" },
            rules,
            bodies: HashMap::new(),
        };
        // Version 12 names the room after its create event and has no
        // creator field; the creator holds infinite power and is not listed
        // in the power levels.
        let mut create = json!({ "room_version": version });
        if !v12 {
            create["creator"] = json!(ALICE);
        }
        scenario.put("$create", ALICE, "m.room.create", "", create, 1, &[]);
        scenario
    }

    #[allow(
        clippy::too_many_arguments,
        clippy::needless_pass_by_value,
        reason = "one PDU, spelled out; callers hand over a fresh json! literal"
    )]
    fn put(
        &mut self,
        id: &str,
        sender: &str,
        kind: &str,
        state_key: &str,
        content: Value,
        ts: u64,
        auth: &[&str],
    ) {
        let mut body = json!({
            "type": kind,
            "sender": sender,
            "state_key": state_key,
            "content": content,
            "origin_server_ts": ts,
            "depth": ts,
            "prev_events": [],
            "auth_events": auth,
        });
        if kind != "m.room.create" || self.room_id != "!create" {
            body["room_id"] = json!(self.room_id);
        }
        self.bodies.insert(id.to_owned(), body);
    }

    /// Power levels: Alice is listed only where the version needs it.
    fn power(&self, users: &[(&str, i64)]) -> Value {
        let mut map = serde_json::Map::new();
        if self.room_id != "!create" {
            map.insert(ALICE.to_owned(), json!(100));
        }
        for (user, level) in users {
            map.insert((*user).to_owned(), json!(level));
        }
        json!({ "users": map, "users_default": 0, "state_default": 50, "ban": 50, "kick": 50 })
    }

    fn snapshot(entries: &[(&str, &str, &str)]) -> StateSnapshot {
        let mut state = StateSnapshot::new(MemStateKeyTable::shared());
        for (kind, key, id) in entries {
            state = state.apply(&StateKey::new(*kind, *key), *id);
        }
        state
    }

    /// Resolve `forks` and return the winner of `(kind, key)`.
    fn winner(&self, forks: &[StateSnapshot], kind: &str, key: &str) -> Option<String> {
        let log = RoomLog::new(MemStateKeyTable::shared());
        let body = |id: &str| self.bodies.get(id).cloned();
        let graph = Mutex::new(AuthGraph::default());
        let cache = ResolutionCache::default();
        let mut resolver =
            RoomResolver::new(&self.rules, self.room_id, &log, &body, &graph, &cache);
        let state = resolver.resolve(forks, forks[0].table()).unwrap();
        state.get(&StateKey::new(kind, key)).map(str::to_owned)
    }
}

/// The base room: Alice, Bob and Charlie joined under a public join rule.
/// Bob holds power 100 from the first power-levels event.
fn base(scenario: &mut Scenario) {
    let pl1 = scenario.power(&[(BOB, 100)]);
    scenario.put(
        "$aj",
        ALICE,
        "m.room.member",
        ALICE,
        json!({"membership":"join"}),
        2,
        &["$create"],
    );
    scenario.put(
        "$pl1",
        ALICE,
        "m.room.power_levels",
        "",
        pl1,
        3,
        &["$create", "$aj"],
    );
    scenario.put(
        "$jr",
        ALICE,
        "m.room.join_rules",
        "",
        json!({"join_rule":"public"}),
        4,
        &["$create", "$aj", "$pl1"],
    );
    for (id, user, ts) in [("$bj", BOB, 5), ("$cj", CHARLIE, 6)] {
        scenario.put(
            id,
            user,
            "m.room.member",
            user,
            json!({"membership":"join"}),
            ts,
            &["$create", "$pl1", "$jr"],
        );
    }
}

/// Problem B: chained promotions. Alice promotes Bob (`$pl1`), Bob promotes
/// Charlie (`$pl2`) and Charlie then acts with that power (`$pl3`). One fork
/// holds `$pl3`. The other fork's power-levels slot is back at `$pl1`, but a
/// member event on it, Dave's join, was authorised by `$pl2`. So `$pl2` is in
/// both auth chains, hence not in the auth difference, yet it lies on the
/// auth path from `$pl1` to `$pl3`: only the conflicted state subgraph holds it.
fn promotions(which: Rules) -> Option<String> {
    let mut s = Scenario::new(which);
    base(&mut s);
    let pl2 = s.power(&[(BOB, 100), (CHARLIE, 100)]);
    let pl3 = s.power(&[(BOB, 100), (CHARLIE, 100), (DAVE, 50)]);
    s.put(
        "$pl2",
        BOB,
        "m.room.power_levels",
        "",
        pl2,
        10,
        &["$create", "$bj", "$pl1"],
    );
    s.put(
        "$pl3",
        CHARLIE,
        "m.room.power_levels",
        "",
        pl3,
        11,
        &["$create", "$cj", "$pl2"],
    );
    s.put(
        "$dj",
        DAVE,
        "m.room.member",
        DAVE,
        json!({"membership":"join"}),
        12,
        &["$create", "$pl2", "$jr"],
    );
    let common = |pl: &'static str| {
        Scenario::snapshot(&[
            ("m.room.create", "", "$create"),
            ("m.room.member", ALICE, "$aj"),
            ("m.room.power_levels", "", pl),
            ("m.room.join_rules", "", "$jr"),
            ("m.room.member", BOB, "$bj"),
            ("m.room.member", CHARLIE, "$cj"),
            ("m.room.member", DAVE, "$dj"),
        ])
    };
    s.winner(&[common("$pl3"), common("$pl1")], "m.room.power_levels", "")
}

/// Problem A: a stale seed. Alice sets the join rule (`$jr_alice`). Bob, who
/// was joined and held power when he did it, sets a newer one (`$jr_bob`).
/// Meanwhile Alice banned Bob (`$ban`), and both forks agree on the ban, so
/// it is unconflicted state. v2 seeds the first phase with that ban and
/// refuses `$jr_bob` against it, so the older join rule survives. v2.1
/// checks `$jr_bob` against its own auth events, and the newer one survives.
fn stale_join_rules(which: Rules) -> Option<String> {
    let mut s = Scenario::new(which);
    base(&mut s);
    s.put(
        "$jr_alice",
        ALICE,
        "m.room.join_rules",
        "",
        json!({"join_rule":"invite"}),
        10,
        &["$create", "$aj", "$pl1", "$jr"],
    );
    s.put(
        "$jr_bob",
        BOB,
        "m.room.join_rules",
        "",
        json!({"join_rule":"public"}),
        11,
        &["$create", "$bj", "$pl1", "$jr_alice"],
    );
    s.put(
        "$ban",
        ALICE,
        "m.room.member",
        BOB,
        json!({"membership":"ban"}),
        12,
        &["$create", "$aj", "$pl1", "$bj"],
    );
    let fork = |jr: &'static str| {
        Scenario::snapshot(&[
            ("m.room.create", "", "$create"),
            ("m.room.member", ALICE, "$aj"),
            ("m.room.power_levels", "", "$pl1"),
            ("m.room.join_rules", "", jr),
            ("m.room.member", BOB, "$ban"),
            ("m.room.member", CHARLIE, "$cj"),
        ])
    };
    s.winner(
        &[fork("$jr_alice"), fork("$jr_bob")],
        "m.room.join_rules",
        "",
    )
}

#[test]
fn msc4297_flags_are_set_for_room_version_12_only() {
    for (version, expected) in [("10", false), ("11", false), ("12", true)] {
        let rules = spindle_core::rules_of(&version.parse().unwrap()).unwrap();
        let StateResolutionVersion::V2(v2) = rules.state_res else {
            panic!("room version {version} uses state resolution v2");
        };
        assert_eq!(
            v2.begin_iterative_auth_checks_with_empty_state_map, expected,
            "room version {version}: empty first phase"
        );
        assert_eq!(
            v2.consider_conflicted_state_subgraph, expected,
            "room version {version}: conflicted state subgraph"
        );
    }
}

/// Problem B resolves in v12 with both promotions applied in order.
#[test]
fn msc4297_problem_b_chained_promotions_resolve_in_v12() {
    assert_eq!(promotions(Rules::V12).as_deref(), Some("$pl3"));
}

/// Without the subgraph `$pl2` is never replayed, so Charlie's power is
/// missing when `$pl3` is checked, and the state resets to `$pl1`. This is
/// what the same scenario does under v2.0, whether by the ablation or by
/// room version 11.
#[test]
fn msc4297_problem_b_under_v2_0_resets_the_state() {
    assert_eq!(promotions(Rules::V12WithV20Flags).as_deref(), Some("$pl1"));
    assert_eq!(promotions(Rules::V11).as_deref(), Some("$pl1"));
}

/// Problem A resolves in v12 with the newer join rule surviving.
#[test]
fn msc4297_problem_a_stale_join_rules_resolve_in_v12() {
    assert_eq!(stale_join_rules(Rules::V12).as_deref(), Some("$jr_bob"));
}

/// Seeded with the unconflicted ban, v2.0 refuses the newer join rule.
#[test]
fn msc4297_problem_a_under_v2_0_keeps_the_stale_join_rule() {
    assert_eq!(
        stale_join_rules(Rules::V12WithV20Flags).as_deref(),
        Some("$jr_alice")
    );
    assert_eq!(stale_join_rules(Rules::V11).as_deref(), Some("$jr_alice"));
}

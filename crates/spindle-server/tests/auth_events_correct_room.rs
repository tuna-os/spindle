//! MSC4307: an event's `auth_events` must be in the event's own room, in
//! every room version. MSC4242 state-DAG rooms carry no `auth_events` on the
//! wire, so this rule has nothing to check there and they are exempt.

use serde_json::{Value, json};
use spindle_server::authorize::StoredEvent;

fn event(room: Option<&str>, kind: &str, key: &str, content: &Value, auth: &Value) -> Value {
    let mut e = json!({"type":kind, "sender":"@owner:example.org",
        "state_key":key, "origin_server_ts":1, "prev_events":[],
        "auth_events":auth, "content":content});
    if let Some(room) = room {
        e["room_id"] = json!(room);
    }
    e
}

fn create(room: Option<&str>, version: &str) -> Value {
    event(
        room,
        "m.room.create",
        "",
        &json!({"creator":"@owner:example.org", "room_version":version}),
        &json!([]),
    )
}

fn member(room: &str) -> Value {
    event(
        Some(room),
        "m.room.member",
        "@owner:example.org",
        &json!({"membership":"join"}),
        &json!(["$create"]),
    )
}

/// Run the state-independent rules; `Err` carries the refusal text.
fn check(version: &ruma::RoomVersionId, cited: &Value) -> Result<(), String> {
    let rules = version.rules().unwrap();
    let candidate =
        StoredEvent::parse_in("$member", "!here:example.org", &member("!here:example.org"))
            .unwrap();
    let cited = cited.clone();
    ruma::state_res::check_state_independent_auth_rules(
        &rules.authorization,
        candidate,
        move |id| {
            (id.as_str() == "$create")
                .then(|| StoredEvent::parse_auth_in("$create", "!here:example.org", &cited).ok())
                .flatten()
        },
    )
    .map_err(|e| e.to_string())
}

#[test]
fn msc4307_foreign_auth_event_is_refused_in_v11_and_v12() {
    for (version, name) in [
        (ruma::RoomVersionId::V11, "11"),
        (ruma::RoomVersionId::V12, "12"),
    ] {
        let refusal = check(&version, &create(Some("!there:example.org"), name)).unwrap_err();
        assert!(
            refusal.contains("not in the same room"),
            "v{name}: {refusal}"
        );
        if let Err(other) = check(&version, &create(Some("!here:example.org"), name)) {
            assert!(!other.contains("not in the same room"), "v{name}: {other}");
        }
    }
}

#[test]
fn msc4307_auth_event_without_room_id_is_not_assigned_the_candidates_room() {
    let power = event(None, "m.room.power_levels", "", &json!({}), &json!([]));
    let error = StoredEvent::parse_in("$p", "!here:example.org", &power).unwrap_err();
    assert!(error.contains("room_id"), "{error}");
    assert!(StoredEvent::parse_auth_in("$p", "!here:example.org", &power).is_err());
}

#[test]
fn msc4307_v12_create_without_room_id_is_still_accepted() {
    let create = create(None, "12");
    let parsed = StoredEvent::parse_in("$create", "!here:example.org", &create);
    assert!(parsed.is_ok(), "{parsed:?}");
}

//! MSC4307: an event's `auth_events` must be in the event's own room.

use serde_json::{Value, json};
use spindle_server::authorize::StoredEvent;

fn event(room: &str, kind: &str, key: &str, content: &Value, auth: &Value) -> Value {
    json!({"room_id":room, "type":kind, "sender":"@owner:example.org",
        "state_key":key, "origin_server_ts":1, "prev_events":[],
        "auth_events":auth, "content":content})
}

#[test]
fn an_auth_event_from_another_room_is_refused() {
    let rules = ruma::RoomVersionId::V11.rules().unwrap();
    let create = |room| {
        event(
            room,
            "m.room.create",
            "",
            &json!({"creator":"@owner:example.org", "room_version":"11"}),
            &json!([]),
        )
    };
    let here = create("!here:example.org");
    let there = create("!there:example.org");
    let member = event(
        "!here:example.org",
        "m.room.member",
        "@owner:example.org",
        &json!({"membership":"join"}),
        &json!(["$create"]),
    );
    let candidate = StoredEvent::parse("$member", &member).unwrap();
    let check = |create_body: &Value| {
        let create_body = create_body.clone();
        ruma::state_res::check_state_independent_auth_rules(
            &rules.authorization,
            candidate.clone(),
            move |id| {
                (id.as_str() == "$create")
                    .then(|| StoredEvent::parse("$create", &create_body).unwrap())
            },
        )
    };
    // The same event with its auth event in its own room is not refused for the room.
    if let Err(other) = check(&here) {
        assert!(!other.contains("not in the same room"), "{other}");
    }
    let refusal = check(&there).unwrap_err();
    assert!(refusal.contains("not in the same room"), "{refusal}");
}

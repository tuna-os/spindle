//! #84 §4: everything an event needs lands in the entry's batch, or nothing
//! does.
//!
//! The body used to be written with a separate `put` before the entry was
//! committed, and survived a crash only because fjall keeps a single
//! journal that the entry's sync happened to flush. Nothing stated that
//! ordering and nothing tested it; its failure would have been a durable
//! entry pointing at a body that was lost, surfacing as `MissingBody` on a
//! read far from the cause. This test is the statement: an append moves
//! the batch count by exactly one and the unbatched-row count by nothing.

#[path = "support/federation_auth.rs"]
mod federation_auth;

use std::sync::Arc;

use serde_json::{Value, json};
use spindle_store::FjallStore;
use tempfile::TempDir;

#[test]
fn an_append_writes_nothing_outside_its_batch() {
    let dir = TempDir::new().unwrap();
    let store = Arc::new(FjallStore::open(dir.path()).unwrap());
    let key = spindle_server::signing::ServerKey::load_or_create(store.as_ref()).unwrap();
    let rooms = spindle_server::rooms::Rooms::new(Arc::clone(&store), "example.org");
    let room = rooms
        .create(
            "@alice:example.org",
            key.pair(),
            None,
            None,
            None,
            &[],
            &[],
            None,
            None,
            None,
            &serde_json::Map::new(),
        )
        .unwrap();

    let unbatched = store.unbatched();
    let journalled = store.journalled();

    let event_id = rooms
        .send(
            &room,
            "@alice:example.org",
            key.pair(),
            "m.room.message",
            &json!({ "msgtype": "m.text", "body": "one batch" }),
        )
        .unwrap();

    assert_eq!(
        store.journalled() - journalled,
        1,
        "one event is one batch: the entry, its body, its stream row and its indexes together"
    );
    assert_eq!(
        store.unbatched() - unbatched,
        0,
        "no row of an event may be written outside its batch; a crash could keep it without the entry, or the entry without it"
    );

    // And the body is there to read back, through the batch.
    let event = rooms.event(&room, &event_id).unwrap();
    assert_eq!(event["content"]["body"], "one batch");
}

/// The state an append settled is a row of the event too (#819).
///
/// A state event that arrives on a stale parent forks the room, and what
/// the fork's resolution does to the current state is recorded in a
/// `RoomStateDelta` row the syncs read. Written with its own `put` after
/// the entry's batch, a crash between the two keeps the event and loses
/// the change it made to the room's state: the event is in every sync's
/// timeline and the state it settled is in none of them, silently, until
/// a client clears its cache. The row has to land in the batch or not at
/// all, like every other row of the event.
#[test]
fn a_state_settling_append_writes_its_delta_in_the_same_batch() {
    let dir = TempDir::new().unwrap();
    let store = Arc::new(FjallStore::open(dir.path()).unwrap());
    let key = spindle_server::signing::ServerKey::load_or_create(store.as_ref()).unwrap();
    let rooms = spindle_server::rooms::Rooms::new(Arc::clone(&store), "example.org");
    let alice = "@alice:example.org";
    let room = rooms
        .create(
            alice,
            key.pair(),
            None,
            None,
            None,
            &[],
            &[],
            None,
            None,
            None,
            &serde_json::Map::new(),
        )
        .unwrap();

    // One topic, set in the ordinary linear way. The stale event below
    // names the head as it stood before this one: the fork point.
    let first = rooms
        .set_state(
            &room,
            alice,
            key.pair(),
            "m.room.topic",
            "",
            &json!({ "topic": "first" }),
        )
        .unwrap();
    let parent = rooms.event(&room, &first).unwrap()["prev_events"][0]
        .as_str()
        .unwrap()
        .to_owned();
    let parent_depth = rooms.pdu(&room, &parent).unwrap()["depth"]
        .as_u64()
        .unwrap();

    // A second topic on that same parent, delivered the way a peer's
    // would be. Whichever of the two resolution keeps, the append is not
    // linear, so it settles the topic key and owes the stream a delta row.
    let (stale_id, stale) = stale_topic(
        &store,
        &rooms,
        &room,
        alice,
        &parent,
        parent_depth,
        key.pair(),
    );

    let journalled = store.journalled();
    let unbatched = store.unbatched();
    // The room's birth already settled once (the create key, as the join
    // landed on it), so count rows relative to here.
    let rows_before = spindle_store::ReadView::scan_prefix(
        store.as_ref(),
        &spindle_core::keys::room_state_delta_prefix(&room),
    )
    .unwrap()
    .len();
    rooms.receive_remote(&room, &stale_id, &stale).unwrap();

    assert_eq!(
        store.unbatched() - unbatched,
        0,
        "no row of a state-settling append may be written outside its batch; \
         a crash could keep the event and lose the state it settled"
    );
    assert!(
        store.journalled() > journalled,
        "the append committed a batch at all"
    );

    // The delta row is there, and it names the topic event the room's
    // current state holds -- the winner, not necessarily the one that
    // arrived last.
    let winner = rooms
        .state(&room)
        .unwrap()
        .into_iter()
        .find(|event| event["type"] == "m.room.topic")
        .map(|event| event["event_id"].as_str().unwrap().to_owned())
        .unwrap();
    let rows = spindle_store::ReadView::scan_prefix(
        store.as_ref(),
        &spindle_core::keys::room_state_delta_prefix(&room),
    )
    .unwrap();
    assert_eq!(
        rows.len(),
        rows_before + 1,
        "one settling append, one new delta row"
    );
    let stored: Value = rows
        .iter()
        .map(|(_, raw)| serde_json::from_slice::<Value>(raw).unwrap())
        .find(|row| row["set"][0][0] == "m.room.topic")
        .expect("the new row is the topic's");
    assert_eq!(
        stored["set"],
        json!([["m.room.topic", "", winner]]),
        "the delta names the topic the room settled on"
    );
}

/// A signed topic event naming `parent` -- the head as it stood before
/// the room's own topic was set -- as its only predecessor, with the
/// auth events its parent state calls for.
fn stale_topic(
    store: &Arc<FjallStore>,
    rooms: &spindle_server::rooms::Rooms,
    room: &str,
    sender: &str,
    parent: &str,
    parent_depth: u64,
    pair: &ruma::signatures::Ed25519KeyPair,
) -> (String, Value) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis();
    let pdu = federation_auth::with_auth_events(
        store,
        json!({
            "type": "m.room.topic",
            "state_key": "",
            "sender": sender,
            "room_id": room,
            "content": { "topic": "second" },
            "origin_server_ts": u64::try_from(now).unwrap(),
            "depth": parent_depth + 1,
            "prev_events": [parent],
            "auth_events": [],
        }),
    );
    let version = rooms.room_version(room).unwrap();
    sign(pdu, pair, &version)
}

/// Sign an event the way a peer's server would. Its ID is the reference
/// hash of the signed form, which the event itself does not carry.
fn sign(
    event: Value,
    pair: &ruma::signatures::Ed25519KeyPair,
    version: &ruma::RoomVersionId,
) -> (String, Value) {
    let ruma::CanonicalJsonValue::Object(mut canonical) =
        ruma::CanonicalJsonValue::try_from(event).unwrap()
    else {
        unreachable!()
    };
    let rules = version.rules().unwrap();
    ruma::signatures::hash_and_sign_event("example.org", pair, &mut canonical, &rules.redaction)
        .unwrap();
    let id = format!(
        "${}",
        ruma::signatures::reference_hash(&canonical, &rules).unwrap()
    );
    (id, serde_json::to_value(&canonical).unwrap())
}

//! SPEC section 4.1 (#22): a room's class changes are recorded in this
//! server's log, so the class at any `li` can be read back. The record is
//! a store row, never an event, so a peer sees nothing of it.

use std::sync::Arc;

use serde_json::json;
use spindle_server::rooms::{RoomClass, Rooms};
use spindle_store::FjallStore;
use tempfile::TempDir;

const ALICE: &str = "@alice:example.org";
const REMOTE: &str = "@bob:remote.example";

#[test]
fn a_room_records_where_it_became_remote_and_local_again() {
    let dir = TempDir::new().unwrap();
    let store = Arc::new(FjallStore::open(dir.path()).unwrap());
    let key = spindle_server::signing::ServerKey::load_or_create(store.as_ref()).unwrap();
    let rooms = Rooms::new(Arc::clone(&store), "example.org");
    let room = rooms
        .create(
            ALICE,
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
    let li_of = |event_id: &str| {
        let raw = spindle_store::ReadView::get(
            store.as_ref(),
            &spindle_core::keys::event_position(&room, event_id),
        )
        .unwrap()
        .expect("the event is in the log");
        i64::from_be_bytes(raw.try_into().unwrap())
    };

    let before = li_of(
        &rooms
            .send(
                &room,
                ALICE,
                key.pair(),
                "m.room.message",
                &json!({"body": "a"}),
            )
            .unwrap(),
    );
    assert!(rooms.room_class_transitions(&room).unwrap().is_empty());

    let invite = li_of(
        &rooms
            .set_membership(&room, ALICE, REMOTE, "invite", None, key.pair())
            .unwrap(),
    );
    let during = li_of(
        &rooms
            .send(
                &room,
                ALICE,
                key.pair(),
                "m.room.message",
                &json!({"body": "b"}),
            )
            .unwrap(),
    );
    let leave = li_of(
        &rooms
            .set_membership(&room, ALICE, REMOTE, "leave", None, key.pair())
            .unwrap(),
    );

    assert_eq!(
        rooms.room_class_transitions(&room).unwrap(),
        vec![(invite, RoomClass::Remote), (leave, RoomClass::Local)],
    );
    assert_eq!(
        rooms.room_class_at(&room, before).unwrap(),
        RoomClass::Local
    );
    assert_eq!(
        rooms.room_class_at(&room, invite).unwrap(),
        RoomClass::Remote
    );
    assert_eq!(
        rooms.room_class_at(&room, during).unwrap(),
        RoomClass::Remote
    );
    assert_eq!(rooms.room_class_at(&room, leave).unwrap(), RoomClass::Local);
}

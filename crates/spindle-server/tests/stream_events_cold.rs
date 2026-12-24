//! `Rooms::stream_events` feeds push and appservice delivery, so it runs for
//! every new event. What it reads must not grow with the room's history.

use std::sync::Arc;

use serde_json::json;
use spindle_server::rooms::Rooms;
use spindle_server::signing::ServerKey;
use spindle_store::FjallStore;
use tempfile::TempDir;

const ALICE: &str = "@alice:example.org";
const HISTORY: u64 = 600;

#[tokio::test]
async fn reading_one_new_event_does_not_read_the_history() {
    let dir = TempDir::new().unwrap();
    let store = Arc::new(FjallStore::open(dir.path()).unwrap());
    let key = ServerKey::load_or_create(store.as_ref()).unwrap();
    let say = |rooms: &Rooms, room: &str| {
        rooms
            .send(
                room,
                ALICE,
                key.pair(),
                "m.room.message",
                &json!({ "msgtype": "m.text", "body": "x" }),
            )
            .unwrap()
    };
    let room = {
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
        for _ in 0..HISTORY {
            say(&rooms, &room);
        }
        room
    };

    // Reopened with a small window, so nearly all of the room is cold.
    let rooms = Rooms::new(Arc::clone(&store), "example.org");
    rooms.set_log_tail_window(16);
    say(&rooms, &room);
    let position = rooms.stream_position();

    let before = store.scanned();
    let (events, reached) = rooms.stream_events(position - 1, position, 10).unwrap();
    let read = store.scanned() - before;

    assert_eq!(reached, position);
    assert_eq!(events.len(), 1);
    assert!(read < HISTORY / 4, "read {read} rows for one event");
}

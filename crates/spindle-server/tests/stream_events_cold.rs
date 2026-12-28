//! `Rooms::stream_events` feeds push and appservice delivery, so it runs for
//! every new event, and `/timestamp_to_event` is a client's to call at will.
//! What either reads must not grow with the room's history.

use std::sync::Arc;

use serde_json::json;
use spindle_server::rooms::{Rooms, TimestampDirection};
use spindle_server::signing::ServerKey;
use spindle_store::FjallStore;
use tempfile::TempDir;

const ALICE: &str = "@alice:example.org";
const HISTORY: u64 = 600;

/// A room of [`HISTORY`] messages, reopened with a small window so that
/// nearly all of it is cold, then loaded by one more message.
fn cold_room() -> (TempDir, Arc<FjallStore>, Rooms, String) {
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
    (dir, store, rooms, room)
}

#[tokio::test]
async fn reading_one_new_event_does_not_read_the_history() {
    let (_dir, store, rooms, _) = cold_room();
    let position = rooms.stream_position();

    let before = store.scanned();
    let (events, reached) = rooms.stream_events(position - 1, position, 10).unwrap();
    let read = store.scanned() - before;

    assert_eq!(reached, position);
    assert_eq!(events.len(), 1);
    assert!(read < HISTORY / 4, "read {read} rows for one event");
}

#[tokio::test]
async fn finding_an_event_by_time_does_not_read_the_history() {
    let (_dir, store, rooms, room) = cold_room();
    let now = u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();

    let later = now + 100_000;
    let (_, newest) = rooms
        .event_at_timestamp(&room, later, TimestampDirection::Backward)
        .unwrap();

    // The newest end of the room and, at 0, the oldest.
    for (ts, direction) in [
        (later, TimestampDirection::Backward),
        (newest, TimestampDirection::Forward),
        (0, TimestampDirection::Forward),
    ] {
        let before = store.scanned();
        rooms.event_at_timestamp(&room, ts, direction).unwrap();
        let read = store.scanned() - before;

        assert!(read < HISTORY / 4, "read {read} rows to find time {ts}");
    }
}

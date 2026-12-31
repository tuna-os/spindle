//! The badge a notification carries: how much its reader has not read,
//! across every room they are in.
//!
//! Only the push loop asks for the whole sum. A
//! sync asks about one room at a time ([`Rooms::unread`]), and a sum made of
//! that question reads a receipt and takes a room's lock twice for every
//! room of the reader's, for each notification. An account in a thousand
//! rooms paid for a thousand to be told about one.

use std::collections::{HashMap, HashSet};

use crate::rooms::Rooms;

/// The most room counts remembered, for all readers together. Past this
/// they are all forgotten and counted again as they are asked for. A count
/// is about a hundred bytes, so this is some ten megabytes.
const REMEMBERED: usize = 100_000;

/// Each reader's unread count in each of their rooms, as last counted.
///
/// A room's count moves for one of four reasons, and each one drops what
/// is remembered: an event in the room, which the push loop reads anyway
/// ([`Self::forget_room`]); a purge of its messages, which the loop asks
/// about ([`Rooms::take_purged`]); the reader's receipt there, which the
/// receipt marks name; or the reader's own membership, which is an event in
/// the room as well, and is asked of the store again for every badge.
#[derive(Default)]
pub struct Badges {
    readers: HashMap<String, Counts>,
    remembered: usize,
}

#[derive(Default)]
struct Counts {
    by_room: HashMap<String, usize>,
    /// The stream position up to which the reader's receipts are counted.
    receipts_to: u64,
}

impl Badges {
    /// Something was said in `room_id`, or purged from it: count it again
    /// for everyone.
    pub fn forget_room(&mut self, room_id: &str) {
        for counts in self.readers.values_mut() {
            if counts.by_room.remove(room_id).is_some() {
                self.remembered -= 1;
            }
        }
    }

    /// What `user_id` has not read across every room they are in, the same
    /// number `/sync` reports.
    pub fn unread(&mut self, rooms: &Rooms, user_id: &str) -> usize {
        let joined = rooms.joined(user_id).unwrap_or_default();
        if self.remembered + joined.len() > REMEMBERED {
            self.readers.clear();
            self.remembered = 0;
        }
        let counts = self.readers.entry(user_id.to_owned()).or_default();
        self.remembered -= counts.by_room.len();

        // Read before anything is counted. A receipt set while this counts
        // is marked above it, and so is looked at again the next time.
        let position = rooms.stream_position();
        let moved = rooms.rooms_read_since(
            user_id,
            counts.by_room.keys().map(String::as_str),
            counts.receipts_to,
            u64::MAX,
        );
        for room_id in &moved {
            counts.by_room.remove(room_id);
        }
        counts.receipts_to = position;

        let mut total = 0;
        for room_id in &joined {
            if let Some(count) = counts.by_room.get(room_id) {
                total += count;
            } else if let Ok(unread) = rooms.unread(room_id, user_id) {
                total += unread.notification_count;
                counts
                    .by_room
                    .insert(room_id.clone(), unread.notification_count);
            }
        }
        if counts.by_room.len() > joined.len() {
            let joined: HashSet<&String> = joined.iter().collect();
            counts.by_room.retain(|room_id, _| joined.contains(room_id));
        }
        self.remembered += counts.by_room.len();
        total
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use ruma::signatures::Ed25519KeyPair;
    use serde_json::json;
    use spindle_store::FjallStore;

    use super::*;

    const ALICE: &str = "@alice:example.org";
    const BOB: &str = "@bob:example.org";

    struct Fixture {
        _dir: tempfile::TempDir,
        store: Arc<FjallStore>,
        rooms: Rooms,
        key: Ed25519KeyPair,
    }

    impl Fixture {
        fn new() -> Self {
            let dir = tempfile::TempDir::new().unwrap();
            let store = Arc::new(FjallStore::open(dir.path()).unwrap());
            let document = Ed25519KeyPair::generate();
            Self {
                rooms: Rooms::new(Arc::clone(&store), "example.org"),
                key: Ed25519KeyPair::from_der(&document, "1".to_owned()).unwrap(),
                store,
                _dir: dir,
            }
        }

        /// A public room of alice's that bob is in, with one message unread.
        fn room(&self) -> String {
            let none = serde_json::Map::new();
            let room = self
                .rooms
                .create(
                    ALICE,
                    &self.key,
                    None,
                    None,
                    Some("public_chat"),
                    &[],
                    &[],
                    None,
                    None,
                    None,
                    &none,
                )
                .unwrap();
            self.bob(&room, "join");
            self.say(&room);
            room
        }

        fn bob(&self, room: &str, membership: &str) {
            self.rooms
                .set_membership(room, BOB, BOB, membership, None, &self.key)
                .unwrap();
        }

        fn say(&self, room: &str) -> String {
            let content = json!({ "msgtype": "m.text", "body": "hi" });
            self.rooms
                .send(room, ALICE, &self.key, "m.room.message", &content)
                .unwrap()
        }

        /// Bob's badge counted from nothing.
        fn recounted(&self) -> usize {
            Badges::default().unread(&self.rooms, BOB)
        }
    }

    #[test]
    fn a_badge_reads_the_rooms_that_moved_and_not_every_room_of_the_reader() {
        let reads_with = |rooms: usize| {
            let fixture = Fixture::new();
            let busy = fixture.room();
            for _ in 1..rooms {
                fixture.room();
            }
            let mut badges = Badges::default();
            assert_eq!(badges.unread(&fixture.rooms, BOB), rooms);
            fixture.say(&busy);
            badges.forget_room(&busy);
            let before = fixture.store.reads();
            assert_eq!(badges.unread(&fixture.rooms, BOB), rooms + 1);
            fixture.store.reads() - before
        };
        assert_eq!(reads_with(40), reads_with(2));
    }

    #[test]
    fn a_remembered_badge_is_the_one_a_fresh_count_gives() {
        let fixture = Fixture::new();
        let (one, two) = (fixture.room(), fixture.room());
        let mut badges = Badges::default();
        assert_eq!(badges.unread(&fixture.rooms, BOB), 2);

        // A receipt is seen though no event was.
        let latest = fixture.say(&one);
        badges.forget_room(&one);
        assert_eq!(badges.unread(&fixture.rooms, BOB), 3);
        fixture
            .rooms
            .set_receipt(&one, BOB, "m.read", &latest, None)
            .unwrap();
        assert_eq!(badges.unread(&fixture.rooms, BOB), 1);
        assert_eq!(fixture.recounted(), 1);

        // A room left is out of the sum, and one joined is in it.
        fixture.bob(&two, "leave");
        badges.forget_room(&two);
        assert_eq!(badges.unread(&fixture.rooms, BOB), 0);
        fixture.room();
        assert_eq!(badges.unread(&fixture.rooms, BOB), 1);
        assert_eq!(fixture.recounted(), 1);

        // What is remembered is counted exactly, or its cap means nothing.
        let held: usize = badges.readers.values().map(|c| c.by_room.len()).sum();
        assert_eq!(badges.remembered, held);
    }
}

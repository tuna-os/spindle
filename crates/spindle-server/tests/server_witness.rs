//! `Rooms::has_joined_member_of`, which presence asks for every user a peer
//! pushes: the remembered answer has to follow the membership.

use std::sync::Arc;

use spindle_server::rooms::Rooms;
use spindle_server::signing::ServerKey;
use spindle_store::FjallStore;
use tempfile::TempDir;

const ALICE: &str = "@alice:example.org";
const BOB: &str = "@bob:example.org";

#[tokio::test]
async fn the_remembered_member_follows_leaves_and_joins() {
    let dir = TempDir::new().unwrap();
    let store = Arc::new(FjallStore::open(dir.path()).unwrap());
    let key = ServerKey::load_or_create(store.as_ref()).unwrap();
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
    let here = |server: &str| rooms.has_joined_member_of(&room, server).unwrap();
    let set = |sender: &str, target: &str, membership: &str| {
        rooms
            .set_membership(&room, sender, target, membership, None, key.pair())
            .unwrap();
    };

    assert!(here("example.org"));
    assert!(!here("other.org"));
    assert!(!here("other.org"), "the remembered no");

    set(ALICE, BOB, "invite");
    set(BOB, BOB, "join");
    set(ALICE, ALICE, "leave");
    assert!(
        here("example.org"),
        "another member stands in for the one who left"
    );

    set(BOB, BOB, "leave");
    assert!(!here("example.org"));
    assert!(!here("example.org"));
}

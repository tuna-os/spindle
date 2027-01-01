//! Which servers a room's events go to, after the room's members change.
//!
//! The answer is asked under the room's write lock after every state event.
//! Reading every member for it made one join cost what the whole room did.
//! Counted in reads, not timed. What is carried over a change has to be
//! what a reading of every member gives, because a server left out of it
//! hears nothing and nothing says so.

use std::sync::Arc;

use serde_json::{Map, json};
use spindle_server::rooms::Rooms;
use spindle_server::signing::ServerKey;
use spindle_store::FjallStore;

const OWNER: &str = "@owner:example.org";
/// Each remote member has a server of their own, so that a reading of every
/// member is one read for each.
const SERVERS: usize = 200;

struct Room {
    store: Arc<FjallStore>,
    rooms: Rooms,
    key: ServerKey,
    id: String,
    _dir: tempfile::TempDir,
}

impl Room {
    fn new() -> Self {
        let dir = tempfile::TempDir::new().unwrap();
        let store = Arc::new(FjallStore::open(dir.path()).unwrap());
        let key = ServerKey::load_or_create(store.as_ref()).unwrap();
        let rooms = Rooms::new(Arc::clone(&store), "example.org");
        let id = rooms
            .create(
                OWNER,
                key.pair(),
                None,
                None,
                Some("public_chat"),
                &[],
                &[],
                Some("11"),
                None,
                None,
                &Map::new(),
            )
            .unwrap();
        Self {
            store,
            rooms,
            key,
            id,
            _dir: dir,
        }
    }

    fn member(&self, by: &str, whom: &str, membership: &str) {
        self.rooms
            .set_membership(&self.id, by, whom, membership, None, self.key.pair())
            .unwrap();
    }

    fn state(&self, by: &str, kind: &str, key: &str, content: &serde_json::Value) {
        self.rooms
            .set_state(&self.id, by, self.key.pair(), kind, key, content)
            .unwrap();
    }

    fn servers(&self) -> Vec<String> {
        self.rooms.remote_domains(&self.id).unwrap()
    }

    /// The servers as a process that starts now reads them: from nothing.
    fn servers_from_the_store(&self) -> Vec<String> {
        Rooms::new(Arc::clone(&self.store), "example.org")
            .remote_domains(&self.id)
            .unwrap()
    }
}

#[test]
fn a_state_event_does_not_read_every_member() {
    let room = Room::new();
    for index in 0..SERVERS {
        let user = format!("@m:s{index}.example");
        room.member(&user, &user, "join");
    }
    assert_eq!(room.servers().len(), SERVERS);

    let (local, remote) = ("@guest:example.org", "@guest:new.example");
    let member = |name: &str| json!({ "membership": "join", "displayname": name });
    let steps: [(&str, usize, &dyn Fn()); 8] = [
        ("a topic", 0, &|| {
            room.state(OWNER, "m.room.topic", "", &json!({ "topic": "t" }));
        }),
        ("a local join", 0, &|| room.member(local, local, "join")),
        ("a local name", 0, &|| {
            room.state(local, "m.room.member", local, &member("L"));
        }),
        ("a local leave", 0, &|| room.member(local, local, "leave")),
        ("a remote join", 1, &|| room.member(remote, remote, "join")),
        ("a remote name", 1, &|| {
            room.state(remote, "m.room.member", remote, &member("R"));
        }),
        ("a remote ban", 0, &|| room.member(OWNER, remote, "ban")),
        ("a message", 0, &|| {
            let content = json!({ "msgtype": "m.text", "body": "hello" });
            room.rooms
                .send(&room.id, OWNER, room.key.pair(), "m.room.message", &content)
                .unwrap();
        }),
    ];
    for (what, newcomers, step) in steps {
        let before = room.store.reads();
        step();
        let reads = room.store.reads() - before;
        assert!(
            reads < SERVERS as u64 / 2,
            "{what}: {reads} reads in a room of {SERVERS} servers"
        );
        assert_eq!(room.servers().len(), SERVERS + newcomers, "{what}");
        assert_eq!(room.servers(), room.servers_from_the_store(), "{what}");
    }
}

/// Every way a user comes and goes, with servers that share the room
/// through one user, through several, and through nobody any more.
#[test]
fn the_servers_carried_over_changes_are_the_ones_the_store_gives() {
    let room = Room::new();
    let check = |what: &str, expected: &[&str]| {
        assert_eq!(room.servers(), expected, "{what}");
        assert_eq!(room.servers_from_the_store(), expected, "{what}");
    };
    check("a new room", &[]);
    let (a1, a2, a3) = ("@1:a.example", "@2:a.example", "@3:a.example");
    let (b1, c1) = ("@1:b.example:8448", "@1:c.example");
    room.member(a1, a1, "join");
    room.member(a2, a2, "join");
    check("two of one server", &["a.example"]);
    room.member(OWNER, b1, "invite");
    check("an invite counts", &["a.example", "b.example:8448"]);
    room.member(b1, b1, "leave");
    check("an invite refused", &["a.example"]);
    room.member(a1, a1, "leave");
    check("one of two left", &["a.example"]);
    room.member(OWNER, a2, "ban");
    check("the other banned", &[]);
    room.member(a3, a3, "join");
    check("a third of that server", &["a.example"]);
    room.member(OWNER, a2, "leave");
    check("an unban is no join", &["a.example"]);
    room.member(OWNER, a3, "leave");
    check("the third kicked", &[]);
    room.member(a1, a1, "join");
    room.member(c1, c1, "join");
    check("two servers", &["a.example", "c.example"]);

    // The room goes from memory, comes back, and changes again.
    room.rooms.set_max_resident_rooms(1);
    room.rooms
        .create(
            OWNER,
            room.key.pair(),
            None,
            None,
            None,
            &[],
            &[],
            Some("11"),
            None,
            None,
            &Map::new(),
        )
        .unwrap();
    assert!(!room.rooms.holds_caches_for(&room.id), "the room was kept");
    room.member(c1, c1, "leave");
    check("after a reload", &["a.example"]);
}

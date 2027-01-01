//! Which other servers hear a room's events, kept over a state change.
//!
//! A server is in the audience while one of its users is *live* in the
//! room: has a member event in the room's current state, and `join` or
//! `invite` in the membership index. Finding that out from nothing is a
//! walk of every member, and it is asked under the room's write lock after
//! every state event.
//!
//! Whether a user is live changes only when their slot in the state does or
//! their row in the index does. The first shows in the difference between
//! the state the answer was read from and the state now. The second has one
//! writer, [`Rooms::index_membership`], which notes the user in
//! [`Audience::touched`]. Judging those users again and nobody else
//! therefore gives what the walk would.
//!
//! A server wrongly left out would hear nothing, and nobody would be told.
//! So the walk is made again every [`WALK_AGAIN`] all the same, and a
//! difference is logged and put right.
//!
//! [`Rooms::index_membership`]: super::Rooms::index_membership

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use spindle_core::{StateKey, StateSnapshot};

const MEMBER: &str = "m.room.member";

/// How long an audience is carried before it is read from every member
/// again. One walk an hour costs a large room nothing, where one for every
/// state event was most of what the event cost.
const WALK_AGAIN: Duration = Duration::from_secs(3600);

/// The other servers with a live user in a room, and what it takes to
/// follow them over a change.
#[derive(Debug)]
pub(super) struct Audience {
    /// The state it was read from.
    state: StateSnapshot,
    servers: BTreeMap<String, Present>,
    /// The names of `servers`, as the callers take them.
    names: Arc<Vec<String>>,
    /// Users whose row in the membership index was written since.
    touched: BTreeSet<String>,
    /// When to walk again.
    pub(super) walk_at: Instant,
}

/// One server in the audience. Users are the ids the state's key table gave
/// their member slots: eight bytes each, where a large room has thousands.
#[derive(Debug)]
struct Present {
    /// A user of it who was live when last read. One is enough to keep the
    /// server in.
    witness: u64,
    /// Every user of it who may be live, the witness among them, in order.
    /// None that is live is missing. One that is not may be there: the walk
    /// reads a server's users only until it finds one live, and the rest
    /// are read when the witness goes.
    users: Vec<u64>,
}

/// The server of `user_id`, unless it is `own`.
fn other_server<'a>(user_id: &'a str, own: &str) -> Option<&'a str> {
    user_id
        .split_once(':')
        .map(|(_, server)| server)
        .filter(|server| *server != own)
}

impl Audience {
    /// Read it from every member of `state`. `indexed` says whether a
    /// user's row in the membership index is a join or an invite.
    pub(super) fn walk<E>(
        state: &StateSnapshot,
        own: &str,
        mut indexed: impl FnMut(&str) -> Result<bool, E>,
    ) -> Result<Self, E> {
        let mut members = Vec::new();
        state.for_each(|key, _| {
            if key.event_type().as_str() == MEMBER && other_server(key.state_key(), own).is_some() {
                members.push(key.state_key().to_owned());
            }
        });
        let mut servers: BTreeMap<String, Present> = BTreeMap::new();
        for user_id in &members {
            let (Some(server), Some(id)) = (
                other_server(user_id, own),
                state.table().id_of(MEMBER, user_id),
            ) else {
                continue;
            };
            if let Some(present) = servers.get_mut(server) {
                present.users.push(id);
            } else if indexed(user_id)? {
                let users = vec![id];
                servers.insert(server.to_owned(), Present { witness: id, users });
            }
        }
        for present in servers.values_mut() {
            present.users.sort_unstable();
            present.users.shrink_to_fit();
        }
        Ok(Self {
            state: state.clone(),
            names: Arc::new(servers.keys().cloned().collect()),
            servers,
            touched: BTreeSet::new(),
            walk_at: Instant::now() + WALK_AGAIN,
        })
    }

    /// Bring it to `state` as [`Self::advance`] does, and when it is due,
    /// walk again and keep that. Returns the servers it had wrong, which is
    /// none unless a membership is written without a [`Self::touch`].
    pub(super) fn follow<E>(
        &mut self,
        state: &StateSnapshot,
        own: &str,
        mut indexed: impl FnMut(&str) -> Result<bool, E>,
    ) -> Result<Vec<String>, E> {
        self.advance(state, own, &mut indexed)?;
        if Instant::now() < self.walk_at {
            return Ok(Vec::new());
        }
        let walked = Self::walk(state, own, indexed)?;
        let carried = std::mem::replace(self, walked);
        let wrong = |one: &Self, other: &Self| -> Vec<String> {
            let names = one.servers.keys();
            names
                .filter(|name| !other.servers.contains_key(*name))
                .cloned()
                .collect()
        };
        let mut differs = wrong(self, &carried);
        differs.extend(wrong(&carried, self));
        Ok(differs)
    }

    /// The servers, in the order of their names.
    pub(super) fn names(&self) -> Arc<Vec<String>> {
        Arc::clone(&self.names)
    }

    /// Note that `user_id`'s row in the membership index was written.
    pub(super) fn touch(&mut self, user_id: &str) {
        self.touched.insert(user_id.to_owned());
    }

    /// Bring it from the state it was read from to `state`. After an error
    /// it is of neither, and has to be read again.
    pub(super) fn advance<E>(
        &mut self,
        state: &StateSnapshot,
        own: &str,
        mut indexed: impl FnMut(&str) -> Result<bool, E>,
    ) -> Result<(), E> {
        // Ids of another table mean other users.
        if !Arc::ptr_eq(self.state.table(), state.table()) {
            *self = Self::walk(state, own, indexed)?;
            return Ok(());
        }
        let mut changed = std::mem::take(&mut self.touched);
        if self.state.root() != state.root() {
            for (key, _, _) in self.state.diff(state) {
                if key.event_type().as_str() == MEMBER {
                    changed.insert(key.state_key().to_owned());
                }
            }
            self.state = state.clone();
        }
        let mut live = |user_id: &str| -> Result<bool, E> {
            Ok(state.get(&StateKey::new(MEMBER, user_id)).is_some() && indexed(user_id)?)
        };
        let mut moved = false;
        for user_id in &changed {
            // A user with no id never had a slot in any state.
            let (Some(server), Some(id)) = (
                other_server(user_id, own),
                state.table().id_of(MEMBER, user_id),
            ) else {
                continue;
            };
            let live_now = live(user_id)?;
            let Some(present) = self.servers.get_mut(server) else {
                if live_now {
                    let users = vec![id];
                    self.servers
                        .insert(server.to_owned(), Present { witness: id, users });
                    moved = true;
                }
                continue;
            };
            match (present.users.binary_search(&id), live_now) {
                (Err(place), true) => present.users.insert(place, id),
                (Ok(place), false) => {
                    present.users.remove(place);
                }
                (Ok(_), true) | (Err(_), false) => {}
            }
            if live_now || present.witness != id {
                continue;
            }
            // The witness went. Each user passed over here is read once and
            // dropped, so this does not repeat at the next departure.
            let mut next = None;
            while let Some(candidate) = present.users.last().copied() {
                if let Some((_, user_id)) = state.table().resolve(candidate)
                    && live(&user_id)?
                {
                    next = Some(candidate);
                    break;
                }
                present.users.pop();
            }
            if let Some(witness) = next {
                present.witness = witness;
            } else {
                self.servers.remove(server);
                moved = true;
            }
        }
        if moved {
            self.names = Arc::new(self.servers.keys().cloned().collect());
        }
        Ok(())
    }
}

/// An audience carried over any changes has to be the one a walk of every
/// member gives. A server left out hears nothing, and nothing says so.
#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::collections::{BTreeMap, BTreeSet};
    use std::convert::Infallible;
    use std::sync::Arc;

    use proptest::prelude::*;
    use serde_json::{Map, json};
    use spindle_core::{MemStateKeyTable, StateKey, StateSnapshot};
    use spindle_store::FjallStore;

    use super::super::Rooms;
    use super::{Audience, MEMBER, other_server};
    use crate::signing::ServerKey;

    const OWN: &str = "own.example";

    /// A room as the server holds it: the state, and the membership index
    /// beside it.
    struct Room {
        state: StateSnapshot,
        index: BTreeMap<String, bool>,
        reads: Cell<usize>,
        events: usize,
    }

    impl Room {
        fn new() -> Self {
            Self {
                state: StateSnapshot::new(MemStateKeyTable::shared()),
                index: BTreeMap::new(),
                reads: Cell::new(0),
                events: 0,
            }
        }

        fn set_slot(&mut self, user: &str) {
            self.events += 1;
            let event = format!("$e{}", self.events);
            self.state = self.state.apply(&StateKey::new(MEMBER, user), event);
        }

        fn member(&mut self, user: &str, live: bool) {
            self.set_slot(user);
            self.index.insert(user.to_owned(), live);
        }

        fn indexed(&self, user: &str) -> bool {
            self.reads.set(self.reads.get() + 1);
            self.index.get(user).copied().unwrap_or(false)
        }

        fn walk(&self) -> Audience {
            Audience::walk(&self.state, OWN, |user| {
                Ok::<_, Infallible>(self.indexed(user))
            })
            .unwrap()
        }

        fn advance(&self, audience: &mut Audience) -> usize {
            let before = self.reads.get();
            audience
                .advance(&self.state, OWN, |user| {
                    Ok::<_, Infallible>(self.indexed(user))
                })
                .unwrap();
            self.reads.get() - before
        }

        /// The servers with a live user, by the definition and not by any
        /// code under test.
        fn truth(&self) -> Vec<String> {
            let mut servers = BTreeSet::new();
            self.state.for_each(|key, _| {
                if key.event_type().as_str() == MEMBER
                    && self.index.get(key.state_key()) == Some(&true)
                    && let Some(server) = other_server(key.state_key(), OWN)
                {
                    servers.insert(server.to_owned());
                }
            });
            servers.into_iter().collect()
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]

        /// Members who come and go, slots a resolution drops, index rows
        /// written with no change of state, and states that go back to an
        /// earlier one, with the audience asked for after some of them.
        #[test]
        fn a_carried_audience_is_the_one_a_walk_gives(
            steps in proptest::collection::vec(
                (0_u8..10, 0_usize..24, any::<bool>(), 0_u8..3), 1..120,
            )
        ) {
            let servers = ["own.example", "a.example", "b.example:8448", "c.example", "one.example"];
            let mut room = Room::new();
            let mut held = room.walk();
            let mut earlier = room.state.clone();
            for (what, who, live, ask) in steps {
                // The last user is the only one of its server.
                let server = if who == 23 { 4 } else { who % 4 };
                let user = format!("@u{who}:{}", servers[server]);
                match what {
                    0..=5 => {
                        room.member(&user, live);
                        held.touch(&user);
                    }
                    // A new event for the slot, and no row for it.
                    6 => room.set_slot(&user),
                    // A row, and no new event for the slot.
                    7 => {
                        room.index.insert(user.clone(), live);
                        held.touch(&user);
                    }
                    8 => room.state = room.state.remove(&StateKey::new(MEMBER, user.as_str())),
                    _ => std::mem::swap(&mut room.state, &mut earlier),
                }
                if ask == 0 {
                    room.advance(&mut held);
                    prop_assert_eq!(&*held.names(), &room.truth());
                    prop_assert_eq!(&*room.walk().names(), &room.truth());
                }
            }
            room.advance(&mut held);
            prop_assert_eq!(&*held.names(), &room.truth());
        }
    }

    #[test]
    fn a_state_of_another_key_table_is_walked() {
        let mut room = Room::new();
        room.member("@a:a.example", true);
        let mut held = room.walk();
        let mut other = Room::new();
        other.member("@b:b.example", true);
        other.advance(&mut held);
        assert_eq!(*held.names(), ["b.example"]);
    }

    /// A server whose users leave one by one costs one read of each, not a
    /// read of all who are left at every departure.
    #[test]
    fn a_departure_does_not_read_the_rest_again() {
        let mut room = Room::new();
        for index in 0..100 {
            room.member(&format!("@u{index}:a.example"), true);
        }
        let mut held = room.walk();
        // All but one go, and the index says so, before the witness does.
        for index in 1..99 {
            room.index.insert(format!("@u{index}:a.example"), false);
        }
        let (mut reads, mut asked) = (0, 0);
        for index in 0..100 {
            let user = format!("@u{index}:a.example");
            room.member(&user, false);
            held.touch(&user);
            reads += room.advance(&mut held);
            asked += 1;
            assert_eq!(*held.names(), room.truth(), "after {user}");
        }
        assert!(reads <= asked * 3, "{reads} reads for {asked} departures");
        assert!(held.names().is_empty());
    }

    /// A membership written past [`Audience::touch`] is the mistake that
    /// would leave a server out for good. It lasts until the next walk.
    #[test]
    fn a_missed_change_is_put_right_by_the_next_walk() {
        let mut room = Room::new();
        room.member("@a:a.example", true);
        room.member("@b:b.example", false);
        let mut held = room.walk();
        room.index.insert("@a:a.example".to_owned(), false);
        room.index.insert("@b:b.example".to_owned(), true);
        let follow = |held: &mut Audience| {
            held.follow(&room.state, OWN, |user| {
                Ok::<_, Infallible>(room.indexed(user))
            })
            .unwrap()
        };
        let before = room.reads.get();
        assert!(follow(&mut held).is_empty());
        assert_eq!(room.reads.get(), before, "not due, so nothing is read");

        held.walk_at = std::time::Instant::now();
        assert_eq!(follow(&mut held), ["b.example", "a.example"]);
        assert_eq!(*held.names(), room.truth());
        assert!(held.walk_at > std::time::Instant::now(), "and not at once");
    }

    /// A row of the index written with no change of state, as a resync that
    /// is run again writes them, is seen too.
    #[test]
    fn an_index_row_alone_moves_the_audience() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = Arc::new(FjallStore::open(dir.path()).unwrap());
        let key = ServerKey::load_or_create(store.as_ref()).unwrap();
        let rooms = Rooms::new(store, "own.example");
        let (owner, user) = ("@owner:own.example", "@u:a.example");
        let extra = Map::new();
        let preset = Some("public_chat");
        let version = Some("11");
        let room = rooms
            .create(
                owner,
                key.pair(),
                None,
                None,
                preset,
                &[],
                &[],
                version,
                None,
                None,
                &extra,
            )
            .unwrap();
        rooms
            .set_membership(&room, user, user, "join", None, key.pair())
            .unwrap();
        assert_eq!(rooms.remote_domains(&room).unwrap(), ["a.example"]);
        for (membership, servers) in [("leave", 0), ("join", 1)] {
            let content = json!({ "membership": membership });
            rooms
                .index_membership(&room, Some(user), &content, 0)
                .unwrap();
            assert_eq!(rooms.remote_domains(&room).unwrap().len(), servers);
        }
    }
}

//! #816: appends record the chain partway along the log, and a load
//! starts its checking from the newest record instead of the first
//! entry.
//!
//! The record is a hint and the rows outrank it: a load whose record
//! agrees with the rows skips the stretch it covers, and a load whose
//! record disagrees -- or is gone -- checks every row, as loads did
//! before the record existed.

use spindle_core::keys::{Keyspace, content_addressed, periodic_chain_checkpoint, room_li};
use spindle_core::{ChainHash, EventId, LinearIndex, RoomLog, StateKey, StateSnapshot};
use spindle_store::codec::{EntryRecord, PeriodicChainCheckpointRecord, RoomRecord};
use spindle_store::{Durability, FjallStore, ReadView, RoomStore, Store};
use tempfile::TempDir;

const ROOM: &str = "!periodic:example.org";
/// A stored chain value that is not the chain of anything.
const WRONG: [u8; 32] = [0xAB; 32];

/// The appends record a checkpoint at the first multiple of the
/// spacing, in the same batch as the entry it belongs to, and the room
/// loads back with the head the appends left.
#[test]
fn appends_record_a_checkpoint_as_they_pass_the_spacing() {
    let dir = TempDir::new().unwrap();
    let store = FjallStore::open(dir.path()).unwrap();
    let room_store = RoomStore::new(&store, ROOM);
    let mut log = RoomLog::new(store.key_table());

    for number in 1..=1030 {
        let entry = log
            .append_local(format!("$event-{number}"), None)
            .unwrap()
            .clone();
        room_store
            .commit_entry(&entry, &log, Durability::Relaxed)
            .unwrap();
        if number == 1023 {
            assert_eq!(
                room_store.periodic_checkpoint().unwrap(),
                None,
                "a checkpoint before the first spacing is a row per append in disguise"
            );
        }
    }

    let point = room_store.periodic_checkpoint().unwrap().unwrap();
    assert_eq!(point.at, 1024);
    assert_eq!(point.chain, log.entry_at(1024).unwrap().chain.unwrap());

    let loaded = room_store.load_runtime().unwrap().unwrap();
    assert_eq!(loaded.log.head_chain(), log.head_chain());
    assert_eq!(loaded.log.len(), log.len());
}

/// A deterministic, room-v4-shaped event ID for one position.
fn event_id(n: i64) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let digest = blake3::hash(&n.to_be_bytes());
    let mut id = String::with_capacity(44);
    id.push('$');
    for byte in digest.as_bytes().iter().chain(digest.as_bytes()).take(43) {
        id.push(char::from(ALPHABET[usize::from(byte & 63)]));
    }
    id
}

const FORWARD: i64 = 2100;
const BACKFILLED: i64 = 3;
/// The entry whose stored chain the load tests damage.
const DAMAGED: i64 = 10;
/// Where the load tests record their checkpoint.
const POINT: i64 = 1024;

/// Write a room straight into the store's record format, as years of
/// appends would leave it (the `cold_load` tests' shape, smaller):
/// a few backfilled entries below zero, then chained forward entries
/// over one shared state. Returns the true chain at `POINT` and at the
/// head.
fn build(store: &FjallStore) -> (ChainHash, ChainHash) {
    let mut state = StateSnapshot::new(store.key_table());
    for slot in 0..2 {
        state = state.apply(
            &StateKey::new(format!("m.room.slot{slot}"), ""),
            event_id(-1_000_000_000 - slot),
        );
    }
    let root = *state.root().as_bytes();
    let mut batch: Vec<(Vec<u8>, Vec<u8>)> = state
        .delta_nodes(None)
        .into_iter()
        .map(|(address, node)| {
            (
                content_addressed(Keyspace::StateNode, address.as_bytes()),
                node,
            )
        })
        .collect();
    for n in 0..BACKFILLED {
        let li = -n;
        batch.push((
            room_li(Keyspace::Log, ROOM, LinearIndex::from_raw(li)),
            EntryRecord {
                li,
                event_id: event_id(li),
                prev_events: vec![event_id(li - 1)],
                depth: u64::try_from(BACKFILLED - n).unwrap(),
                state_key: None,
                state_root: root,
                chain: None,
            }
            .encode(),
        ));
    }
    let mut chain = ChainHash::seed();
    let mut at_point = chain;
    for li in 1..=FORWARD {
        chain = chain.extend(&EventId::new(event_id(li)));
        if li == POINT {
            at_point = chain;
        }
        batch.push((
            room_li(Keyspace::Log, ROOM, LinearIndex::from_raw(li)),
            EntryRecord {
                li,
                event_id: event_id(li),
                prev_events: vec![event_id(li - 1)],
                depth: u64::try_from(BACKFILLED + li).unwrap(),
                state_key: None,
                state_root: root,
                chain: Some(*chain.as_bytes()),
            }
            .encode(),
        ));
    }
    batch.push((
        spindle_core::keys::room_prefix(Keyspace::RoomMeta, ROOM),
        RoomRecord {
            next_forward: FORWARD + 1,
            next_backward: -BACKFILLED,
            forward_extremities: vec![event_id(FORWARD)],
        }
        .encode(),
    ));
    store.commit_state_deferred(&batch, state.table()).unwrap();
    store.sync(Durability::Relaxed).unwrap();
    (at_point, chain)
}

/// Rewrite one forward entry's record with a chain value that is wrong.
fn damage(store: &FjallStore, root: [u8; 32]) {
    store
        .put(
            &room_li(Keyspace::Log, ROOM, LinearIndex::from_raw(DAMAGED)),
            &EntryRecord {
                li: DAMAGED,
                event_id: event_id(DAMAGED),
                prev_events: vec![event_id(DAMAGED - 1)],
                depth: u64::try_from(BACKFILLED + DAMAGED).unwrap(),
                state_key: None,
                state_root: root,
                chain: Some(WRONG),
            }
            .encode(),
        )
        .unwrap();
}

fn record_point(store: &FjallStore, chain: ChainHash) {
    store
        .put(
            &periodic_chain_checkpoint(ROOM),
            &PeriodicChainCheckpointRecord {
                at: POINT,
                chain: *chain.as_bytes(),
            }
            .encode(),
        )
        .unwrap();
}

/// A damaged row below the point loads while the point stands, and
/// fails once the point is gone: the point is what covered it.
#[test]
fn a_load_with_an_agreeing_point_skips_the_stretch_it_covers() {
    let dir = TempDir::new().unwrap();
    let store = FjallStore::open(dir.path()).unwrap();
    let (at_point, head) = build(&store);
    // The shared state's root, read back from any forward row's record:
    // damage needs it to rewrite the row in full.
    let root = {
        let raw = store
            .get(&room_li(
                Keyspace::Log,
                ROOM,
                LinearIndex::from_raw(DAMAGED),
            ))
            .unwrap()
            .unwrap();
        EntryRecord::decode(&raw).unwrap().state_root
    };
    damage(&store, root);
    record_point(&store, at_point);

    let room_store = RoomStore::new(&store, ROOM);
    let loaded = room_store.load_runtime().unwrap().unwrap();
    assert_eq!(loaded.log.head_chain(), head);
    assert_eq!(
        loaded.log.len(),
        usize::try_from(FORWARD + BACKFILLED).unwrap()
    );

    store.delete(&periodic_chain_checkpoint(ROOM)).unwrap();
    assert!(
        room_store.load_runtime().is_err(),
        "without the point the damaged row must be caught"
    );
}

/// A point that disagrees with the rows changes nothing: the load
/// checks every row and comes back with the head the rows describe.
#[test]
fn a_load_with_a_disagreeing_point_checks_every_row() {
    let dir = TempDir::new().unwrap();
    let store = FjallStore::open(dir.path()).unwrap();
    let (_, head) = build(&store);
    record_point(&store, ChainHash::from_bytes(WRONG));

    let loaded = RoomStore::new(&store, ROOM)
        .load_runtime()
        .unwrap()
        .unwrap();
    assert_eq!(loaded.log.head_chain(), head);
}

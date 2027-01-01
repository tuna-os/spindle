//! The outbound EDUs that must arrive (#739).
//!
//! Typing, presence and receipts are claims about the present: one that
//! failed to go is dropped, because whoever is still typing says so again
//! within seconds and a stale one redelivered late is a lie. A to-device
//! message, a device-list update and a cross-signing key update are not
//! like that. The first is an Olm session or a room key a client is
//! waiting on; the other two are how a peer learns which keys to encrypt
//! to, and a peer that missed one has no reason to ask again. Losing them
//! on a refused transaction or a restart is an undecryptable message
//! later, so they get the PDU outbox's contract instead: a row per EDU per
//! destination ([`keys::edu_outbox`]), delivered in the order queued under
//! the destination's ordinary backoff, and deleted only once the
//! destination acknowledged the transaction that carried it.

use std::collections::{BTreeSet, HashMap, hash_map::Entry};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use serde_json::Value;
use spindle_core::keys;
use spindle_store::{FjallStore, ReadView, Store, StoreError};

use super::outbox::RESCAN_EVERY;

/// Stops a [`ReadView::visit_prefix`] once a page is read.
const PAGE_FULL: &str = "outbox page full";

/// Durable EDUs one transaction carries at most: half the spec's hundred,
/// so typing and receipts riding along always have room, and a fixed
/// number, so a retry over an unchanged queue rebuilds the same batch and
/// with it the same transaction ID.
pub(super) const PER_TRANSACTION: usize = 50;

/// Whether `edu` is one of the classes that must survive a failed
/// transaction and a restart.
pub(super) fn is_durable(edu: &Value) -> bool {
    matches!(
        edu["edu_type"].as_str(),
        Some(
            "m.direct_to_device"
                | "m.device_list_update"
                | "m.signing_key_update"
                | "org.matrix.signing_key_update"
        )
    )
}

/// What makes two queued EDUs the same one, and whether the newer replaces
/// the older (`true`) or is the older queued twice (`false`).
///
/// A to-device message is named by its `message_id`, which is the sender's
/// client transaction: a client retrying `/sendToDevice` must not put a
/// second copy on the wire. A device-list update is named by the change it
/// reports, so a re-announcement of the same change is the same EDU. A
/// cross-signing update carries the user's whole current key set, so a
/// newer one supersedes the waiting one rather than queueing behind it --
/// and goes to the back, so it still lands after whatever preceded it.
pub(super) fn identity(edu: &Value) -> Option<(String, bool)> {
    let content = &edu["content"];
    match edu["edu_type"].as_str()? {
        "m.direct_to_device" => {
            let sender = content["sender"].as_str()?;
            let message_id = content["message_id"].as_str()?;
            Some((format!("t\0{sender}\0{message_id}"), false))
        }
        "m.device_list_update" => {
            let user_id = content["user_id"].as_str()?;
            let device_id = content["device_id"].as_str()?;
            Some((
                format!("d\0{user_id}\0{device_id}\0{}", content["stream_id"]),
                false,
            ))
        }
        "m.signing_key_update" | "org.matrix.signing_key_update" => {
            Some((format!("s\0{}", content["user_id"].as_str()?), true))
        }
        _ => None,
    }
}

/// One destination's queue as this process knows it: the next sequence to
/// write and which identity each waiting row holds.
struct Queue {
    next_seq: u64,
    identities: HashMap<String, u64>,
}

impl Queue {
    /// Read a destination's waiting rows back, the first time this process
    /// queues for it: the next sequence to issue, and the identities still
    /// waiting.
    fn load(store: &FjallStore, destination: &str) -> Result<Self, StoreError> {
        let mut queue = Self {
            next_seq: 0,
            identities: HashMap::new(),
        };
        let mark = keys::edu_outbox_next(destination);
        ReadView::visit_prefix(
            store,
            &keys::edu_outbox_prefix(destination),
            &mut |key, value| {
                if key == mark.as_slice() {
                    let next = value.try_into().map_or(0, u64::from_be_bytes);
                    queue.next_seq = queue.next_seq.max(next);
                    return Ok(());
                }
                let Some((_, seq)) = keys::edu_outbox_parts(key) else {
                    return Ok(());
                };
                queue.next_seq = queue.next_seq.max(seq + 1);
                if let Some((identity, _)) = serde_json::from_slice::<Value>(value)
                    .ok()
                    .as_ref()
                    .and_then(identity)
                {
                    // In key order, so a superseding row left beside the one
                    // it replaced by a crash between the two writes wins.
                    queue.identities.insert(identity, seq);
                }
                Ok(())
            },
        )?;
        Ok(queue)
    }
}

/// What this process knows of the rows without reading them.
#[derive(Default)]
struct State {
    queues: HashMap<String, Queue>,
    /// The destinations with rows waiting. May name one that has none, for
    /// as long as it takes a pass to look; never misses one that has some.
    waiting: BTreeSet<String>,
    /// When `waiting` was last checked against the store, `None` until a
    /// scan has read all of it.
    scanned: Option<Instant>,
}

/// The durable EDU queue: rows in the store, per destination what enqueue
/// needs to deduplicate without a read, and which destinations have any.
///
/// Every write to the rows goes through `state`'s lock -- enqueue,
/// supersede and acknowledgement -- so the identities can never claim a
/// row an acknowledgement already deleted, and a destination is forgotten
/// ([`EduOutbox::forget_if_drained`]) only while nothing can be queued.
#[derive(Default)]
pub(super) struct EduOutbox {
    state: Mutex<State>,
    /// Rows whose bodies were decoded for a transaction, for tests to count.
    #[cfg(test)]
    pub(super) decoded: std::sync::atomic::AtomicU64,
}

/// One durable EDU a transaction carries: its row, and the identity to
/// forget once the row is acknowledged.
pub(super) type Carried = (u64, Option<String>);

impl EduOutbox {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Queue `edu` for `destination`, behind everything already waiting
    /// for it, unless the same EDU is already waiting.
    pub(super) fn push(
        &self,
        store: &FjallStore,
        destination: &str,
        edu: &Value,
    ) -> Result<(), StoreError> {
        let mut state = self.lock();
        let state = &mut *state;
        // Before the row is written, and even if that fails: a name too
        // many costs the next pass one read, a name too few strands a row.
        if !state.waiting.contains(destination) {
            state.waiting.insert(destination.to_owned());
        }
        let queue = match state.queues.entry(destination.to_owned()) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => entry.insert(Queue::load(store, destination)?),
        };
        let identity = identity(edu);
        let replaced = match &identity {
            Some((name, supersedes)) => match queue.identities.get(name) {
                Some(_) if !supersedes => return Ok(()),
                waiting => waiting.copied(),
            },
            None => None,
        };
        let seq = queue.next_seq;
        // The row and the mark in one batch: a sequence the store holds a
        // row under is always below the mark a restart reads back. Journalled
        // without a sync of its own, like the PDU outbox's rows and the local
        // to-device inbox: the next group commit's sync covers it.
        Store::commit_deferred(
            store,
            &[
                (
                    keys::edu_outbox(destination, seq),
                    edu.to_string().into_bytes(),
                ),
                (
                    keys::edu_outbox_next(destination),
                    (seq + 1).to_be_bytes().to_vec(),
                ),
            ],
        )?;
        queue.next_seq += 1;
        if let Some((name, _)) = identity {
            queue.identities.insert(name, seq);
        }
        // The new row first, then the old one gone: a crash between the
        // two sends both, older first, which ends where the newer says.
        if let Some(old) = replaced {
            Store::delete(store, &keys::edu_outbox(destination, old))?;
        }
        Ok(())
    }

    /// The destinations with rows waiting, and perhaps one that has none
    /// left ([`Self::forget_if_drained`]).
    ///
    /// From memory: a pass runs twice a second and after every delivery,
    /// and the rows waiting for unreachable servers only grow. The keys are
    /// read on the first pass, for the rows an earlier process left, and
    /// again every [`RESCAN_EVERY`] in case a name was ever missed.
    pub(super) fn destinations(&self, store: &FjallStore) -> BTreeSet<String> {
        let fresh = self
            .lock()
            .scanned
            .is_some_and(|scanned| scanned.elapsed() < RESCAN_EVERY);
        if !fresh {
            self.rescan(store);
        }
        self.lock().waiting.clone()
    }

    /// Add every destination the store holds rows for. Only ever adds: the
    /// scan runs without the lock, so it can miss a row queued meanwhile. A
    /// sequence mark is not a row, so a drained queue is not listed.
    ///
    /// What a failed scan did read is kept, and the next pass scans again.
    fn rescan(&self, store: &FjallStore) {
        let mut found = BTreeSet::new();
        let scanned = ReadView::visit_prefix(store, &keys::edu_outbox_all(), &mut |key, _| {
            if let Some((destination, _)) = keys::edu_outbox_parts(key) {
                found.insert(destination);
            }
            Ok(())
        });
        let mut state = self.lock();
        state.waiting.append(&mut found);
        match scanned {
            Ok(()) => state.scanned = Some(Instant::now()),
            Err(error) => tracing::warn!("durable EDU outbox scan: {error}"),
        }
    }

    /// Stop listing `destination` if the store holds no row for it. Under
    /// the lock, so no row can be queued between the look and the removal;
    /// a store that cannot be read leaves it listed.
    pub(super) fn forget_if_drained(&self, store: &FjallStore, destination: &str) {
        Self::drained(&mut self.lock(), store, destination);
    }

    fn drained(state: &mut State, store: &FjallStore, destination: &str) {
        let read = ReadView::visit_prefix(
            store,
            &keys::edu_outbox_prefix(destination),
            &mut |key, _| match keys::edu_outbox_parts(key) {
                Some(_) => Err(StoreError::Backend(PAGE_FULL.to_owned())),
                None => Ok(()),
            },
        );
        if read.is_ok() {
            state.waiting.remove(destination);
        }
    }

    /// The first [`PER_TRANSACTION`] rows waiting for `destination`, in the
    /// order they were queued. Stops there, however long the queue is.
    // `self` is only the decode counter, which test builds alone have.
    #[cfg_attr(not(test), allow(clippy::unused_self))]
    pub(super) fn head(&self, store: &FjallStore, destination: &str) -> Vec<(u64, Value)> {
        let mut rows = Vec::new();
        let read = ReadView::visit_prefix(
            store,
            &keys::edu_outbox_prefix(destination),
            &mut |key, value| {
                if let Some((_, seq)) = keys::edu_outbox_parts(key)
                    && let Ok(edu) = serde_json::from_slice(value)
                {
                    #[cfg(test)]
                    self.decoded
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    rows.push((seq, edu));
                    if rows.len() >= PER_TRANSACTION {
                        return Err(StoreError::Backend(PAGE_FULL.to_owned()));
                    }
                }
                Ok(())
            },
        );
        match read {
            Ok(()) => {}
            Err(StoreError::Backend(reason)) if reason == PAGE_FULL => {}
            Err(error) => tracing::warn!(destination, "cannot read the EDU outbox: {error}"),
        }
        rows
    }

    /// `destination` acknowledged a transaction carrying `carried`: delete
    /// their rows.
    pub(super) fn acknowledge(&self, store: &FjallStore, destination: &str, carried: &[Carried]) {
        let mut state = self.lock();
        let mut queue = state.queues.get_mut(destination);
        for (seq, identity) in carried {
            if let Err(error) = Store::delete(store, &keys::edu_outbox(destination, *seq)) {
                // Left in place, the row is sent again: the peer dedups it.
                tracing::warn!("durable EDU outbox delete for {destination}: {error}");
                continue;
            }
            if let (Some(queue), Some(identity)) = (queue.as_deref_mut(), identity)
                && queue.identities.get(identity) == Some(seq)
            {
                queue.identities.remove(identity);
            }
        }
        if !carried.is_empty() {
            Self::drained(&mut state, store, destination);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn to_device(message_id: &str) -> Value {
        json!({
            "edu_type": "m.direct_to_device",
            "content": { "sender": "@a:x", "type": "m.room_key", "message_id": message_id, "messages": {} },
        })
    }

    fn signing(master: &str) -> Value {
        json!({
            "edu_type": "m.signing_key_update",
            "content": { "user_id": "@a:x", "master_key": master },
        })
    }

    fn bodies(store: &FjallStore) -> Vec<Value> {
        EduOutbox::default()
            .head(store, "peer")
            .into_iter()
            .map(|(_, edu)| edu)
            .collect()
    }

    #[test]
    fn only_the_classes_a_peer_cannot_recover_are_durable() {
        assert!(is_durable(&to_device("m1")));
        assert!(is_durable(&signing("k")));
        assert!(is_durable(&json!({ "edu_type": "m.device_list_update" })));
        for ephemeral in ["m.typing", "m.presence", "m.receipt"] {
            assert!(
                !is_durable(&json!({ "edu_type": ephemeral })),
                "{ephemeral}"
            );
        }
    }

    #[test]
    fn a_to_device_message_queued_twice_waits_once_and_order_is_kept() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = FjallStore::open(dir.path()).unwrap();
        let outbox = EduOutbox::default();
        outbox.push(&store, "peer", &to_device("m1")).unwrap();
        outbox.push(&store, "peer", &to_device("m2")).unwrap();
        outbox.push(&store, "peer", &to_device("m1")).unwrap();
        let ids: Vec<_> = bodies(&store)
            .iter()
            .map(|edu| edu["content"]["message_id"].clone())
            .collect();
        assert_eq!(ids, vec![json!("m1"), json!("m2")]);
    }

    #[test]
    fn a_newer_signing_key_update_replaces_the_waiting_one_at_the_back() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = FjallStore::open(dir.path()).unwrap();
        let outbox = EduOutbox::default();
        outbox.push(&store, "peer", &signing("old")).unwrap();
        outbox.push(&store, "peer", &to_device("m1")).unwrap();
        outbox.push(&store, "peer", &signing("new")).unwrap();
        let waiting = bodies(&store);
        assert_eq!(waiting.len(), 2, "{waiting:?}");
        assert_eq!(waiting[0]["content"]["message_id"], "m1");
        assert_eq!(waiting[1]["content"]["master_key"], "new");
    }

    #[test]
    fn a_fresh_queue_over_old_rows_continues_their_order_and_their_dedup() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = FjallStore::open(dir.path()).unwrap();
        EduOutbox::default()
            .push(&store, "peer", &to_device("m1"))
            .unwrap();
        // A restart: nothing in memory, the rows in the store.
        let outbox = EduOutbox::default();
        outbox.push(&store, "peer", &to_device("m1")).unwrap();
        outbox.push(&store, "peer", &to_device("m2")).unwrap();
        let waiting = EduOutbox::default().head(&store, "peer");
        let ids: Vec<_> = waiting
            .iter()
            .map(|(_, edu)| edu["content"]["message_id"].clone())
            .collect();
        assert_eq!(ids, vec![json!("m1"), json!("m2")]);

        // Acknowledged rows are gone, and the name is free again.
        let carried: Vec<Carried> = waiting
            .iter()
            .map(|(seq, edu)| (*seq, identity(edu).map(|(name, _)| name)))
            .collect();
        outbox.acknowledge(&store, "peer", &carried);
        assert!(bodies(&store).is_empty());
        outbox.push(&store, "peer", &to_device("m1")).unwrap();
        assert_eq!(bodies(&store).len(), 1);
    }

    #[test]
    fn a_drained_queue_never_issues_a_sequence_twice_across_a_restart() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = FjallStore::open(dir.path()).unwrap();
        let outbox = EduOutbox::default();
        outbox.push(&store, "peer", &to_device("m1")).unwrap();
        let first = EduOutbox::default().head(&store, "peer");
        let carried: Vec<Carried> = first.iter().map(|(seq, _)| (*seq, None)).collect();
        outbox.acknowledge(&store, "peer", &carried);
        // Nothing waits, and a fresh process queues the next one: its
        // sequence -- and so the transaction ID built from it -- must not
        // be the drained one's, or the peer takes it for a replay.
        EduOutbox::default()
            .push(&store, "peer", &to_device("m2"))
            .unwrap();
        let second = EduOutbox::default().head(&store, "peer");
        assert!(second[0].0 > first[0].0, "{second:?} after {first:?}");
    }

    /// Every row for "peer", the way a delivery acknowledges it.
    fn carried(outbox: &EduOutbox, store: &FjallStore) -> Vec<Carried> {
        outbox
            .head(store, "peer")
            .iter()
            .map(|(seq, edu)| (*seq, identity(edu).map(|(name, _)| name)))
            .collect()
    }

    #[test]
    fn a_destination_is_listed_from_the_queueing_to_the_last_acknowledgement() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = FjallStore::open(dir.path()).unwrap();
        let outbox = EduOutbox::default();
        assert!(outbox.destinations(&store).is_empty());
        for number in 0..=PER_TRANSACTION {
            outbox
                .push(&store, "peer", &to_device(&format!("m{number}")))
                .unwrap();
        }
        assert!(outbox.destinations(&store).contains("peer"));
        // One full transaction leaves one row, which must still be found.
        outbox.acknowledge(&store, "peer", &carried(&outbox, &store));
        assert!(outbox.destinations(&store).contains("peer"));
        assert_eq!(bodies(&store).len(), 1);
        outbox.acknowledge(&store, "peer", &carried(&outbox, &store));
        assert!(outbox.destinations(&store).is_empty());
        // And listed again by the next one.
        outbox.push(&store, "peer", &to_device("again")).unwrap();
        assert!(outbox.destinations(&store).contains("peer"));
    }

    #[test]
    fn rows_from_before_a_restart_are_listed_whatever_is_queued_first() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = FjallStore::open(dir.path()).unwrap();
        let before = EduOutbox::default();
        before.push(&store, "old", &to_device("m1")).unwrap();
        before.push(&store, "older", &to_device("m1")).unwrap();
        // A new process queues before its first pass, once for a new
        // destination and once a message that is already waiting.
        let outbox = EduOutbox::default();
        outbox.push(&store, "new", &to_device("m1")).unwrap();
        outbox.push(&store, "old", &to_device("m1")).unwrap();
        let listed: Vec<_> = outbox.destinations(&store).into_iter().collect();
        assert_eq!(listed, ["new", "old", "older"]);
    }

    /// Queueing races acknowledgement and passes: whatever the order, a
    /// destination that has rows is listed.
    #[test]
    fn a_row_queued_during_an_acknowledgement_is_never_left_unlisted() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = FjallStore::open(dir.path()).unwrap();
        let outbox = EduOutbox::default();
        let sent = std::thread::scope(|scope| {
            let queueing = scope.spawn(|| {
                for number in 0..2_000 {
                    outbox
                        .push(&store, "peer", &to_device(&format!("m{number}")))
                        .unwrap();
                }
            });
            let mut sent = 0;
            loop {
                let last = queueing.is_finished();
                // Only what is listed is sent, as in the delivery loop.
                while outbox.destinations(&store).contains("peer") {
                    let carried = carried(&outbox, &store);
                    if carried.is_empty() {
                        outbox.forget_if_drained(&store, "peer");
                    }
                    sent += carried.len();
                    outbox.acknowledge(&store, "peer", &carried);
                }
                if last {
                    return sent;
                }
            }
        });
        assert_eq!(sent, 2_000);
        assert!(bodies(&store).is_empty());
    }

    /// The destinations that have a row in the store, read the slow way.
    fn with_rows(store: &FjallStore) -> BTreeSet<String> {
        let mut found = BTreeSet::new();
        ReadView::visit_prefix(store, &keys::edu_outbox_all(), &mut |key, _| {
            found.extend(keys::edu_outbox_parts(key).map(|(destination, _)| destination));
            Ok(())
        })
        .unwrap();
        found
    }

    /// The list against the store after every one of many steps in a mixed
    /// order: queued, queued twice, superseded, acknowledged in part, whole
    /// and twice over, looked at while empty, and restarted. A destination
    /// with a row is always listed, and one without is not once a pass has
    /// looked.
    #[test]
    fn the_list_agrees_with_the_store_after_any_order_of_steps() {
        const PEERS: [&str; 4] = ["a", "ab", "b.example", "b.example:8448"];
        let dir = tempfile::TempDir::new().unwrap();
        let store = FjallStore::open(dir.path()).unwrap();
        let mut outbox = EduOutbox::default();
        let mut taken: HashMap<&str, Vec<Carried>> = HashMap::new();
        let mut random = 7_u64;
        let mut below = |bound: u64| {
            random = random
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (random >> 33) % bound
        };
        for step in 0..3_000 {
            let peer = PEERS[usize::try_from(below(4)).unwrap()];
            match below(12) {
                0..4 => {
                    let edu = to_device(&format!("m{}", below(40)));
                    outbox.push(&store, peer, &edu).unwrap();
                }
                4 => {
                    let edu = serde_json::json!({
                        "edu_type": "m.signing_key_update",
                        "content": { "user_id": "@alice:example.org", "step": step },
                    });
                    outbox.push(&store, peer, &edu).unwrap();
                }
                // A transaction is planned now and answered some steps on.
                5..7 => {
                    let mut head: Vec<Carried> = outbox
                        .head(&store, peer)
                        .iter()
                        .map(|(seq, edu)| (*seq, identity(edu).map(|(name, _)| name)))
                        .collect();
                    if below(2) == 0 {
                        head.truncate(3);
                    }
                    taken.insert(peer, head);
                }
                7..11 => {
                    // Now and then left in place, to be answered again.
                    let carried = if below(4) == 0 {
                        taken.get(peer).cloned()
                    } else {
                        taken.remove(peer)
                    };
                    outbox.acknowledge(&store, peer, &carried.unwrap_or_default());
                }
                _ => {
                    if below(5) == 0 {
                        outbox = EduOutbox::default();
                    }
                }
            }
            let rows = with_rows(&store);
            let listed = outbox.destinations(&store);
            assert!(rows.is_subset(&listed), "step {step}: {rows:?}, {listed:?}");
            for peer in listed.difference(&rows) {
                outbox.forget_if_drained(&store, peer);
            }
            assert_eq!(outbox.destinations(&store), rows, "step {step}");
        }
    }

    /// Were a name ever lost all the same, its rows wait for the next scan
    /// and no longer.
    #[test]
    fn the_scan_finds_a_destination_that_was_lost_from_the_list() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = FjallStore::open(dir.path()).unwrap();
        let outbox = EduOutbox::default();
        outbox.push(&store, "peer", &to_device("m1")).unwrap();
        assert!(outbox.destinations(&store).contains("peer"));
        outbox.lock().waiting.clear();
        assert!(outbox.destinations(&store).is_empty(), "not due yet");
        // `None` if this machine has not been up that long, which is as due.
        outbox.lock().scanned = Instant::now().checked_sub(RESCAN_EVERY);
        assert!(outbox.destinations(&store).contains("peer"));
        assert_eq!(outbox.head(&store, "peer").len(), 1);
    }
}

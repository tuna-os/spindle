//! Threads: a room's list of them, and what a thread root is served with.
//!
//! Both questions need to know which replies still stand, and only a reply's
//! body can say: a redaction strips `m.relates_to` from it and leaves the
//! index row. Reading every body for every question made the thread list cost
//! every reply in the room, and then every reply of each thread it listed.
//!
//! So the list reads bodies newest first and stops at the first that stands,
//! and a summary remembers what it read of each body ([`ThreadTallies`]).
//! What is remembered is never the record: each question scans the index
//! rows, and only takes from memory what a row's body said. A reply that was
//! added or truncated away is right without anyone saying so,
//! and one that was redacted or purged is announced the way the unread
//! tallies hear of it ([`Rooms::note_rewrite`]).

use std::borrow::Cow;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::sync::{Arc, PoisonError};

use serde_json::Value;

use super::read::ReadScope;
use super::{RoomError, Rooms, decode_relation, relates_to, stamp};
use crate::account_data::IgnoredUsers;

/// Threads shorter than this are read each time they are asked about: a few
/// bodies cost less than an entry for every small thread on the server.
const WORTH_KEEPING: usize = 8;

/// Most replies remembered, over all rooms. At about 32 bytes each this is
/// some 16 MB, plus the names of at most `REPLIES_KEPT / WORTH_KEEPING`
/// threads.
const REPLIES_KEPT: usize = 500_000;

/// What a thread summary needs of one reply's body, whoever is asking.
#[derive(Clone)]
struct Reply {
    li: i64,
    sender: Arc<str>,
    /// Whether it is a state event, which ignoring its sender does not hide.
    is_state: bool,
    /// Whether it still relates to anything; a redacted reply does not.
    stands: bool,
}

/// The replies of one thread, oldest first.
#[derive(Default)]
struct Tally {
    /// How many of the room's redactions these readings have taken in.
    rewrites: u64,
    replies: Vec<Reply>,
}

/// What was read of the replies of each thread that was asked about.
#[derive(Default)]
pub(super) struct ThreadTallies {
    rooms: HashMap<String, HashMap<String, Arc<Tally>>>,
    /// Replies held, over all rooms.
    held: usize,
    /// Moves whenever a room is dropped. The count a tally is checked
    /// against is dropped with the room, so a tally that was being made
    /// meanwhile must not be filed afterwards.
    epoch: u64,
}

impl ThreadTallies {
    fn get(&self, room_id: &str, root: &str) -> Option<Arc<Tally>> {
        self.rooms.get(room_id)?.get(root).map(Arc::clone)
    }

    fn put(&mut self, epoch: u64, room_id: &str, root: &str, tally: &Arc<Tally>) {
        if epoch != self.epoch || tally.replies.len() > REPLIES_KEPT {
            return;
        }
        self.remove(room_id, root);
        if self.held + tally.replies.len() > REPLIES_KEPT {
            self.rooms.clear();
            self.held = 0;
        }
        self.held += tally.replies.len();
        self.rooms
            .entry(room_id.to_owned())
            .or_default()
            .insert(root.to_owned(), Arc::clone(tally));
    }

    fn remove(&mut self, room_id: &str, root: &str) {
        if let Some(tally) = self
            .rooms
            .get_mut(room_id)
            .and_then(|threads| threads.remove(root))
        {
            self.held -= tally.replies.len();
        }
    }

    pub(super) fn forget_room(&mut self, room_id: &str) {
        self.epoch += 1;
        for tally in self.rooms.remove(room_id).unwrap_or_default().into_values() {
            self.held -= tally.replies.len();
        }
    }

    pub(super) fn holds(&self, room_id: &str) -> bool {
        self.rooms.contains_key(room_id)
    }
}

/// The parts of a stored reply that [`Reply`] is made of.
#[derive(serde::Deserialize)]
struct ReplyBody<'a> {
    #[serde(borrow, default)]
    sender: Option<Cow<'a, str>>,
    #[serde(default, deserialize_with = "present")]
    state_key: bool,
    #[serde(borrow, default)]
    content: ReplyContent<'a>,
}

#[derive(Default, serde::Deserialize)]
struct ReplyContent<'a> {
    #[serde(borrow, default, rename = "m.relates_to")]
    relates_to: Option<RelatesTo<'a>>,
}

#[derive(serde::Deserialize)]
struct RelatesTo<'a> {
    #[serde(borrow, default)]
    rel_type: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    event_id: Option<Cow<'a, str>>,
}

fn present<'de, D: serde::Deserializer<'de>>(value: D) -> Result<bool, D::Error> {
    serde::Deserialize::deserialize(value).map(|serde::de::IgnoredAny| true)
}

/// `(sender, is_state, stands)` of a stored body.
fn read_reply(raw: &[u8]) -> Result<(String, bool, bool), RoomError> {
    if let Ok(body) = serde_json::from_slice::<ReplyBody<'_>>(raw) {
        let named = |field: Option<Cow<'_, str>>| field.is_some_and(|value| !value.is_empty());
        let stands = body
            .content
            .relates_to
            .is_some_and(|relation| named(relation.rel_type) && named(relation.event_id));
        return Ok((
            body.sender.map(Cow::into_owned).unwrap_or_default(),
            body.state_key,
            stands,
        ));
    }
    // What the narrow read refuses, such as a field of another type, is
    // answered the way a read of the whole body answers it.
    let event: Value = serde_json::from_slice(raw)?;
    Ok((
        event["sender"].as_str().unwrap_or_default().to_owned(),
        event.get("state_key").is_some(),
        relates_to(&event["content"]).is_some(),
    ))
}

/// One thread of a room as the relation index has it.
struct Thread {
    root: String,
    /// `(position, event ID)` of every reply, redacted ones included,
    /// oldest first.
    rows: Vec<(i64, String)>,
}

/// Who is asking about a thread, and what they may be told of it.
pub(super) struct ThreadReader<'a> {
    pub(super) viewer: &'a str,
    pub(super) scope: &'a ReadScope,
    pub(super) ignored: &'a IgnoredUsers,
    pub(super) erased: Option<&'a HashSet<String>>,
}

impl Rooms {
    /// A room's thread roots, most recently active first.
    ///
    /// The ordering the spec asks for is by *latest activity in the thread*,
    /// not by when the root was sent, so the sort key is the highest `li`
    /// among a root's live `m.thread` children. The relation index is keyed
    /// by room, then target, and ends in `li`, so one prefix scan over the
    /// room hands back every thread with its replies in log order. No
    /// `latest_event` column has to be maintained, and nothing can drift out
    /// of step with the events themselves.
    ///
    /// **Whether a reply counts is read from its `content`, not from the
    /// index.** Redaction strips `m.relates_to`, so a redacted reply stops
    /// counting toward the thread it was in — the same rule
    /// [`Rooms::relations`] and [`Rooms::bundle_relations`] apply, and the
    /// reason all three agree about what a thread contains. A thread is
    /// listed by its newest row, so that row's body is the only one read,
    /// unless it turns out not to count.
    ///
    /// `participated` is the spec's definition and Synapse's: the viewer sent
    /// a reply in the thread, **or** sent the root itself. Applied here rather
    /// than by the caller so that the filter and the
    /// `current_user_participated` flag the bundle carries cannot disagree.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the room is unknown or the index cannot be
    /// read.
    pub fn threads(
        &self,
        room_id: &str,
        viewer: &str,
        participated_only: bool,
        from: Option<i64>,
        limit: usize,
    ) -> Result<(Vec<Value>, Option<i64>), RoomError> {
        // The room has to exist, for the reason `relations` gives: an unknown
        // room must not answer "no threads".
        self.with_room_read(room_id, |_, _| Ok(()))?;
        let erased = self.erased_users()?;
        let erased = erased.as_deref();
        let threads = self.indexed_threads(room_id)?;

        // Newest activity first. A thread goes in by its newest row, and
        // goes back in by its newest live reply if that row does not count:
        // it can only move down, so whatever is on top and known to be live
        // is the next thread. No two share a position, because an `li`
        // names one event.
        let mut queue: BinaryHeap<(i64, usize, bool)> = threads
            .iter()
            .enumerate()
            .filter_map(|(index, thread)| Some((thread.rows.last()?.0, index, false)))
            .collect();
        let mut out = Vec::new();
        let mut next = None;
        while let Some((li, index, live)) = queue.pop() {
            let Some(thread) = threads.get(index) else {
                continue;
            };
            if !live && !self.newest_row_counts(room_id, viewer, erased, thread)? {
                if let Some(latest) = self.latest_live_reply(room_id, viewer, erased, thread)? {
                    queue.push((latest, index, true));
                }
                continue;
            }
            // Mirrors `relations`, reflected: that scan runs forward and
            // resumes above the token, this one runs backward and resumes
            // below it.
            if from.is_some_and(|from| li >= from) {
                continue;
            }
            let event = match self.event(room_id, &thread.root) {
                Ok(event) => event,
                // A thread whose root has been purged has nothing to list.
                Err(RoomError::MissingBody(_)) => continue,
                Err(error) => return Err(error),
            };
            if participated_only
                && event["sender"].as_str() != Some(viewer)
                && !self.replied_in(room_id, viewer, erased, thread)?
            {
                continue;
            }
            if out.len() == limit {
                next = Some(li + 1);
                break;
            }
            out.push(event);
        }
        Ok((out, next))
    }

    /// Every target in the room with an `m.thread` row, and those rows.
    fn indexed_threads(&self, room_id: &str) -> Result<Vec<Thread>, RoomError> {
        let prefix =
            spindle_core::keys::room_prefix(spindle_core::keys::Keyspace::Relation, room_id);
        let mut threads: Vec<Thread> = Vec::new();
        spindle_store::ReadView::visit_prefix(self.store.as_ref(), &prefix, &mut |key, value| {
            // Judged by the value, so a room full of reactions costs one
            // comparison each.
            if let Some(("m.thread", event_id)) = decode_relation(value)
                && let Some(li) = spindle_core::keys::li_from_key(key)
                && let Some(root) = spindle_core::keys::relation_target(key)
            {
                let row = (li, event_id.to_owned());
                match threads.last_mut() {
                    Some(thread) if thread.root == root => thread.rows.push(row),
                    _ => threads.push(Thread {
                        root: root.to_owned(),
                        rows: vec![row],
                    }),
                }
            }
            Ok(())
        })?;
        Ok(threads)
    }

    fn newest_row_counts(
        &self,
        room_id: &str,
        viewer: &str,
        erased: Option<&HashSet<String>>,
        thread: &Thread,
    ) -> Result<bool, RoomError> {
        match thread.rows.last() {
            Some((_, event_id)) => Ok(self
                .standing_reply(room_id, viewer, erased, event_id, None)?
                .is_some()),
            None => Ok(false),
        }
    }

    fn latest_live_reply(
        &self,
        room_id: &str,
        viewer: &str,
        erased: Option<&HashSet<String>>,
        thread: &Thread,
    ) -> Result<Option<i64>, RoomError> {
        let (tally, _) = self.thread_tally(room_id, &thread.root, &thread.rows)?;
        for reply in tally.replies.iter().rev() {
            if self.counts_for(room_id, viewer, erased, reply, &thread.rows)? {
                return Ok(Some(reply.li));
            }
        }
        Ok(None)
    }

    fn replied_in(
        &self,
        room_id: &str,
        viewer: &str,
        erased: Option<&HashSet<String>>,
        thread: &Thread,
    ) -> Result<bool, RoomError> {
        let (tally, _) = self.thread_tally(room_id, &thread.root, &thread.rows)?;
        for reply in &tally.replies {
            if *reply.sender == *viewer
                && self.counts_for(room_id, viewer, erased, reply, &thread.rows)?
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The `m.thread` aggregate of `root`, whose `m.thread` rows are `rows`,
    /// for one reader. `None` when no reply counts for them.
    pub(super) fn thread_summary(
        &self,
        room_id: &str,
        root: &str,
        rows: &[(i64, String)],
        reader: &ThreadReader<'_>,
    ) -> Result<Option<Value>, RoomError> {
        // A second round only if the latest reply was redacted or purged
        // after the first had counted it.
        for _ in 0..2 {
            let (tally, newest) = self.thread_tally(room_id, root, rows)?;
            let mut count: u64 = 0;
            let mut participated = false;
            let mut latest = None;
            for reply in &tally.replies {
                // The spec leaves ignored users out of a thread's summary.
                if !reader.scope.admits(reply.li)
                    || (!reply.is_state && reader.ignored.contains(&reply.sender))
                    || !self.counts_for(room_id, reader.viewer, reader.erased, reply, rows)?
                {
                    continue;
                }
                count += 1;
                participated |= *reply.sender == *reader.viewer;
                latest = Some(reply.li);
            }
            let Some(latest) = latest else {
                return Ok(None);
            };
            let body = newest.filter(|(li, _)| *li == latest).map(|(_, raw)| raw);
            let latest = match reply_id(rows, latest) {
                Some(id) => self.standing_reply(room_id, reader.viewer, reader.erased, id, body)?,
                None => None,
            };
            let Some(latest) = latest else {
                self.thread_tallies
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(room_id, root);
                continue;
            };
            // Starting a thread is participating in it. Checked last and only
            // when no reply has already answered it, so the common case pays
            // nothing: a thread the viewer is in is settled by the replies.
            if !participated {
                participated = match self.event(room_id, root) {
                    Ok(root) => root["sender"].as_str() == Some(reader.viewer),
                    // A root whose body is gone cannot name its sender. Not
                    // participating is the answer that shows the viewer less,
                    // which is the right way to be wrong here.
                    Err(RoomError::MissingBody(_)) => false,
                    Err(error) => return Err(error),
                };
            }
            return Ok(Some(serde_json::json!({
                "count": count,
                "latest_event": latest,
                "current_user_participated": participated,
            })));
        }
        Ok(None)
    }

    /// Whether `reply` is in the thread as `viewer` is served it. Only an
    /// erased sender makes that a question about the viewer, and only then
    /// is the body read.
    fn counts_for(
        &self,
        room_id: &str,
        viewer: &str,
        erased: Option<&HashSet<String>>,
        reply: &Reply,
        rows: &[(i64, String)],
    ) -> Result<bool, RoomError> {
        if !reply.stands || !erased.is_some_and(|erased| erased.contains(&*reply.sender)) {
            return Ok(reply.stands);
        }
        match reply_id(rows, reply.li) {
            Some(event_id) => Ok(self
                .standing_reply(room_id, viewer, erased, event_id, None)?
                .is_some()),
            None => Ok(false),
        }
    }

    /// A reply as `viewer` is served it, or `None` if it is purged, or
    /// redacted in itself or for them. `raw` is its body if that is already
    /// read.
    fn standing_reply(
        &self,
        room_id: &str,
        viewer: &str,
        erased: Option<&HashSet<String>>,
        event_id: &str,
        raw: Option<Vec<u8>>,
    ) -> Result<Option<Value>, RoomError> {
        let raw = match raw.map_or_else(|| self.served_body(room_id, event_id), Ok) {
            Ok(raw) => raw,
            // A purged reply cannot say what it replied to. Skipped, not an
            // error -- the thread's other replies still describe it.
            Err(RoomError::MissingBody(_)) => return Ok(None),
            Err(error) => return Err(error),
        };
        let event = stamp(serde_json::from_slice(&raw)?, event_id);
        let event = match erased {
            Some(erased) => self.prune_erased_with(erased, viewer, room_id, event)?,
            None => event,
        };
        Ok(relates_to(&event["content"]).is_some().then_some(event))
    }

    /// What the bodies behind `rows` say, reading those not read before.
    /// Purged replies are left out.
    ///
    /// With it comes the last body this had to read and its position, which
    /// is the one a summary shows when nothing was remembered.
    #[allow(
        clippy::type_complexity,
        reason = "the second half is a hint for one caller"
    )]
    fn thread_tally(
        &self,
        room_id: &str,
        root: &str,
        rows: &[(i64, String)],
    ) -> Result<(Arc<Tally>, Option<(i64, Vec<u8>)>), RoomError> {
        let keep = rows.len() >= WORTH_KEEPING;
        let (epoch, held) = {
            let tallies = self
                .thread_tallies
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let held = if keep {
                tallies.get(room_id, root)
            } else {
                None
            };
            (tallies.epoch, held)
        };
        // Counted before any body is read: a redaction that lands during the
        // reads is then one this tally has yet to take in.
        let rewrites = self.rewrite_count(room_id);
        let held = held.and_then(|tally| {
            let redacted = self.rewrites_since(room_id, tally.rewrites)?;
            Some((tally, redacted.into_iter().collect::<HashSet<String>>()))
        });
        if let Some((tally, redacted)) = &held
            && redacted.is_empty()
            && tally.replies.len() == rows.len()
            && tally
                .replies
                .iter()
                .zip(rows)
                .all(|(reply, row)| reply.li == row.0)
        {
            return Ok((Arc::clone(tally), None));
        }

        let (known, redacted) = held.unwrap_or_default();
        let mut known = known.replies.iter().peekable();
        let mut senders: HashMap<String, Arc<str>> = HashMap::new();
        let mut replies = Vec::with_capacity(rows.len());
        let mut newest = None;
        for (li, event_id) in rows {
            while known.next_if(|reply| reply.li < *li).is_some() {}
            if let Some(reply) = known.next_if(|reply| reply.li == *li)
                && !redacted.contains(event_id)
            {
                replies.push(reply.clone());
                continue;
            }
            let raw = match self.served_body(room_id, event_id) {
                Ok(raw) => raw,
                Err(RoomError::MissingBody(_)) => continue,
                Err(error) => return Err(error),
            };
            let (sender, is_state, stands) = read_reply(&raw)?;
            // One copy of each name, because a long thread has few senders.
            let sender = Arc::clone(
                senders
                    .entry(sender)
                    .or_insert_with_key(|name| Arc::from(name.as_str())),
            );
            replies.push(Reply {
                li: *li,
                sender,
                is_state,
                stands,
            });
            newest = Some((*li, raw));
        }
        let tally = Arc::new(Tally { rewrites, replies });
        if keep {
            self.thread_tallies
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .put(epoch, room_id, root, &tally);
        }
        Ok((tally, newest))
    }
}

/// The event ID of the row at `li`.
fn reply_id(rows: &[(i64, String)], li: i64) -> Option<&str> {
    let at = rows.binary_search_by_key(&li, |row| row.0).ok()?;
    rows.get(at).map(|row| row.1.as_str())
}

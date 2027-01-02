//! Rooms: creation, sending, and reading back.
//!
//! This is where the linear log stops being a library and starts being the
//! server. Two things follow from that and are worth stating before the code.
//!
//! **The pagination token is the linear index.** SPEC §10.2 notes that sync and
//! pagination tokens are opaque to clients, which is exactly what lets §10.4 put
//! `li` inside one. A DAG homeserver has to maintain a separate ordering to
//! paginate in; here the ordering already exists, because it was assigned once
//! at write.
//!
//! **Rooms are held open, not reloaded per request.** Rebuilding a `RoomLog`
//! from storage costs `O(room)`, so doing it per send would make the hot path
//! proportional to history — the precise cost this project exists to remove. A
//! room is loaded once and kept, which is the shape SPEC §15's per-room executor
//! takes.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ops::Bound;
use std::sync::{Arc, Mutex, RwLock};

use crate::authorize::StoredEvent;
use crate::stream::Released;
use ruma::room_version_rules::RoomVersionRules;
use ruma::signatures::Ed25519KeyPair;
use ruma::{CanonicalJsonObject, CanonicalJsonValue, RoomVersionId};
use serde_json::{Map, Value};
use spindle_core::{
    AppendError, EventId, EventInput, LogEntry, Pdu, RoomLog, Sideline, StateKey, StateResolver,
    StateRoot, StateSnapshot, is_state_dag,
};
use spindle_store::{FjallStore, RoomStore, Store, StoreError};

/// Native rooms are v11 (SPEC §11.6).
pub const ROOM_VERSION: &str = "11";

pub use sticky::{STICKY_KEY, UNSTABLE_STICKY_KEY};
/// Sticky events: a sticky duration is capped at one hour.
pub const MAX_STICKY_MS: u64 = 3_600_000;

/// Log entries `/search` examines per hold of the room's read lock: what
/// the log's first three cold reads (16, 32 and 64 rows) return, so a batch
/// reads no rows it then drops.
const SEARCH_BATCH: usize = 112;

/// The membership index stores the membership verbatim, not a flag. `join` and
/// `leave` are two of six states, and a boolean would have to be recomputed
/// from the room the moment invites or knocks matter.
const JOIN: &[u8] = b"join";

/// The same word as [`JOIN`], as a `str`, for comparing against event content
/// rather than against index bytes. One definition would need a conversion at
/// every use; two constants that cannot drift apart are checked below instead.
const JOIN_STR: &str = "join";

const _: () = assert!(
    JOIN_STR.as_bytes()[0] == JOIN[0] && JOIN_STR.len() == JOIN.len(),
    "the membership index and the event content must spell `join` the same way"
);

/// Invited, which is not joined -- `/sync` reports the two in different
/// sections and a client acts on them differently.
const INVITE: &[u8] = b"invite";

/// Left of their own accord.
const LEAVE: &[u8] = b"leave";

/// Removed by someone else. A different membership from [`LEAVE`], and it has
/// to stay one -- the auth rules refuse a rejoin only while the state says
/// `ban` -- but for `/sync` the two are the same section: either way the user
/// is out of the room.
const BAN: &[u8] = b"ban";

/// Asked to be let in, and not yet answered. A sixth membership and its own
/// `/sync` section: a knock is neither an invitation the user can accept nor
/// a room they are in, and a client renders it as neither.
const KNOCK: &[u8] = b"knock";

/// [`KNOCK`] as a `str`, for the same reason [`JOIN_STR`] exists.
const KNOCK_STR: &str = "knock";

const _: () = assert!(
    KNOCK_STR.as_bytes()[0] == KNOCK[0] && KNOCK_STR.len() == KNOCK.len(),
    "the membership index and the event content must spell `knock` the same way"
);

/// [`INVITE`] as a `str`, for the same reason [`JOIN_STR`] exists.
const INVITE_STR: &str = "invite";

const _: () = assert!(
    INVITE_STR.as_bytes()[0] == INVITE[0] && INVITE_STR.len() == INVITE.len(),
    "the membership index and the event content must spell `invite` the same way"
);

/// One cached `/state` render: the root it was rendered from, and the body.
type StateRender = ([u8; 32], Arc<String>);

/// How much of a room's state an initial sync needs materialized.
///
/// Three-way rather than two booleans, because the third case is the point:
/// a client that asked for the whole state block and applied no filter to it
/// is asking for exactly the bytes [`Rooms::state_serialized`] already holds,
/// rendered and cached against the state root. Materializing 800 events into
/// `Value`s so the caller can serialize them straight back is work done to
/// arrive where we started.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StateBlock {
    /// Materialize it. The caller has a filter to apply.
    Rendered,
    /// Materialize only the members this response makes the client need.
    LazyMembers,
    /// Do not materialize it at all: the caller will serve the cached
    /// render. Only correct when nothing downstream narrows the block.
    Deferred,
}

/// See [`Rooms::has_joined_member_of`].
#[derive(Clone)]
enum ServerWitness {
    /// A joined user of the server, to be checked again before use.
    Member(String),
    /// Nobody, as of this state root.
    Nobody([u8; 32]),
}

/// A room's roster, with the state it was read from.
type MemberIds = (StateSnapshot, Arc<Roster>);

/// Who is in a room and who is asked in, read once per state root.
///
/// One pass over the member bodies serves three askers: the joined IDs
/// (sliding sync's `joined_count`, the appservice fan-out, push), the
/// invited IDs (`invited_count`), and the first few members with the name
/// and avatar their member event carries, which is what MSC4186's
/// `heroes` are made of. Reading the bodies again per asker was the cost
/// the cache exists to avoid, so the second and third answers ride the
/// first read.
#[derive(Debug, Default)]
pub struct Roster {
    pub joined: Arc<Vec<String>>,
    pub invited: Arc<Vec<String>>,
    /// Up to six members, joined first then invited, each in the order
    /// their member events reached the room: one more than the five heroes
    /// a room shows, so the viewer can be left out and five remain. The
    /// order is Synapse's (its room summary sorts by stream ordering), so a
    /// client names an unnamed room alike on both servers.
    pub heroes: Vec<Hero>,
    /// Where each of `joined`, in the same order, has its member event in
    /// the room's log, and each of `invited`. What [`Rooms::advance_roster`]
    /// needs to find the heroes again without reading every member.
    joined_at: Arc<Vec<i64>>,
    invited_at: Arc<Vec<i64>>,
}

/// `ids`, sorted, and the log position of each, after `moved`: for a user
/// whose member event changed, their new position, or `None` for one who is
/// not in this list now. The IDs are shared, not copied, when nobody came or
/// went.
fn move_members(
    ids: &Arc<Vec<String>>,
    at: &[i64],
    moved: &BTreeMap<&str, Option<i64>>,
) -> (Arc<Vec<String>>, Arc<Vec<i64>>) {
    let place = |user: &str| ids.binary_search_by(|held| held.as_str().cmp(user));
    if moved
        .iter()
        .all(|(user, li)| place(user).is_ok() == li.is_some())
    {
        let mut at = at.to_vec();
        for (user, li) in moved {
            if let (Ok(index), Some(li)) = (place(user), li) {
                at[index] = *li;
            }
        }
        return (Arc::clone(ids), Arc::new(at));
    }
    let mut out = (
        Vec::with_capacity(ids.len() + moved.len()),
        Vec::with_capacity(ids.len() + moved.len()),
    );
    let mut push = |user: &str, li: i64| {
        out.0.push(user.to_owned());
        out.1.push(li);
    };
    let mut moved = moved.iter().peekable();
    for (user, li) in ids.iter().zip(at) {
        while let Some((newcomer, place)) = moved.next_if(|(other, _)| **other < user.as_str()) {
            if let Some(place) = place {
                push(newcomer, *place);
            }
        }
        match moved.next_if(|(other, _)| **other == user.as_str()) {
            Some((_, Some(place))) => push(user, *place),
            Some((_, None)) => {}
            None => push(user, *li),
        }
    }
    for (newcomer, place) in moved {
        if let Some(place) = place {
            push(newcomer, *place);
        }
    }
    (Arc::new(out.0), Arc::new(out.1))
}

/// How many heroes a [`Roster`] holds.
const HEROES: usize = 6;

/// Keep `hero` among `candidates` if it is one of the six members whose
/// member events came first: the [`Roster::heroes`] of one membership.
/// Built only when it is kept, so a large room renders six profiles.
fn keep_earliest<T>(candidates: &mut Vec<(i64, T)>, li: i64, hero: impl FnOnce() -> T) {
    if candidates.len() < HEROES {
        candidates.push((li, hero()));
        return;
    }
    if let Some(latest) = candidates
        .iter_mut()
        .max_by_key(|(held, _)| *held)
        .filter(|(held, _)| li < *held)
    {
        *latest = (li, hero());
    }
}

/// One member as a room-list row shows them: the name and avatar from
/// their own member event, not their global profile, because that is what
/// they chose to be called in this room.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hero {
    pub user_id: String,
    pub displayname: Option<String>,
    pub avatar_url: Option<String>,
}

impl Hero {
    /// `user_id` as their member event `event` shows them.
    fn of(user_id: &str, event: &Value) -> Self {
        Self {
            user_id: user_id.to_owned(),
            displayname: event["content"]["displayname"].as_str().map(str::to_owned),
            avatar_url: event["content"]["avatar_url"].as_str().map(str::to_owned),
        }
    }
}

/// Remote domains with joined members, and the state root they were read from.
type Participants = ([u8; 32], Arc<Vec<String>>);

/// A room's audience, or `None` until it is first read. Locked only under
/// the room's own lock or none, and nothing under it takes a room's lock.
type HeldAudience = Arc<Mutex<Option<audience::Audience>>>;

mod admin;
mod audience;
pub mod class;
mod commit_times;
mod departure;
mod erasure;
pub mod extremities;
mod federation;
mod gaps;
#[cfg(feature = "hub-mode")]
mod hub;
mod json;
mod one_sync;
pub(crate) use one_sync::WRITES_A_SYNC;
mod partial;
mod policy;
mod read;
pub mod recovered;
mod retention;
mod server_visibility;
mod state_delta;
pub(crate) mod sticky;
mod synapse_positions;
mod threads;
mod unread;

pub use admin::AdminTimelineEntry;
pub use class::{HUB_EVENT_TYPE, RoomClass};
pub use departure::{DepartedWindow, Departure};
pub use federation::{JOIN_GAP_CAUSE, JOIN_HISTORY_EVENTS, PartialJoinState};
pub use read::{ReadScope, RoomReader};
pub use retention::{PassReport, RoomPolicy, TruncationReport};
pub use retention::{RETENTION_EVENT_TYPE, effective_max_lifetime_ms, retention_loop};
pub use synapse_positions::SynapseGap;

pub use unread::{Receipt, ScoreTally, Scored, Unread, Unscored, Walk};
use unread::{Rewrites, UnreadIndex};

pub use gaps::{GapChunk, GapChunkOutcome, GapProgress};
#[cfg(feature = "hub-mode")]
pub use hub::{ChainEntry, Sequenced};
pub use partial::PartialState;

/// What a search tests each event with, and what the word index may use to
/// skip events (#830).
#[derive(Clone, Copy)]
pub struct SearchPlan<'a> {
    /// The lowercase text `matches` looks for in `content.body`, when that
    /// is all it tests besides filters. `None` means the index is no help.
    pub needle: Option<&'a str>,
    /// The predicate that decides a hit.
    pub matches: &'a (dyn Fn(&Value) -> bool + Sync),
}

pub struct Rooms {
    policy_federation: Mutex<Option<std::sync::Weak<crate::federation::Federation>>>,
    store: Arc<FjallStore>,
    /// `[search] index`: maintain and use the word index (#830).
    search_index: std::sync::atomic::AtomicBool,
    /// `[rooms] forget_on_leave` (MSC4267): write the `Forgotten` marker
    /// when a local user leaves, is kicked, or is banned.
    forget_on_leave: std::sync::atomic::AtomicBool,
    /// Which destinations have PDUs queued, shared with the delivery loop
    /// ([`Self::outbox`]).
    outbox: Arc<crate::federation::outbox::OutboxIndex>,
    server_name: String,
    /// Where appends, lock acquisitions and sync waits are counted; the
    /// server's one registry, shared with everything else that records.
    metrics: Arc<crate::metrics::Metrics>,
    open: RwLock<HashMap<String, Slot>>,
    /// Most rooms to hold open; `0` is no limit ([`Self::enforce_resident_budget`]).
    resident_limit: std::sync::atomic::AtomicUsize,
    /// How many of a room's newest entries its log keeps in memory
    /// (#816); `0` keeps the whole log resident. Set before any room
    /// loads, like the resident limit.
    log_window: std::sync::atomic::AtomicUsize,
    /// Orders room touches for the eviction pick; see [`Slot`].
    touch_clock: std::sync::atomic::AtomicU64,
    /// Cold loads in flight, one per room: every other caller for a room
    /// being loaded waits for that load rather than starting its own
    /// ([`Self::room_or_load`]). Taken on its own, briefly, and never held
    /// across a load.
    loading: Mutex<HashMap<String, Arc<ColdLoad>>>,
    /// Lock order: `open` before `unread_index`, always. The fast path takes
    /// only `unread_index`; the build and append paths already hold `open`.
    unread_index: Mutex<HashMap<String, UnreadIndex>>,
    /// Rooms that lost messages to a purge since [`Self::take_purged`] was
    /// last asked. Taken on its own, briefly.
    purged: Mutex<HashSet<String>>,
    /// Per `(room, reader)`; taken on its own, never under `open`.
    highlights: Mutex<HashMap<(String, String), ScoreTally>>,
    /// The redactions each tally in [`Self::highlights`] has yet to take in.
    /// Taken on its own, briefly.
    rewrites: Mutex<HashMap<String, Rewrites>>,
    /// What was read of the replies of each long thread. Checked against
    /// [`Self::rewrites`], which is taken inside it; held briefly.
    thread_tallies: Mutex<threads::ThreadTallies>,
    /// Head-event timestamp per room, kept warm on append.
    ///
    /// The sliding-sync room list sorts by recency, so every request reads
    /// this for every joined room. Uncached, that was a stored-body read
    /// and a full JSON parse per room per request — the M3-progress
    /// benchmark measured it as the per-room marginal cost that let the
    /// `sliding_window` cells drift below the noise floor against
    /// Continuwuity across two sittings. A sort key is one i64; it lives
    /// in memory and is refreshed by the append that changes it.
    last_activity: Mutex<HashMap<String, i64>>,
    /// (user, room) -> how the user came to be out of the room, or `None`
    /// if they are not or the room cannot say: see [`Self::departure_of`].
    /// Dropped when the user's membership there changes, and not when the
    /// room is evicted, because eviction changes nothing it answers.
    departures: Mutex<HashMap<(String, String), Option<Departure>>>,
    /// room -> the timestamp of its newest event of a type MSC4186 counts
    /// as activity ([`BUMP_EVENT_TYPES`]): sliding sync's `bump_stamp`,
    /// kept and refreshed like [`Self::last_activity`] and for the same
    /// reason.
    bump_stamps: Mutex<HashMap<String, i64>>,
    /// room -> user -> the stream position allocated when that user last
    /// sent a receipt in that room. A receipt is not an event and writes
    /// no stream row, so nothing about the room moves when one lands --
    /// and yet the reader's own unread counts just changed, and a sliding
    /// sync that stays silent about an "unchanged" room sends them the old
    /// numbers until something else happens there. matrix-rust-sdk's
    /// notification-count test waited four seconds for the new count and
    /// gave up; it was waiting on the next message. Positions on the same
    /// counter events use, so `since` orders receipts and events together.
    ///
    /// Keyed room first, so classic `/sync` can ask who in one room moved
    /// their receipt since its token without walking every room's readers;
    /// a federated reader's receipt is marked exactly as a local one is.
    receipt_marks: Mutex<HashMap<String, HashMap<String, u64>>>,
    /// The rendered `/state` body per room, keyed by the state root it was
    /// rendered from.
    ///
    /// The state is content-addressed, so the root *is* the render's
    /// identity: a hit is provably current and a mismatch is the only
    /// invalidation needed. What it buys is the whole marginal cost of the
    /// endpoint — per-event body reads, JSON parses and re-serialization —
    /// which the M3 comparison against Tuwunel measured as the one cell
    /// where a `RocksDB` block cache beat our per-request reads across two
    /// sittings. Serving a memcpy of a proven-current render beats warming
    /// a page cache.
    state_render: Mutex<HashMap<String, StateRender>>,
    /// Who is joined, per room, keyed by the state root it was read from.
    ///
    /// Same argument as `state_render`, for the same reason: "who is in
    /// this room" and "how many are in this room" are asked constantly --
    /// by sliding sync for every room in the window on every request, by
    /// the room summary, and by the appservice transaction path for every
    /// room in every batch -- and the only way to answer either is to read
    /// each member event's body and look at its `membership`. That is a
    /// stored-body read and a JSON parse per member, per ask. The root is
    /// the answer's identity, so a hit is provably current.
    member_ids: Mutex<HashMap<String, MemberIds>>,
    /// One turn for each room whose entry in `member_ids` is being built.
    ///
    /// Everyone who waits on a `/sync` in a room asks for its roster at
    /// the same moment, right after the state event that made the held one
    /// stale, and each of them read every member to build the same thing.
    /// Weak, so a room nobody is building for holds no entry.
    roster_turns: Mutex<HashMap<String, std::sync::Weak<RosterTurn>>>,
    /// For each room, what [`Rooms::has_joined_member_of`] last found, by
    /// server name.
    server_witnesses: Mutex<HashMap<(String, String), ServerWitness>>,
    /// The erased local users, keyed by the erasure generation it was read
    /// at ([`crate::accounts::Accounts::erasure_generation`]).
    ///
    /// Every client read asks "is this sender erased?" of every event it
    /// serves once any account on the server has been erased, and a
    /// migrated Synapse server has erased accounts from the start. Asked of
    /// the account record, that was a point read and a decode per event;
    /// the set changes only when an erasure flag does, which bumps the
    /// generation, so a hit is provably current for one marker read.
    erased: Mutex<erasure::ErasedCache>,
    /// Each room's version, read once from its create event.
    ///
    /// Unlike every other cache here this one is keyed by room alone, with
    /// no root and no invalidation, because a room's version is fixed when
    /// it is created and there is no event that can change it. That is the
    /// whole lifetime rule.
    ///
    /// It is a cache rather than a plain lookup because the authorization
    /// path asks on every single append. Reading and parsing the create
    /// event each time would put a stored-body read in front of every event
    /// this server accepts -- the same "narrow question answered with a
    /// whole read" shape that #172, #173 and #175 were about, freshly
    /// introduced.
    /// Which remote servers an event in this room must be sent to.
    ///
    /// Answering it from nothing walks every member in the room and then
    /// does a **point read per member** into the membership index, and it is
    /// asked on every single append, under the room's write lock. So the
    /// answer is kept with the state it was read from. An event that is not
    /// state leaves that state as it was, and one that is has the answer
    /// carried over the members it changed ([`audience`]), not read again.
    ///
    /// Each room has a lock of its own, so that reading one room's members
    /// holds up no other room.
    destinations: Mutex<HashMap<String, HeldAudience>>,
    /// The remote servers with joined members, most-joined first, keyed by
    /// the state root they were read from, for the same reason as
    /// `destinations`: a point read per member, asked per received PDU
    /// that needs recovery ([`Self::participating_servers`]).
    participants: Mutex<HashMap<String, Participants>>,
    room_versions: Mutex<HashMap<String, RoomVersionId>>,
    /// The forward extremities of each state-DAG room's state DAG
    /// (MSC4242): the accepted state events no later accepted state event
    /// names in its `prev_state_events`. What every event this server
    /// authors in such a room names as its state parents.
    ///
    /// Filled from the log on first use and kept current by the append
    /// paths while warm; a room not in the map is recomputed on demand.
    /// Rooms of stock versions never appear here.
    state_heads: Mutex<HashMap<String, BTreeSet<String>>>,
    /// Each room's auth DAG, built as state resolution needs it and kept
    /// while the server runs (`state_res::AuthGraph`). A state event's auth
    /// edges are part of its signed body, so nothing here goes stale.
    auth_graphs: Mutex<HashMap<String, Arc<Mutex<crate::state_res::AuthGraph>>>>,
    /// Resolutions already computed, keyed by the roots of the states they
    /// resolved (`state_res::ResolutionCache`).
    resolutions: crate::state_res::ResolutionCache,
    /// Extremity merging's bookkeeping (`extremities`): rooms an append left
    /// forked since the last pass, and when each room was last merged.
    extremities: extremities::Tracker,
    /// The server-global order `/sync` needs (SPEC §10.2). The linear index
    /// orders events within one room; nothing orders them across rooms, so
    /// this is the one counter that exists purely because a per-room order is
    /// not a server order.
    ///
    /// SPEC §10.2's counter *and* its watermark over in-flight ids.
    ///
    /// Today every append holds the same lock, so ids are allocated and
    /// committed in the same order and the watermark is exactly the counter
    /// -- see `stream::Stream`'s own tests, one of which pins that
    /// equivalence. The structure is here ahead of the change that needs it
    /// because it is the part with the teeth: once appends to different
    /// rooms proceed at once, a token handed out past an in-flight id skips
    /// that event for that client forever, silently. Building and proving it
    /// first makes the lock change mechanical instead of frightening.
    stream: crate::stream::Stream,
    /// The stream position the durable checkpoint and allocation lease
    /// reach: a restart resumes the counter at or above it, so every
    /// token issued and every position handed out at or below it is
    /// safe. Read on every allocation, so it is an atomic; extended
    /// under `lease_writes`, once per [`CHECKPOINT_LEASE`] positions.
    /// See [`Rooms::checkpoint_stream_position`].
    checkpointed_position: std::sync::atomic::AtomicU64,
    /// Serialises extending the lease, so two allocators who both reach
    /// its end write it once between them.
    lease_writes: Mutex<()>,
    /// Woken whenever an event lands, so a long-polling `/sync` does not have
    /// to spin. SPEC §10.3 wants per-room subscriber lists; this is one signal
    /// for the server, with a record of which room each wake was for.
    wakes: Arc<crate::wakes::Wakes>,
    /// Rooms joined with `members_omitted` and still resyncing their full
    /// state (`partial`, MSC3706).
    partial: partial::PartialRooms,
    /// Pieces of work whose room writes wait for a sync they share
    /// ([`Self::share_sync`]).
    held_syncs: std::sync::atomic::AtomicUsize,
    /// Where the stream holds the history of rooms an offline recovery put
    /// back, which is not news to anyone (`recovered`, #1310).
    recovered: recovered::Recovered,
    /// When recent events were committed, for push dispatch latency.
    commit_times: commit_times::CommitTimes,
    /// Called by a join once the room's rows are written and before the room
    /// is registered, so a test can look at what is locked then.
    #[cfg(test)]
    seeded: std::sync::OnceLock<Look>,
}

/// What a test does with [`Rooms`] partway through a join.
#[cfg(test)]
type Look = Box<dyn Fn(&Rooms) + Send + Sync>;

/// The events around one event, and the state there.
pub struct Context {
    pub event: Value,
    pub events_before: Vec<Value>,
    pub events_after: Vec<Value>,
    pub state: Vec<Value>,
    pub start: i64,
    pub end: i64,
}

/// What one `/sync` call found.
pub struct SyncResult {
    pub next_batch: u64,
    pub rooms: Vec<SyncRoom>,
    /// Every room the user is joined to, news or not: the rooms the
    /// ephemeral sections are asked about. Read in the same scan of the
    /// membership index as the other sections, so the caller does not scan
    /// it again.
    pub joined: Vec<String>,
    pub invited: Vec<String>,
    /// Rooms knocked on and not yet answered — see [`Rooms::knocked`].
    pub knocked: Vec<String>,
    pub left: Vec<SyncRoom>,
}

/// A user's rooms by their membership in each, from one scan of the
/// membership index.
#[derive(Default)]
pub(crate) struct Memberships {
    pub(crate) joined: Vec<String>,
    pub(crate) invited: Vec<String>,
    knocked: Vec<String>,
    /// Left or banned from: the rooms of the `leave` section.
    pub(crate) departed: Vec<String>,
}

impl SyncResult {
    /// Nothing in *any* section, which is the only state a long-poll may
    /// wait in.
    ///
    /// The wait once looked at the joined rooms alone, so a client whose
    /// only news was a fresh invite (or a knock answered, or a room left)
    /// entered it with the invite already in hand and did not return until
    /// the next unrelated event or the timeout. matrix-rust-sdk's suite
    /// found it: an invitee polling at 30 s never saw the room inside the
    /// 8 s its test allowed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rooms.is_empty()
            && self.invited.is_empty()
            && self.knocked.is_empty()
            && self.left.is_empty()
    }
}

/// One room's share of an incremental sync: its events, whether they were
/// limited, where they begin, whether the room is told afresh, and the
/// current event of every state key the range touched (#819).
type RoomWindow = (Vec<Value>, bool, Option<i64>, bool, Vec<String>);

/// One room's share of a stream range, for a sliding-sync connection that
/// holds the room as of the range's start: see [`Rooms::room_delta`].
pub struct RoomDelta {
    /// The newest events of the range, oldest first.
    pub events: Vec<Value>,
    /// Whether the range held more events than were kept.
    pub limited: bool,
    /// The linear index of the oldest event kept.
    pub prev_batch: Option<i64>,
    /// Every event in the range, kept or not.
    pub event_ids: HashSet<String>,
    /// Whether the range holds a membership event: what moves a room's
    /// joined and invited counts and its heroes.
    pub members_changed: bool,
}

/// One room's share of a sync response.
pub struct SyncRoom {
    pub room_id: String,
    pub state: Vec<Value>,
    pub events: Vec<Value>,
    /// Whether older events were left out, so a client knows to back-paginate
    /// rather than assume it has the room's whole history.
    pub limited: bool,
    /// Where the window begins: the position of its first event, which is
    /// what `/messages?dir=b` pages back from as `prev_batch` (#331). `None`
    /// only when the window is empty. Sent whether or not the window is
    /// `limited`: matrix-js-sdk keeps it as the live timeline's backwards
    /// token, and without one a client cannot ask for anything before the
    /// window at all -- a joiner's window starts at their join, so they saw
    /// no history.
    pub prev_batch: Option<i64>,
    /// Whether `state` was left empty for the caller to serve from the
    /// current-state render cache instead. True only when the window
    /// carries no state event, so the state before it is the state now and
    /// the cached render is exactly the block -- see `Rooms::initial_state`.
    pub cached_state: bool,
    /// Whether the client is meeting the room: an initial sync, or the one
    /// that joins it. It is then owed every unexpired sticky event.
    pub fresh: bool,
}

/// One user's membership of a room before a stream range and at its end:
/// see [`Rooms::membership_moves`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MembershipMove {
    pub user_id: String,
    pub before: Option<String>,
    pub after: Option<String>,
}

/// A room as MSC3266 describes it to someone who may not be in it.
///
/// Everything optional is optional because the room may simply not have set
/// it. The two booleans are not optional because "not set" and "false" mean
/// the same thing for them: a room with no `m.room.guest_access` does not
/// admit guests.
pub struct RoomSummary {
    pub room_id: String,
    pub name: Option<String>,
    pub topic: Option<String>,
    pub avatar_url: Option<String>,
    pub canonical_alias: Option<String>,
    pub num_joined_members: usize,
    pub world_readable: bool,
    pub guest_can_join: bool,
    pub join_rule: Option<String>,
    pub room_type: Option<String>,
    pub encryption: Option<String>,
}

/// How a `state_at` query names its point in the log (#83 §4).
#[derive(Clone, Debug)]
pub enum StateAtAnchor {
    /// A linear index; resolves to the newest entry at or before it.
    Li(i64),
    /// A unix-milliseconds timestamp; resolves to the last entry whose
    /// `origin_server_ts` is at or under it.
    Ts(u64),
    /// An event ID; resolves to exactly that entry.
    Event(String),
}

/// Which way a `/messages` page walks from its token (`dir`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Direction {
    /// Older events, newest first (`dir=b`).
    Backward,
    /// Newer events, oldest first (`dir=f`).
    Forward,
}

/// One page of `/relations`: the events, and the gaps on either side.
#[derive(Debug)]
pub struct RelationsPage {
    /// The relations, in the direction asked for.
    pub chunk: Vec<Value>,
    /// The gap to continue from, absent at the end.
    pub next: Option<i64>,
    /// The gap the page's first event was reached from (`prev_batch`).
    pub first: Option<i64>,
}

/// The bounds of one `/messages` page, as positions in the linear index.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Page {
    /// The gap the page starts from; `None` is the room's end in the
    /// page's direction (its head going back, its start going forward).
    pub from: Option<i64>,
    /// A gap the page stops at, from the request's `to`.
    pub to: Option<i64>,
    pub direction: Direction,
}

/// Which side of a timestamp `/timestamp_to_event` should look.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TimestampDirection {
    /// The first event at or after the timestamp (`dir=f`).
    Forward,
    /// The last event at or before it (`dir=b`).
    Backward,
}

/// One stored event, as a client sees it.
#[derive(Clone, Debug)]
pub struct TimelineEvent {
    pub event_id: String,
    pub li: i64,
    pub json: Value,
}

/// The turn to build one room's roster. See [`Rooms::roster`].
#[derive(Default)]
struct RosterTurn {
    /// How many builds have started.
    started: std::sync::atomic::AtomicU64,
    /// Locked for the length of a build: the last one's number, counted
    /// from one, and what it built.
    last: Mutex<Option<(u64, Arc<Roster>)>>,
}

/// A reserved side-stream position. Keep this guard until persistence finishes.
pub struct SideStreamWrite<'a> {
    stream: &'a crate::stream::Stream,
    id: u64,
    wakes: &'a crate::wakes::Wakes,
    news: SideNews<'a>,
}

/// Whom a side-stream write is news for.
#[derive(Clone, Copy, Debug)]
enum SideNews<'a> {
    /// Anybody, as far as the writer says.
    Everyone,
    /// Only those the room is filed under in the membership index.
    Room(&'a str),
    /// No client: the write is the server's own bookkeeping.
    Nobody,
}

impl SideStreamWrite<'_> {
    #[must_use]
    pub fn id(&self) -> u64 {
        self.id
    }
}

impl Drop for SideStreamWrite<'_> {
    fn drop(&mut self) {
        // A failed write leaves a hole, not a permanently stalled watermark.
        match (self.stream.finish(self.id), self.news) {
            (Released::Nothing, _) | (Released::Itself, SideNews::Nobody) => {}
            (Released::Itself, SideNews::Room(room_id)) => self.wakes.room(room_id),
            // What waited for this position is some other writer's news.
            (Released::Others, _) | (Released::Itself, SideNews::Everyone) => {
                self.wakes.everyone();
            }
        }
    }
}

impl Rooms {
    /// Which destinations have PDUs queued; the delivery loop plans from it.
    #[must_use]
    pub fn outbox(&self) -> Arc<crate::federation::outbox::OutboxIndex> {
        Arc::clone(&self.outbox)
    }

    /// A `Rooms` with a registry of its own, for tests and tools that do
    /// not scrape it; the server uses [`Rooms::with_metrics`].
    #[must_use]
    pub fn new(store: Arc<FjallStore>, server_name: impl Into<String>) -> Self {
        Self::with_metrics(store, server_name, Arc::default())
    }

    /// As [`Rooms::new`] with a registry to scrape.
    ///
    /// # Panics
    ///
    /// If the store cannot be read to find where the stream resumes. The
    /// server uses [`Rooms::try_with_metrics`] and reports that instead.
    #[must_use]
    pub fn with_metrics(
        store: Arc<FjallStore>,
        server_name: impl Into<String>,
        metrics: Arc<crate::metrics::Metrics>,
    ) -> Self {
        Self::try_with_metrics(store, server_name, metrics)
            .expect("the store can be read to resume the stream")
    }

    /// [`Rooms::with_metrics`], refusing to start when the store cannot be
    /// read (#815).
    ///
    /// Where the stream resumes is read from the store. A read that failed
    /// and counted as zero would resume the counter below ids already on
    /// disk and overwrite the entries they point at.
    ///
    /// # Errors
    ///
    /// Returns the storage error of the read that failed.
    pub fn try_with_metrics(
        store: Arc<FjallStore>,
        server_name: impl Into<String>,
        metrics: Arc<crate::metrics::Metrics>,
    ) -> Result<Self, spindle_store::StoreError> {
        let store_for_stream = Arc::clone(&store);
        // Read once and used twice: the stream's own high-water mark bounds
        // the index backfill and is one of the four drawers the counter
        // resumes above.
        let stream_high = highest_stream_row(store_for_stream.as_ref())?;
        // Before anything reads the reverse index, make it complete. A store
        // written by a binary without it has a forward stream and no index,
        // and an incremental `/sync` answered from an empty index would
        // report that nothing had happened -- not slower, wrong.
        backfill_room_stream_index(store_for_stream.as_ref(), stream_high)?;
        // The allocation lease, when the store carries one the checkpoint
        // agrees with, proves every position ever handed out is at or
        // below it, and the counter resumes from the floors that cost
        // one read each. Without that proof -- a store written before the
        // lease existed, or one another binary wrote to since -- the
        // drawers that hold a position without a stream row are scanned
        // for their highest, as they always were, and the lease is then
        // established so the next start does not scan them again. Those
        // drawers grow with the server's users and its queued federation,
        // and the scan ran before the first request was answered.
        let lease = read_stream_lease(store_for_stream.as_ref())?;
        let checkpoint = read_stream_checkpoint(store_for_stream.as_ref())?;
        let (resume_at, checkpointed) = match lease {
            Some(lease) if lease == checkpoint => (
                stream_high
                    .max(lease)
                    .max(seekable_floor(store_for_stream.as_ref())?),
                lease,
            ),
            _ => {
                let resume_at = highest_stream_id(store_for_stream.as_ref(), stream_high)?;
                // Establishing the lease is an optimisation for the next
                // start, never a condition of this one: a store that
                // refuses the write still serves, the drawers are scanned
                // again next time, and the first allocation past the
                // checkpoint retries the extension where it can report
                // the failure.
                let established = resume_at.saturating_add(CHECKPOINT_LEASE);
                match write_stream_lease(store_for_stream.as_ref(), established) {
                    Ok(()) => (resume_at, established),
                    Err(error) => {
                        tracing::warn!(
                            "cannot establish the stream allocation lease: {error}; \
                             the next start scans the counter drawers again"
                        );
                        (resume_at, checkpoint)
                    }
                }
            }
        };
        Ok(Self {
            policy_federation: Mutex::new(None),
            outbox: Arc::new(crate::federation::outbox::OutboxIndex::load(&store)),
            search_index: std::sync::atomic::AtomicBool::new(false),
            forget_on_leave: std::sync::atomic::AtomicBool::new(false),
            store,
            server_name: server_name.into(),
            metrics,
            open: RwLock::new(HashMap::new()),
            resident_limit: std::sync::atomic::AtomicUsize::new(0),
            log_window: std::sync::atomic::AtomicUsize::new(0),
            touch_clock: std::sync::atomic::AtomicU64::new(0),
            loading: Mutex::new(HashMap::new()),
            unread_index: Mutex::new(HashMap::new()),
            purged: Mutex::new(HashSet::new()),
            highlights: Mutex::new(HashMap::new()),
            rewrites: Mutex::new(HashMap::new()),
            thread_tallies: Mutex::new(threads::ThreadTallies::default()),
            last_activity: Mutex::new(HashMap::new()),
            departures: Mutex::new(HashMap::new()),
            bump_stamps: Mutex::new(HashMap::new()),
            receipt_marks: Mutex::new(HashMap::new()),
            state_render: Mutex::new(HashMap::new()),
            member_ids: Mutex::new(HashMap::new()),
            roster_turns: Mutex::new(HashMap::new()),
            server_witnesses: Mutex::new(HashMap::new()),
            erased: Mutex::new(erasure::ErasedCache::default()),
            destinations: Mutex::new(HashMap::new()),
            participants: Mutex::new(HashMap::new()),
            room_versions: Mutex::new(HashMap::new()),
            state_heads: Mutex::new(HashMap::new()),
            auth_graphs: Mutex::new(HashMap::new()),
            resolutions: crate::state_res::ResolutionCache::default(),
            extremities: extremities::Tracker::default(),
            // Resumed, not reset. A counter that restarted at zero would
            // re-issue stream ids already on disk, overwriting the entries
            // they point at -- the same shape of bug as a room registry that
            // does not survive a restart, and worse, because it corrupts
            // rather than merely forgets.
            checkpointed_position: std::sync::atomic::AtomicU64::new(checkpointed),
            lease_writes: Mutex::new(()),
            stream: crate::stream::Stream::resuming_at(resume_at),
            wakes: Arc::default(),
            partial: partial::PartialRooms::load(store_for_stream.as_ref()),
            held_syncs: std::sync::atomic::AtomicUsize::new(0),
            recovered: recovered::Recovered::load(store_for_stream.as_ref())?,
            commit_times: commit_times::CommitTimes::default(),
            #[cfg(test)]
            seeded: std::sync::OnceLock::new(),
        })
    }

    /// Persist one fully validated Synapse replay.
    ///
    /// Validation and state comparison happen in `import::persist_rehearsal`
    /// before this method writes anything. This method deliberately skips
    /// authorization and federation fan-out: Synapse already accepted these
    /// signed historical events, and replaying a migration must not resend
    /// them to remote homeservers.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the target room is not empty, an event body is
    /// missing, replay append fails, or storage cannot be written.
    #[cfg(feature = "synapse-import")]
    pub(crate) fn persist_synapse_plan(
        &self,
        plan: &crate::import::Plan,
        state_after_root: Option<&crate::import::StateMap>,
        bodies: &std::collections::BTreeMap<String, Value>,
    ) -> Result<(), RoomError> {
        /// The rehearsal path: bodies in memory, no source state.
        struct Bodies<'a>(&'a std::collections::BTreeMap<String, Value>);
        impl crate::import::SourceState for Bodies<'_> {
            fn state_after(&mut self, event_id: &str) -> Result<crate::import::StateMap, String> {
                Err(format!(
                    "the rehearsal path has no source state for {event_id}"
                ))
            }
        }
        impl crate::import::SynapseSource for Bodies<'_> {
            fn body(&mut self, event_id: &str) -> Option<Value> {
                self.0.get(event_id).cloned()
            }
        }

        if RoomStore::new(self.store.as_ref(), &plan.room_id)
            .load()?
            .is_some()
        {
            return Err(RoomError::Append(
                "the rehearsal target room is not empty".to_owned(),
            ));
        }
        let mut source = Bodies(bodies);
        self.persist_synapse_steps(&plan.room_id, &plan.steps, state_after_root, &mut source)?;
        let redactions =
            crate::import::redactions_in(&plan.steps, &|event_id| bodies.get(event_id));
        self.finish_synapse_room(&plan.room_id, &redactions)?;
        Ok(())
    }

    /// Append a run of planned Synapse events to a room, resuming where an
    /// earlier run stopped.
    ///
    /// The import calls this once per chunk of the plan, so the bodies of a
    /// room with a million events never have to be in memory together. Each
    /// event lands in one batch with its body and indexes, so after a crash
    /// an event is either wholly present or absent. A step whose event the
    /// log already holds is skipped, which makes a repeated call a no-op and
    /// an interrupted import resumable without a purge.
    ///
    /// A step marked `gap`, and a step the log refuses because it would need
    /// the Matrix state resolver or a parent's state it does not hold, is
    /// appended with the state Synapse resolved for it (`source`), the way a
    /// room joined over federation is seeded. The state such a seed names
    /// can include events outside the timeline (Synapse holds them as
    /// outliers); their bodies are stored too, because a state lookup would
    /// otherwise find a slot whose event the room does not have.
    ///
    /// Returns how many events this call appended, and the events that took
    /// Synapse's state with the reason.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if a body is missing, the log refuses an event
    /// for any other reason, or storage cannot be written.
    #[cfg(feature = "synapse-import")]
    #[allow(clippy::too_many_lines)]
    pub(crate) fn persist_synapse_steps(
        &self,
        room_id: &str,
        steps: &[crate::import::Step],
        state_after_root: Option<&crate::import::StateMap>,
        source: &mut dyn crate::import::SynapseSource,
    ) -> Result<(usize, Vec<(String, String)>), RoomError> {
        let room = {
            let mut open = self
                .open
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(slot) = open.get(room_id) {
                Arc::clone(&slot.room)
            } else {
                let log = RoomStore::new(self.store.as_ref(), room_id)
                    .load()?
                    .map_or_else(
                        || RoomLog::new(spindle_store::ReadView::key_table(self.store.as_ref())),
                        |restored| restored.log,
                    );
                let room = Arc::new(RwLock::new(log));
                open.insert(room_id.to_owned(), self.slot(Arc::clone(&room)));
                room
            }
        };
        let mut log = room
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let mut appended = 0;
        let mut from_source = Vec::new();
        let newest = log.entries().next_back().map(|entry| entry.li.get());
        for step in steps {
            let event_id = step.input.event_id.as_str();
            if let Some(li) = log.get(&step.input.event_id).map(|held| held.li.get()) {
                // A resumed run: the entry may have landed without the rows
                // that follow it in commits of their own.
                self.repair_member_rows(room_id, step, li, newest == Some(li), source)?;
                if step.seed {
                    if let Some(state) = state_after_root {
                        self.persist_seeded_state(
                            &log, room_id, event_id, li, state, source, true,
                        )?;
                    }
                } else if let Some(settled) = source.read_settled(event_id).map_err(|why| {
                    RoomError::Append(format!("{event_id}: cannot read replayed state: {why}"))
                })? {
                    self.persist_seeded_state(
                        &log,
                        room_id,
                        event_id,
                        li,
                        &settled.slots,
                        source,
                        true,
                    )?;
                }
                continue;
            }
            let body = source
                .body(event_id)
                .ok_or_else(|| RoomError::MissingBody(event_id.to_owned()))?;
            let refused = |error: spindle_core::AppendError| {
                RoomError::Append(format!("{event_id}: {error:?}"))
            };
            // Hoisted: `log.table()` inside an `append_seeded` argument
            // would borrow the log shared while the call borrows it
            // exclusively, and every seed below joins this log.
            let table = log.table().clone();
            let seeded_state: Option<crate::import::StateMap>;
            let first_seed = step.seed && log.entries().next().is_none();
            let entry = if first_seed {
                let state = state_after_root.map_or_else(
                    || {
                        step.input.state_key.clone().map_or_else(
                            || StateSnapshot::new(table.clone()),
                            |key| {
                                StateSnapshot::new(table.clone()).apply(&key, event_id.to_owned())
                            },
                        )
                    },
                    |map| crate::import::snapshot_from(map, &table),
                );
                seeded_state = state_after_root.cloned();
                log.append_seeded(step.input.clone(), state, step.depth)
                    .map_err(refused)?
                    .clone()
            } else if let Some(settled) = source.read_settled(event_id).map_err(|why| {
                RoomError::Append(format!("{event_id}: cannot read replayed state: {why}"))
            })? {
                // The replay derived this event's state (the room version's
                // resolver, the head over the forward extremities, or
                // Synapse's state at a gap) and found the log's fold is not it.
                // `append_seeded` rebases the spool's numbering onto the
                // log's; the saved nodes name ids the room store resolves.
                from_source.push((event_id.to_owned(), settled.reason.clone()));
                let entry = log
                    .append_seeded(step.input.clone(), settled.state, step.depth)
                    .map_err(refused)?
                    .clone();
                seeded_state = Some(settled.slots);
                entry
            } else {
                let reason = if step.head {
                    Some(crate::import::HEAD_REASON.to_owned())
                } else if step.gap {
                    Some("a parent is outside the retained history".to_owned())
                } else {
                    match log.append_remote(step.input.clone()).cloned() {
                        Ok(entry) => {
                            self.persist_synapse_entry(&mut log, room_id, &entry, event_id, &body)?;
                            appended += 1;
                            continue;
                        }
                        Err(error) if crate::import::takes_source_state(&error) => {
                            Some(format!("{error:?}"))
                        }
                        Err(error) => return Err(refused(error)),
                    }
                };
                let state = source.state_after(event_id).map_err(|why| {
                    RoomError::Append(format!("{event_id}: no Synapse state: {why}"))
                })?;
                if let Some(reason) = reason {
                    from_source.push((event_id.to_owned(), reason));
                }
                let entry = log
                    .append_seeded(
                        step.input.clone(),
                        crate::import::snapshot_from(&state, &table),
                        step.depth,
                    )
                    .map_err(refused)?
                    .clone();
                seeded_state = Some(state);
                entry
            };
            self.persist_synapse_entry(&mut log, room_id, &entry, event_id, &body)?;
            appended += 1;
            if let Some(state) = &seeded_state {
                // A mid-log seed resumes semantics: only bodies not yet
                // stored, and only memberships the seed's state still names.
                let resuming = !first_seed;
                self.persist_seeded_state(
                    &log,
                    room_id,
                    event_id,
                    entry.li.get(),
                    state,
                    source,
                    resuming,
                )?;
            }
        }
        Ok((appended, from_source))
    }

    /// Write the membership rows of an event the log already holds.
    ///
    /// They follow the entry in commits of their own, so a run that was
    /// killed between them left the event without its history row. A stint
    /// whose end is missing from the history reads as one that never ended,
    /// and shows the user what was said while they were out.
    ///
    /// Only the `newest` entry can lack its `(user, room) -> membership` row
    /// too. For an older one that row is not written: a later event, of this
    /// import or of the live room, has set it since.
    #[cfg(feature = "synapse-import")]
    fn repair_member_rows(
        &self,
        room_id: &str,
        step: &crate::import::Step,
        li: i64,
        newest: bool,
        source: &mut dyn crate::import::SynapseSource,
    ) -> Result<(), RoomError> {
        let Some(user_id) = step
            .input
            .state_key
            .as_ref()
            .filter(|key| key.event_type().as_str() == "m.room.member")
            .map(StateKey::state_key)
        else {
            return Ok(());
        };
        let event_id = step.input.event_id.as_str();
        let body = source
            .body(event_id)
            .ok_or_else(|| RoomError::MissingBody(event_id.to_owned()))?;
        if newest {
            return self.index_membership(room_id, Some(user_id), &body["content"], li);
        }
        if let Some(membership) = body["content"]["membership"].as_str() {
            let [_, (key, value)] = membership_rows(room_id, user_id, membership, li);
            spindle_store::Store::put(self.store.as_ref(), &key, &value)?;
        }
        Ok(())
    }

    /// Persist one appended Synapse event with its body and indexes.
    #[cfg(feature = "synapse-import")]
    fn persist_synapse_entry(
        &self,
        log: &mut RoomLog,
        room_id: &str,
        entry: &LogEntry,
        event_id: &str,
        body: &Value,
    ) -> Result<(), RoomError> {
        let event_type = body["type"].as_str().unwrap_or_default();
        let state_key = body.get("state_key").and_then(Value::as_str);
        let sender = body["sender"].as_str().unwrap_or_default();
        let recovery = self.recovered.writing(room_id);
        self.persist_entry(
            log,
            room_id,
            entry,
            event_id,
            &PersistInput {
                event_type,
                state_key,
                sender,
                content: &body["content"],
                json: body,
                transaction: None,
                before: None,
                recovery: recovery.as_ref(),
            },
        )
    }

    /// Store the bodies of the state a seed names, and index its memberships
    /// at the seed's position.
    ///
    /// When `resuming` (a resumed run, or a seed in the middle of the log), a
    /// body already stored is left alone, and a membership is indexed only
    /// while the room's current state still names the seeded event: a later
    /// membership in the log has already written the newer fact, and the
    /// older one must not overwrite it. The membership rows go in the body's
    /// own batch, because a stored body is what a resumed run passes over.
    #[cfg(feature = "synapse-import")]
    #[allow(clippy::too_many_arguments)]
    fn persist_seeded_state(
        &self,
        log: &RoomLog,
        room_id: &str,
        seed_id: &str,
        li: i64,
        state: &crate::import::StateMap,
        source: &mut dyn crate::import::SynapseSource,
        resuming: bool,
    ) -> Result<(), RoomError> {
        for ((event_type, state_key), state_event_id) in state {
            if state_event_id == seed_id {
                continue;
            }
            if resuming
                && spindle_store::ReadView::get(
                    self.store.as_ref(),
                    &event_body_key(room_id, state_event_id),
                )?
                .is_some()
            {
                continue;
            }
            let body = source
                .body(state_event_id)
                .ok_or_else(|| RoomError::MissingBody(state_event_id.clone()))?;
            let mut writes = vec![
                (
                    event_body_key(room_id, state_event_id),
                    serde_json::to_vec(&body)?,
                ),
                (
                    spindle_core::keys::event_room(state_event_id),
                    room_id.as_bytes().to_vec(),
                ),
            ];
            let key = StateKey::new(event_type.as_str(), state_key.as_str());
            let indexed = event_type == "m.room.member"
                && (!resuming
                    || current_state_id(log, &key).as_deref() == Some(state_event_id.as_str()));
            if indexed && let Some(membership) = body["content"]["membership"].as_str() {
                writes.extend(membership_rows(room_id, state_key, membership, li));
            }
            spindle_store::Store::commit(self.store.as_ref(), &writes, self.store.durability())?;
            if indexed {
                self.index_membership(room_id, Some(state_key), &body["content"], li)?;
            }
        }
        Ok(())
    }

    /// Retain source auth context without adding timeline or relation entries.
    /// Existing bodies are left intact, including redactions from a resumed run.
    #[cfg(feature = "synapse-import")]
    pub(crate) fn persist_imported_auth_pdus(
        &self,
        room_id: &str,
        bodies: &std::collections::HashMap<String, Value>,
    ) -> Result<usize, RoomError> {
        self.with_room(room_id, |rooms, log| {
            let mut writes = Vec::new();
            let mut retained = 0;
            for (id, body) in bodies {
                if log.get(&EventId::new(id.as_str())).is_some() {
                    continue;
                }
                let key = event_body_key(room_id, id);
                if spindle_store::ReadView::get(rooms.store.as_ref(), &key)?.is_none() {
                    writes.push((key, serde_json::to_vec(body)?));
                }
                writes.push((spindle_core::keys::imported_auth_only(room_id, id), vec![1]));
                writes.push((
                    spindle_core::keys::event_room(id),
                    room_id.as_bytes().to_vec(),
                ));
                retained += 1;
            }
            spindle_store::Store::commit(rooms.store.as_ref(), &writes, rooms.store.durability())?;
            Ok(retained)
        })
    }

    /// Keep source rejection decisions and their original PDUs outside the timeline.
    /// Markers and bodies land atomically; repeating a chunk is safe.
    #[cfg(feature = "synapse-import")]
    pub(crate) fn preserve_imported_rejections(
        &self,
        room_id: &str,
        ids: &[String],
        bodies: &std::collections::HashMap<String, Value>,
    ) -> Result<usize, RoomError> {
        self.with_room(room_id, |rooms, log| {
            let mut writes = Vec::with_capacity(ids.len() * 2);
            let mut markers = Vec::with_capacity(ids.len());
            for id in ids {
                let body = bodies
                    .get(id)
                    .ok_or_else(|| RoomError::MissingBody(id.clone()))?;
                writes.push((event_body_key(room_id, id), serde_json::to_vec(body)?));
                writes.push((
                    spindle_core::keys::event_room(id),
                    room_id.as_bytes().to_vec(),
                ));
                markers.push(EventId::new(id.as_str()));
            }
            RoomStore::new(rooms.store.as_ref(), room_id).commit_historical_rejections(
                log,
                &markers,
                &writes,
                rooms.store.durability(),
            )?;
            Ok(markers.len())
        })
    }

    /// Apply the imported redactions, re-index memberships from the final
    /// state, and make the room durable.
    ///
    /// Synapse keeps a redacted event's original JSON in `event_json` and
    /// applies the redaction when the event is read, so the bodies copied in
    /// still hold what their senders deleted. Each target is rewritten the
    /// way a redaction arriving over federation would be, after every event
    /// is in, so a redaction stored before its target still takes effect.
    /// A redaction that would not take effect arriving over federation
    /// leaves its target alone (`imported_redaction_applies`): Synapse
    /// holds those in the timeline too, and served their targets whole.
    /// A target the import left out stays absent. Re-applying a redaction
    /// to a body that is already redacted gives the same body, so a resumed
    /// import may call this again.
    ///
    /// The membership index is written per appended event, in the import's
    /// order. Where branches of a fork interleave, the last one written need
    /// not be the one the room's state settled on, so each member's row is
    /// written once more from the final state.
    ///
    /// Returns how many targets were redacted.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if a target cannot be read or rewritten.
    #[cfg(feature = "synapse-import")]
    pub(crate) fn finish_synapse_room(
        &self,
        room_id: &str,
        redactions: &[(String, String)],
    ) -> Result<usize, RoomError> {
        type Members = Vec<(String, String, i64)>;
        let (present, members): (Vec<&(String, String)>, Members) =
            self.with_room_read(room_id, |_, log| {
                let present = redactions
                    .iter()
                    .filter_map(|pair @ (target, redaction_id)| {
                        // A rejected redaction redacts nothing, and a
                        // rejected target is not served at all.
                        if log.historically_rejected(&EventId::new(target.as_str()))
                            || log.historically_rejected(&EventId::new(redaction_id.as_str()))
                        {
                            return None;
                        }
                        match spindle_store::ReadView::get(
                            self.store.as_ref(),
                            &event_body_key(room_id, target),
                        ) {
                            Ok(Some(_)) => Some(Ok(pair)),
                            Ok(None) => None,
                            Err(error) => Some(Err(RoomError::Storage(error))),
                        }
                    })
                    .collect::<Result<_, RoomError>>()?;
                let members = current_state(log)
                    .into_iter()
                    .filter(|(key, _)| key.event_type().as_str() == "m.room.member")
                    .map(|(key, event_id)| {
                        let li = log
                            .get(&EventId::new(event_id.as_str()))
                            .map_or(0, |entry| entry.li.get());
                        (key.state_key().to_owned(), event_id, li)
                    })
                    .collect();
                Ok((present, members))
            })?;
        let mut applied = 0;
        for (target, redaction_id) in present {
            if self.imported_redaction_applies(room_id, target, redaction_id)? {
                self.apply_redaction(room_id, target, redaction_id)?;
                applied += 1;
            }
        }
        for (user_id, event_id, li) in members {
            let body = self.read_event(room_id, &EventId::new(event_id.as_str()))?;
            self.index_membership(room_id, Some(&user_id), &body["content"], li)?;
        }
        spindle_store::Store::sync(self.store.as_ref(), self.store.durability())?;
        Ok(applied)
    }

    /// Where an imported event stands in its room's log, and the state after
    /// it as the store holds it. `None` for an event outside the timeline.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the room or its state cannot be read.
    #[cfg(feature = "synapse-import")]
    pub(crate) fn imported_state_after(
        &self,
        room_id: &str,
        event_id: &str,
    ) -> Result<Option<(i64, crate::import::StateMap)>, RoomError> {
        let held = self.with_room_read(room_id, |_, log| {
            Ok(log
                .get(&EventId::new(event_id))
                .map(|entry| (entry.li.get(), entry.state_root)))
        })?;
        let Some((li, root)) = held else {
            return Ok(None);
        };
        let mut state = crate::import::StateMap::new();
        self.snapshot_at(root)?.for_each(|key, id| {
            state.insert(
                (
                    key.event_type().as_str().to_owned(),
                    key.state_key().to_owned(),
                ),
                id.to_owned(),
            );
        });
        Ok(Some((li, state)))
    }

    /// The events of a room's log in log order, or none for a room this
    /// store does not have.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the room cannot be read.
    #[cfg(feature = "synapse-import")]
    pub(crate) fn imported_log_order(&self, room_id: &str) -> Result<Vec<String>, RoomError> {
        match self.with_room_read(room_id, |_, log| {
            Ok(log
                .entries()
                .map(|entry| entry.event_id.as_str().to_owned())
                .collect())
        }) {
            Err(RoomError::UnknownRoom(_)) => Ok(Vec::new()),
            read => read,
        }
    }

    /// Journal `row`, and from now on move it along in the batch of each
    /// event the import writes to `room_id`.
    ///
    /// # Errors
    ///
    /// Returns [`spindle_store::StoreError`] if the row cannot be written.
    #[cfg(feature = "synapse-import")]
    pub(crate) fn begin_recovery(
        &self,
        room_id: &str,
        row: recovered::Row,
    ) -> Result<(), spindle_store::StoreError> {
        spindle_store::Store::commit(
            self.store.as_ref(),
            &[row.record(room_id)?],
            spindle_store::Durability::Strict,
        )?;
        self.recovered.write(room_id, row);
        Ok(())
    }

    /// Drop a room's in-memory log after an import has written it.
    ///
    /// A full import walks every room once; keeping each log resident
    /// would hold the whole server's history in memory by the end.
    #[cfg(feature = "synapse-import")]
    pub(crate) fn release_imported_room(&self, room_id: &str) {
        self.open
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(room_id);
    }

    /// Install a room's in-memory log as built elsewhere, replacing any open
    /// one, and store event bodies under it.
    ///
    /// For the corpus replay (`contrib/corpus-state-res`) only: it seeds a
    /// log with a fork's parents at the states Synapse recorded for them,
    /// then hands the merge event to [`Self::receive_remote`] -- the live
    /// path -- and compares what it resolves with Synapse's answer. Behind
    /// a feature so no server build can reach it.
    #[cfg(feature = "corpus-replay")]
    #[doc(hidden)]
    pub fn install_replay_log(&self, room_id: &str, log: RoomLog) {
        self.open
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(room_id.to_owned(), self.slot(Arc::new(RwLock::new(log))));
    }

    /// Store event bodies for [`Self::install_replay_log`].
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the store cannot be written.
    #[cfg(feature = "corpus-replay")]
    #[doc(hidden)]
    pub fn store_replay_bodies(
        &self,
        room_id: &str,
        bodies: &[(String, Value)],
    ) -> Result<(), RoomError> {
        let mut writes = Vec::with_capacity(bodies.len() * 2);
        for (event_id, body) in bodies {
            writes.push((event_body_key(room_id, event_id), serde_json::to_vec(body)?));
            writes.push((
                spindle_core::keys::event_room(event_id),
                room_id.as_bytes().to_vec(),
            ));
        }
        spindle_store::Store::commit(self.store.as_ref(), &writes, self.store.durability())?;
        Ok(())
    }

    /// Create a room and return its ID.
    ///
    /// The create sequence is fixed and ordered: create, the creator's
    /// membership, power levels, join rules. That order is not stylistic —
    /// each event's authorization is checked against the state the previous
    /// ones established, so a power-levels event before a membership has no
    /// sender in the room to authorise it.
    ///
    /// `invitees` are the users the request will invite once the room
    /// stands. They are named here, before any invite is sent, because two
    /// of the birth options turn on them: `trusted_private_chat` gives them
    /// the creator's power, and `power_levels` is the request's
    /// `power_level_content_override`, applied on top of the defaults. See
    /// [`power_levels_content`] for what that means and why it matters.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if an event cannot be signed or stored, or
    /// [`RoomError::InvalidPowerLevels`] if the override would lock the
    /// creator out of the room they are creating.
    #[allow(clippy::too_many_arguments, reason = "a room's birth options")]
    pub fn create(
        &self,
        creator: &str,
        key: &Ed25519KeyPair,
        name: Option<&str>,
        topic: Option<&str>,
        preset: Option<&str>,
        invitees: &[String],
        initial_state: &[(String, String, Value)],
        version: Option<&str>,
        creation_content: Option<&serde_json::Map<String, Value>>,
        power_levels: Option<&serde_json::Map<String, Value>>,
        creator_profile: &serde_json::Map<String, Value>,
    ) -> Result<String, RoomError> {
        // The requested version, or this build's default. Refused rather
        // than substituted: handing back a different version than was asked
        // for, and reporting success, is a lie the client cannot detect
        // until something that depends on the version fails.
        let version = version.unwrap_or(ROOM_VERSION);
        if !crate::surface::supports_room_version(version) {
            return Err(RoomError::UnsupportedVersion(version.to_owned()));
        }
        // MSC4289: from v12 the create event's *sender* is the creator, so
        // repeating it in `content.creator` is redundant and the field is
        // dropped. Before v12 it is required.
        let privileges_creators = RoomVersionId::try_from(version)
            .ok()
            .and_then(|id| spindle_core::rules_of(&id))
            .is_some_and(|rules| rules.authorization.explicitly_privilege_room_creators);
        let trusted = preset == Some("trusted_private_chat");
        // `trusted_private_chat` gives every invitee the creator's own
        // power. Before v12 that is a `users` entry at 100. From v12 the
        // creator's power is implicit and may not be named (MSC4289), so
        // the invitees become additional creators instead -- which is how
        // Synapse reads it, and the only reading of "the same power level
        // as the room creator" a v12 room can express.
        let creation_content = if privileges_creators && trusted {
            with_additional_creators(creation_content, creator, invitees)
        } else {
            creation_content.cloned()
        };
        let create_content = build_create_content(
            version,
            creator,
            privileges_creators,
            creation_content.as_ref(),
        );
        let power = power_levels_content(
            creator,
            &create_content,
            privileges_creators,
            if trusted { invitees } else { &[] },
            power_levels,
        )?;
        // MSC4291 inverts the order a room is born in. Before v12 the ID
        // was chosen and the create event then named it; from v12 the ID
        // *is* the create event's hash, so the event must be signed before
        // there is an ID to store it under. Either way the create event is
        // signed exactly once here and committed below -- re-signing it
        // would move `origin_server_ts` and, for v12, break the very
        // identity being established.
        let (create_id, create_json, room_id) = self.birth(creator, key, &create_content)?;
        let mut log = RoomLog::new(spindle_store::ReadView::key_table(self.store.as_ref()));
        self.authorize(&log, &room_id, &create_id, &create_json, None)?;
        // Held until the room is registered, so no position covers a part of
        // it. A sync that saw one loaded the room as it stood on disk, and
        // went on reading that copy while later events landed: their
        // positions were in its token, and the events were in no answer.
        let birth = self.reserve_stream_id();
        self.commit_event(
            &mut log,
            &room_id,
            creator,
            "m.room.create",
            Some(""),
            &create_content,
            &create_id,
            &create_json,
            None,
        )?;

        let mut creator_join = Value::Object(creator_profile.clone());
        creator_join["membership"] = Value::String("join".to_owned());
        let mut events: Vec<(&str, String, Value)> = vec![
            ("m.room.member", creator.to_owned(), creator_join),
            ("m.room.power_levels", String::new(), power),
            (
                "m.room.join_rules",
                String::new(),
                // The preset names the spec's bundles: public_chat opens the
                // door, everything else keeps the default invite-only.
                serde_json::json!({
                    "join_rule": if preset == Some("public_chat") { "public" } else { "invite" },
                }),
            ),
        ];
        events.extend(preset_state(preset, initial_state));
        if let Some(name) = name {
            events.push((
                "m.room.name",
                String::new(),
                serde_json::json!({ "name": name }),
            ));
        }
        if let Some(topic) = topic {
            events.push((
                "m.room.topic",
                String::new(),
                serde_json::json!({ "topic": topic }),
            ));
        }

        for (event_type, state_key, content) in events {
            self.append(
                &mut log,
                &room_id,
                creator,
                key,
                event_type,
                Some(state_key.as_str()),
                &content,
            )?;
        }
        // The client's initial_state, after the bundle so it can override
        // any of it — that is what the field is for.
        for (event_type, state_key, content) in initial_state {
            self.append(
                &mut log,
                &room_id,
                creator,
                key,
                event_type,
                Some(state_key.as_str()),
                content,
            )?;
        }

        self.attach_log_reader(&room_id, &mut log);
        self.open
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(room_id.clone(), self.slot(Arc::new(RwLock::new(log))));
        drop(birth);
        self.enforce_resident_budget();
        // The events above were appended without `with_room`, which is what
        // syncs every other append: nobody is told of a room before it is
        // on disk, and an invite queued for another server waits for this.
        self.sync_or_hold().map(|()| room_id)
    }

    /// Append a message event to a room the sender is in.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the room is unknown, or the event cannot be
    /// signed or stored.
    pub fn send(
        &self,
        room_id: &str,
        sender: &str,
        key: &Ed25519KeyPair,
        event_type: &str,
        content: &Value,
    ) -> Result<String, RoomError> {
        self.send_sticky(room_id, sender, key, event_type, content, None)
    }

    /// [`Self::send`], with MSC4354 stickiness when `sticky_ms` is given:
    /// the event carries `msc4354_sticky.duration_ms` (capped at an hour)
    /// and is delivered to every joined client's `/sync` until it lapses.
    ///
    /// # Errors
    ///
    /// As [`Self::send`].
    pub fn send_sticky(
        &self,
        room_id: &str,
        sender: &str,
        key: &Ed25519KeyPair,
        event_type: &str,
        content: &Value,
        sticky_ms: Option<u64>,
    ) -> Result<String, RoomError> {
        self.with_room(room_id, |rooms, log| {
            rooms.append_with(
                log, room_id, sender, key, event_type, None, content, sticky_ms, None,
            )
        })
    }

    /// Set a user's membership in a room.
    ///
    /// Invite, join and leave are all one state event with a different
    /// `membership`, and none of them is checked here. Whether the sender may
    /// invite, whether the room's join rules admit this join, whether a leave
    /// is a leave or a kick — every one of those is a rule in the spec, and
    /// [`crate::authorize`] runs the spec's own implementation of them on the
    /// way through `append`. Re-deciding any of it here would be a second,
    /// divergent copy of the auth rules, which `docs/divergence.md` names as
    /// the thing that must not happen.
    ///
    /// A restricted room is the one join the rules cannot decide alone, and
    /// the spec says so: it turns on the joiner's membership in *another*
    /// room, which the rules — judging one room's state — cannot see. So this
    /// function fills in `join_authorised_via_users_server` before signing,
    /// and the rules judge that nomination like anything else. See
    /// [`Self::restricted_join_nominee`]; it is an addition to the event, not
    /// a verdict on it.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError::UnknownRoom`] if the room does not exist, or
    /// [`RoomError::Forbidden`] if the rules refuse the transition.
    pub fn set_membership(
        &self,
        room_id: &str,
        sender: &str,
        target: &str,
        membership: &str,
        reason: Option<&str>,
        key: &Ed25519KeyPair,
    ) -> Result<String, RoomError> {
        self.set_membership_with(
            room_id,
            sender,
            target,
            membership,
            reason,
            &serde_json::Map::new(),
            key,
        )
    }

    /// [`Self::set_membership`], with `extra` fields in the content: the
    /// target's `displayname` and `avatar_url`, which the spec has a join
    /// and an invite carry so a client can show who joined or was invited
    /// without a profile lookup (#317). The caller supplies them because
    /// profiles live above this layer; `membership` and `reason` are set
    /// here and win over anything in `extra`.
    ///
    /// # Errors
    ///
    /// As [`Self::set_membership`].
    #[allow(
        clippy::too_many_arguments,
        reason = "one membership event, in one place"
    )]
    pub fn set_membership_with(
        &self,
        room_id: &str,
        sender: &str,
        target: &str,
        membership: &str,
        reason: Option<&str>,
        extra: &serde_json::Map<String, Value>,
        key: &Ed25519KeyPair,
    ) -> Result<String, RoomError> {
        // An administratively blocked room refuses every join. The check
        // sits here rather than in a route so that every local join path
        // — direct, via alias, accepting an invite — hits it.
        if membership == JOIN_STR && self.room_block(room_id)?.is_some() {
            return Err(RoomError::Forbidden(
                "this room is blocked by a server administrator".to_owned(),
            ));
        }
        let mut content = Value::Object(extra.clone());
        content["membership"] = Value::String(membership.to_owned());
        // Absent rather than null when there is no reason: `reason` is part of
        // the event content, so it is covered by the signature and by the
        // event ID, and a null would make the same kick hash differently from
        // one sent by a server that simply omits the field.
        if let Some(reason) = reason {
            content["reason"] = Value::String(reason.to_owned());
        }
        self.with_room(room_id, |rooms, log| {
            // The one thing about a join this server has to work out for
            // itself, because the rules cannot: see
            // [`Self::restricted_join_nominee`]. It is added to the content
            // before signing, since the nomination is part of what every
            // other server verifies.
            if membership == JOIN_STR
                && let Some(nominee) = rooms.restricted_join_nominee(log, room_id, target)?
            {
                content["join_authorised_via_users_server"] = Value::String(nominee);
            }
            rooms.append(
                log,
                room_id,
                sender,
                key,
                "m.room.member",
                Some(target),
                &content,
            )
        })
    }

    /// Build and sign the invite event for a user on another server,
    /// without appending it.
    ///
    /// The event is authorized against the room's head — an invite this
    /// server's own rules would refuse is refused before any network is
    /// touched — but it does not enter the log here: the invited user's
    /// server must co-sign it first, and [`Self::commit_cosigned`] appends
    /// what comes back.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError::UnknownRoom`] if the room does not exist, or
    /// [`RoomError::Forbidden`] if the rules refuse the invite.
    pub fn build_invite_event(
        &self,
        room_id: &str,
        sender: &str,
        target: &str,
        reason: Option<&str>,
        is_direct: bool,
        key: &Ed25519KeyPair,
    ) -> Result<(String, Value), RoomError> {
        let mut content = serde_json::json!({ "membership": INVITE_STR });
        if let Some(reason) = reason {
            content["reason"] = Value::String(reason.to_owned());
        }
        if is_direct {
            content["is_direct"] = Value::Bool(true);
        }
        self.with_room(room_id, |rooms, log| {
            rooms.build_event(
                log,
                room_id,
                sender,
                key,
                "m.room.member",
                Some(target),
                &content,
                None,
            )
        })
    }

    /// Record an invite into a room this server holds no log for.
    ///
    /// A federated invite arrives alone: no history, no state, just the
    /// signed event and whatever stripped state the inviting server chose
    /// to share. What makes it real for the invited user is a membership
    /// row — the same row `/sync` reads for every other invite — plus this
    /// side record holding the stripped state to render it from and the
    /// origin to try first when the user accepts.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError::Forbidden`] if the user is already joined to the
    /// room, and [`RoomError`] if the store refuses the writes.
    pub fn record_pending_invite(
        &self,
        user_id: &str,
        room_id: &str,
        origin: &str,
        event_id: &str,
        invite_state: &[Value],
    ) -> Result<(), RoomError> {
        // A joined user cannot be invited: the rules refuse that invite in
        // every room version. An out-of-band record that overwrote the
        // `join` row would move the room to the user's invites and make
        // every membership check here treat them as gone.
        if self.is_joined(user_id, room_id)? {
            return Err(RoomError::Forbidden(format!(
                "{user_id} is already joined to {room_id}"
            )));
        }
        let stream_write = self.reserve_stream_id();
        let stream_id = stream_write.id();
        spindle_store::Store::put(
            self.store.as_ref(),
            &spindle_core::keys::user_room(
                spindle_core::keys::Keyspace::PendingInvite,
                user_id,
                room_id,
            ),
            serde_json::json!({
                "origin": origin,
                "event_id": event_id,
                "invite_state": invite_state,
                "stream_id": stream_id,
            })
            .to_string()
            .as_bytes(),
        )?;
        spindle_store::Store::put(
            self.store.as_ref(),
            &spindle_core::keys::user_room(
                spindle_core::keys::Keyspace::Membership,
                user_id,
                room_id,
            ),
            INVITE,
        )?;
        // An invite un-forgets, here as in `index_membership`: the user is
        // being asked back in, and a forgotten room would swallow the ask.
        spindle_store::Store::delete(
            self.store.as_ref(),
            &spindle_core::keys::user_room(
                spindle_core::keys::Keyspace::Forgotten,
                user_id,
                room_id,
            ),
        )?;
        // An invite is the answer to a knock, so any standing knock record
        // for the pair is spent. Left behind it would be a question the room
        // has already answered, still readable beside the answer.
        spindle_store::Store::delete(
            self.store.as_ref(),
            &spindle_core::keys::user_room(
                spindle_core::keys::Keyspace::PendingKnock,
                user_id,
                room_id,
            ),
        )?;
        self.wake_sync_waiters();
        Ok(())
    }

    /// The pending-invite record for a user and room, if one stands.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the store cannot be read.
    pub fn pending_invite(&self, user_id: &str, room_id: &str) -> Result<Option<Value>, RoomError> {
        let row = spindle_store::ReadView::get(
            self.store.as_ref(),
            &spindle_core::keys::user_room(
                spindle_core::keys::Keyspace::PendingInvite,
                user_id,
                room_id,
            ),
        )?;
        Ok(row.and_then(|bytes| serde_json::from_slice(&bytes).ok()))
    }

    /// Record a knock on a room this server holds no log for.
    ///
    /// The federated twin of [`Self::record_pending_invite`], and separate
    /// from it for the reason the keyspaces are separate: an invite is an
    /// answer and a knock is a question. The membership row says `knock`, so
    /// `/sync` renders the room in the knock section and never in the invite
    /// one, and the `knock_state` the resident server returned from
    /// `send_knock` is what the user sees the room as until somebody answers.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the store refuses the writes.
    pub fn record_pending_knock(
        &self,
        user_id: &str,
        room_id: &str,
        origin: &str,
        knock_state: &[Value],
    ) -> Result<(), RoomError> {
        spindle_store::Store::put(
            self.store.as_ref(),
            &spindle_core::keys::user_room(
                spindle_core::keys::Keyspace::PendingKnock,
                user_id,
                room_id,
            ),
            serde_json::json!({ "origin": origin, "knock_state": knock_state })
                .to_string()
                .as_bytes(),
        )?;
        spindle_store::Store::put(
            self.store.as_ref(),
            &spindle_core::keys::user_room(
                spindle_core::keys::Keyspace::Membership,
                user_id,
                room_id,
            ),
            KNOCK,
        )?;
        // A knock un-forgets too, but on the user's own action: forgetting
        // is them wanting the room out of their list, and asking to be let
        // in is the same user changing their mind.
        spindle_store::Store::delete(
            self.store.as_ref(),
            &spindle_core::keys::user_room(
                spindle_core::keys::Keyspace::Forgotten,
                user_id,
                room_id,
            ),
        )?;
        self.wake_sync_waiters();
        Ok(())
    }

    /// The pending-knock record for a user and room, if one stands.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the store cannot be read.
    pub fn pending_knock(&self, user_id: &str, room_id: &str) -> Result<Option<Value>, RoomError> {
        let row = spindle_store::ReadView::get(
            self.store.as_ref(),
            &spindle_core::keys::user_room(
                spindle_core::keys::Keyspace::PendingKnock,
                user_id,
                room_id,
            ),
        )?;
        Ok(row.and_then(|bytes| serde_json::from_slice(&bytes).ok()))
    }

    /// Withdraw a knock on a room this server holds no log for.
    ///
    /// The knock's twin of [`Self::clear_pending_invite`], with the same
    /// shape and the same reason for it: there is no log to append a leave
    /// to, so the knock simply stops being shown, which is what a client
    /// does with a knock it withdrew. A no-op when no knock record stands,
    /// so it cannot clear a membership that came from somewhere else.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the store refuses the deletes.
    pub fn clear_pending_knock(&self, user_id: &str, room_id: &str) -> Result<(), RoomError> {
        if self.pending_knock(user_id, room_id)?.is_none() {
            return Ok(());
        }
        for keyspace in [
            spindle_core::keys::Keyspace::Membership,
            spindle_core::keys::Keyspace::PendingKnock,
        ] {
            spindle_store::Store::delete(
                self.store.as_ref(),
                &spindle_core::keys::user_room(keyspace, user_id, room_id),
            )?;
        }
        self.wake_sync_waiters();
        Ok(())
    }

    /// Every current state event of a room, as full events.
    ///
    /// This is the one read that is `O(state)` rather than `O(1)`, and it is
    /// deliberately not on any write path: authorization uses point queries
    /// into the same snapshot, so sending an event never walks the room. The
    /// snapshot itself needs no computing — it is the one hanging off the head
    /// entry, already materialized.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the room is unknown or an event body is
    /// missing.
    pub fn state(&self, room_id: &str) -> Result<Vec<Value>, RoomError> {
        self.state_where(room_id, |_| true)
    }

    /// The state block for one room on an initial sync, or on the sync that
    /// joins it.
    ///
    /// The block is the state *before* the window: what the spec's `state`
    /// promises -- "all state up to the start of the timeline" -- and what a
    /// client applies before it walks the timeline. This server used to send
    /// the state *after* the window under that name, on the reasoning that
    /// the head snapshot already holds it. A client folding the timeline
    /// onto that lands in the same place, which is why nothing noticed until
    /// Complement's knock tests did: an observer's block named a knocker's
    /// *second* knock, and a checker that reads `state` before `timeline`,
    /// as the spec entitles it to, found a reason the first knock never
    /// carried (#229). Under MSC4222 (`state_after`) the block is the state
    /// after the window, which the head snapshot is exactly.
    ///
    /// Returns the events and whether the caller may serve the cached
    /// current-state render instead. That is only true when nothing in the
    /// window is a state event, so the state before it *is* the state now
    /// -- the common case in a busy room, and the one the cache was built
    /// for. `window_start` is the position of the window's first event;
    /// `None` is an empty window, whose "before" is the state now.
    ///
    /// With `lazy_members`, membership is narrowed to the senders the
    /// client is about to see in this room's timeline, plus the syncing
    /// user's own — the spec permits redundant members, and a client that
    /// cannot find itself in the state it was sent tends to conclude it is
    /// not in the room.
    ///
    /// The senders here are the *unfiltered* timeline's. A client filter
    /// may drop timeline events further up, which can only make the needed
    /// set smaller, so this errs towards sending a member event that turns
    /// out to be unnecessary rather than withholding one that was. The
    /// exact narrowing still happens where the filter is applied; what this
    /// removes is the cost of reading the bodies.
    fn initial_state(
        &self,
        room_id: &str,
        user_id: &str,
        state_block: StateBlock,
        timeline: &[Value],
        window_start: Option<i64>,
        state_after: bool,
    ) -> Result<(Vec<Value>, bool), RoomError> {
        let state_in_window = timeline
            .iter()
            .any(|event| event.get("state_key").is_some());
        let current = state_after || !state_in_window;
        if state_block == StateBlock::Deferred && current {
            // Nothing to do: the caller serves the cached render.
            return Ok((Vec::new(), true));
        }
        let mut needed: HashSet<&str> = HashSet::new();
        if state_block == StateBlock::LazyMembers {
            needed.extend(timeline.iter().filter_map(|event| event["sender"].as_str()));
            needed.insert(user_id);
        }
        let want = |key: &StateKey| {
            state_block != StateBlock::LazyMembers
                || key.event_type().as_str() != "m.room.member"
                || needed.contains(key.state_key())
        };
        let events = match (current, window_start) {
            (false, Some(start)) => self.state_before(room_id, start, timeline, want)?,
            _ => self.state_where(room_id, want)?,
        };
        Ok((events, false))
    }

    /// The room's state as it stood before position `li`, keeping the keys
    /// `want` admits: the snapshot after the entry preceding `li`, or an
    /// empty room when nothing precedes it.
    ///
    /// Plus every slot of the current state that neither that snapshot nor
    /// a state event in `timeline` accounts for. In an ordinary room there
    /// is none: a slot is set before the window or in it. A partial-state
    /// join (MSC3706) makes some: the member events its resync filled in
    /// are state the room has without any event of its timeline having set
    /// them, and a window reaching back past the join would otherwise show
    /// the client neither.
    ///
    /// Decided on the key before the body is read, as [`Self::state_where`]
    /// does and for the same reason. The snapshot is the one the log holds
    /// for its newest entries, which a sync window nearly always begins
    /// among, and is rebuilt from its content address where it does not:
    /// that reads every node of it, about one for each member.
    fn state_before(
        &self,
        room_id: &str,
        li: i64,
        timeline: &[Value],
        want: impl Fn(&StateKey) -> bool,
    ) -> Result<Vec<Value>, RoomError> {
        let (before, current) = self.with_room_read(room_id, |_, log| {
            Ok((
                log.entry_at_or_before(li.saturating_sub(1))
                    .filter(|entry| entry.li.get() < li)
                    .map(|entry| (entry.state_root, held_state(log, &entry))),
                log.current_state().cloned(),
            ))
        })?;
        let in_window: HashSet<(&str, &str)> = timeline
            .iter()
            .filter_map(|event| Some((event["type"].as_str()?, event["state_key"].as_str()?)))
            .collect();
        let unexplained = |before: &spindle_core::StateSnapshot| -> Vec<String> {
            let Some(current) = &current else {
                return Vec::new();
            };
            before
                .diff(current)
                .into_iter()
                .filter(|(key, ours, theirs)| {
                    ours.is_none()
                        && theirs.is_some()
                        && want(key)
                        && !in_window.contains(&(key.event_type().as_str(), key.state_key()))
                })
                .filter_map(|(_, _, theirs)| theirs.map(str::to_owned))
                .collect()
        };
        let Some((root, held)) = before else {
            let empty = spindle_core::StateSnapshot::new(spindle_store::ReadView::key_table(
                self.store.as_ref(),
            ));
            let mut events = Vec::new();
            for event_id in unexplained(&empty) {
                let event = self.read_event(room_id, &EventId::new(event_id.as_str()))?;
                events.push(stamp(event, &event_id));
            }
            return Ok(events);
        };
        let snapshot = match held {
            Some(held) => held,
            None => self.snapshot_at(root)?,
        };
        let mut ids = Vec::new();
        snapshot.for_each(|key, event_id| {
            if want(key) {
                ids.push(event_id.to_owned());
            }
        });
        ids.extend(unexplained(&snapshot));
        let mut events = Vec::with_capacity(ids.len());
        for event_id in ids {
            let event = self.read_event(room_id, &EventId::new(event_id.as_str()))?;
            events.push(stamp(event, &event_id));
        }
        Ok(events)
    }

    /// The current state, skipping keys the caller does not want.
    ///
    /// The predicate sees the state *key*, which is the whole point: the
    /// key is already in hand from the trie, and deciding on it means an
    /// unwanted event is never read from the store and never parsed. A
    /// caller that filters the returned vector instead has already paid
    /// for everything it throws away.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the room is unknown or an event body is
    /// missing.
    pub fn state_where(
        &self,
        room_id: &str,
        want: impl Fn(&StateKey) -> bool,
    ) -> Result<Vec<Value>, RoomError> {
        let mut events = Vec::new();
        self.each_state_where(room_id, want, |event| {
            events.push(event);
            Ok(())
        })?;
        Ok(events)
    }

    /// [`Self::state_where`], an event at a time. A parsed member event
    /// takes some ten times the room of its JSON, so a caller that writes
    /// the events out must not hold all of a large room's at once: see
    /// [`json::Array`].
    fn each_state_where(
        &self,
        room_id: &str,
        want: impl Fn(&StateKey) -> bool,
        mut visit: impl FnMut(Value) -> Result<(), RoomError>,
    ) -> Result<(), RoomError> {
        let ids = self.with_room_read(room_id, |_, log| Ok(current_state(log)))?;
        for (key, event_id) in ids {
            if !want(&key) {
                continue;
            }
            // `read_event` directly rather than `event()`: the room's
            // existence is already established, and `event()` would take
            // the room lock once per state event just to re-prove it.
            let mut event = self.read_event(room_id, &EventId::new(event_id.as_str()))?;
            if let Some(object) = event.as_object_mut() {
                object.insert("event_id".to_owned(), Value::String(event_id));
            }
            visit(event)?;
        }
        Ok(())
    }

    /// The full room state as one serialized JSON array, served from the
    /// render cache when the state root still matches.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the room is unknown or a body is missing.
    fn state_serialized(&self, room_id: &str) -> Result<Arc<String>, RoomError> {
        let root = self.with_room_read(room_id, |_, log| {
            Ok(log.current_state().map(|state| *state.root().as_bytes()))
        })?;
        let Some(root) = root else {
            // A room with no state renders as the empty array; not worth a
            // cache row.
            return Ok(Arc::new("[]".to_owned()));
        };
        if let Some((cached_root, body)) = self
            .state_render
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(room_id)
            && *cached_root == root
        {
            return Ok(Arc::clone(body));
        }
        let mut events = json::Array::new();
        self.each_state_where(room_id, |_| true, |event| events.push(&event))?;
        let rendered = Arc::new(events.finish()?);
        self.state_render
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(room_id.to_owned(), (root, Arc::clone(&rendered)));
        Ok(rendered)
    }

    /// What room version this room was created at.
    ///
    /// The version is a property of the *room*, recorded in its create
    /// event's content when the room is made and unchangeable afterwards.
    /// Everything version-dependent -- redaction, authorization, hashing --
    /// should ask this rather than a module constant, because a constant is
    /// only correct while every room this server has ever seen is the same
    /// version, and the moment that stops being true it is silently wrong
    /// rather than loudly wrong.
    ///
    /// A room whose create event names no version is v1, per the spec. That
    /// is not a defensive nicety: it is what a room federated from a server
    /// old enough to omit the field actually is, and guessing our own
    /// default there would apply the wrong rules to someone else's room.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the create event cannot be read, or names a
    /// version this build does not know the rules for -- which is a refusal
    /// to guess, since applying the wrong version's rules is how a server
    /// accepts an event it should have rejected.
    pub fn room_version(&self, room_id: &str) -> Result<RoomVersionId, RoomError> {
        if let Some(version) = self
            .room_versions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(room_id)
        {
            return Ok(version.clone());
        }
        let content = self.state_event(room_id, "m.room.create", "")?;
        let version = version_in(&content)?;
        self.room_versions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(room_id.to_owned(), version.clone());
        Ok(version)
    }

    /// The rule set this room's version selects.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the version cannot be determined, or if it
    /// is one `ruma` has no rules for.
    pub fn rules(&self, room_id: &str) -> Result<RoomVersionRules, RoomError> {
        rules_of(&self.room_version(room_id)?)
    }

    /// The room's rules, resolved from a log the caller is already holding.
    ///
    /// [`Self::rules`] must not be used from inside [`Self::with_room`].
    /// It reaches the create event through [`Self::state_event`], which
    /// takes the `open` lock, and `std::sync::Mutex` is not reentrant --
    /// so from within the closure that already holds it, that is a
    /// deadlock rather than a slow path. It hung the federation invite
    /// tests, which is how this function came to exist.
    ///
    /// Here the log is a parameter and the event body comes from
    /// [`Self::read_event`], which goes to the store directly and takes no
    /// lock at all. Same cache, same answer, no re-entry.
    fn rules_in(&self, log: &RoomLog, room_id: &str) -> Result<RoomVersionRules, RoomError> {
        rules_of(&self.version_in_log(log, room_id)?)
    }

    /// Whether this server is the one that speaks for `user_id`.
    fn is_local(&self, user_id: &str) -> bool {
        crate::user_ids::is_on(user_id, &self.server_name)
    }

    /// The `join_authorised_via_users_server` a restricted room's join needs
    /// from this server, or `None` when this server has nothing to say.
    ///
    /// MSC3083 is the one join rule the authorization rules deliberately do
    /// not decide. Every other rule is answerable from the room's own state;
    /// `restricted` says *you may join this room because you are in that
    /// one*, and the rules judge one room at a time. So the spec splits it:
    /// a server that can see both rooms decides, and records the decision by
    /// naming a member of *this* room who could have invited the joiner --
    /// the authorising user. The rules then check that nomination, and so
    /// does every server the event reaches.
    ///
    /// That split is why this is not a second copy of the auth rules
    /// (`docs/divergence.md` names that as the thing that must not happen).
    /// Nothing here decides whether the join is allowed. It answers the
    /// question the rules cannot reach -- is the joiner in an allowed room --
    /// and nominates the strongest candidate this server can offer;
    /// [`Self::authorize`] then judges the nomination like any other.
    ///
    /// Returns `None`, leaving the event unchanged, when the room is not
    /// restricted, when the joiner is already invited or joined (the rules
    /// admit that from the room's own state, and an unnecessary nomination
    /// would be a claim nothing asked for), when no `allow` entry names a
    /// room this server can see the joiner in, or when this server holds no
    /// member to nominate.
    fn restricted_join_nominee(
        &self,
        log: &RoomLog,
        room_id: &str,
        user_id: &str,
    ) -> Result<Option<String>, RoomError> {
        // Restricted joins exist from v8 and `knock_restricted` from v10.
        // Before that a `restricted` join rule is a value the rules do not
        // know, so it admits nobody, and a nomination would be a field the
        // version gives no meaning to -- a v6 room's join must not carry one.
        let authorization = self.rules_in(log, room_id)?.authorization;
        if !(authorization.restricted_join_rule || authorization.knock_restricted_join_rule) {
            return Ok(None);
        }
        let Some(rules) = current_state_id(log, &StateKey::new("m.room.join_rules", ""))
            .and_then(|id| self.read_event(room_id, &EventId::new(id.as_str())).ok())
        else {
            return Ok(None);
        };
        let rules = &rules["content"];
        if !matches!(
            rules["join_rule"].as_str(),
            Some("restricted" | "knock_restricted")
        ) {
            return Ok(None);
        }
        let membership = |user: &str, room: &str| -> Option<Vec<u8>> {
            spindle_store::ReadView::get(
                self.store.as_ref(),
                &spindle_core::keys::user_room(
                    spindle_core::keys::Keyspace::Membership,
                    user,
                    room,
                ),
            )
            .ok()
            .flatten()
        };
        let joined = |user: &str, room: &str| -> bool {
            membership(user, room).as_deref() == Some(JOIN_STR.as_bytes())
        };
        if matches!(membership(user_id, room_id).as_deref(), Some(JOIN | INVITE)) {
            return Ok(None);
        }
        if !self.joined_to_an_allowed_room(rules, user_id) {
            return Ok(None);
        }

        // Candidates strongest first. Power levels are read to *rank* them,
        // never to conclude that the strongest is strong enough -- whether
        // the nominee outranks the room's invite level is the rules' call,
        // and making it here is how the two copies would start to diverge.
        let mut ranked: Vec<(i64, String)> = Vec::new();
        if authorization.explicitly_privilege_room_creators
            && let Some(create) = current_state_id(log, &StateKey::new("m.room.create", ""))
                .and_then(|id| self.read_event(room_id, &EventId::new(id.as_str())).ok())
        {
            // MSC4289: a v12 room's creators hold implicit power that no
            // `users` entry may name, so ranking by that map alone would
            // miss the only members who can vouch in a room that raised
            // its invite level.
            let creators = create["sender"]
                .as_str()
                .into_iter()
                .chain(
                    create["content"]["additional_creators"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str),
                )
                .map(str::to_owned);
            ranked.extend(creators.map(|creator| (i64::MAX, creator)));
        }
        let power = current_state_id(log, &StateKey::new("m.room.power_levels", ""))
            .and_then(|id| self.read_event(room_id, &EventId::new(id.as_str())).ok())
            .map_or(Value::Null, |event| event["content"].clone());
        for (user, level) in power["users"].as_object().into_iter().flatten() {
            if let Some(level) = power_level(level) {
                ranked.push((level, user.clone()));
            }
        }
        ranked.sort_by(|left, right| right.0.cmp(&left.0).then_with(|| left.1.cmp(&right.1)));
        for (_, candidate) in ranked {
            if self.is_local(&candidate) && joined(&candidate, room_id) {
                return Ok(Some(candidate));
            }
        }

        // Nobody named, or nobody named is here: every remaining member sits
        // at `users_default`, so any of them ranks the same and the lowest
        // ID makes the choice reproducible. `for_each` yields state keys in
        // order, so taking the first is exactly that.
        let mut fallback = None;
        let Some(state) = log.current_state() else {
            return Ok(None);
        };
        state.for_each(|key, _| {
            if fallback.is_none()
                && key.event_type().as_str() == "m.room.member"
                && self.is_local(key.state_key())
                && joined(key.state_key(), room_id)
            {
                fallback = Some(key.state_key().to_owned());
            }
        });
        Ok(fallback)
    }

    /// Whether `user_id` is joined, here, to a room the join rule `rules`
    /// (its content) allows. The one question a restricted join puts to a
    /// server, which the auth rules cannot ask.
    fn joined_to_an_allowed_room(&self, rules: &Value, user_id: &str) -> bool {
        // An `allow` entry naming a room this server does not hold reads as
        // "not joined" rather than as an error: we genuinely cannot see it,
        // and guessing that the joiner is in it would forge the vouching.
        rules["allow"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|entry| {
                entry["type"].as_str() == Some("m.room_membership")
                    && entry["room_id"]
                        .as_str()
                        .is_some_and(|allowed| self.is_joined(user_id, allowed).unwrap_or(false))
            })
    }

    /// Whether this server may countersign a restricted join of `user_id`
    /// to `room_id`: the question `make_join` answers when it puts a
    /// nomination in the template, asked again when the signed join comes
    /// back. The countersignature is this server's claim that it saw the
    /// joiner in an allowed room, and a joining server can write a
    /// nomination into an event without ever asking for a template.
    ///
    /// True for a joiner the room has already invited or joined, because
    /// the rules admit that join on the room's own state and the signature
    /// adds nothing to it.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the room or its join rule cannot be read.
    pub fn may_vouch_for_restricted_join(
        &self,
        room_id: &str,
        user_id: &str,
    ) -> Result<bool, RoomError> {
        self.with_room_read(room_id, |rooms, log| {
            let authorization = rooms.rules_in(log, room_id)?.authorization;
            if !(authorization.restricted_join_rule || authorization.knock_restricted_join_rule) {
                return Ok(false);
            }
            let Some(rules) = current_state_id(log, &StateKey::new("m.room.join_rules", ""))
                .and_then(|id| rooms.read_event(room_id, &EventId::new(id.as_str())).ok())
            else {
                return Ok(false);
            };
            let rules = &rules["content"];
            if !matches!(
                rules["join_rule"].as_str(),
                Some("restricted" | "knock_restricted")
            ) {
                return Ok(false);
            }
            let current = spindle_store::ReadView::get(
                rooms.store.as_ref(),
                &spindle_core::keys::user_room(
                    spindle_core::keys::Keyspace::Membership,
                    user_id,
                    room_id,
                ),
            )?;
            if matches!(current.as_deref(), Some(JOIN | INVITE)) {
                return Ok(true);
            }
            Ok(rooms.joined_to_an_allowed_room(rules, user_id))
        })
    }

    /// Mint a room: its create event, and the ID that event implies.
    ///
    /// The two are one step because from v12 they are one fact. Before
    /// v12 the ID is chosen and the create event names it; from v12 the
    /// ID *is* the event's hash and the event must not name it (MSC4291).
    /// Either way the event is signed exactly once and returned for
    /// committing -- see [`Self::sign_create`] for why signing twice is
    /// not an option.
    fn birth(
        &self,
        creator: &str,
        key: &Ed25519KeyPair,
        create_content: &Value,
    ) -> Result<(String, Value, String), RoomError> {
        if derives_room_id(create_content) {
            let (id, json) = self.sign_create(creator, key, create_content, None)?;
            let hash = id
                .strip_prefix('$')
                .ok_or_else(|| RoomError::Build(format!("event id has no sigil: {id}")))?;
            let room_id = format!("!{hash}");
            Ok((id, json, room_id))
        } else {
            let room_id = format!("!{}:{}", random_id(), self.server_name);
            let (id, json) = self.sign_create(creator, key, create_content, Some(&room_id))?;
            Ok((id, json, room_id))
        }
    }

    /// Sign a room's create event, once.
    ///
    /// `room_id` is the ID to name inside the event, or `None` for MSC4291
    /// versions where the event must not name it -- because the room's ID
    /// *is* this event's hash, so naming it would be circular.
    ///
    /// The result is the event that gets committed, not a preview of it.
    /// Signing a second time would move `origin_server_ts` and change the
    /// hash, which for a v12 room means the room ID no longer matches the
    /// create event it was derived from.
    fn sign_create(
        &self,
        creator: &str,
        key: &Ed25519KeyPair,
        content: &Value,
        room_id: Option<&str>,
    ) -> Result<(String, Value), RoomError> {
        let auth = auth_events_for(
            None,
            &rules_of(&version_in(content)?)?.authorization,
            creator,
            "m.room.create",
            Some(""),
            content,
        )?;
        let version = version_in(content)?;
        let canonical = build_canonical(
            room_id,
            creator,
            "m.room.create",
            Some(""),
            content,
            &[],
            &auth,
            0,
            is_state_dag(&version).then_some(&[][..]),
        )?;
        let pdu = Pdu::sign(version, canonical, &self.server_name, key)
            .map_err(|error| RoomError::Build(format!("{error:?}")))?;
        Ok((
            pdu.event_id().as_str().to_owned(),
            canonical_to_json(pdu.canonical()),
        ))
    }

    /// The room's version, resolved from a log the caller is already holding.
    ///
    /// Same re-entrancy rule as [`Self::rules_in`], which it backs: never
    /// reach this through [`Self::room_version`] from inside
    /// [`Self::with_room`].
    fn version_in_log(&self, log: &RoomLog, room_id: &str) -> Result<RoomVersionId, RoomError> {
        if let Some(version) = self
            .room_versions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(room_id)
        {
            return Ok(version.clone());
        }
        let id = current_state_id(log, &StateKey::new("m.room.create", ""))
            .ok_or_else(|| RoomError::UnknownState("m.room.create".to_owned()))?;
        let event = self.read_event(room_id, &EventId::new(id.as_str()))?;
        let version = version_in(&event["content"])?;
        self.room_versions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(room_id.to_owned(), version.clone());
        Ok(version)
    }

    /// The content of one current state event.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError::UnknownState`] when the room has no such state,
    /// which is a different answer from an empty content and must stay that
    /// way: a client reading `m.room.topic` needs to tell "no topic" from "a
    /// topic that is the empty string".
    fn state_event(
        &self,
        room_id: &str,
        event_type: &str,
        state_key: &str,
    ) -> Result<Value, RoomError> {
        let wanted = StateKey::new(event_type, state_key);
        let found = self.with_room_read(room_id, |_, log| Ok(current_state_id(log, &wanted)))?;
        let event_id = found.ok_or_else(|| {
            RoomError::UnknownState(format!("{event_type} with state key {state_key:?}"))
        })?;
        let event = self.read_event(room_id, &EventId::new(event_id))?;
        Ok(event
            .get("content")
            .cloned()
            .unwrap_or_else(|| Value::Object(serde_json::Map::new())))
    }

    /// One current state event, whole, rather than just its content.
    ///
    /// The targeted sibling of [`Self::state`]: a caller that wants three
    /// named keys should read three events, not materialize every state
    /// event in the room and filter the result down.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError::UnknownState`] when the room has no such state.
    pub fn state_event_full(
        &self,
        room_id: &str,
        event_type: &str,
        state_key: &str,
    ) -> Result<Value, RoomError> {
        let wanted = StateKey::new(event_type, state_key);
        let found = self.with_room_read(room_id, |_, log| Ok(current_state_id(log, &wanted)))?;
        let event_id = found.ok_or_else(|| {
            RoomError::UnknownState(format!("{event_type} with state key {state_key:?}"))
        })?;
        let event = self.read_event(room_id, &EventId::new(event_id.as_str()))?;
        // Stamped, because [`Self::state`] stamps: a caller that names its
        // keys and a caller that asks for everything must not receive
        // differently-shaped events. The stored body has no `event_id` --
        // the id is the hash of the body, so carrying it inside would be
        // circular -- and a client cannot redact, reply to or de-duplicate
        // an event it cannot name.
        Ok(stamp(event, &event_id))
    }

    /// How many users are joined, without rendering any of them.
    ///
    /// Cached against the state root, because the count only changes when
    /// the state does. The uncached path is what [`Self::joined_members`]
    /// pays — a body read and a JSON parse per member — and sliding sync
    /// asks for this on every request for every room in the window.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError::UnknownRoom`] if the room does not exist.
    pub fn joined_member_count(&self, room_id: &str) -> Result<usize, RoomError> {
        Ok(self.joined_member_ids(room_id)?.len())
    }

    /// The room exists.
    ///
    /// The whole answer, for callers that only need the question settled --
    /// an alias may not point at a room that is not there. Reading the
    /// room's state to establish it, which is what this replaced, costs a
    /// stored-body read and a JSON parse per state event to produce a
    /// boolean.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError::UnknownRoom`] if the room does not exist.
    pub fn exists(&self, room_id: &str) -> Result<(), RoomError> {
        self.with_room_read(room_id, |_, _| Ok(()))
    }

    /// Who is currently joined, as user IDs, without rendering any of them.
    ///
    /// Cached against the state root, because who is joined only changes
    /// when the state does. Callers that want names and avatars want
    /// [`Self::joined_members`]; callers that want to know *who*, or just
    /// how many, want this and should not pay to render a profile they
    /// will throw away.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError::UnknownRoom`] if the room does not exist.
    pub fn joined_member_ids(&self, room_id: &str) -> Result<Arc<Vec<String>>, RoomError> {
        Ok(Arc::clone(&self.roster(room_id)?.joined))
    }

    /// Whether some user of `server_name` is joined to the room.
    ///
    /// Not [`Self::roster`]: that reads every member's event body, and is
    /// rebuilt after every state change. Presence asks this for every user
    /// a peer pushes, so in a large room that was most of the server's time
    /// and, through the allocator, most of its memory. A member once found
    /// is remembered and checked with one read of the membership index; a
    /// "no" holds for the state it was found in.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError::UnknownRoom`] if the room does not exist.
    pub fn has_joined_member_of(
        &self,
        room_id: &str,
        server_name: &str,
    ) -> Result<bool, RoomError> {
        let key = (room_id.to_owned(), server_name.to_owned());
        let cached = self
            .server_witnesses
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&key)
            .cloned();
        if let Some(ServerWitness::Member(user_id)) = &cached
            && self.is_joined(user_id, room_id)?
        {
            return Ok(true);
        }
        let (root, candidates) = self.with_room_read(room_id, |_, log| {
            let Some(state) = log.current_state() else {
                return Ok((None, Vec::new()));
            };
            let root = *state.root().as_bytes();
            if matches!(&cached, Some(ServerWitness::Nobody(at)) if *at == root) {
                return Ok((None, Vec::new()));
            }
            let mut candidates = Vec::new();
            state.for_each(|state_key, _| {
                if state_key.event_type().as_str() == "m.room.member"
                    && state_key
                        .state_key()
                        .split_once(':')
                        .is_some_and(|(_, domain)| domain == server_name)
                {
                    candidates.push(state_key.state_key().to_owned());
                }
            });
            Ok((Some(root), candidates))
        })?;
        // No state, or nothing has changed since there was nobody.
        let Some(root) = root else {
            return Ok(false);
        };
        let mut found = ServerWitness::Nobody(root);
        for user_id in candidates {
            if self.is_joined(&user_id, room_id)? {
                found = ServerWitness::Member(user_id);
                break;
            }
        }
        let joined = matches!(found, ServerWitness::Member(_));
        self.server_witnesses
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(key, found);
        Ok(joined)
    }

    /// The roster held for the room's state as it is now, if one is. A room
    /// with no state has nobody in it.
    fn held_roster(&self, room_id: &str) -> Result<Option<Arc<Roster>>, RoomError> {
        // The cache is asked with the root alone. Collecting the member keys
        // first, as this did, copied out every member's user ID on every
        // call -- a per-member cost on the warm path that the cache exists
        // to make flat (#701).
        let root = self.with_room_read(room_id, |_, log| {
            Ok(log.current_state().map(|state| *state.root().as_bytes()))
        })?;
        let Some(root) = root else {
            return Ok(Some(Arc::new(Roster::default())));
        };
        Ok(self
            .member_ids
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(room_id)
            .filter(|(built_from, _)| *built_from.root().as_bytes() == root)
            .map(|(_, roster)| Arc::clone(roster)))
    }

    /// The turn to build `room_id`'s roster, and how many builds had started
    /// when it was asked for.
    fn roster_turn(&self, room_id: &str) -> (Arc<RosterTurn>, u64) {
        let mut turns = self
            .roster_turns
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        turns.retain(|_, turn| turn.strong_count() > 0);
        if let Some(turn) = turns.get(room_id).and_then(std::sync::Weak::upgrade) {
            let started = turn.started.load(std::sync::atomic::Ordering::SeqCst);
            return (turn, started);
        }
        let turn = Arc::new(RosterTurn::default());
        turns.insert(room_id.to_owned(), Arc::downgrade(&turn));
        (turn, 0)
    }

    /// Who is joined, who is invited, and the first few of them with a
    /// name and an avatar -- see [`Roster`].
    ///
    /// # Errors
    ///
    /// Returns [`RoomError::UnknownRoom`] if the room does not exist.
    pub fn roster(&self, room_id: &str) -> Result<Arc<Roster>, RoomError> {
        if let Some(held) = self.held_roster(room_id)? {
            return Ok(held);
        }
        // One builds and the rest wait for it, then find it built.
        let (turn, arrived) = self.roster_turn(room_id);
        let mut last = turn
            .last
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(held) = self.held_roster(room_id)? {
            return Ok(held);
        }
        // The state has moved since the last build. A build that started
        // after this call did still answers it: its state is as new as a
        // build of this caller's own could have promised. Without this,
        // everyone who waits builds again, one after another, in a room
        // whose state moves faster than its roster is built.
        if let Some((number, roster)) = &*last
            && *number > arrived
        {
            return Ok(Arc::clone(roster));
        }
        self.build_roster(room_id, &turn, &mut last)
    }

    /// Build the roster and keep it, for the holder of the room's turn.
    fn build_roster(
        &self,
        room_id: &str,
        turn: &RosterTurn,
        last: &mut Option<(u64, Arc<Roster>)>,
    ) -> Result<Arc<Roster>, RoomError> {
        // Before the state is read: whoever arrives from here on may know
        // of a change that this build does not see.
        let number = 1 + turn
            .started
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let held = self
            .member_ids
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(room_id)
            .cloned();
        let built = match held {
            Some((state, roster)) => self.advance_roster(room_id, &state, &roster)?,
            None => self.read_roster(room_id)?,
        };
        let Some((state, roster)) = built else {
            return Ok(Arc::new(Roster::default()));
        };
        let roster = Arc::new(roster);
        self.member_ids
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(room_id.to_owned(), (state, Arc::clone(&roster)));
        *last = Some((number, Arc::clone(&roster)));
        Ok(roster)
    }

    /// The roster of the room as it is now, from `held`, the one of its
    /// earlier state `was`. `None` is a room with no state.
    ///
    /// Reads the member events that differ between the two states and those
    /// of the heroes, and no others. Every state event makes the held roster
    /// stale, and reading every member again for each made one join, or one
    /// change of name, in a large room cost what the whole room did.
    fn advance_roster(
        &self,
        room_id: &str,
        was: &StateSnapshot,
        held: &Roster,
    ) -> Result<Option<(StateSnapshot, Roster)>, RoomError> {
        let member = |user_id: &str| StateKey::new("m.room.member", user_id);
        let Some((state, changed)) = self.with_room_read(room_id, |_, log| {
            let Some(state) = log.current_state() else {
                return Ok(None);
            };
            let mut changed: BTreeMap<String, Option<(String, i64)>> = BTreeMap::new();
            let placed = |event_id: &str| {
                let li = log
                    .get(&EventId::new(event_id))
                    .map_or(i64::MAX, |entry| entry.li.get());
                (event_id.to_owned(), li)
            };
            for (key, _, now) in was.diff(state) {
                if key.event_type().as_str() == "m.room.member" {
                    changed.insert(key.state_key().to_owned(), now.map(placed));
                }
            }
            // An event the log did not hold may have reached it since.
            for (ids, at) in [
                (&held.joined, &held.joined_at),
                (&held.invited, &held.invited_at),
            ] {
                for (user_id, _) in ids.iter().zip(at.iter()).filter(|(_, li)| **li == i64::MAX) {
                    if !changed.contains_key(user_id)
                        && let Some(event_id) = state.get(&member(user_id))
                    {
                        changed.insert(user_id.clone(), Some(placed(event_id)));
                    }
                }
            }
            Ok(Some((state.clone(), changed)))
        })?
        else {
            return Ok(None);
        };
        let mut joined: BTreeMap<&str, Option<i64>> = BTreeMap::new();
        let mut invited: BTreeMap<&str, Option<i64>> = BTreeMap::new();
        for (user_id, now) in &changed {
            let (mut joined_at, mut invited_at) = (None, None);
            if let Some((event_id, li)) = now {
                let event = self.read_event(room_id, &EventId::new(event_id.as_str()))?;
                match event["content"]["membership"].as_str() {
                    Some(JOIN_STR) => joined_at = Some(*li),
                    Some(INVITE_STR) => invited_at = Some(*li),
                    _ => {}
                }
            }
            joined.insert(user_id, joined_at);
            invited.insert(user_id, invited_at);
        }
        let (joined, joined_at) = move_members(&held.joined, &held.joined_at, &joined);
        let (invited, invited_at) = move_members(&held.invited, &held.invited_at, &invited);
        let mut heroes = Vec::new();
        for (ids, at) in [(&joined, &joined_at), (&invited, &invited_at)] {
            let mut first: Vec<(i64, &String)> = Vec::new();
            for (user_id, li) in ids.iter().zip(at.iter()) {
                keep_earliest(&mut first, *li, || user_id);
            }
            first.sort_unstable_by_key(|(li, _)| *li);
            for (_, user_id) in first {
                if heroes.len() < HEROES
                    && let Some(event_id) = state.get(&member(user_id))
                {
                    let event = self.read_event(room_id, &EventId::new(event_id))?;
                    heroes.push(Hero::of(user_id, &event));
                }
            }
        }
        Ok(Some((
            state,
            Roster {
                joined,
                invited,
                heroes,
                joined_at,
                invited_at,
            },
        )))
    }

    /// The roster of the room as it is now, from every member's event.
    /// `None` is a room with no state.
    fn read_roster(&self, room_id: &str) -> Result<Option<(StateSnapshot, Roster)>, RoomError> {
        // State and members under one lock, so the roster is cached against
        // the state it was built from even if the state moved since.
        let (state, members) = self.with_room_read(room_id, |_, log| {
            let state = log.current_state().cloned();
            let members = current_state(log)
                .into_iter()
                .filter(|(key, _)| key.event_type().as_str() == "m.room.member")
                .map(|(key, event_id)| {
                    // Where the member event sits in the room: state is
                    // keyed by user ID, and the heroes go in arrival order.
                    let li = log
                        .get(&EventId::new(event_id.as_str()))
                        .map_or(i64::MAX, |entry| entry.li.get());
                    (key.state_key().to_owned(), event_id, li)
                })
                .collect::<Vec<_>>();
            Ok((state, members))
        })?;
        let Some(state) = state else {
            return Ok(None);
        };
        let (mut joined, mut joined_at) = (Vec::new(), Vec::new());
        let (mut invited, mut invited_at) = (Vec::new(), Vec::new());
        let mut invited_heroes = Vec::new();
        let mut heroes = Vec::new();
        for (user_id, event_id, li) in members {
            // `read_event`, not `event`: the room's existence is already
            // established above, and `event` re-proves it under the room
            // lock once per member.
            let event = self.read_event(room_id, &EventId::new(event_id.as_str()))?;
            let hero = || Hero::of(&user_id, &event);
            match event["content"]["membership"].as_str() {
                Some(JOIN_STR) => {
                    keep_earliest(&mut heroes, li, hero);
                    joined.push(user_id);
                    joined_at.push(li);
                }
                Some(INVITE_STR) => {
                    keep_earliest(&mut invited_heroes, li, hero);
                    invited.push(user_id);
                    invited_at.push(li);
                }
                _ => {}
            }
        }
        heroes.sort_unstable_by_key(|(li, _)| *li);
        invited_heroes.sort_unstable_by_key(|(li, _)| *li);
        let mut heroes: Vec<Hero> = heroes
            .into_iter()
            .chain(invited_heroes)
            .map(|(_, hero)| hero)
            .collect();
        heroes.truncate(HEROES);
        Ok(Some((
            state,
            Roster {
                joined: Arc::new(joined),
                invited: Arc::new(invited),
                heroes,
                joined_at: Arc::new(joined_at),
                invited_at: Arc::new(invited_at),
            },
        )))
    }

    /// Whether the rules would let `sender` set this state event now. The
    /// event is built and authorized, and never appended.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the room is unknown or the rules refuse it.
    pub fn check_state(
        &self,
        room_id: &str,
        sender: &str,
        key: &Ed25519KeyPair,
        event_type: &str,
        state_key: &str,
        content: &Value,
    ) -> Result<(), RoomError> {
        self.with_room(room_id, |rooms, log| {
            rooms
                .build_event(
                    log,
                    room_id,
                    sender,
                    key,
                    event_type,
                    Some(state_key),
                    content,
                    None,
                )
                .map(drop)
        })
    }

    /// Set a state event.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the room is unknown or the rules refuse it.
    pub fn set_state(
        &self,
        room_id: &str,
        sender: &str,
        key: &Ed25519KeyPair,
        event_type: &str,
        state_key: &str,
        content: &Value,
    ) -> Result<String, RoomError> {
        self.set_state_sticky(room_id, sender, key, event_type, state_key, content, None)
    }

    /// [`Self::set_state`], with MSC4354 stickiness when `sticky_ms` is
    /// given. See [`Self::send_sticky`].
    ///
    /// # Errors
    ///
    /// As [`Self::set_state`].
    #[allow(clippy::too_many_arguments, reason = "an event is what it is")]
    pub fn set_state_sticky(
        &self,
        room_id: &str,
        sender: &str,
        key: &Ed25519KeyPair,
        event_type: &str,
        state_key: &str,
        content: &Value,
        sticky_ms: Option<u64>,
    ) -> Result<String, RoomError> {
        let content = &sanitized_member_content(event_type, content);
        self.with_room(room_id, |rooms, log| {
            rooms.append_with(
                log,
                room_id,
                sender,
                key,
                event_type,
                Some(state_key),
                content,
                sticky_ms,
                None,
            )
        })
    }

    /// The room's unexpired MSC4354 sticky events, each with the
    /// milliseconds it has left, in expiry order. With `after`, only those
    /// persisted after that stream position -- what a client with a sync
    /// token has not been sent yet; without it, every one, which is what a
    /// client joining the room or syncing from nothing is owed. Rows that
    /// have lapsed are removed on the way past.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the index or an event body cannot be read.
    pub fn sticky_events(
        &self,
        room_id: &str,
        after: Option<u64>,
    ) -> Result<Vec<(String, Value, u64)>, RoomError> {
        let now = now_ms();
        let mut out = Vec::new();
        for (key, value) in spindle_store::ReadView::scan_prefix(
            self.store.as_ref(),
            &spindle_core::keys::sticky_prefix(room_id),
        )? {
            let Some((expires, event_id)) = spindle_core::keys::sticky_parts(&key, room_id) else {
                continue;
            };
            if expires <= now {
                let _ = spindle_store::Store::delete(self.store.as_ref(), &key);
                continue;
            }
            let stream_id = value
                .as_slice()
                .try_into()
                .map(u64::from_be_bytes)
                .unwrap_or(0);
            if after.is_some_and(|after| stream_id <= after) {
                continue;
            }
            let event = self.event(room_id, &event_id)?;
            // A redaction strips the key, and the stickiness with it.
            if sticky::duration_of(&event).is_none() {
                continue;
            }
            out.push((event_id, event, expires - now));
        }
        Ok(out)
    }

    /// MSC4354: every unexpired sticky event of `room_id` as PDUs, for
    /// the `send_join` response. A joining server seeds them with the
    /// state, which is the one way an event older than what it knows can
    /// reach it without a backfill: the join response is the only place
    /// history arrives with no predecessor check.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the index or an event body cannot be read.
    pub fn sticky_pdus(&self, room_id: &str) -> Result<Vec<Value>, RoomError> {
        Ok(self
            .sticky_events(room_id, None)?
            .into_iter()
            .map(|(_, mut event, _)| {
                if let Some(object) = event.as_object_mut() {
                    object.remove("event_id");
                }
                event
            })
            .collect())
    }

    /// MSC4354: send every unexpired sticky event this server's users
    /// authored in `room_id` to `destination`, which has just joined and
    /// would otherwise learn of them only if they fell inside the join
    /// response. Rides the outbox like any fan-out; the peer's transaction
    /// handling makes a repeat a no-op.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the index cannot be read or the outbox
    /// written.
    pub fn push_sticky_to(&self, room_id: &str, destination: &str) -> Result<(), RoomError> {
        let mut queued = false;
        for (event_id, event, _) in self.sticky_events(room_id, None)? {
            let local = event["sender"]
                .as_str()
                .and_then(|sender| sender.split_once(':'))
                .is_some_and(|(_, domain)| domain == self.server_name);
            if !local {
                continue;
            }
            let stream_write = self.reserve_stream_id_for(SideNews::Nobody);
            let seq = stream_write.id();
            self.outbox.enqueue(
                self.store.as_ref(),
                &self.metrics,
                &[(destination, seq)],
                &crate::federation::outbox::reference(room_id, &event_id),
            )?;
            queued = true;
        }
        if queued {
            self.sync_now()?;
        }
        Ok(())
    }

    /// One event by ID.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the room or the event is unknown.
    pub fn event(&self, room_id: &str, event_id: &str) -> Result<Value, RoomError> {
        let raw = self.served_body(room_id, event_id)?;
        Ok(stamp(serde_json::from_slice(&raw)?, event_id))
    }

    /// The stored body of an event that clients may be served, unparsed.
    fn served_body(&self, room_id: &str, event_id: &str) -> Result<Vec<u8>, RoomError> {
        // The room has to exist before its events can be looked up, or an
        // unknown room would answer "no such event" and a client could not
        // tell the two apart.
        // A soft-failed or rejected event is held for the DAG only; the spec
        // keeps it from clients, so here it is as absent as one never sent.
        self.with_room_read(room_id, |_, log| {
            if log.sidelined(&EventId::new(event_id)).is_some()
                || log.historically_rejected(&EventId::new(event_id))
            {
                return Err(RoomError::MissingBody(event_id.to_owned()));
            }
            if log.get(&EventId::new(event_id)).is_none()
                && spindle_store::ReadView::get(
                    self.store.as_ref(),
                    &spindle_core::keys::imported_auth_only(room_id, event_id),
                )?
                .is_some()
            {
                return Err(RoomError::MissingBody(event_id.to_owned()));
            }
            Ok(())
        })?;
        spindle_store::ReadView::get(self.store.as_ref(), &event_body_key(room_id, event_id))?
            .ok_or_else(|| RoomError::MissingBody(event_id.to_owned()))
    }

    /// One event as a federation peer must see it: the stored PDU, exactly
    /// as it was signed.
    ///
    /// Unlike [`Rooms::event`], no `event_id` is added. From room version 3
    /// the ID is the hash of the event, not a field of it, and a PDU that
    /// carries one is malformed: Synapse refuses it outright (`v2/v3 events
    /// must not have an explicit event_id`), which made every event this
    /// server served over `/event`, `/backfill` and `/get_missing_events`
    /// unusable to a Synapse peer (found by the migration drill, #563).
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the room or the event is unknown.
    pub fn pdu(&self, room_id: &str, event_id: &str) -> Result<Value, RoomError> {
        self.with_room_read(room_id, |_, _| Ok(()))?;
        self.read_event(room_id, &EventId::new(event_id))
    }

    /// Redact an event.
    ///
    /// **The redaction algorithm is ruma's**, for the same reason the auth
    /// rules are (`docs/divergence.md` §3): it is spec-defined, fiddly, and
    /// version-dependent, and a second implementation of it is a second thing
    /// to keep in step with the spec. What is ours is only *when* it runs and
    /// what is stored afterwards.
    ///
    /// The redaction is itself an event, authorized like any other — a user
    /// who may not redact is refused by the rules rather than by a check here.
    ///
    /// **The stored body is rewritten in place**, which SPEC §10.5 calls for
    /// and which the log chain permits: `ChainHash::extend` covers the event
    /// *ID*, and a v11 event ID is the reference hash of the **redacted**
    /// form, so redacting changes neither. The chain still verifies, and so
    /// does the event ID over what is left. That is why this can rewrite
    /// history without breaking the integrity construction — the same property
    /// that lets an admin purge bodies (#83).
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the room or target is unknown, or the rules
    /// refuse the redaction.
    pub fn redact(
        &self,
        room_id: &str,
        sender: &str,
        key: &Ed25519KeyPair,
        target: &str,
        reason: Option<&str>,
    ) -> Result<String, RoomError> {
        // The target has to be an event of this room. Redacting something the
        // room does not have would mint an event that refers to nothing, and
        // federate that nothing to every peer.
        let known = self.with_room_read(room_id, |_, log| {
            Ok(log.get(&EventId::new(target)).is_some())
        })? || self.gap_position(room_id, target)?.is_some();
        if !known {
            return Err(RoomError::MissingBody(target.to_owned()));
        }

        let mut content = serde_json::Map::new();
        // `redacts` in content, not at the top level: MSC2174, which room v11
        // adopts (SPEC §11's version table).
        content.insert("redacts".to_owned(), Value::String(target.to_owned()));
        if let Some(reason) = reason {
            content.insert("reason".to_owned(), Value::String(reason.to_owned()));
        }
        let content = Value::Object(content);

        let redaction_id = self.with_room(room_id, |rooms, log| {
            // Before anything is stored: a refused redaction leaves no event.
            rooms.check_may_redact(log, room_id, sender, target)?;
            rooms.append(
                log,
                room_id,
                sender,
                key,
                "m.room.redaction",
                None,
                &content,
            )
        })?;

        // Only after the redaction is authorized, signed and stored. Rewriting
        // first would strip an event on behalf of a redaction the rules then
        // refused.
        self.apply_redaction(room_id, target, &redaction_id)?;
        Ok(redaction_id)
    }

    /// Drop the index rows of an event whose body is going away. Run while
    /// the body is still in hand, so its words are known.
    pub(super) fn unindex_body(
        &self,
        room_id: &str,
        event_id: &str,
        body: &Value,
    ) -> Result<(), RoomError> {
        if !self.search_indexed() {
            return Ok(());
        }
        let (Some(text), Some(li)) = (
            crate::search_index::body_of(body),
            self.event_position(room_id, event_id)?,
        ) else {
            return Ok(());
        };
        crate::search_index::remove(
            self.store.as_ref(),
            room_id,
            spindle_core::LinearIndex::from_raw(li),
            text,
        )?;
        Ok(())
    }

    /// Rewrite a stored event to its redacted form.
    pub(super) fn apply_redaction(
        &self,
        room_id: &str,
        target: &str,
        redaction_id: &str,
    ) -> Result<(), RoomError> {
        let stored = self.read_event(room_id, &EventId::new(target))?;

        // The room's own rules, not this build's default. Redaction is where
        // the versions differ most visibly -- which keys survive a redaction
        // changed in v11 -- so applying ours to someone else's room would
        // strip fields the room's own version keeps. `redacted_because`
        // goes in `unsigned`, which is not covered by the event ID -- so a
        // client can see why without the ID changing.
        let version = self.room_version(room_id)?;
        let json = Self::redacted_body(&version, &stored, redaction_id)?;
        self.unindex_body(room_id, target, &stored)?;

        spindle_store::Store::put(
            self.store.as_ref(),
            &event_body_key(room_id, target),
            &serde_json::to_vec(&json)?,
        )?;
        self.note_rewrite(room_id, target);
        Ok(())
    }

    /// Events related to `target`, in the order `direction` walks them.
    ///
    /// The index already holds them oldest first: its key ends in `li`, so a
    /// prefix scan comes back sorted with nothing doing the sorting, and the
    /// other order is the same rows from the end. A DAG server has to order
    /// these itself.
    ///
    /// A relation whose event has been redacted is skipped. `m.relates_to`
    /// lives in `content`, which redaction strips, so a redacted reaction
    /// stops being a reaction — filtered by reading the event rather than by
    /// deleting the index entry, because an index kept in step with redaction
    /// is one more thing that can fall out of step with it.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the room is unknown or the index cannot be
    /// read.
    #[allow(clippy::too_many_arguments, reason = "one argument per request field")]
    pub fn relations(
        &self,
        room_id: &str,
        target: &str,
        rel_type: Option<&str>,
        event_type: Option<&str>,
        from: Option<i64>,
        to: Option<i64>,
        direction: Direction,
        limit: usize,
    ) -> Result<RelationsPage, RoomError> {
        // The room has to exist, or an unknown room answers "no relations"
        // and a client cannot tell that from an event nobody replied to.
        self.with_room_read(room_id, |_, _| Ok(()))?;

        let prefix = spindle_core::keys::relation_prefix(room_id, target);
        let mut rows = spindle_store::ReadView::scan_prefix(self.store.as_ref(), &prefix)?;
        let forward = direction == Direction::Forward;
        if !forward {
            rows.reverse();
        }

        let mut out = Vec::new();
        let mut next = None;
        let mut first = None;
        for (key, value) in rows {
            let Some(li) = spindle_core::keys::li_from_key(&key) else {
                continue;
            };
            // Tokens are gaps, as in `/messages` (MSC4492): each sits just
            // below the entry at its position. So walking forward the entry
            // at `from` is the page's first and the one at `to` is past its
            // end, and walking backward it is the other way about.
            if from.is_some_and(|from| (li < from) == forward) {
                continue;
            }
            if to.is_some_and(|to| (li >= to) == forward) {
                break;
            }
            let Some((stored_type, event_id)) = decode_relation(&value) else {
                continue;
            };
            // Filtered here rather than by the key, so the unfiltered arity
            // can stay in timeline order -- see `keys::relation`.
            if rel_type.is_some_and(|wanted| stored_type != wanted) {
                continue;
            }
            let event = self.event(room_id, event_id)?;

            // Redacted: `m.relates_to` is gone from content, so this is no
            // longer a relation to anything.
            if relates_to(&event["content"]).is_none() {
                continue;
            }
            if event_type.is_some_and(|wanted| event["type"] != wanted) {
                continue;
            }
            // The gap this entry is reached from: below it, or above it.
            let gap = if forward { li } else { li.saturating_add(1) };
            if out.len() == limit {
                next = Some(gap);
                break;
            }
            first.get_or_insert(gap);
            out.push(event);
        }
        Ok(RelationsPage {
            chunk: out,
            next,
            first,
        })
    }

    /// The events around one event, and the room's state as it stood there.
    ///
    /// SPEC §10.5 in one line: "`/context` is a symmetric scan around it and
    /// `state_at(li)` for the state block". Both halves are cheap here for the
    /// same reason.
    ///
    /// **The window is arithmetic.** "The events around this one" is
    /// `li - n ..= li + n` over a contiguous range, because ordering was
    /// decided once at write. A DAG server has to establish that order before
    /// it can answer at all — which is the same reason `/messages` was the
    /// endpoint SPEC §10.4 singles out.
    ///
    /// **The state is the trie root that entry already carries.** Every
    /// `LogEntry` holds the content address of the state after it, and the
    /// nodes are content-addressed in the store, so state at an arbitrary past
    /// point is a rehydrate rather than a replay. That works at any depth,
    /// not only inside the resident window — a permalink to a five-year-old
    /// message gets the display names people actually had then.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the room or the event is unknown, or the state
    /// nodes it names cannot be read.
    pub fn context(
        &self,
        room_id: &str,
        event_id: &str,
        before: usize,
        after: usize,
    ) -> Result<Context, RoomError> {
        self.context_within(room_id, event_id, before, after, None)
    }

    /// [`Self::context`], seeing nothing above `bound`.
    ///
    /// A target above the bound is refused as absent rather than as
    /// forbidden: the caller may not learn that an event exists there. The
    /// window's later half stops at the bound, and `end` with it.
    ///
    /// # Errors
    ///
    /// As [`Self::context`].
    pub fn context_within(
        &self,
        room_id: &str,
        event_id: &str,
        before: usize,
        after: usize,
        bound: Option<i64>,
    ) -> Result<Context, RoomError> {
        self.context_visible(room_id, event_id, before, after, &bounded(bound), false)
    }

    /// As [`Self::context_within`], with the positions `visible` admits: a
    /// target the caller may not see is absent, and both halves of the
    /// window skip what they may not see (#268).
    ///
    /// With `lazy_members`, the state's membership events are only those of
    /// the senders in the answer. They are chosen by key, before a body is
    /// read, so the rest of the roster costs nothing.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError::MissingBody`] if the event is absent from the
    /// room or outside what the caller may see.
    fn context_visible(
        &self,
        room_id: &str,
        event_id: &str,
        before_limit: usize,
        after_limit: usize,
        visible: &ReadScope,
        lazy_members: bool,
    ) -> Result<Context, RoomError> {
        let spans = self.gap_spans(room_id)?;
        let found = if spans.is_empty() {
            self.context_log(room_id, event_id, before_limit, after_limit, visible)?
        } else {
            self.stitched_context(
                room_id,
                event_id,
                before_limit,
                after_limit,
                visible,
                &spans,
            )?
            .map(|window| {
                (
                    window.before,
                    window.after,
                    window.start,
                    window.end,
                    window.root,
                )
            })
        };

        let Some((before, after, start, end, state_root)) = found else {
            return Err(RoomError::MissingBody(event_id.to_owned()));
        };

        let mut events_before = Vec::with_capacity(before.len());
        for id in before {
            events_before.push(self.event(room_id, &id)?);
        }
        let mut events_after = Vec::with_capacity(after.len());
        for id in after {
            events_after.push(self.event(room_id, &id)?);
        }

        let event = self.event(room_id, event_id)?;
        let senders: Option<HashSet<&str>> = lazy_members.then(|| {
            std::iter::once(&event)
                .chain(&events_before)
                .chain(&events_after)
                .filter_map(|event| event["sender"].as_str())
                .collect()
        });
        let mut ids = Vec::new();
        self.snapshot_of(room_id, event_id, state_root)?
            .for_each(|key, id| {
                if key.event_type().as_str() != "m.room.member"
                    || senders
                        .as_ref()
                        .is_none_or(|senders| senders.contains(key.state_key()))
                {
                    ids.push(id.to_owned());
                }
            });
        let state = ids
            .iter()
            .map(|id| self.event(room_id, id))
            .collect::<Result<_, _>>()?;

        Ok(Context {
            event,
            events_before,
            events_after,
            state,
            start,
            end,
        })
    }

    /// The state `root` names, which is the state after `event_id`: the
    /// snapshot in memory if the room still holds it, there or as its
    /// current state, and otherwise the one rebuilt from the store. A
    /// rebuild reads every node, about one for each member.
    fn snapshot_of(
        &self,
        room_id: &str,
        event_id: &str,
        root: spindle_core::StateRoot,
    ) -> Result<StateSnapshot, RoomError> {
        let held = self.with_room_read(room_id, |_, log| {
            Ok(log
                .state_after_event(&EventId::new(event_id))
                .into_iter()
                .chain(log.current_state())
                .find(|state| state.root() == root)
                .cloned())
        })?;
        held.map_or_else(|| self.snapshot_at(root), Ok)
    }

    /// The `/context` window from the log alone, for a room with no filled
    /// gap: see [`Self::context_visible`].
    #[allow(
        clippy::type_complexity,
        reason = "the window's two halves, its tokens and its state, as the caller wants them"
    )]
    fn context_log(
        &self,
        room_id: &str,
        event_id: &str,
        before_limit: usize,
        after_limit: usize,
        visible: &ReadScope,
    ) -> Result<Option<(Vec<String>, Vec<String>, i64, i64, spindle_core::StateRoot)>, RoomError>
    {
        self.with_room_read(room_id, |_, log| {
            let Some(entry) = log.get(&EventId::new(event_id)) else {
                return Ok(None);
            };
            let target = entry.li.get();
            if !visible.admits_entry(log, &entry) {
                return Ok(None);
            }
            let state_root = entry.state_root;

            // Each side has its own limit and stops at the end of the log
            // rather than running off it.
            let before: Vec<String> = log
                .entries_in(..target)
                .rev()
                .filter(|entry| visible.admits_entry(log, entry))
                .take(before_limit)
                .map(|entry| entry.event_id.as_str().to_owned())
                .collect();
            let after: Vec<String> = log
                .entries_in(target.saturating_add(1)..)
                .filter(|entry| visible.admits_entry(log, entry))
                .take(after_limit)
                .map(|entry| entry.event_id.as_str().to_owned())
                .collect();

            // The gaps at the window's two edges, which are where a client
            // paginates on from: just below the oldest event it holds, and
            // just above the newest. A position names the gap *below* an
            // entry, so the upper edge is one past the last entry taken --
            // naming the entry itself handed a forward page that entry a
            // second time.
            let start = before.last().map_or(target, |id| {
                log.get(&EventId::new(id.as_str()))
                    .map_or(target, |entry| entry.li.get())
            });
            let end = after
                .last()
                .map_or(target, |id| {
                    log.get(&EventId::new(id.as_str()))
                        .map_or(target, |entry| entry.li.get())
                })
                .saturating_add(1);
            Ok(Some((before, after, start, end, state_root)))
        })
    }

    /// The room an event lives in, from the reverse index.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the read fails.
    pub fn room_of_event(&self, event_id: &str) -> Result<Option<String>, RoomError> {
        Ok(spindle_store::ReadView::get(
            self.store.as_ref(),
            &spindle_core::keys::event_room(event_id),
        )?
        .and_then(|bytes| String::from_utf8(bytes).ok()))
    }

    /// Erase a pending invite: the membership row and the side record.
    ///
    /// Deletion rather than a `leave` row, deliberately: the leave section
    /// of `/sync` renders a departure from the room's log, and there is no
    /// log here — a `leave` row pointing at a room this server never held
    /// would fail every sync that touched it. An invite that was rejected
    /// (or revoked from the other side) simply stops appearing, which is
    /// also what a client does with it.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the store refuses the deletes.
    pub fn clear_pending_invite(&self, user_id: &str, room_id: &str) -> Result<(), RoomError> {
        let pending = spindle_store::ReadView::get(
            self.store.as_ref(),
            &spindle_core::keys::user_room(
                spindle_core::keys::Keyspace::PendingInvite,
                user_id,
                room_id,
            ),
        )?
        .is_some();
        if !pending {
            return Ok(());
        }
        // For the user's other clients, as in `forget`.
        let _position = self.reserve_stream_id();
        spindle_store::Store::delete(
            self.store.as_ref(),
            &spindle_core::keys::user_room(
                spindle_core::keys::Keyspace::Membership,
                user_id,
                room_id,
            ),
        )?;
        spindle_store::Store::delete(
            self.store.as_ref(),
            &spindle_core::keys::user_room(
                spindle_core::keys::Keyspace::PendingInvite,
                user_id,
                room_id,
            ),
        )?;
        Ok(())
    }

    /// The room's state at a past point, rebuilt from its content address.
    ///
    /// Not from the resident window: that bounds what is kept *materialized*,
    /// and this is a read path where paying to rebuild is the right trade. The
    /// nodes are content-addressed and shared, so an old state that differs
    /// from a newer one by a single entry costs a handful of node reads rather
    /// than a full copy — the property SPEC §6.1 claims and the reason the
    /// trie is a trie.
    fn state_at(
        &self,
        room_id: &str,
        root: spindle_core::StateRoot,
    ) -> Result<Vec<Value>, RoomError> {
        let snapshot = self.snapshot_at(root)?;
        let mut ids = Vec::with_capacity(snapshot.len());
        snapshot.for_each(|_, event_id| ids.push(event_id.to_owned()));
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            out.push(self.event(room_id, &id)?);
        }
        Ok(out)
    }

    /// The state a content address names, as `(type, state_key)` to event ID.
    fn snapshot_at(&self, root: spindle_core::StateRoot) -> Result<StateSnapshot, RoomError> {
        let mut load = |address: &spindle_core::StateRoot| {
            spindle_store::ReadView::get(
                self.store.as_ref(),
                &spindle_core::keys::content_addressed(
                    spindle_core::keys::Keyspace::StateNode,
                    address.as_bytes(),
                ),
            )
            .ok()
            .flatten()
        };
        spindle_core::StateSnapshot::rehydrate(
            root,
            &mut load,
            spindle_store::ReadView::key_table(self.store.as_ref()),
        )
        .map_err(|error| RoomError::Build(format!("cannot rebuild state: {error:?}")))
    }

    /// Resolve a [`StateAtAnchor`] to the log entry it names — shared by
    /// `admin_state_at` and `purge_history`, so "the point before 14:03"
    /// means the same entry whether it is being read or purged to.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError::UnknownRoom`] for a room that does not
    /// exist, and [`RoomError::UnknownState`] when the log starts after
    /// the requested point or the event is not in this room.
    pub fn resolve_anchor(
        &self,
        room_id: &str,
        anchor: &StateAtAnchor,
    ) -> Result<(i64, String), RoomError> {
        let resolve = |li: i64| -> Result<(i64, String), RoomError> {
            self.with_room_read(room_id, |_, log| {
                log.entry_at_or_before(li)
                    .map(|entry| (entry.li.get(), entry.event_id.as_str().to_owned()))
                    .ok_or_else(|| RoomError::UnknownState("entry at or before that point".into()))
            })
        };
        match anchor {
            StateAtAnchor::Li(li) => resolve(*li),
            StateAtAnchor::Event(id) => self.with_room_read(room_id, |_, log| {
                log.get(&EventId::new(id.as_str()))
                    .map(|entry| (entry.li.get(), entry.event_id.as_str().to_owned()))
                    .ok_or_else(|| RoomError::UnknownState("such an event in this room".into()))
            }),
            StateAtAnchor::Ts(wanted) => {
                let (mut low, high) = self.with_room_read(room_id, |_, log| {
                    let mut entries = log.entries();
                    let first = entries.next().map(|entry| entry.li.get());
                    let last = entries.next_back().map(|entry| entry.li.get());
                    Ok((first, last.or(first)))
                })?;
                let (Some(mut low_li), Some(mut high_li)) = (low.take(), high) else {
                    return Err(RoomError::UnknownState("entries in this room".into()));
                };
                let ts_of = |li: i64| -> Result<(i64, u64), RoomError> {
                    let (mut li, mut event_id) = resolve(li)?;
                    loop {
                        match self.event(room_id, &event_id) {
                            Ok(event) => {
                                return Ok((li, event["origin_server_ts"].as_u64().unwrap_or(0)));
                            }
                            // A purged body cannot say when it happened;
                            // the nearest surviving predecessor bounds it
                            // from below — state bodies survive every
                            // purge, so the walk terminates. A fully
                            // purged prefix reads as time zero, which
                            // resolves conservatively into the purge.
                            Err(RoomError::MissingBody(_)) => match resolve(li - 1) {
                                Ok((below_li, below_id)) => {
                                    li = below_li;
                                    event_id = below_id;
                                }
                                Err(_) => return Ok((li, 0)),
                            },
                            Err(error) => return Err(error),
                        }
                    }
                };
                let (first_li, first_ts) = ts_of(low_li)?;
                if first_ts > *wanted {
                    return Err(RoomError::UnknownState(
                        "entry at or before that time".into(),
                    ));
                }
                // Invariant: the entry at or before `low_li` is at or
                // under the wanted time. Probe above the midpoint so the
                // range always narrows; a probe landing in a gap between
                // entries resolves to the nearest entry below it, which
                // both branches handle.
                low_li = first_li;
                while low_li < high_li {
                    let probe = low_li + (high_li - low_li + 1) / 2;
                    let (entry_li, entry_ts) = ts_of(probe)?;
                    if entry_ts <= *wanted {
                        low_li = probe;
                    } else {
                        high_li = entry_li - 1;
                    }
                }
                resolve(low_li)
            }
        }
    }

    /// The event closest to `ts`, on the side `direction` names.
    ///
    /// `/timestamp_to_event`'s whole job. [`StateAtAnchor::Ts`] already
    /// answers the backward side -- the last entry at or under a time -- so
    /// that is what this delegates to; the forward side is the entry after
    /// it, because the log is ordered and "the first entry at or after `ts`"
    /// is the successor of "the last entry strictly before `ts`".
    ///
    /// The one case that is not a successor is a `ts` at or below the room's
    /// first event: there is nothing before it to take the successor of, and
    /// the answer is the first entry itself.
    ///
    /// # The assumption, stated rather than buried
    ///
    /// A binary search over the linear index assumes `origin_server_ts`
    /// rises with it. In a room this server sequenced, it does. In a room
    /// with **backfilled** history it need not: the linear index is arrival
    /// order, and history fetched from a peer arrives now and is stamped
    /// then. Against such a room this returns *an* event near the time
    /// rather than provably the nearest.
    ///
    /// That is the same assumption the admin `state_at?ts` anchor makes and
    /// the same one Synapse makes locally -- Synapse then asks the room's
    /// other servers, which is federation work this does not do yet. The
    /// alternative locally is a scan of the whole room per request, which is
    /// the trade this declines.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError::UnknownRoom`] if the room is not held here, and
    /// [`RoomError::UnknownState`] when the room has no event on that side
    /// of the timestamp.
    pub fn event_at_timestamp(
        &self,
        room_id: &str,
        ts: u64,
        direction: TimestampDirection,
    ) -> Result<(String, u64), RoomError> {
        let stamped = |event_id: String| -> Result<(String, u64), RoomError> {
            let ts = self
                .event(room_id, &event_id)
                .map(|event| event["origin_server_ts"].as_u64().unwrap_or(0))
                // A purged body cannot say when it happened. The entry is
                // still the right answer -- the caller asked which event,
                // not what it said -- so the time is reported as 0 rather
                // than the whole call failing.
                .unwrap_or(0);
            Ok((event_id, ts))
        };
        match direction {
            TimestampDirection::Backward => {
                let (_, event_id) = self.resolve_anchor(room_id, &StateAtAnchor::Ts(ts))?;
                stamped(event_id)
            }
            TimestampDirection::Forward => {
                // The last entry strictly before `ts`, then the one after
                // it. `ts - 1` rather than `ts` so an entry stamped exactly
                // `ts` is not itself the predecessor -- the forward side is
                // inclusive of an exact match.
                let before = match ts.checked_sub(1) {
                    Some(before) => self.resolve_anchor(room_id, &StateAtAnchor::Ts(before)),
                    None => Err(RoomError::UnknownState(
                        "entry at or before that time".into(),
                    )),
                };
                let after = match before {
                    Ok((li, _)) => self.with_room_read(room_id, |_, log| {
                        Ok(log
                            .entries_in((std::ops::Bound::Excluded(li), std::ops::Bound::Unbounded))
                            .next()
                            .map(|entry| entry.event_id.as_str().to_owned()))
                    })?,
                    // Nothing before it, so the room's first entry is the
                    // first at or after -- which is also the `ts = 0` case,
                    // where there is no `ts - 1` to ask about.
                    Err(RoomError::UnknownState(_)) => self.with_room_read(room_id, |_, log| {
                        Ok(log
                            .entries()
                            .next()
                            .map(|entry| entry.event_id.as_str().to_owned()))
                    })?,
                    Err(error) => return Err(error),
                };
                let event_id = after
                    .ok_or_else(|| RoomError::UnknownState("entry at or after that time".into()))?;
                stamped(event_id)
            }
        }
    }

    /// Events in `li` order, newest first, starting below `from`.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the room is unknown or its records cannot be
    /// read.
    pub fn messages(
        &self,
        room_id: &str,
        from: Option<i64>,
        limit: usize,
    ) -> Result<(Vec<TimelineEvent>, Option<i64>), RoomError> {
        self.messages_within(room_id, from, limit, None)
    }

    /// [`Self::messages`], seeing nothing above `bound`.
    ///
    /// The bound is a former member's departure: what was said while they
    /// were there is theirs to read, and what was said after is not. `None`
    /// is the whole room. Applied inside the scan rather than by trimming
    /// the page afterwards, so a page never comes back short because its
    /// newer half was cut off -- the client would read that as the end.
    ///
    /// # Errors
    ///
    /// As [`Self::messages`].
    pub fn messages_within(
        &self,
        room_id: &str,
        from: Option<i64>,
        limit: usize,
        bound: Option<i64>,
    ) -> Result<(Vec<TimelineEvent>, Option<i64>), RoomError> {
        self.messages_visible(room_id, from, limit, &bounded(bound))
    }

    /// As [`Self::messages`], showing only the positions `visible` admits.
    ///
    /// The general form of the bound above: `joined` and `invited` history
    /// visibility admit a former member to several stretches of the room
    /// rather than one prefix of it (#268), and the predicate is what those
    /// stretches compile to. Positions refused are skipped, not stopped
    /// at, so a page walks on past a gap to the next stretch the caller
    /// may see; the `next` token is the position after the last one taken.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError::UnknownRoom`] if the room does not exist.
    fn messages_visible(
        &self,
        room_id: &str,
        from: Option<i64>,
        limit: usize,
        visible: &ReadScope,
    ) -> Result<(Vec<TimelineEvent>, Option<i64>), RoomError> {
        self.page_visible(
            room_id,
            Page {
                from,
                to: None,
                direction: Direction::Backward,
            },
            limit,
            visible,
        )
    }

    /// One `/messages` page in either direction, of the positions
    /// `visible` admits.
    ///
    /// Positions are the gaps between entries: `t{p}` sits just below the
    /// entry at `p`. A backward page from `p` takes entries under it,
    /// newest first; a forward page takes entries at or above it, oldest
    /// first. `to`, when given, is a gap the page does not cross. The
    /// returned token is the gap a following page in the same direction
    /// starts from, and `None` when there is nothing further that way.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError::UnknownRoom`] if the room does not exist.
    pub(crate) fn page_visible(
        &self,
        room_id: &str,
        page: Page,
        limit: usize,
        visible: &ReadScope,
    ) -> Result<(Vec<TimelineEvent>, Option<i64>), RoomError> {
        let Page {
            from,
            to,
            direction,
        } = page;
        // A room with a filled federation gap pages in stitched order, the
        // gap's segment spliced in below the event accepted across it
        // (`gaps`). Every other room takes the plain range scan below.
        let spans = self.gap_spans(room_id)?;
        let wanted = if spans.is_empty() {
            self.page_log(room_id, from, to, direction, limit, visible)?
        } else {
            self.with_room_read(room_id, |rooms, log| {
                let stitch = gaps::Stitch {
                    rooms,
                    room_id,
                    log,
                    spans: &spans,
                    visible,
                };
                let mut wanted: Vec<(i64, String)> = Vec::new();
                let mut next = None;
                match direction {
                    Direction::Backward => stitch.backward(from, to, &mut |item| {
                        if wanted.len() == limit {
                            next = Some(stitch.above(item.position));
                            return Ok(false);
                        }
                        wanted.push((item.position, item.event_id));
                        Ok(true)
                    })?,
                    Direction::Forward => {
                        stitch.forward(from, to, &mut |item| {
                            if wanted.len() == limit {
                                next = Some(item.position);
                                return Ok(false);
                            }
                            wanted.push((item.position, item.event_id));
                            Ok(true)
                        })?;
                        if next.is_none() {
                            next = wanted.last().map(|(position, _)| stitch.above(*position));
                        }
                    }
                }
                Ok((wanted, next))
            })?
        };

        let (wanted, next) = wanted;
        let watermark = self.purge_watermark(room_id)?;
        let mut out = Vec::with_capacity(wanted.len());
        for (li, event_id) in wanted {
            let json = match self.read_event(room_id, &EventId::new(event_id.as_str())) {
                Ok(json) => json,
                // SPEC/#83 §3: a purged entry is a marker, not a hole —
                // the client can tell "deleted on purpose" from "never
                // existed", which is the property purge preserves.
                Err(RoomError::MissingBody(_)) if watermark.is_some_and(|mark| li < mark) => {
                    purged_marker()
                }
                Err(error) => return Err(error),
            };
            out.push(TimelineEvent { event_id, li, json });
        }
        Ok((out, next))
    }

    /// The plain `/messages` scan over the log alone, for a room with no
    /// filled gap: see [`Self::page_visible`].
    #[allow(
        clippy::type_complexity,
        reason = "the page's IDs and the token after it, as the caller wants them"
    )]
    fn page_log(
        &self,
        room_id: &str,
        from: Option<i64>,
        to: Option<i64>,
        direction: Direction,
        limit: usize,
        visible: &ReadScope,
    ) -> Result<(Vec<(i64, String)>, Option<i64>), RoomError> {
        // Against the open log, not a fresh `load()`. Reloading rebuilt the
        // whole `RoomLog` from storage on every page, which made the one
        // endpoint SPEC §10.4 calls "a reverse range scan ... that is the
        // whole implementation" cost `O(room)` per request instead. The API
        // benchmark caught it: `/messages` grew 2.47x between a 10-event room
        // and a 500-event one, and `/sync` 4.79x, while `send` stayed flat.
        self.with_room_read(room_id, |_, log| {
            let mut wanted = Vec::new();
            let mut next = None;
            let mut take = |entry: &spindle_core::LogEntry, gap_after: i64| {
                let li = entry.li.get();
                if !visible.admits_entry(log, entry) {
                    return true;
                }
                if wanted.len() == limit {
                    next = Some(gap_after);
                    return false;
                }
                wanted.push((li, entry.event_id.as_str().to_owned()));
                true
            };
            match direction {
                Direction::Backward => {
                    let upper = from.unwrap_or(i64::MAX);
                    let lower = to.unwrap_or(i64::MIN);
                    if lower < upper {
                        for entry in log.entries_in(lower..upper).rev() {
                            // The next backward page starts just above the
                            // entry this one could not take.
                            if !take(&entry, entry.li.get() + 1) {
                                break;
                            }
                        }
                    }
                }
                Direction::Forward => {
                    let lower = from.unwrap_or(i64::MIN);
                    let upper = to.unwrap_or(i64::MAX);
                    if lower < upper {
                        for entry in log.entries_in(lower..upper) {
                            // And the next forward page just below it.
                            if !take(&entry, entry.li.get()) {
                                break;
                            }
                        }
                    }
                    // A forward page that reaches the newest event still
                    // names where to carry on, one past it: the room's live
                    // end is not its last, and a client following it forward
                    // (a permalink's focused timeline) resumes there. Only an
                    // empty page names none. That is Synapse's answer, and
                    // what matrix-rust-sdk's `/context` test pages on.
                    if next.is_none() {
                        next = wanted.last().map(|(li, _)| li + 1);
                    }
                }
            }
            Ok((wanted, next))
        })
    }

    /// Events in `room_id` that `matches` accepts, newest first, starting
    /// below `from`, of the positions `visible` admits: `hit` is given at
    /// most `limit` of them, and the answer is the position a following page
    /// starts below.
    ///
    /// This is `/search` (#7's "search basics"), and it is a walk: every
    /// body the walk passes is read and put to `matches`, so a search costs
    /// the room it searches, back to the oldest position the caller may see
    /// or until `limit` hits are in hand. With `[search] index` on and a
    /// `needle` that `matches` tests as lowercase containment in
    /// `content.body`, the word index drops the positions that cannot match
    /// first, so only the candidates are read (#830). The candidates are
    /// taken from the spine a batch at a time, so memory follows the page
    /// and not the room's history (#1313). Each batch is taken under the
    /// room's read lock and its bodies read outside it, as
    /// `messages_visible` does. A purged body below the watermark is not a
    /// hit (there is nothing to match), where every other missing body is
    /// the error it is.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError::UnknownRoom`] if the room does not exist.
    #[allow(clippy::too_many_arguments)]
    fn search(
        &self,
        user_id: &str,
        room_id: &str,
        from: Option<i64>,
        limit: usize,
        visible: &ReadScope,
        plan: &SearchPlan<'_>,
        hit: &mut dyn FnMut(TimelineEvent),
    ) -> Result<Option<i64>, RoomError> {
        let SearchPlan { needle, matches } = *plan;
        // Positions below this are still to be walked.
        let mut upper = from.map_or(Bound::Unbounded, Bound::Excluded);
        // Read once, after the first batch is taken: every later batch is
        // below it, and the log only gains positions above.
        let mut index = None;
        let mut erased = None;
        let mut hits = 0;
        loop {
            // A batch is bounded by the entries examined, not the ones
            // admitted, so an unreadable stretch neither holds the lock
            // long nor grows the batch.
            let (candidates, lowest) = self.with_room_read(room_id, |_, log| {
                let mut candidates = Vec::new();
                let mut lowest = None;
                for entry in log
                    .entries_in((Bound::Unbounded, upper))
                    .rev()
                    .take(SEARCH_BATCH)
                {
                    lowest = Some(entry.li.get());
                    if visible.admits_entry(log, &entry) {
                        candidates.push((entry.li.get(), entry.event_id.as_str().to_owned()));
                    }
                }
                Ok((candidates, lowest))
            })?;
            let Some(lowest) = lowest else {
                return Ok(None);
            };
            upper = Bound::Excluded(lowest);
            // The index only marks candidates that cannot match. They stay
            // in the walk, unread: a page that ends on one still says a
            // further page may follow, exactly as the scan does. Read after
            // the spine, so every position it covers has its rows already:
            // an append writes its rows and moves the marker in one batch.
            if index.is_none() {
                index = Some(self.search_narrowing(room_id, needle)?);
                erased = self.erased_users()?;
            }
            let narrowing = index.as_ref().and_then(Option::as_ref);
            let watermark = self.purge_watermark(room_id)?;
            for (li, event_id) in candidates {
                if hits == limit {
                    // This candidate is where the next page begins: `from`
                    // is exclusive, so one above it.
                    return Ok(Some(li + 1));
                }
                if narrowing
                    .is_some_and(|(marked, narrowed)| li <= *marked && !narrowed.contains(&li))
                {
                    continue;
                }
                let json = match self.read_event(room_id, &EventId::new(event_id.as_str())) {
                    Ok(json) => json,
                    Err(RoomError::MissingBody(_)) if watermark.is_some_and(|mark| li < mark) => {
                        continue;
                    }
                    Err(error) => return Err(error),
                };
                let json = stamp(json, &event_id);
                let json = match &erased {
                    Some(erased) => self.prune_erased_with(erased, user_id, room_id, json)?,
                    None => json,
                };
                if matches(&json) {
                    hits += 1;
                    hit(TimelineEvent { event_id, li, json });
                }
            }
        }
    }

    /// The word index's answer for `needle`: the position it has indexed
    /// through, and the candidates. `None` when it cannot narrow the walk.
    fn search_narrowing(
        &self,
        room_id: &str,
        needle: Option<&str>,
    ) -> Result<Option<(i64, BTreeSet<i64>)>, RoomError> {
        let Some(needle) = needle.filter(|_| self.search_indexed()) else {
            return Ok(None);
        };
        let Some(marked) = crate::search_index::marker(self.store.as_ref(), room_id)? else {
            return Ok(None);
        };
        Ok(
            crate::search_index::candidates(self.store.as_ref(), room_id, needle)?
                .map(|narrowed| (marked, narrowed)),
        )
    }

    /// Room IDs a user is joined to.
    ///
    /// A prefix scan of that user's membership rows, so the cost is
    /// proportional to the rooms they are in rather than to the rooms the
    /// server knows. Reading it from storage rather than from the open-rooms
    /// map is what makes it correct after a restart, when nothing is open yet.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the index cannot be read.
    pub fn joined(&self, user_id: &str) -> Result<Vec<String>, RoomError> {
        self.membership_rooms(user_id, JOIN)
    }

    /// Everyone currently joined to a room, with their profile at the time
    /// they joined.
    ///
    /// Read from the room's own state rather than from the membership index:
    /// the index is keyed by user so that "which rooms is this user in" is a
    /// prefix scan, and answering the transpose from it would mean scanning
    /// every user the server knows. The state snapshot already holds exactly
    /// this room's members, so the cost is proportional to the room -- which
    /// is what the caller asked for.
    ///
    /// `display_name` and `avatar_url` are whatever the member event carries.
    /// A member who set neither gets JSON nulls, which is what the spec's
    /// `RoomMember` says and what a client expects to see.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError::UnknownRoom`] if the room does not exist, or
    /// [`RoomError`] if a member event body cannot be read.
    pub fn joined_members(&self, room_id: &str) -> Result<Map<String, Value>, RoomError> {
        let members = self.with_room_read(room_id, |_, log| {
            Ok(current_state(log)
                .into_iter()
                .filter(|(key, _)| key.event_type().as_str() == "m.room.member")
                .map(|(key, event_id)| (key.state_key().to_owned(), event_id))
                .collect::<Vec<_>>())
        })?;
        let mut out = Map::new();
        for (user_id, event_id) in members {
            // `read_event`, not `event`: `with_room` above already proved
            // the room exists, and `event` re-proves it under the room lock
            // once per member -- 800 lock acquisitions in an 800-member
            // room, for a fact settled before the loop started.
            let event = self.read_event(room_id, &EventId::new(event_id.as_str()))?;
            if event["content"]["membership"].as_str() != Some(JOIN_STR) {
                continue;
            }
            out.insert(
                user_id,
                serde_json::json!({
                    "display_name": event["content"]["displayname"].clone(),
                    "avatar_url": event["content"]["avatar_url"].clone(),
                }),
            );
        }
        Ok(out)
    }

    /// What a room looks like from outside it.
    ///
    /// Every field is read from current state, and every one of them is
    /// optional in the response because every one of them is optional in the
    /// room: a room with no name, no topic and no avatar is ordinary, not
    /// broken. `UnknownState` is therefore not an error here -- it is the
    /// answer "the room never set that", which the caller renders as absent.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError::UnknownRoom`] if the room does not exist.
    pub fn summary(&self, room_id: &str) -> Result<RoomSummary, RoomError> {
        // Establishes the room exists before any of the optional reads, so an
        // unknown room is a 404 rather than a summary of nothing.
        // The count is all this needs; it used to read and parse every
        // member's body to render a name and an avatar, then keep `.len()`.
        let joined = self.joined_member_count(room_id)?;

        let string = |event_type: &str, field: &str| -> Option<String> {
            self.state_event(room_id, event_type, "")
                .ok()
                .and_then(|content| content[field].as_str().map(str::to_owned))
        };

        let join_rule = string("m.room.join_rules", "join_rule");
        Ok(RoomSummary {
            room_id: room_id.to_owned(),
            name: string("m.room.name", "name"),
            topic: string("m.room.topic", "topic"),
            avatar_url: string("m.room.avatar", "url"),
            canonical_alias: string("m.room.canonical_alias", "alias"),
            num_joined_members: joined,
            // `world_readable` is about *history*, not about joining, so it
            // comes from m.room.history_visibility rather than the join rules.
            // Conflating the two would report a public room whose history is
            // members-only as readable by anyone.
            world_readable: self
                .state_event(room_id, "m.room.history_visibility", "")
                .ok()
                .and_then(|content| content["history_visibility"].as_str().map(str::to_owned))
                .as_deref()
                == Some("world_readable"),
            guest_can_join: self
                .state_event(room_id, "m.room.guest_access", "")
                .ok()
                .and_then(|content| content["guest_access"].as_str().map(str::to_owned))
                .as_deref()
                == Some("can_join"),
            join_rule,
            room_type: string("m.room.create", "type"),
            encryption: string("m.room.encryption", "algorithm"),
        })
    }

    /// Drop a room from one user's view of the server.
    ///
    /// Purely local bookkeeping: no event is appended, so nobody else's view
    /// of the room changes and the log still records that the user left. The
    /// spec refuses a forget from someone still in the room, and so does this
    /// -- otherwise a client could hide a room it is still receiving events
    /// for, and every subsequent `/sync` would contradict the hiding.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError::UnknownRoom`] if the room does not exist, or
    /// [`RoomError::Forbidden`] if the user is still joined or invited.
    pub fn forget(&self, user_id: &str, room_id: &str) -> Result<(), RoomError> {
        // Opening the room is what makes an unknown room a 404 rather than a
        // silent success: without it, forgetting a room that never existed
        // would happily write a marker for it.
        self.with_room_read(room_id, |_, _| Ok(()))?;
        let current = spindle_store::ReadView::get(
            self.store.as_ref(),
            &spindle_core::keys::user_room(
                spindle_core::keys::Keyspace::Membership,
                user_id,
                room_id,
            ),
        )?;
        if matches!(current.as_deref(), Some(JOIN | INVITE)) {
            return Err(RoomError::Forbidden(format!(
                "{user_id} is still in {room_id} and cannot forget it"
            )));
        }
        // No append says that the room is gone, and a sliding sync looks for
        // nothing while the stream stands still. The position is what shows
        // the user's other clients that their list is shorter. It is
        // finished, and the waiters woken, when this returns, so the marker
        // is there to be read.
        let _position = self.reserve_stream_id();
        spindle_store::Store::put(
            self.store.as_ref(),
            &spindle_core::keys::user_room(
                spindle_core::keys::Keyspace::Forgotten,
                user_id,
                room_id,
            ),
            &[],
        )?;
        Ok(())
    }

    /// Whether `user_id` has forgotten `room_id`.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the index cannot be read.
    pub fn is_forgotten(&self, user_id: &str, room_id: &str) -> Result<bool, RoomError> {
        Ok(spindle_store::ReadView::get(
            self.store.as_ref(),
            &spindle_core::keys::user_room(
                spindle_core::keys::Keyspace::Forgotten,
                user_id,
                room_id,
            ),
        )?
        .is_some())
    }

    /// Wake everything blocked in [`Self::wait_for_news`].
    ///
    /// For appends the append itself notifies; this is for the other thing a
    /// waiting `/sync` can be waiting on — a to-device message, which lands
    /// outside any room and would otherwise wait out the full timeout.
    pub fn wake_sync_waiters(&self) {
        self.wakes.everyone();
    }

    /// The signal behind [`Self::wait_for_news`], for a loop that must not
    /// hold the rooms, and so the store, while it waits.
    #[must_use]
    pub fn wakes(&self) -> Arc<crate::wakes::Wakes> {
        Arc::clone(&self.wakes)
    }

    /// Reserve a side-stream position until its writer finishes.
    ///
    /// Keep the returned guard alive through every store write. Dropping it
    /// releases the position and wakes sync waiters, including on error or
    /// panic. Publishing at allocation lets a sync acknowledge a message
    /// before it exists, then delete it unseen when the write finally lands.
    #[must_use]
    pub fn reserve_stream_id(&self) -> SideStreamWrite<'_> {
        self.reserve_stream_id_for(SideNews::Everyone)
    }

    /// [`Self::reserve_stream_id`], saying whom the write is news for.
    fn reserve_stream_id_for<'a>(&'a self, news: SideNews<'a>) -> SideStreamWrite<'a> {
        SideStreamWrite {
            stream: &self.stream,
            // The one infallible allocation: its callers write the row
            // the position names next, and a store refusing the lease
            // extension is refusing that write too. Handing the position
            // out anyway would let a restart resume below the row and
            // re-issue it, so the request dies here instead -- before
            // any position is taken, so the watermark is left no hole.
            id: self
                .allocate_stream_id()
                .expect("the stream allocation lease can be extended"),
            wakes: &self.wakes,
            news,
        }
    }

    /// The next stream position, extending the durable allocation lease
    /// past it first when it has run out.
    ///
    /// The lease is what lets a start resume the counter without
    /// scanning every drawer that holds a position without a stream
    /// row, and it only proves that while no position above it has been
    /// handed out. Extending it costs one strict commit per
    /// [`CHECKPOINT_LEASE`] positions -- the cadence the sync checkpoint
    /// already paid, and now the only one: a position a token
    /// acknowledges is at or below the lease by construction.
    ///
    /// # Errors
    ///
    /// Returns the storage error of the lease extension that failed. No
    /// position is taken in that case.
    fn allocate_stream_id(&self) -> Result<u64, RoomError> {
        loop {
            let ceiling = self
                .checkpointed_position
                .load(std::sync::atomic::Ordering::Acquire);
            if let Some(id) = self.stream.allocate_within(ceiling) {
                return Ok(id);
            }
            // Sized from the next id, not the old ceiling: after a start
            // whose lease could not be established the ceiling can sit
            // far below the counter, and one extension has to cover the
            // whole gap, not a lease-sized step of it.
            let next = self.stream.next_id();
            self.extend_lease(next.saturating_add(CHECKPOINT_LEASE - 1))?;
        }
    }

    /// Make `lease` the durable floor, unless it already reaches there.
    fn extend_lease(&self, lease: u64) -> Result<(), RoomError> {
        let _writing = self
            .lease_writes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if lease
            <= self
                .checkpointed_position
                .load(std::sync::atomic::Ordering::Acquire)
        {
            return Ok(());
        }
        write_stream_lease(self.store.as_ref(), lease)?;
        self.checkpointed_position
            .store(lease, std::sync::atomic::Ordering::Release);
        Ok(())
    }

    /// When `event_id` was committed, if it was recently and by this
    /// process.
    #[must_use]
    pub fn committed_at(&self, event_id: &str) -> Option<std::time::Instant> {
        self.commit_times.get(event_id)
    }

    #[must_use]
    pub fn stream_position(&self) -> u64 {
        self.stream.position()
    }

    /// Persist a position before issuing a token that acknowledges it.
    /// Queue rows and ephemeral marks can disappear; they cannot be the only
    /// evidence that a client already holds a position above the room log.
    ///
    /// Allocation already keeps the durable lease at or above every
    /// position handed out, so a token's position is under it by
    /// construction and this normally writes nothing. It still extends
    /// the lease when asked past it -- after a start that could not
    /// establish one, the counter resumed above the checkpoint and the
    /// first token is what pays to cover it. The lease is written
    /// [`CHECKPOINT_LEASE`] positions ahead of the one asked for: what a
    /// restart needs is a floor at or above every issued token, and a
    /// higher floor is as good, because the counter resumes above it and
    /// skips the positions between, which nothing was ever handed.
    /// Writing the exact position instead put a full fsync on every
    /// `/sync` that moved the stream -- every sync that carried news.
    /// That barrier was most of the `sync_delta` loss against Tuwunel
    /// (#701): about 1.1 ms of a 1.9 ms one-event sync on a dev host,
    /// against 0.5 ms for an empty poll.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the checkpoint cannot be made durable.
    pub fn checkpoint_stream_position(&self, position: u64) -> Result<(), RoomError> {
        if position > self.stream_position() {
            return Err(RoomError::StateUnavailable(
                "uncommitted stream position".to_owned(),
            ));
        }
        if position
            > self
                .checkpointed_position
                .load(std::sync::atomic::Ordering::Acquire)
        {
            self.extend_lease(position.saturating_add(CHECKPOINT_LEASE))?;
        }
        Ok(())
    }

    /// Note that `user_id` sent a receipt in `room_id`: a position on the
    /// stream counter, and a wake for whoever is long-polling, so the
    /// reader's own next sync answers now and carries the counts the
    /// receipt changed.
    pub fn mark_receipt(&self, room_id: &str, user_id: &str) {
        // Dropped after the mark is made, which is what wakes the room.
        let stream_write = self.reserve_stream_id_for(SideNews::Room(room_id));
        let position = stream_write.id();
        self.receipt_marks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(room_id.to_owned())
            .or_default()
            .insert(user_id.to_owned(), position);
    }

    /// Of `rooms`, the readers in each whose receipt moved at a position in
    /// `(since, until]`: what an incremental `/sync` owes the client as an
    /// `m.receipt` ephemeral event. Rooms where nobody moved are absent.
    pub fn receipt_readers_since<'a>(
        &self,
        rooms: impl IntoIterator<Item = &'a str>,
        since: u64,
        until: u64,
    ) -> HashMap<String, Vec<String>> {
        let marks = self
            .receipt_marks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut out = HashMap::new();
        for room_id in rooms {
            let Some(readers) = marks.get(room_id) else {
                continue;
            };
            let moved: Vec<String> = readers
                .iter()
                .filter(|(_, position)| **position > since && **position <= until)
                .map(|(reader, _)| reader.clone())
                .collect();
            if !moved.is_empty() {
                out.insert(room_id.to_owned(), moved);
            }
        }
        out
    }

    /// Of `rooms`, the ones `user_id` sent a receipt in at a position in
    /// `(since, until]`: rooms an incremental sync must speak about even
    /// though no event landed there, because the reader's own unread
    /// counts moved.
    pub fn rooms_read_since<'a>(
        &self,
        user_id: &str,
        rooms: impl IntoIterator<Item = &'a str>,
        since: u64,
        until: u64,
    ) -> HashSet<String> {
        let marks = self
            .receipt_marks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        rooms
            .into_iter()
            .filter(|room_id| {
                marks
                    .get(*room_id)
                    .and_then(|readers| readers.get(user_id))
                    .is_some_and(|position| *position > since && *position <= until)
            })
            .map(str::to_owned)
            .collect()
    }

    /// Where the wakes stand, for [`Self::wait_for_news`]. Take it before
    /// the read whose empty answer is the reason to wait.
    #[must_use]
    pub fn wake_cursor(&self) -> crate::wakes::Cursor {
        self.wakes.cursor()
    }

    /// Wait until something lands after `seen` that may be news for
    /// `user_id`, or `timeout` passes.
    ///
    /// SPEC §10.3 wants `/sync` to be push rather than poll, and this is the
    /// smallest thing that is: a waiter is woken by the append itself, so a
    /// client blocked here costs nothing until there is something to send.
    /// The signal is server-wide, and a wake that was only for rooms the
    /// user is not filed under ends here, at one index read for each room,
    /// rather than in a read of everything the user has. A per-room
    /// subscriber list (§10.3) would spare the waiter that wake too.
    ///
    /// "May be" is meant: a wake whose writer did not say whom it is for
    /// ends the wait for everybody, and so does one in a room the user once
    /// left. The caller reads and, finding nothing, waits again.
    ///
    /// Returns at once if such a wake came after `seen` was taken, rather
    /// than waiting for the next one. A long-poll reads, finds nothing for
    /// its connection and waits again, so an event landing between that
    /// read and this wait would otherwise be missed until the one after it.
    pub async fn wait_for_news(
        &self,
        user_id: &str,
        seen: crate::wakes::Cursor,
        timeout: std::time::Duration,
    ) {
        let _waiting = self.metrics.sync_waiting();
        let wait = self
            .wakes
            .wait(seen, |room_id| self.may_concern(user_id, room_id));
        let _ = tokio::time::timeout(timeout, wait).await;
    }

    /// Whether `/sync` could have anything to tell `user_id` about
    /// `room_id`: whether the membership index, which is where every part
    /// of a sync gets its rooms from, files the room under them, whatever
    /// the membership. A row that cannot be read is no reason to stay
    /// silent.
    pub(crate) fn may_concern(&self, user_id: &str, room_id: &str) -> bool {
        !matches!(
            spindle_store::ReadView::get(
                self.store.as_ref(),
                &spindle_core::keys::user_room(
                    spindle_core::keys::Keyspace::Membership,
                    user_id,
                    room_id,
                ),
            ),
            Ok(None)
        )
    }

    /// Everything that happened after `since`, grouped by room.
    ///
    /// `since` of `None` is an initial sync: every joined room, with its
    /// current state and a tail of its timeline. Otherwise it is a range scan
    /// of the global stream from `since`, which is the cheap case and the
    /// common one.
    ///
    /// `state_block` says how much of the state to materialize, and is
    /// answered *here*, in the read, rather than by filtering what this
    /// returns: in a large room the roster is the initial sync, and a caller
    /// that narrows afterwards has already read and parsed every member body
    /// it then discards. [`StateBlock::Deferred`] materializes nothing --
    /// the caller serves the cached render instead.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the stream or an event cannot be read.
    pub fn sync(
        &self,
        user_id: &str,
        since: Option<u64>,
        timeline_limit: usize,
        state_block: StateBlock,
        state_after: bool,
    ) -> Result<SyncResult, RoomError> {
        let position = self.stream_position();
        self.checkpoint_stream_position(position)?;
        // One scan of the membership index for every section, not one each.
        let memberships = self.memberships(user_id)?;
        // And one look at the stream for which of them to ask at all.
        let moved = match since {
            None => None,
            Some(since) => self.moved_rooms(
                since,
                position,
                memberships.joined.len() + memberships.invited.len() + memberships.departed.len(),
            )?,
        };
        let moved = moved.as_ref();
        let invited = self.invited_since(user_id, memberships.invited, since, position, moved)?;

        // The range each room is asked about. `None` on an initial sync,
        // which reads tails instead and has no range to walk.
        let range = since.map(|since| (since, position));
        let resynced = range.is_some_and(|(since, until)| self.any_resynced_between(since, until));

        let mut rooms = Vec::new();
        for room_id in &memberships.joined {
            // A room joined inside the window is one the client knows only
            // from its invite, if at all, so it is told the room the way an
            // initial sync would: the tail of the timeline rather than the
            // join alone, and the state before it (#331). matrix-js-sdk
            // takes a `prev_batch` for a room it already knew only when the
            // window is `limited`, so a join sent as a one-event slice left
            // Element unable to page back to anything said before it.
            let (events, limited, prev_batch, fresh, changed_state) = match range {
                None => {
                    let (events, limited, prev_batch) =
                        self.member_tail(room_id, user_id, timeline_limit)?;
                    (events, limited, prev_batch, true, Vec::new())
                }
                // Nothing happened here, as in nearly all of them, and it is
                // not owed afresh: what `incremental_window` would find.
                Some(_) if quiet(moved, room_id) && !resynced => continue,
                Some((since, until)) => {
                    self.incremental_window(room_id, user_id, since, until, timeline_limit)?
                }
            };
            // An incremental sync says nothing about a room where nothing
            // happened. A client diffing rooms it was sent against rooms it
            // knows would otherwise see an empty timeline as a change.
            if since.is_some() && events.is_empty() {
                continue;
            }
            // The room's state as the client is told it: whole when it is
            // meeting the room (an initial sync, or the sync that joins it),
            // and otherwise what the current state changed that the
            // timeline does not carry, or under MSC4222 everything it
            // changed. See `incremental_state`.
            let (state, cached_state) = if fresh {
                self.initial_state(
                    room_id,
                    user_id,
                    state_block,
                    &events,
                    prev_batch,
                    state_after,
                )?
            } else {
                (
                    self.incremental_state(room_id, &events, &changed_state, state_after)?,
                    false,
                )
            };
            rooms.push(SyncRoom {
                room_id: room_id.clone(),
                state,
                events,
                limited,
                prev_batch,
                cached_state,
                fresh,
            });
        }

        let mut left = self.left_rooms(user_id, memberships.departed, range, moved)?;
        // The timeline only: Synapse's `filter_events_for_client` sees the
        // timeline, never the state block, and pruning state would serve a
        // later joiner an erased user's `m.room.encryption` as `{}`.
        if let Some(erased) = self.erased_users()? {
            for room in rooms.iter_mut().chain(left.iter_mut()) {
                room.events = std::mem::take(&mut room.events)
                    .into_iter()
                    .map(|event| self.prune_erased_with(&erased, user_id, &room.room_id, event))
                    .collect::<Result<_, _>>()?;
            }
        }

        for room in rooms.iter_mut().chain(left.iter_mut()) {
            self.mark_sticky_events(&room.room_id, &mut room.events)?;
        }

        // How stale was the freshest thing we just handed over? A client
        // keeping up sees milliseconds; a server falling behind sees this
        // climb, which is the symptom #19's exit criteria ask to alert
        // on. Only when something was delivered — an empty sync is a
        // client that is up to date, not a lagging one, and counting it
        // as zero would flatten the average that matters.
        if let Some(newest) = rooms
            .iter()
            .flat_map(|room| room.events.iter())
            .filter_map(|event| event["origin_server_ts"].as_u64())
            .max()
        {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |since_epoch| {
                    u64::try_from(since_epoch.as_millis()).unwrap_or(u64::MAX)
                });
            self.metrics
                .observe_sync_lag(std::time::Duration::from_millis(now.saturating_sub(newest)));
        }

        Ok(SyncResult {
            next_batch: position,
            rooms,
            joined: memberships.joined,
            invited,
            knocked: memberships.knocked,
            left,
        })
    }

    /// Rooms this user has been invited to but has not joined.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the index cannot be read.
    pub fn invited(&self, user_id: &str) -> Result<Vec<String>, RoomError> {
        self.membership_rooms(user_id, INVITE)
    }

    /// Rooms this user is joined to, and rooms they have left or been
    /// banned from, from one scan of their membership index.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the index cannot be read.
    pub fn joined_and_departed(
        &self,
        user_id: &str,
    ) -> Result<(Vec<String>, Vec<String>), RoomError> {
        let memberships = self.memberships(user_id)?;
        Ok((memberships.joined, memberships.departed))
    }

    /// Current invites which are news in this sync window.
    ///
    /// Membership is a standing index: reading every current invite on every
    /// incremental sync makes the same response immediately readable forever,
    /// with an unchanged token. Local invites can be positioned through the
    /// room's reverse stream index. Out-of-band federated invites have no room
    /// log, so their pending record carries the side-stream position allocated
    /// when it was accepted.
    fn invited_since(
        &self,
        user_id: &str,
        invited: Vec<String>,
        since: Option<u64>,
        until: u64,
        moved: Option<&HashSet<String>>,
    ) -> Result<Vec<String>, RoomError> {
        let Some(since) = since else {
            return Ok(invited);
        };
        let mut changed = Vec::new();
        for room_id in invited {
            if let Some(pending) = self.pending_invite(user_id, &room_id)? {
                if pending["stream_id"]
                    .as_u64()
                    .is_some_and(|position| position > since && position <= until)
                {
                    changed.push(room_id);
                }
                continue;
            }
            if quiet(moved, &room_id) {
                continue;
            }
            let Some(membership_li) = self.membership_li(&room_id, user_id)? else {
                continue;
            };
            if self
                .room_slice(&room_id, since, until)?
                .contains(&membership_li)
            {
                changed.push(room_id);
            }
        }
        Ok(changed)
    }

    /// Rooms this user has knocked on and not yet been answered about.
    ///
    /// Its own section rather than folded into the invited ones: an invite is
    /// something to accept or decline, a knock is something to wait on, and a
    /// client that showed them together would offer a button for a room that
    /// has not agreed to let anyone in.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the membership index cannot be scanned.
    pub fn knocked(&self, user_id: &str) -> Result<Vec<String>, RoomError> {
        self.membership_rooms(user_id, KNOCK)
    }

    /// Rooms the user is out of, and has not forgotten.
    ///
    /// This is where forgetting finally becomes visible: a room the user
    /// forgot is one they asked to stop seeing, and the leave section is the
    /// only place it would otherwise keep appearing.
    ///
    /// **The timeline is capped at the user's own departure.** A left room
    /// keeps receiving events, and `timeline_since` would happily return them
    /// -- so without the cap an incremental sync would hand a departed member
    /// everything said after they left, which is the one thing leaving is
    /// supposed to prevent.
    ///
    /// An initial sync carries just the departure itself. A client needs to
    /// know the room exists and that it is out of it; replaying the whole
    /// history of every room a user ever left would make the first sync
    /// proportional to their entire past.
    ///
    /// `departed` is the rooms the user left or was banned from.
    fn left_rooms(
        &self,
        user_id: &str,
        departed: Vec<String>,
        range: Option<(u64, u64)>,
        moved: Option<&HashSet<String>>,
    ) -> Result<Vec<SyncRoom>, RoomError> {
        let mut out = Vec::new();
        for room_id in departed {
            if range.is_some() && quiet(moved, &room_id) {
                continue;
            }
            // An incremental sync says nothing about a room the user left
            // long ago, for the same reason it says nothing about a joined
            // room where nothing happened -- and asks that first, as a scan
            // that is empty for such a room, so it costs no read. It read
            // the forgotten flag and the departure's body for every room
            // the user had ever left, on every sync.
            let slice = match range {
                None => None,
                Some((since, until)) => {
                    let slice = self.room_slice(&room_id, since, until)?;
                    if slice.is_empty() {
                        continue;
                    }
                    // A recovered room is new to this client, not busy: it is
                    // told of the departure, as on an initial sync, and not
                    // sent the whole history as one window.
                    (!self.recovered.overlaps(&room_id, since, until)).then_some(slice)
                }
            };
            if self.is_forgotten(user_id, &room_id)? {
                continue;
            }
            // Leaving a room is not proof of having been in it: a withdrawn
            // knock, a refused invite or a pre-emptive ban all end in
            // `leave` or `ban`. The window `since` opens is the client's
            // choice, so what it may carry is bounded by what the user was
            // allowed to read, not just by when they left.
            // Someone who never joined is still told how they left -- a
            // refused invite or withdrawn knock must show up as a leave --
            // but only that one membership event, and none of the history.
            let scope = match self.leave_read_scope(user_id, &room_id)? {
                Some(scope) => scope,
                None => match self.membership_li(&room_id, user_id)? {
                    Some(at) => ReadScope::Within(vec![(at, at)]),
                    None => continue,
                },
            };
            let (events, prev_batch) = match slice {
                None => {
                    let Some((departure, departed_at)) =
                        self.membership_event(&room_id, user_id)?
                    else {
                        continue;
                    };
                    if !scope.admits(departed_at) {
                        continue;
                    }
                    (vec![departure], Some(departed_at))
                }
                Some(slice) => {
                    let Some(departed_at) = self.membership_li(&room_id, user_id)? else {
                        continue;
                    };
                    let readable: Vec<i64> = slice
                        .iter()
                        .copied()
                        .filter(|li| scope.admits(*li))
                        .collect();
                    let events = self.timeline_of(&room_id, &readable, Some(departed_at))?;
                    // Everything in the window came after the departure.
                    if events.is_empty() {
                        continue;
                    }
                    (events, slice.iter().copied().min())
                }
            };
            out.push(SyncRoom {
                room_id,
                state: Vec::new(),
                events,
                limited: false,
                prev_batch,
                cached_state: false,
                fresh: false,
            });
        }
        out.sort_by(|a, b| a.room_id.cmp(&b.room_id));
        Ok(out)
    }

    /// What a user who has left `room_id` may be told of it in `/sync`:
    /// their read scope, or `None` when they have none (never joined), in
    /// which case the caller shows only their own departure event.
    fn leave_read_scope(
        &self,
        user_id: &str,
        room_id: &str,
    ) -> Result<Option<ReadScope>, RoomError> {
        match self.read_scope(user_id, room_id) {
            Ok(scope) => Ok(Some(scope)),
            Err(RoomError::Forbidden(_)) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Whether the room's own current state holds an `invite` for
    /// `user_id`. A pending record is not this: it is an inviter's word,
    /// recorded out of band when the invite event could not enter the
    /// room, and it stands even when the room has never heard of it.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the room cannot be read.
    pub(crate) fn room_state_invites(
        &self,
        room_id: &str,
        user_id: &str,
    ) -> Result<bool, RoomError> {
        let Some((event, _)) = self.membership_event(room_id, user_id)? else {
            return Ok(false);
        };
        Ok(event["content"]["membership"].as_str() == Some("invite"))
    }

    /// `user_id`'s current membership event in `room_id`, and its `li`.
    ///
    /// Read from current state rather than by walking the log: the *latest*
    /// membership is the one that counts, which is exactly what the state
    /// snapshot holds. For someone who has left, that is the event that
    /// removed them; for someone still in the room, it is their join.
    fn membership_event(
        &self,
        room_id: &str,
        user_id: &str,
    ) -> Result<Option<(Value, i64)>, RoomError> {
        let Some((event_id, li)) = self.current_membership(room_id, user_id)? else {
            return Ok(None);
        };
        Ok(Some((self.event(room_id, &event_id)?, li)))
    }

    /// The `li` of `user_id`'s current membership event in `room_id`,
    /// without its body.
    ///
    /// What `/sync` asks of every room it reports -- where the reader's
    /// unread count starts, and whether they joined inside the window --
    /// is a position, and reading and parsing the event to learn it was a
    /// body read per room on every sync with news (#701).
    fn membership_li(&self, room_id: &str, user_id: &str) -> Result<Option<i64>, RoomError> {
        Ok(self.current_membership(room_id, user_id)?.map(|(_, li)| li))
    }

    /// The ID and `li` of `user_id`'s current membership event.
    fn current_membership(
        &self,
        room_id: &str,
        user_id: &str,
    ) -> Result<Option<(String, i64)>, RoomError> {
        let wanted = StateKey::new("m.room.member", user_id);
        // One lookup, under one lock. This walked every state key in the
        // room to find one, then took the room lock a second time to read
        // that entry's position -- on a path `unread` runs for every room
        // on every sync, which made each sync scale with the member list.
        self.with_room_read(room_id, |_, log| {
            let Some(event_id) = current_state_id(log, &wanted) else {
                return Ok(None);
            };
            let li = log
                .get(&EventId::new(event_id.as_str()))
                .map(|entry| entry.li.get());
            Ok(li.map(|li| (event_id, li)))
        })
    }

    /// The stretches of `room_id` during which `user_id` could see it:
    /// `(first, last)` positions, inclusive, one per stint. A stint opens at
    /// the join (or, with `from_invite`, the invite) and closes at the
    /// event that ended it, which the member themselves may still see; a
    /// stint still open closes at `i64::MAX`.
    ///
    /// This is what `joined` and `invited` history visibility mean: the
    /// caller's membership *as of each event*, which for someone who
    /// joined, left and joined again is several intervals, not one bound.
    ///
    /// Read from the membership-history index. A room that predates the
    /// index has no rows for its earlier members, so a user with a member
    /// event and no history is backfilled once, by the whole-room walk the
    /// index exists to avoid, and never again.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the index or the room cannot be read.
    pub fn membership_intervals(
        &self,
        room_id: &str,
        user_id: &str,
        from_invite: bool,
    ) -> Result<Vec<(i64, i64)>, RoomError> {
        let mut rows = self.member_history(room_id, user_id)?;
        if rows.is_empty() && self.membership_li(room_id, user_id)?.is_some() {
            self.backfill_member_history(room_id, user_id)?;
            rows = self.member_history(room_id, user_id)?;
        } else if self.complete_member_history(room_id, user_id, &rows)? {
            rows = self.member_history(room_id, user_id)?;
        }
        let mut intervals = Vec::new();
        let mut open: Option<i64> = None;
        for (li, membership) in rows {
            let inside = membership == JOIN_STR || (from_invite && membership == INVITE_STR);
            match (inside, open) {
                (true, None) => open = Some(li),
                (false, Some(start)) => {
                    intervals.push((start, li));
                    open = None;
                }
                _ => {}
            }
        }
        if let Some(start) = open {
            intervals.push((start, i64::MAX));
        }
        Ok(intervals)
    }

    /// `(li, membership)` for every member event of `user_id` in `room_id`
    /// the index holds, oldest first.
    fn member_history(
        &self,
        room_id: &str,
        user_id: &str,
    ) -> Result<Vec<(i64, String)>, RoomError> {
        let prefix = spindle_core::keys::member_history_prefix(user_id, room_id);
        let rows = spindle_store::ReadView::scan_prefix(self.store.as_ref(), &prefix)?;
        Ok(rows
            .into_iter()
            .filter_map(|(key, value)| {
                let li = spindle_core::keys::member_history_li(user_id, room_id, &key)?;
                Some((li, String::from_utf8_lossy(&value).into_owned()))
            })
            .collect())
    }

    /// File the member events of `user_id` that precede the oldest one the
    /// index holds; whether there were any.
    ///
    /// An imported room is indexed by its current member events alone, and a
    /// room older than the index from its next one on. The oldest row of
    /// either can be a change of name by someone who had been there for
    /// years, and read as a join it would open their stint at it. Each step
    /// asks the state before a member event for the one it replaced, so
    /// the cost is the user's own events and not the room's; a complete
    /// index ends at the first question.
    fn complete_member_history(
        &self,
        room_id: &str,
        user_id: &str,
        rows: &[(i64, String)],
    ) -> Result<bool, RoomError> {
        let Some(mut oldest) = rows.first().map(|(li, _)| *li) else {
            return Ok(false);
        };
        let key = StateKey::new("m.room.member", user_id);
        let mut added = false;
        loop {
            let replaced = self.with_room_read(room_id, |rooms, log| {
                let Some(before) = log.entry_at_or_before(oldest.saturating_sub(1)) else {
                    return Ok(None);
                };
                let id = StateSnapshot::get_persisted(
                    before.state_root,
                    &key,
                    &mut |root| rooms.load_node(root),
                    log.table(),
                )
                .map_err(|error| {
                    RoomError::Build(format!("cannot read a past membership: {error:?}"))
                })?;
                Ok(id.and_then(|id| {
                    log.get(&EventId::new(id.as_str()))
                        .map(|entry| (entry.li.get(), entry.event_id))
                }))
            })?;
            // One the log does not hold, or a purged one, says no more.
            let Some((li, event_id)) = replaced.filter(|(li, _)| *li < oldest) else {
                return Ok(added);
            };
            let event = match self.read_event(room_id, &event_id) {
                Ok(event) => event,
                Err(RoomError::MissingBody(_)) => return Ok(added),
                Err(error) => return Err(error),
            };
            let Some(membership) = event["content"]["membership"].as_str() else {
                return Ok(added);
            };
            spindle_store::Store::put(
                self.store.as_ref(),
                &spindle_core::keys::member_history(user_id, room_id, li),
                membership.as_bytes(),
            )?;
            added = true;
            oldest = li;
        }
    }

    /// Fill the membership-history index for one user in one room from the
    /// log itself. One whole-room walk, for a room older than the index.
    fn backfill_member_history(&self, room_id: &str, user_id: &str) -> Result<(), RoomError> {
        let ids: Vec<(i64, String)> = self.with_room_read(room_id, |_, log| {
            Ok(log
                .entries()
                .map(|entry| (entry.li.get(), entry.event_id.as_str().to_owned()))
                .collect())
        })?;
        for (li, event_id) in ids {
            let Ok(event) = self.read_event(room_id, &EventId::new(event_id.as_str())) else {
                continue; // purged: its membership, if any, is beyond recovering
            };
            if event["type"] != "m.room.member" || event["state_key"] != user_id {
                continue;
            }
            if let Some(membership) = event["content"]["membership"].as_str() {
                spindle_store::Store::put(
                    self.store.as_ref(),
                    &spindle_core::keys::member_history(user_id, room_id, li),
                    membership.as_bytes(),
                )?;
            }
        }
        Ok(())
    }

    /// Where `user_id` left `room_id`, if they are a former member.
    ///
    /// `Some(li)` is the position of the event that removed them -- their
    /// own leave, a kick, or a ban -- and is the upper bound on what they
    /// may still read. `None` for anyone else: a current member reads the
    /// whole room by another rule, and someone who was never in it reads
    /// nothing.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the room or its state cannot be read.
    pub fn departure(&self, room_id: &str, user_id: &str) -> Result<Option<i64>, RoomError> {
        let Some((event, li)) = self.membership_event(room_id, user_id)? else {
            return Ok(None);
        };
        let departed = matches!(
            event["content"]["membership"].as_str(),
            Some("leave" | "ban")
        );
        Ok(departed.then_some(li))
    }

    /// The room's `history_visibility` as it stood at position `li`.
    ///
    /// Read from the state at that point rather than from the current
    /// state, because that is what governs what a former member may see:
    /// a room that tightened its visibility after they left does not take
    /// back what they were entitled to, and one that relaxed it does not
    /// hand them what they were not. Absent means `shared`, per the spec.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the room or the state at `li` cannot be read.
    pub fn history_visibility_at(&self, room_id: &str, li: i64) -> Result<String, RoomError> {
        let root = self.with_room_read(room_id, |_, log| {
            Ok(log.entry_at_or_before(li).map(|entry| entry.state_root))
        })?;
        let Some(root) = root else {
            return Ok("shared".to_owned());
        };
        let visibility = self
            .state_at(room_id, root)?
            .into_iter()
            .find(|event| event["type"] == "m.room.history_visibility" && event["state_key"] == "")
            .and_then(|event| {
                event["content"]["history_visibility"]
                    .as_str()
                    .map(str::to_owned)
            });
        Ok(visibility.unwrap_or_else(|| "shared".to_owned()))
    }

    /// The room's full state as it stood at position `li`: every state
    /// event in force after the entry at or before `li` was applied, whole,
    /// with its `event_id`.
    ///
    /// What a former member sees on `/state`: the room as it was when the
    /// event that removed them landed, not the room as it is now (#268).
    /// A position before the room's first entry is an empty room.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError::UnknownRoom`] if the room does not exist, or
    /// [`RoomError::Build`] if the snapshot cannot be rebuilt.
    fn state_as_of(&self, room_id: &str, li: i64) -> Result<Vec<Value>, RoomError> {
        self.state_as_of_where(room_id, li, |_| true)
    }

    /// [`Self::state_as_of`], keeping the keys `want` admits: decided on the
    /// key, before the body is read, as [`Self::state_where`] does.
    ///
    /// The state at `li` is nearly always one the log still holds -- a
    /// client asks at its newest sync token -- and walking that saves a
    /// store read for every node of the persisted one.
    fn state_as_of_where(
        &self,
        room_id: &str,
        li: i64,
        want: impl Fn(&StateKey) -> bool,
    ) -> Result<Vec<Value>, RoomError> {
        let mut events = Vec::new();
        self.each_state_as_of_where(room_id, li, want, |event| {
            events.push(event);
            Ok(())
        })?;
        Ok(events)
    }

    /// [`Self::state_as_of_where`], an event at a time, as
    /// [`Self::each_state_where`] is.
    fn each_state_as_of_where(
        &self,
        room_id: &str,
        li: i64,
        want: impl Fn(&StateKey) -> bool,
        mut visit: impl FnMut(Value) -> Result<(), RoomError>,
    ) -> Result<(), RoomError> {
        let found = self.with_room_read(room_id, |_, log| {
            Ok(log
                .entry_at_or_before(li)
                .map(|entry| (entry.state_root, held_state(log, &entry))))
        })?;
        let Some((root, held)) = found else {
            return Ok(());
        };
        let snapshot = match held {
            Some(current) => current,
            None => self.snapshot_at(root)?,
        };
        let mut ids = Vec::new();
        snapshot.for_each(|key, event_id| {
            if want(key) {
                ids.push(event_id.to_owned());
            }
        });
        ids.iter()
            .try_for_each(|id| visit(self.event(room_id, id)?))
    }

    /// One state event's content as it stood at position `li`, the
    /// as-of sibling of [`Self::state_event`].
    ///
    /// # Errors
    ///
    /// Returns [`RoomError::UnknownState`] when the room had no such state
    /// at that position -- the same answer [`Self::state_event`] gives for
    /// the present, for the same reason.
    fn state_event_as_of(
        &self,
        room_id: &str,
        li: i64,
        event_type: &str,
        state_key: &str,
    ) -> Result<Value, RoomError> {
        self.state_as_of(room_id, li)?
            .into_iter()
            .find(|event| event["type"] == event_type && event["state_key"] == state_key)
            .map(|event| {
                event
                    .get("content")
                    .cloned()
                    .unwrap_or_else(|| Value::Object(serde_json::Map::new()))
            })
            .ok_or_else(|| {
                RoomError::UnknownState(format!("{event_type} with state key {state_key:?}"))
            })
    }

    /// The linear position of an event in a room, if the room holds it.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError::UnknownRoom`] if the room does not exist.
    fn event_position(&self, room_id: &str, event_id: &str) -> Result<Option<i64>, RoomError> {
        self.with_room_read(room_id, |_, log| {
            Ok(log.get(&EventId::new(event_id)).map(|entry| entry.li.get()))
        })
    }

    /// The newest `limit` events of a room, oldest first.
    /// The newest `limit` events of `room_id` in order, whether older ones
    /// were left out, and the position of the oldest one sent (the window's
    /// `prev_batch`; `None` for an empty room).
    fn timeline_tail(
        &self,
        room_id: &str,
        limit: usize,
    ) -> Result<(Vec<Value>, bool, Option<i64>), RoomError> {
        let (events, more) = self.messages(room_id, None, limit)?;
        // Newest first, so the last one is where the window begins.
        let first = events.last().map(|event| event.li);
        let mut out: Vec<Value> = events
            .into_iter()
            .map(|event| stamp(event.json, &event.event_id))
            .collect();
        out.reverse();
        Ok((out, more.is_some(), first))
    }

    /// [`Self::timeline_tail`] as `user_id` may read it: the tail a
    /// member is sent on meeting a room. Under `joined` or `invited`
    /// visibility the newest events can predate their join, and the tail
    /// follows the same scope as `/messages`.
    fn member_tail(
        &self,
        room_id: &str,
        user_id: &str,
        limit: usize,
    ) -> Result<(Vec<Value>, bool, Option<i64>), RoomError> {
        // Both callers are building the joined part of a sync, so the member's
        // scope is asked for directly: `read_scope` would read the
        // membership again for every room met.
        let scope = match self.member_read_scope(user_id, room_id) {
            Ok(scope) => scope,
            Err(RoomError::Forbidden(_)) => return Ok((Vec::new(), false, None)),
            Err(error) => return Err(error),
        };
        if scope == ReadScope::Whole {
            return self.timeline_tail(room_id, limit);
        }
        let (events, more) = self.messages_visible(room_id, None, limit, &scope)?;
        let first = events.last().map(|event| event.li);
        let mut out: Vec<Value> = events
            .into_iter()
            .map(|event| stamp(event.json, &event.event_id))
            .collect();
        out.reverse();
        Ok((out, more.is_some(), first))
    }

    /// Where one room's events sit in its own order, for everything it
    /// contributed to the stream range `(since, until]`.
    ///
    /// **The cost is this room's traffic, not the server's.** The stream is a
    /// server-wide order, so answering from it meant reading every event
    /// anyone sent anywhere since the token and keeping the few that were
    /// this room's: a user in one quiet room paid for strangers talking, and
    /// `tests/sync_cost.rs` measured that as one point read per foreign event
    /// on every incremental sync. The reverse index
    /// ([`Keyspace::RoomStream`](spindle_core::keys::Keyspace::RoomStream))
    /// puts the room first in the key, so the same question is a scan that
    /// starts at the client's token and ends at the room's newest event.
    ///
    /// An earlier fix made this one pass per *sync* rather than one per room;
    /// this makes each pass proportional to what the room did. Both were
    /// needed, and neither subsumes the other.
    fn room_slice(&self, room_id: &str, since: u64, until: u64) -> Result<Vec<i64>, RoomError> {
        if until <= since {
            return Ok(Vec::new());
        }
        let rows = spindle_store::ReadView::scan_from(
            self.store.as_ref(),
            &spindle_core::keys::room_stream_prefix(room_id),
            &spindle_core::keys::room_stream(room_id, since + 1),
        )?;
        let mut out = Vec::with_capacity(rows.len());
        for (key, raw) in rows {
            // The scan runs to the end of the room's rows, so it can see an
            // append that landed after `until` was read -- or one whose id
            // is above the watermark because a lower id is still in flight.
            // Either is outside what this sync may answer with: the token
            // the client gets back is `until`, so an event past it is
            // delivered now and delivered again on the next sync. This is
            // the read side of the watermark, and the reason `until` is a
            // parameter rather than "everything the room has".
            if spindle_core::keys::room_stream_from_key(&key).is_some_and(|id| id > until) {
                break;
            }
            if let Ok(bytes) = <[u8; 8]>::try_from(raw.as_slice()) {
                out.push(i64::from_be_bytes(bytes));
            }
        }
        Ok(out)
    }

    /// The rooms, anybody's, that had an event in `(since, until]`, for a
    /// caller about to ask [`Self::room_slice`] about `asking` of its own:
    /// the ones not named here have nothing in the range. `None` when that
    /// is not worth finding out, or cannot be: then every room is asked.
    ///
    /// A waiting sync is a few positions behind the stream, and its user can
    /// be in thousands of rooms. Asking each room what it did in the range
    /// is a scan per room, on every wake, to hear "nothing" from all but
    /// one or two. The stream says it in as many rows as it has events in
    /// the range -- and no more: it is other people's traffic, so a range
    /// with more events than the scans would cost is not read to its end.
    /// That is what keeps a client that comes back after a week in a quiet
    /// room from paying for the week of everybody else.
    ///
    /// How many events a range holds is known once it is read. It can be
    /// far fewer than its positions: a message to a room with a thousand
    /// other servers takes one for each server it is queued for. So a long
    /// range is tried, for as many rows as there are rooms to spare, which
    /// is a small part of what asking them costs.
    ///
    /// A room's row and the stream's are written in one batch, and `until`
    /// is a position the watermark has passed, so a room with a row in the
    /// range is always named. The other way round does not matter: a room
    /// named for a row a purge left behind is asked, and has nothing.
    fn moved_rooms(
        &self,
        since: u64,
        until: u64,
        asking: usize,
    ) -> Result<Option<HashSet<String>>, RoomError> {
        let positions = usize::try_from(until.saturating_sub(since)).unwrap_or(usize::MAX);
        if positions == 0 {
            return Ok(Some(HashSet::new()));
        }
        if asking < MIN_ROOMS_TO_ASK_THE_STREAM {
            return Ok(None);
        }
        // Bounded, because the range can end long before the stream does.
        let most = if positions > asking.saturating_mul(STREAM_ROWS_PER_ROOM_SCAN) {
            asking
        } else {
            positions
        };
        let rows = self.store.page_from(
            &spindle_core::keys::stream_prefix(),
            &spindle_core::keys::stream(since + 1),
            most,
        )?;
        let mut ended = most == positions || rows.len() < most;
        let mut rooms = HashSet::new();
        for (key, raw) in rows {
            if spindle_core::keys::stream_from_key(&key).is_none_or(|id| id > until) {
                ended = true;
                break;
            }
            let Some(record) = StreamRecord::decode(&raw) else {
                return Ok(None);
            };
            rooms.insert(record.room_id);
        }
        Ok(ended.then_some(rooms))
    }

    /// Every `(li, stream id)` pair this room has in the reverse stream
    /// index, in stream order: where each of its events sits in the
    /// server-wide order. `/notifications` orders across rooms by it.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the index cannot be read.
    pub fn stream_rows(&self, room_id: &str) -> Result<Vec<(i64, u64)>, RoomError> {
        let rows = spindle_store::ReadView::scan_prefix(
            self.store.as_ref(),
            &spindle_core::keys::room_stream_prefix(room_id),
        )?;
        Ok(rows
            .iter()
            .filter_map(|(key, raw)| {
                let stream_id = spindle_core::keys::room_stream_from_key(key)?;
                let li = i64::from_be_bytes(<[u8; 8]>::try_from(raw.as_slice()).ok()?);
                Some((li, stream_id))
            })
            .collect())
    }

    /// Where the room stood when the server handed out sync token
    /// `position`: the room's own index of its newest event at or before
    /// that stream position, or `None` if nothing of the room's had entered
    /// the stream by then.
    ///
    /// A client that asks for the roster "as of" a token it synced to is
    /// asking this question, and the answer has to come from the same
    /// index the sync answered from ([`Self::room_slice`]) or the two
    /// disagree at exactly the moment a member joins: the sync says the
    /// event is after the token, the roster says they are in. The room's
    /// rows are in stream order, so this is one step back from just past
    /// the token, however long the room is.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the index cannot be read.
    pub fn li_at_stream(&self, room_id: &str, position: u64) -> Result<Option<i64>, RoomError> {
        let prefix = spindle_core::keys::room_stream_prefix(room_id);
        // The bound is exclusive and the token is not, so it is the row's
        // own key with one byte more: the next key there could be.
        let mut end = spindle_core::keys::room_stream(room_id, position);
        end.push(0);
        Ok(
            spindle_store::ReadView::last_before(self.store.as_ref(), &prefix, &end)?
                .and_then(|(_, raw)| <[u8; 8]>::try_from(raw.as_slice()).ok())
                .map(i64::from_be_bytes),
        )
    }

    /// The events a room contributed to a stream range, as bodies.
    ///
    /// Takes the room's own indices rather than finding them, so the caller
    /// pays for the stream range once -- see [`Self::stream_slice`].
    fn timeline_of(
        &self,
        room_id: &str,
        indices: &[i64],
        max_li: Option<i64>,
    ) -> Result<Vec<Value>, RoomError> {
        let mut out = Vec::new();
        for &li in indices {
            if max_li.is_some_and(|max| li > max) {
                continue;
            }
            // `entry_at` rather than a scan of `entries()`: the log is a
            // BTreeMap, and searching it linearly here made the read
            // quadratic in the room's length on a path that runs per event.
            let event_id = self.with_room_read(room_id, |_, log| {
                Ok(log
                    .entry_at(li)
                    .map(|entry| entry.event_id.as_str().to_owned()))
            })?;
            if let Some(event_id) = event_id {
                out.push(self.event(room_id, &event_id)?);
            }
        }
        Ok(out)
    }

    /// One joined room's share of an incremental sync over `(since, until]`:
    /// its events, whether they were limited, where they begin, whether the
    /// room is told afresh, and what a skipped span changed in its state.
    fn incremental_window(
        &self,
        room_id: &str,
        user_id: &str,
        since: u64,
        until: u64,
        timeline_limit: usize,
    ) -> Result<RoomWindow, RoomError> {
        let slice = self.room_slice(room_id, since, until)?;
        // A join lands in the window, so a quiet room needs no
        // lookup: `sync_cost.rs` counts reads per joined room,
        // and this must stay flat across rooms where nothing
        // happened.
        let joined_at = if slice.is_empty() {
            None
        } else {
            self.membership_li(room_id, user_id)?
        };
        // A partial-state room whose resync completed in the
        // window is told afresh too (MSC3706): the members the
        // resync filled in were never timeline events, so the
        // state block of a fresh room is the only place a
        // client can learn of them. An in-memory check, so the
        // quiet room still costs no read.
        if joined_at.is_some_and(|li| slice.contains(&li))
            || self.resynced_between(room_id, since, until)
        {
            let (events, limited, prev_batch) =
                self.member_tail(room_id, user_id, timeline_limit)?;
            Ok((events, limited, prev_batch, true, Vec::new()))
        } else {
            // The newest `timeline_limit` events, as an initial
            // sync gives. A client back after a week used to get
            // every event of every room in one response, with
            // `limited` false so it never knew to page (#820).
            // `slice` is in stream order and a room's stream
            // order is its log order.
            let skip = slice.len().saturating_sub(timeline_limit);
            let (dropped, kept) = slice.split_at(skip);
            let first = kept.iter().copied().min();
            let changed = self.current_state_changes(room_id, &slice, (since, until))?;
            Ok((
                self.timeline_of(room_id, kept, None)?,
                !dropped.is_empty(),
                first,
                false,
                changed,
            ))
        }
    }

    /// The `state` block of a room an incremental sync does not meet afresh.
    ///
    /// `changed` is the current event of every key the range touched, from
    /// [`Self::current_state_changes`]. Classic `state` is the state at the
    /// start of the timeline, and the client folds the timeline onto it, so
    /// an event the timeline carries is left out: sending it twice would
    /// have the client apply it twice. What is sent is what the timeline
    /// cannot say -- a key put back to an older event, a member who joined
    /// inside a gap, anything in a span the limit skipped (#820, #819).
    ///
    /// Under MSC4222 (`state_after`) the client does not fold the timeline,
    /// so the block is the whole answer: the current event of every key
    /// the range touched, including those the timeline names. An event that
    /// lost resolution is in the timeline and not here.
    fn incremental_state(
        &self,
        room_id: &str,
        timeline: &[Value],
        changed: &[String],
        state_after: bool,
    ) -> Result<Vec<Value>, RoomError> {
        let in_timeline = |event_id: &str| {
            timeline
                .iter()
                .find(|event| event["event_id"].as_str() == Some(event_id))
        };
        let mut out = Vec::new();
        for event_id in changed {
            match in_timeline(event_id) {
                Some(event) if state_after => out.push(event.clone()),
                Some(_) => {}
                // A key can hold an event this server sidelined: room v1 keeps
                // a slot only one branch wrote, and the resolver does not
                // re-check it. Clients never see a soft-failed or purged
                // event, so there is nothing to send for that key.
                None => match self.event(room_id, event_id) {
                    Ok(event) => out.push(event),
                    Err(RoomError::MissingBody(_)) => {}
                    Err(error) => return Err(error),
                },
            }
        }
        Ok(out)
    }

    /// Events that entered the global stream in `(since, until]`, in
    /// stream order, each paired with the room it belongs to.
    ///
    /// `limit` caps the number of events returned; the second half of the
    /// result is the stream position the scan actually reached — `until`
    /// unless the cap cut the range short. Built for the appservice
    /// transaction push, whose cursor must advance to exactly the position
    /// its delivered batch covers: advancing to `until` past an uncut scan
    /// and to the cut point past a cut one is what keeps a capped batch
    /// from silently skipping the remainder.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the stream or an event cannot be read.
    pub fn stream_events(
        &self,
        since: u64,
        until: u64,
        limit: usize,
    ) -> Result<(Vec<(String, Value)>, u64), RoomError> {
        let mut out = Vec::new();
        let mut reached = until;
        for stream_id in (since + 1)..=until {
            if out.len() >= limit {
                reached = stream_id - 1;
                break;
            }
            let Some(raw) = spindle_store::ReadView::get(
                self.store.as_ref(),
                &spindle_core::keys::stream(stream_id),
            )?
            else {
                continue;
            };
            let Some(record) = StreamRecord::decode(&raw) else {
                continue;
            };
            // The history of a room `recover-synapse-rooms apply` put back:
            // an invite from years ago must not ring a phone today.
            if self.recovered.holds(&record.room_id, stream_id) {
                continue;
            }
            let event_id = self.with_room(&record.room_id, |_, log| {
                // By position, not by walking to it: the walk reads the
                // room's whole history out of the store for each event.
                Ok(log
                    .entry_at(record.li)
                    .map(|entry| entry.event_id.as_str().to_owned()))
            })?;
            if let Some(event_id) = event_id {
                let event = self.event(&record.room_id, &event_id)?;
                out.push((record.room_id, event));
            }
        }
        Ok((out, reached))
    }

    /// Bundle an event's relations into `unsigned.m.relations` (MSC2675).
    ///
    /// Read-time aggregation, which is the shape SPEC §10.5 already committed
    /// to for edits: the original is never mutated, so anything derived from
    /// its relations has to be computed when asked. The index scan is in
    /// timeline order for free — the key ends in `li` — which is what makes
    /// "latest edit" a last-write scan rather than a sort.
    ///
    /// Three aggregations, the ones the spec defines:
    /// - `m.replace`: the latest edit, whole, so a client can render the
    ///   replacement without a second fetch.
    /// - `m.annotation`: `(type, key)` reaction counts. Senders are not
    ///   listed — a client that needs them pages `/relations`.
    /// - `m.thread`: count and the latest event, whole, plus whether the
    ///   asking user has participated — which is why this takes `viewer`.
    ///   Made by [`Self::thread_summary`].
    ///
    /// "Participated" is the spec's definition, which the `/threads`
    /// endpoint states outright and this aggregate only implies: the viewer
    /// sent an event in the thread, **or** sent the thread root itself.
    ///
    /// A redacted relation stops relating here for the same reason it does in
    /// `/relations`: `m.relates_to` lives in content and redaction strips it,
    /// so the check is reading the event rather than trusting the index row.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the index or an event body cannot be read.
    pub fn bundle_relations(
        &self,
        room_id: &str,
        target: &str,
        viewer: &str,
    ) -> Result<Option<Value>, RoomError> {
        let prefix = spindle_core::keys::relation_prefix(room_id, target);
        let rows = spindle_store::ReadView::scan_prefix(self.store.as_ref(), &prefix)?;
        // Bundling runs per served event and most events have no children:
        // an empty scan must not pay the reads below.
        if rows.is_empty() {
            return Ok(None);
        }
        let erased = self.erased_users()?;
        // The event being served was in the viewer's reach; an edit, a
        // reaction or a reply made after they left is not, and a bundle
        // carries the newest of each.
        let scope = self.read_scope(viewer, room_id)?;

        let ignored = if rows.iter().any(|(_, value)| {
            decode_relation(value).is_some_and(|(rel_type, _)| rel_type == "m.thread")
        }) {
            crate::account_data::AccountData::new(std::sync::Arc::clone(&self.store))
                .ignored_users(viewer)
        } else {
            crate::account_data::IgnoredUsers::default()
        };

        let mut latest_edit: Option<Value> = None;
        let mut annotations: Vec<(String, String, u64)> = Vec::new();
        let mut replies: Vec<(i64, String)> = Vec::new();

        for (key, value) in rows {
            let Some(li) = spindle_core::keys::li_from_key(&key) else {
                continue;
            };
            let Some((rel_type, event_id)) = decode_relation(&value) else {
                continue;
            };
            // Replies are remembered for every reader at once, so what this
            // one may see of them is settled in the summary.
            if rel_type == "m.thread" {
                replies.push((li, event_id.to_owned()));
                continue;
            }
            if !scope.admits(li) {
                continue;
            }
            // A purged child cannot contribute to an aggregate — its
            // content is gone, so counting or previewing it would invent
            // what was deleted. Skipped, not an error.
            let event = match self.event(room_id, event_id) {
                Ok(event) => event,
                Err(RoomError::MissingBody(_)) => continue,
                Err(error) => return Err(error),
            };
            let event = match &erased {
                Some(erased) => self.prune_erased_with(erased, viewer, room_id, event)?,
                None => event,
            };
            // Redacted: the relation is gone from the content, so it is gone
            // from the aggregate.
            if relates_to(&event["content"]).is_none() {
                continue;
            }
            match rel_type {
                "m.replace" => latest_edit = Some(event),
                "m.annotation" => count_annotation(&mut annotations, &event),
                _ => {}
            }
        }

        let mut bundle = Map::new();
        if let Some(edit) = latest_edit {
            bundle.insert("m.replace".to_owned(), edit);
        }
        if !annotations.is_empty() {
            let chunk: Vec<Value> = annotations
                .into_iter()
                .map(|(event_type, key, count)| {
                    serde_json::json!({ "type": event_type, "key": key, "count": count })
                })
                .collect();
            bundle.insert(
                "m.annotation".to_owned(),
                serde_json::json!({ "chunk": chunk }),
            );
        }
        if !replies.is_empty() {
            let reader = threads::ThreadReader {
                viewer,
                scope: &scope,
                ignored: &ignored,
                erased: erased.as_deref(),
            };
            if let Some(thread) = self.thread_summary(room_id, target, &replies, &reader)? {
                bundle.insert("m.thread".to_owned(), thread);
            }
        }
        Ok((!bundle.is_empty()).then_some(Value::Object(bundle)))
    }

    /// When the room last saw an event, as its head entry's origin timestamp.
    ///
    /// This is sliding sync's sort key. The linear index cannot order rooms
    /// against each other — it is per-room by design — and scanning the
    /// global stream backwards to rank rooms would touch every event since
    /// the quietest room last spoke. The head timestamp is one point read per
    /// room and agrees with what a client shows as "latest activity".
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the room or its head event cannot be read.
    pub fn last_activity(&self, room_id: &str) -> Result<i64, RoomError> {
        if let Some(&cached) = self
            .last_activity
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(room_id)
        {
            return Ok(cached);
        }
        // A sort key must not cost a room load (#614). A resident room
        // answers from its log in memory, as it always did; a cold one
        // answers from the store -- the last row of its log and that
        // event's body, two point reads -- and stays cold. Loading every
        // joined room just to read one timestamp from each was what made
        // the first sliding sync after a restart take 105 s for an account
        // in a room of a million events.
        // A resident room whose lock is busy -- an ingest working through
        // a backlog holds it for as long as that takes -- is read from the
        // store too: the store holds every entry the log does, and the sort
        // key is not worth queueing behind an ingest for.
        //
        // An `org.matrix.dummy_event` (#626) is not activity: it merges
        // forks, and a quiet room that receives one must keep its place in
        // the room list, as Synapse's bump stamps leave it out. So the newest
        // entry that is not one dates the room, looked for at most
        // `ACTIVITY_LOOKBACK` entries back from the head.
        let in_memory = self
            .resident(room_id)
            .and_then(|room| match room.try_read() {
                Ok(log) => Some(Self::tail_in_memory(&log)),
                Err(std::sync::TryLockError::Poisoned(log)) => {
                    Some(Self::tail_in_memory(&log.into_inner()))
                }
                Err(std::sync::TryLockError::WouldBlock) => None,
            });
        let activity = if let Some(tail) = in_memory {
            let mut tail = tail.into_iter();
            self.activity_of(room_id, || Ok(tail.next()))?
        } else {
            let mut end: Option<Vec<u8>> = None;
            self.activity_of(room_id, || {
                let Some((head, key)) = self.head_in_store(room_id, end.as_deref())? else {
                    return Ok(None);
                };
                end = Some(key);
                Ok(Some(head))
            })?
        };
        // Filled only if still empty: an append that landed while this was
        // reading has already stored a fresher key, and must not be
        // overwritten by the older one read before it.
        Ok(*self
            .last_activity
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(room_id.to_owned())
            .or_insert(activity))
    }

    /// [`Self::last_activity`] of each of `rooms`, in their order.
    ///
    /// The cached keys are taken many to a lock. One lock for each room put
    /// the waiting sliding syncs of a user in thousands of rooms in a queue
    /// for it, with every append, each time one event woke them all.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] as [`Self::last_activity`] does.
    pub fn last_activities(&self, rooms: &[String]) -> Result<Vec<i64>, RoomError> {
        let mut out = Vec::with_capacity(rooms.len());
        // Let go of in between, so that no append waits for a whole account.
        for some in rooms.chunks(256) {
            let cached: Vec<Option<i64>> = {
                let cache = self
                    .last_activity
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                some.iter()
                    .map(|room_id| cache.get(room_id).copied())
                    .collect()
            };
            for (room_id, cached) in some.iter().zip(cached) {
                out.push(match cached {
                    Some(activity) => activity,
                    None => self.last_activity(room_id)?,
                });
            }
        }
        Ok(out)
    }

    /// Refresh the cached sort key and bump stamp for an event appended at
    /// the head, so the sliding-sync room list never re-reads a body for
    /// them. Unconditional: an absent entry is filled lazily, a present one
    /// must not go stale.
    fn note_recency(&self, room_id: &str, event_type: &str, ts: i64) {
        // A dummy event (#626) is not activity, and leaves the key alone.
        if event_type != extremities::DUMMY_EVENT_TYPE {
            self.last_activity
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(room_id.to_owned(), ts);
        }
        // Only an event MSC4186 counts as activity moves the bump stamp; a
        // name, a topic or a member change leaves it where it was.
        if is_bump_event(event_type) {
            self.bump_stamps
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(room_id.to_owned(), ts);
        }
    }

    /// MSC4186's `bump_stamp` for a room: the timestamp of its newest event
    /// of one of the [`BUMP_EVENT_TYPES`], the "proper" activity a client
    /// may sort its room list by.
    ///
    /// Apart from [`Self::last_activity`], which dates the room by any
    /// event and orders the server's list. MSC4186 says the list is not
    /// ordered by `bump_stamp`, and Synapse orders it by the newest event of
    /// any type and dates `bump_stamp` by these types alone. A rename, a
    /// topic or a member joining thus moves a room up the list, and leaves
    /// its `bump_stamp` where it was, so a client that sorts by
    /// `bump_stamp` does not jump the room to the top for it (#901).
    ///
    /// Cached and refreshed by the appends that move it, like
    /// [`Self::last_activity`]. On a miss the room's newest
    /// [`BUMP_LOOKBACK`] entries are walked from the head: a state entry's
    /// type is in the log, so only a bump-type state event or a timeline
    /// event costs a body read. A room with no bump event that far back --
    /// none in a partial join's history, or a long run of state -- is dated
    /// by the oldest entry the walk reached, so it sorts below everything it
    /// looked at.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the room or an event body cannot be read.
    pub fn bump_stamp(&self, room_id: &str) -> Result<i64, RoomError> {
        if let Some(&cached) = self
            .bump_stamps
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(room_id)
        {
            return Ok(cached);
        }
        let in_memory = self
            .resident(room_id)
            .and_then(|room| match room.try_read() {
                Ok(log) => Some(Self::tail_for_bump(&log)),
                Err(std::sync::TryLockError::Poisoned(log)) => {
                    Some(Self::tail_for_bump(&log.into_inner()))
                }
                Err(std::sync::TryLockError::WouldBlock) => None,
            });
        let stamp = if let Some(tail) = in_memory {
            let mut tail = tail.into_iter();
            self.bump_of(room_id, || Ok(tail.next()))?
        } else {
            let mut end: Option<Vec<u8>> = None;
            self.bump_of(room_id, || {
                let Some((head, key)) = self.head_in_store(room_id, end.as_deref())? else {
                    return Ok(None);
                };
                end = Some(key);
                Ok(Some(head))
            })?
        };
        Ok(*self
            .bump_stamps
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(room_id.to_owned())
            .or_insert(stamp))
    }

    /// The timestamp of the newest bump-type entry `next` yields, newest
    /// first, looking at most [`BUMP_LOOKBACK`] entries back; see
    /// [`Self::bump_stamp`] for what dates a room with none.
    fn bump_of(
        &self,
        room_id: &str,
        mut next: impl FnMut() -> Result<Option<TailEntry>, RoomError>,
    ) -> Result<i64, RoomError> {
        let mut oldest: Option<TailEntry> = None;
        for _ in 0..BUMP_LOOKBACK {
            let Some(entry) = next()? else {
                break;
            };
            // A rejected entry has no body to date it by, and a state event
            // of a type that does not bump needs none.
            let candidate =
                !entry.rejected && entry.state_type.as_deref().is_none_or(is_bump_event);
            if candidate {
                let body = self.read_event(room_id, &EventId::new(entry.event_id.as_str()))?;
                if is_bump_event(body["type"].as_str().unwrap_or_default()) {
                    return Ok(body["origin_server_ts"].as_i64().unwrap_or(0));
                }
            }
            if !entry.rejected {
                oldest = Some(entry);
            }
        }
        let Some(oldest) = oldest else {
            return Ok(0);
        };
        let body = self.read_event(room_id, &EventId::new(oldest.event_id.as_str()))?;
        Ok(body["origin_server_ts"].as_i64().unwrap_or(0))
    }

    /// The newest [`BUMP_LOOKBACK`] entries of a resident log, newest first.
    fn tail_for_bump(log: &RoomLog) -> Vec<TailEntry> {
        log.entries()
            .rev()
            .take(BUMP_LOOKBACK)
            .map(|entry| TailEntry {
                event_id: entry.event_id.as_str().to_owned(),
                rejected: log.historically_rejected(&entry.event_id),
                state: entry.state_key.is_some(),
                state_type: entry
                    .state_key
                    .as_ref()
                    .map(|key| key.event_type().as_str().to_owned()),
            })
            .collect()
    }

    /// The timestamp of the newest entry `next` yields, newest first, that
    /// is not an `org.matrix.dummy_event`. Looks at most
    /// [`ACTIVITY_LOOKBACK`] entries back; a tail of nothing but dummy
    /// events is dated by the oldest of them looked at, and an empty room
    /// is dated zero.
    fn activity_of(
        &self,
        room_id: &str,
        mut next: impl FnMut() -> Result<Option<TailEntry>, RoomError>,
    ) -> Result<i64, RoomError> {
        let mut oldest_dummy = None;
        for _ in 0..ACTIVITY_LOOKBACK {
            let Some(entry) = next()? else {
                break;
            };
            if entry.rejected {
                return Err(RoomError::MissingBody(entry.event_id));
            }
            let body = self.read_event(room_id, &EventId::new(entry.event_id.as_str()))?;
            let ts = body["origin_server_ts"].as_i64().unwrap_or(0);
            if entry.state || !extremities::is_dummy_event(&body) {
                return Ok(ts);
            }
            oldest_dummy = Some(ts);
        }
        Ok(oldest_dummy.unwrap_or(0))
    }

    /// The newest [`ACTIVITY_LOOKBACK`] entries of a resident log, newest
    /// first, ending early at a state event (which cannot be a dummy event).
    fn tail_in_memory(log: &RoomLog) -> Vec<TailEntry> {
        let mut tail = Vec::new();
        for entry in log.entries().rev().take(ACTIVITY_LOOKBACK) {
            let state = entry.state_key.is_some();
            tail.push(TailEntry {
                event_id: entry.event_id.as_str().to_owned(),
                rejected: log.historically_rejected(&entry.event_id),
                state,
                state_type: entry
                    .state_key
                    .as_ref()
                    .map(|key| key.event_type().as_str().to_owned()),
            });
            if state {
                break;
            }
        }
        tail
    }

    /// The newest entry of a room's stored log below `end` (the head when
    /// `None`), read without restoring the room, with its row key so the
    /// caller can step further back.
    ///
    /// The log keyspace is ordered by linear index -- the encoding is
    /// order-preserving across the sign boundary, which is what lets a
    /// restore scan it straight into a log -- so the room's last row is the
    /// entry a restored log would hold at its head.
    fn head_in_store(
        &self,
        room_id: &str,
        end: Option<&[u8]>,
    ) -> Result<Option<(TailEntry, Vec<u8>)>, RoomError> {
        let store = self.store.as_ref();
        let prefix = spindle_core::keys::room_prefix(spindle_core::keys::Keyspace::Log, room_id);
        let stepping_back = end.is_some();
        let end = end.map_or_else(
            || {
                let mut end = prefix.clone();
                end.extend_from_slice(&[0xff; 9]);
                end
            },
            <[u8]>::to_vec,
        );
        let Some((key, value)) = spindle_store::ReadView::last_before(store, &prefix, &end)? else {
            if stepping_back {
                // Stepped back past the first row: nothing older.
                return Ok(None);
            }
            // No entries: an empty room, or no room at all -- which a load
            // would have told apart by the room's metadata, so this does too.
            let meta =
                spindle_core::keys::room_prefix(spindle_core::keys::Keyspace::RoomMeta, room_id);
            return if spindle_store::ReadView::get(store, &meta)?.is_some() {
                Ok(None)
            } else {
                Err(RoomError::UnknownRoom(room_id.to_owned()))
            };
        };
        let record = spindle_store::codec::EntryRecord::decode(&value).map_err(StoreError::from)?;
        let rejected = spindle_store::ReadView::get(
            store,
            &spindle_core::keys::historical_rejection(room_id, &record.event_id),
        )?
        .is_some();
        Ok(Some((
            TailEntry {
                event_id: record.event_id,
                rejected,
                state: record.state_key.is_some(),
                state_type: record.state_key.map(|(event_type, _)| event_type),
            },
            key,
        )))
    }

    /// Which of `rooms` had at least one event in the stream range
    /// `(since, until]`.
    ///
    /// Asked about a named set rather than answered for the whole server:
    /// incremental sliding sync wants to stay silent about rooms where
    /// nothing happened, and it already knows which rooms it might speak
    /// about -- the windows it is serving and the subscriptions it was
    /// handed. Scanning the server's whole stream to find out made the
    /// answer cost other people's traffic, and then threw away every room
    /// the caller was never going to mention.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the index cannot be read.
    pub fn changed_rooms<'a>(
        &self,
        rooms: impl IntoIterator<Item = &'a str>,
        since: u64,
        until: u64,
    ) -> Result<HashSet<String>, RoomError> {
        let rooms: Vec<&str> = rooms.into_iter().collect();
        let moved = self.moved_rooms(since, until, rooms.len())?;
        let mut changed = HashSet::new();
        for room_id in rooms {
            if !quiet(moved.as_ref(), room_id)
                && !self.room_slice(room_id, since, until)?.is_empty()
            {
                changed.insert(room_id.to_owned());
            }
        }
        Ok(changed)
    }

    /// Each user whose member event in `room_id` falls in `(since, until]`,
    /// with their membership before the range and at its end: `None` for
    /// a user with no member event there then.
    ///
    /// For the device lists of `/sync`: a user who comes to share a room
    /// with the syncing user, or stops, is a user whose keys the client
    /// must start or stop tracking, and a display-name change is neither.
    /// A quiet room costs one index scan and no load. The memberships come
    /// from the membership-history index, a prefix scan per member who
    /// moved.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the indexes or the room cannot be read.
    pub fn membership_moves(
        &self,
        room_id: &str,
        since: u64,
        until: u64,
    ) -> Result<Vec<MembershipMove>, RoomError> {
        let slice = self.room_slice(room_id, since, until)?;
        let (Some(&first), Some(&last)) = (slice.iter().min(), slice.iter().max()) else {
            return Ok(Vec::new());
        };
        let mut members = std::collections::BTreeSet::new();
        self.with_room_read(room_id, |_, log| {
            for &li in &slice {
                if let Some(entry) = log.entry_at(li)
                    && let Some(key) = &entry.state_key
                    && key.event_type().as_str() == "m.room.member"
                {
                    members.insert(key.state_key().to_owned());
                }
            }
            Ok(())
        })?;
        let mut moves = Vec::with_capacity(members.len());
        for user_id in members {
            let mut rows = self.member_history(room_id, &user_id)?;
            if rows.is_empty() && self.membership_li(room_id, &user_id)?.is_some() {
                self.backfill_member_history(room_id, &user_id)?;
                rows = self.member_history(room_id, &user_id)?;
            }
            let at = |bound: i64| {
                rows.iter()
                    .take_while(|(li, _)| *li <= bound)
                    .last()
                    .map(|(_, membership)| membership.clone())
            };
            let before = at(first - 1);
            let after = at(last);
            moves.push(MembershipMove {
                user_id,
                before,
                after,
            });
        }
        Ok(moves)
    }

    /// The IDs of the events `room_id` had in the stream range
    /// `(since, until]`, read from the room's log, with no bodies: what tells
    /// a sliding-sync window's live events from the ones the client already
    /// had (MSC4186 `num_live`).
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the index or the room cannot be read.
    pub fn event_ids_between(
        &self,
        room_id: &str,
        since: u64,
        until: u64,
    ) -> Result<HashSet<String>, RoomError> {
        let slice = self.room_slice(room_id, since, until)?;
        if slice.is_empty() {
            return Ok(HashSet::new());
        }
        self.with_room_read(room_id, |_, log| {
            Ok(slice
                .iter()
                .filter_map(|&li| log.entry_at(li))
                .map(|entry| entry.event_id.as_str().to_owned())
                .collect())
        })
    }

    /// Whether any of `rooms` had an event in `(since, until]`:
    /// [`Self::changed_rooms`] for a caller that needs only the answer, so
    /// it stops at the first room that did.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the index cannot be read.
    pub fn any_changed<'a>(
        &self,
        rooms: impl IntoIterator<Item = &'a str>,
        since: u64,
        until: u64,
    ) -> Result<bool, RoomError> {
        let rooms: Vec<&str> = rooms.into_iter().collect();
        let moved = self.moved_rooms(since, until, rooms.len())?;
        for room_id in rooms {
            if !quiet(moved.as_ref(), room_id)
                && !self.room_slice(room_id, since, until)?.is_empty()
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The newest `limit` timeline events of a room, oldest first, stamped.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the room or an event cannot be read.
    pub fn timeline_tail_public(
        &self,
        room_id: &str,
        limit: usize,
    ) -> Result<(Vec<Value>, bool, Option<i64>), RoomError> {
        self.timeline_tail(room_id, limit)
    }

    /// [`Self::timeline_tail_public`] without `org.matrix.dummy_event`s
    /// (#626): the newest `limit` events a room list may preview. A dummy
    /// event merges forks and says nothing, so a client asking for one event
    /// to show under the room's name must get the message before it.
    ///
    /// Looks [`TIMELINE_DUMMY_SLACK`] events past `limit` to find them; dummy
    /// events are at most one per room per merge interval, so a longer run
    /// is a room with nothing else to show. The window begins at its oldest
    /// kept event, so paging back from it reaches every event left out.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the room or an event cannot be read.
    pub fn timeline_tail_for_preview(
        &self,
        room_id: &str,
        limit: usize,
        scope: &ReadScope,
    ) -> Result<(Vec<Value>, bool, Option<i64>), RoomError> {
        // `scope` is the reader's: under `joined` or `invited` visibility
        // the newest events can predate their join.
        let (events, more) = if *scope == ReadScope::Whole {
            self.messages(room_id, None, limit + TIMELINE_DUMMY_SLACK)?
        } else {
            self.messages_visible(room_id, None, limit + TIMELINE_DUMMY_SLACK, scope)?
        };
        let oldest = events.last().map(|event| event.li);
        let mut kept = Vec::with_capacity(limit);
        let mut cut = false;
        // Newest first.
        for event in events {
            if extremities::is_dummy_event(&event.json) {
                continue;
            }
            if kept.len() == limit {
                cut = true;
                break;
            }
            kept.push(event);
        }
        let first = kept.last().map(|event| event.li).or(oldest);
        let mut out: Vec<Value> = kept
            .into_iter()
            .map(|event| stamp(event.json, &event.event_id))
            .collect();
        out.reverse();
        Ok((out, more.is_some() || cut, first))
    }

    /// What `room_id` did in the stream range `(since, until]`, for a
    /// sliding-sync connection that holds the room as of `since`: the
    /// newest `limit` events of the range (dummy events left out, as from
    /// [`Self::timeline_tail_for_preview`]), oldest first; whether events of
    /// the range were left out; where the window begins; and the ID of every
    /// event in the range.
    ///
    /// The IDs answer "which state changed": a current state event the
    /// client has not been sent is one whose ID is among them. Reading them
    /// is the room's in-memory log, not its bodies, so the whole range costs
    /// no more than the window's own reads -- however much the room said
    /// while the client was looking elsewhere.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the index, the room or an event cannot be
    /// read.
    pub fn room_delta(
        &self,
        room_id: &str,
        since: u64,
        until: u64,
        limit: usize,
    ) -> Result<RoomDelta, RoomError> {
        let slice = self.room_slice(room_id, since, until)?;
        let ids: Vec<(i64, String)> = if slice.is_empty() {
            Vec::new()
        } else {
            self.with_room_read(room_id, |_, log| {
                Ok(slice
                    .iter()
                    .filter_map(|&li| {
                        log.entry_at(li)
                            .map(|entry| (li, entry.event_id.as_str().to_owned()))
                    })
                    .collect())
            })?
        };
        // Beside the events, the events a key was put back to: a revert or a
        // gap moves the current state to an event this range did not carry
        // (#819). Only a room with events in the range can have either.
        let mut event_ids: HashSet<String> =
            ids.iter().map(|(_, event_id)| event_id.clone()).collect();
        let members_changed = if slice.is_empty() {
            false
        } else {
            self.with_room_read(room_id, |_, log| {
                Ok(slice.iter().any(|&li| {
                    log.entry_at(li).is_some_and(|entry| {
                        entry
                            .state_key
                            .as_ref()
                            .is_some_and(|key| key.event_type().as_str() == "m.room.member")
                    })
                }))
            })?
        };
        if !ids.is_empty() {
            event_ids.extend(self.state_delta_event_ids(room_id, since, until)?);
        }
        let mut kept = Vec::new();
        let mut limited = false;
        let mut first = None;
        // Newest first, stopping at the limit: a busy room's range is read
        // only as far back as the window reaches.
        for (li, event_id) in ids.iter().rev() {
            let event = self.event(room_id, event_id)?;
            if extremities::is_dummy_event(&event) {
                continue;
            }
            if kept.len() == limit {
                limited = true;
                break;
            }
            first = Some(*li);
            kept.push(event);
        }
        kept.reverse();
        Ok(RoomDelta {
            events: kept,
            limited,
            prev_batch: first,
            event_ids: event_ids.into_iter().collect(),
            members_changed,
        })
    }

    /// Every room `user_id` has a membership in, split by that membership,
    /// from one scan of their index: what [`Self::membership_rooms`] reads
    /// once per kind.
    pub(crate) fn memberships(&self, user_id: &str) -> Result<Memberships, RoomError> {
        let prefix =
            spindle_core::keys::user_prefix(spindle_core::keys::Keyspace::Membership, user_id);
        let mut out = Memberships::default();
        // Visited and not collected: this is the one read a waiting sync
        // makes for every room its user is in, on every wake.
        spindle_store::ReadView::visit_prefix(
            self.store.as_ref(),
            &prefix,
            &mut |key, membership| {
                let bucket = match membership {
                    JOIN => &mut out.joined,
                    INVITE => &mut out.invited,
                    KNOCK => &mut out.knocked,
                    LEAVE | BAN => &mut out.departed,
                    _ => return Ok(()),
                };
                if let Some(room_id) = key
                    .strip_prefix(prefix.as_slice())
                    .and_then(|room_id| std::str::from_utf8(room_id).ok())
                {
                    bucket.push(room_id.to_owned());
                }
                Ok(())
            },
        )?;
        for rooms in [
            &mut out.joined,
            &mut out.invited,
            &mut out.knocked,
            &mut out.departed,
        ] {
            rooms.sort();
            rooms.dedup();
        }
        Ok(out)
    }

    fn membership_rooms(&self, user_id: &str, wanted: &[u8]) -> Result<Vec<String>, RoomError> {
        let prefix =
            spindle_core::keys::user_prefix(spindle_core::keys::Keyspace::Membership, user_id);
        let mut rooms: Vec<String> =
            spindle_store::ReadView::scan_prefix(self.store.as_ref(), &prefix)?
                .into_iter()
                .filter(|(_, membership)| membership.as_slice() == wanted)
                .filter_map(|(key, _)| spindle_core::keys::room_from_user_room(user_id, &key))
                .collect();
        rooms.sort();
        rooms.dedup();
        Ok(rooms)
    }

    /// Run `work` against a room's log, holding the room lock -- and fsync
    /// **after** letting it go.
    ///
    /// The lock is what orders appends, and ordering is memory work measured
    /// in microseconds. An fsync is a disk barrier measured in hundreds of
    /// them, and while it was inside this critical section it was the whole
    /// server's write ceiling: every append everywhere queued behind the
    /// slowest thing the machine does. Measured before this change, sends
    /// per second were flat from one client to eight
    /// (`tests/probe.rs`) and no two commits ever overlapped, so the group
    /// commit under them had nothing to coalesce.
    ///
    /// **Ordering is unchanged.** The bytes still reach the journal in lock
    /// order; only the barrier moved out. So the `stream` counter's
    /// watermark-equals-counter equivalence still holds, which is the
    /// property a per-room executor would break and this deliberately does
    /// not.
    ///
    /// Whether to sync is decided by the store's journal counter rather than
    /// by remembering: a missed sync is silent data loss, and a rule of the
    /// form "call this after the appending paths" is a rule someone will
    /// eventually not follow. A reading that moved because *another* thread
    /// wrote costs one extra sync; a reading that moved because this one did
    /// can never be missed.
    ///
    /// The cost is that an event is visible to readers for up to one fsync
    /// before it is durable. SPEC §8.3 already permits a crash to lose a
    /// suffix of the log; this widens that window to one sync, and no client
    /// is told the write happened until the sync below returns.
    /// Make sure a room's log is resident, loading it if not.
    ///
    /// Split out so the read path can check residency under a *read* lock
    /// and only reach for the write lock on the miss.
    /// The lock for one room, loading it if this process has not opened it.
    ///
    /// **The registry lock is held only long enough to clone an `Arc`.** That
    /// is the whole change: the map says which rooms exist, and holding it
    /// across an append made every append in the server queue behind every
    /// other one, in rooms they had nothing to do with. Now the map is a
    /// lookup and the *room* is the thing contended.
    ///
    /// A cold room is loaded by one caller at a time; any other caller for
    /// it waits for that load ([`Self::room_or_load`]), and publication
    /// returns the registry's canonical lock without replacing a room
    /// another path has already published.
    fn room(&self, room_id: &str) -> Result<Arc<RwLock<RoomLog>>, RoomError> {
        self.room_or_load(room_id, || {
            // A cold load runs for as long as the room is big -- minutes,
            // for a room of a million events -- so it is marked blocking:
            // the worker it started on hands its other tasks on rather than
            // stalling them for the duration (#614).
            crate::blocking::section(
                &self.metrics,
                crate::metrics::BlockingTask::ColdLoad,
                || self.load_cold(room_id),
            )
        })
    }

    /// Restore one room from the store, timing it by the room's size.
    ///
    /// A slow one is logged with where its time went -- reading and
    /// checking the log rows, verifying the resident roots, the sidelined
    /// records, the imported rejections, resolving an open fork -- and how
    /// many trie nodes it read, so a slow cold load in production says
    /// which part to look at.
    fn load_cold(&self, room_id: &str) -> Result<RoomLog, RoomError> {
        let started = std::time::Instant::now();
        let (log, profile, resolving) = self.restore_room(room_id)?;
        let elapsed = started.elapsed();
        let size = crate::metrics::RoomSize::of(log.len());
        self.metrics.observe_cold_load(size, elapsed);
        if elapsed > std::time::Duration::from_secs(1) {
            let ms = |duration: std::time::Duration| {
                u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
            };
            tracing::info!(
                room = room_id,
                entries = log.len(),
                elapsed_ms = ms(elapsed),
                rows = profile.rows,
                row_mib = profile.row_bytes >> 20,
                node_reads = profile.node_reads,
                records_ms = ms(profile.records),
                roots_ms = ms(profile.roots),
                sidelined_ms = ms(profile.sidelined),
                rejections_ms = ms(profile.rejections),
                resolve_ms = ms(resolving),
                "loaded a cold room"
            );
        }
        Ok(log)
    }

    /// The room as the store holds it, with an open fork resolved.
    ///
    /// The store hands back the fork's recorded resolution when it still
    /// holds (`Keyspace::CurrentState`). Only a fork without one -- new
    /// since the last resolution was recorded, or recorded by a build
    /// before this one -- is resolved here, and the answer is recorded so
    /// the next load does not resolve it again. That resolution was most
    /// of a large room's cold load, repeated at every restart (#724).
    fn restore_room(
        &self,
        room_id: &str,
    ) -> Result<(RoomLog, spindle_store::RestoreProfile, std::time::Duration), RoomError> {
        let window = self.log_window.load(std::sync::atomic::Ordering::Relaxed);
        let rooms = RoomStore::new(self.store.as_ref(), room_id);
        let restored = if window > 0 {
            rooms.load_runtime_windowed(self.store.log_reader(room_id), window)?
        } else {
            rooms.load_runtime_profiled()?
        };
        let (restored, profile) =
            restored.ok_or_else(|| RoomError::UnknownRoom(room_id.to_owned()))?;
        if profile.window_fallback {
            tracing::warn!(
                room_id,
                rows = profile.rows,
                "windowed room restore failed; restored the whole log in memory"
            );
        }
        let mut log = restored.log;
        let started = std::time::Instant::now();
        if !log.current_is_settled() {
            match self.resolve_in(&log, room_id, None, |log, resolver, load| {
                log.resolve_current(resolver, load)
            }) {
                Ok(current) => {
                    log.set_current(current);
                    self.record_current(&log, room_id);
                }
                Err(error) => tracing::warn!(
                    room = room_id,
                    "cannot resolve the reopened room's forward extremities: {error}"
                ),
            }
        }
        // After the resolution, so the load above reads the log as the
        // store built it; from here the window governs what stays in
        // memory and the reader answers for the rest (#816).
        if self.log_window.load(std::sync::atomic::Ordering::Relaxed) > 0 {
            // The window drops positions with entries, so the store's
            // position index has to be complete before the reader is
            // attached. A store written before the index existed holds
            // no rows: this load fills them, once, from the log it just
            // restored. A failed fill leaves the room unwindowed rather
            // than unloaded -- the log is whole in memory either way --
            // and the next load tries the fill again.
            match crate::position_index::fill(self.store.as_ref(), room_id, &log) {
                Ok(_) => self.attach_log_reader(room_id, &mut log),
                Err(error) => tracing::warn!(
                    room = room_id,
                    "cannot fill the room's position index; leaving it unwindowed: {error}"
                ),
            }
        }
        Ok((log, profile, started.elapsed()))
    }

    /// Journal the room's fork resolution for the next cold load to take
    /// instead of resolving again. A failure is logged and otherwise
    /// ignored: the record is a cache, and without it the next load
    /// resolves as it always did. Not tried at all on a store that has
    /// stopped taking writes, where a cache is no reason to fail another
    /// write. The sync is the next one anybody makes, since a record lost
    /// to a crash costs only the resolution it saved.
    fn record_current(&self, log: &RoomLog, room_id: &str) {
        if !spindle_store::Store::accepts_writes(self.store.as_ref()) {
            return;
        }
        if let Err(error) = RoomStore::new(self.store.as_ref(), room_id).journal_current(log) {
            tracing::warn!(
                room = room_id,
                "cannot record the room's resolved current state: {error}"
            );
        }
    }

    /// The room's lock if this process holds it open, without loading it.
    fn resident(&self, room_id: &str) -> Option<Arc<RwLock<RoomLog>>> {
        let open = self.registry_read();
        let slot = open.get(room_id)?;
        self.touch(slot);
        Some(Arc::clone(&slot.room))
    }

    /// A room's lock, loading the room if need be, for tests that must hold
    /// it -- to stand in for an ingest that holds a room for a backlog.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the room cannot be restored.
    #[doc(hidden)]
    pub fn lock_for_test(&self, room_id: &str) -> Result<Arc<RwLock<RoomLog>>, RoomError> {
        self.room(room_id)
    }

    /// Whether this process holds the room open: loaded, and kept.
    #[must_use]
    pub fn is_resident(&self, room_id: &str) -> bool {
        self.resident(room_id).is_some()
    }

    /// How many rooms are resident, or `None` if the registry is busy --
    /// a scrape must not queue behind an admission.
    #[must_use]
    pub fn resident_count(&self) -> Option<u64> {
        match self.open.try_read() {
            Ok(open) => Some(open.len() as u64),
            Err(std::sync::TryLockError::Poisoned(open)) => Some(open.into_inner().len() as u64),
            Err(std::sync::TryLockError::WouldBlock) => None,
        }
    }

    /// Load a room if it is not resident, so the first request for it after
    /// a restart does not pay for the load. What the startup warm-up calls.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the room cannot be restored.
    pub fn warm(&self, room_id: &str) -> Result<(), RoomError> {
        self.room(room_id).map(drop)
    }

    /// Load each of `rooms` that is not resident, up to `parallelism` at a
    /// time, on scoped threads of this call's own. A room that cannot be
    /// loaded is skipped: the caller that needs it will meet the error
    /// itself, where it can say what it means.
    pub fn warm_all(&self, rooms: &[String], parallelism: usize) {
        let mut cold: Vec<&String> = rooms
            .iter()
            .filter(|room| !self.is_resident(room))
            .collect();
        // Past the limit a warmed room would only push out one warmed
        // before it, so warm as many as fit.
        let limit = self
            .resident_limit
            .load(std::sync::atomic::Ordering::Relaxed);
        if limit != 0 {
            let room = usize::try_from(self.resident_count().unwrap_or(0)).unwrap_or(usize::MAX);
            cold.truncate(limit.saturating_sub(room));
        }
        match cold.as_slice() {
            [] => {}
            [room] => {
                let _ = self.warm(room);
            }
            _ => {
                let next = std::sync::atomic::AtomicUsize::new(0);
                std::thread::scope(|scope| {
                    for _ in 0..parallelism.clamp(1, cold.len()) {
                        scope.spawn(|| {
                            while let Some(room) =
                                cold.get(next.fetch_add(1, std::sync::atomic::Ordering::Relaxed))
                            {
                                let _ = self.warm(room);
                            }
                        });
                    }
                });
            }
        }
    }

    /// The rooms worth warming after a restart: every room a local user is
    /// joined to that is not already resident. Rooms of at least
    /// [`WARM_FIRST_ENTRIES`] entries come first, largest first; the rest
    /// follow newest activity first, so the rooms at the top of a client's
    /// list are the next to be ready.
    ///
    /// The warm-up's workers share one queue, so its wall time is at
    /// least the start of its largest room plus that room's load. Taken in
    /// activity order, a room that loads for seconds could start last and
    /// set the whole warm-up's length -- one room of 88,670 entries was
    /// 7 s of a 9 s warm-up (#724). Started first, it runs beside the rest.
    /// The small rooms lose little by waiting: a request for one that is
    /// still cold loads it in milliseconds, and a request for a large one
    /// waits for the warm-up's load of it, which is the one worth starting
    /// early.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the membership index cannot be read.
    pub fn warm_candidates(&self) -> Result<Vec<String>, RoomError> {
        let probe = spindle_core::keys::user_prefix(spindle_core::keys::Keyspace::Membership, "");
        let keyspace = probe.get(..2).unwrap_or_default();
        let suffix = format!(":{}", self.server_name);
        // The resident rooms, named once: asking per joined row takes
        // the registry lock for every membership on the server, and at
        // start-up -- when this runs -- almost nothing is resident yet.
        let resident: HashSet<String> = self
            .open
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .keys()
            .cloned()
            .collect();
        let mut rooms: HashSet<String> = HashSet::new();
        // Streamed and borrowed. The index holds a row for every member
        // of every room, most of them remote users whose rows this
        // discards; copying the whole keyspace into a `Vec` first, then
        // allocating both halves of every joined key to find the local
        // ones, made the warm-up's first step its largest allocation --
        // tens of megabytes held at once on a server with half a
        // million memberships, before a single room was warmed. Only a
        // local joined room is owned here, and only once however many
        // local users are in it.
        spindle_store::ReadView::visit_prefix(
            self.store.as_ref(),
            keyspace,
            &mut |key, membership| {
                if membership == JOIN
                    && let Some((user_id, room_id)) = split_user_room(key)
                    && user_id.ends_with(&suffix)
                    && !resident.contains(room_id)
                    && !rooms.contains(room_id)
                {
                    rooms.insert(room_id.to_owned());
                }
                Ok(())
            },
        )?;
        let mut ordered: Vec<(String, i64, u64)> = rooms
            .into_iter()
            .map(|room_id| {
                let activity = self.last_activity(&room_id).unwrap_or(0);
                let entries = self.stored_entries(&room_id);
                (room_id, activity, entries)
            })
            .collect();
        sort_for_warming(&mut ordered);
        Ok(ordered.into_iter().map(|(room_id, _, _)| room_id).collect())
    }

    /// How many log entries the store holds for a room, from its counters
    /// alone -- one point read, not a scan; zero for a room it cannot read.
    fn stored_entries(&self, room_id: &str) -> u64 {
        let key = spindle_core::keys::room_prefix(spindle_core::keys::Keyspace::RoomMeta, room_id);
        spindle_store::ReadView::get(self.store.as_ref(), &key)
            .ok()
            .flatten()
            .and_then(|raw| spindle_store::codec::RoomRecord::decode(&raw).ok())
            .map_or(0, |meta| {
                // The occupied positions are contiguous between the counters.
                u64::try_from(
                    meta.next_forward
                        .saturating_sub(meta.next_backward)
                        .saturating_sub(1),
                )
                .unwrap_or(0)
            })
    }

    /// The registry, shared, with the wait timed.
    fn registry_read(&self) -> std::sync::RwLockReadGuard<'_, HashMap<String, Slot>> {
        self.metrics.record_registry_lock(false);
        let started = std::time::Instant::now();
        let open = self
            .open
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.metrics.observe_lock_wait(
            crate::metrics::LockKind::Registry,
            false,
            started.elapsed(),
        );
        open
    }

    /// One room's lock, shared. Uncontended, it is taken at once; contended
    /// -- an ingest holding the room for a backlog, say -- the wait is
    /// marked blocking so it parks this thread and not a whole worker.
    fn read_room<'a>(&self, room: &'a RwLock<RoomLog>) -> std::sync::RwLockReadGuard<'a, RoomLog> {
        self.metrics.record_room_lock(false);
        let started = std::time::Instant::now();
        let guard = match room.try_read() {
            Ok(guard) => guard,
            Err(std::sync::TryLockError::Poisoned(guard)) => guard.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => crate::blocking::section(
                &self.metrics,
                crate::metrics::BlockingTask::LockWait,
                || {
                    room.read()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                },
            ),
        };
        self.metrics
            .observe_lock_wait(crate::metrics::LockKind::Room, false, started.elapsed());
        guard
    }

    /// [`Self::read_room`], exclusive.
    fn write_room<'a>(
        &self,
        room: &'a RwLock<RoomLog>,
    ) -> std::sync::RwLockWriteGuard<'a, RoomLog> {
        self.metrics.record_room_lock(true);
        let started = std::time::Instant::now();
        let guard = match room.try_write() {
            Ok(guard) => guard,
            Err(std::sync::TryLockError::Poisoned(guard)) => guard.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => crate::blocking::section(
                &self.metrics,
                crate::metrics::BlockingTask::LockWait,
                || {
                    room.write()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                },
            ),
        };
        self.metrics
            .observe_lock_wait(crate::metrics::LockKind::Room, true, started.elapsed());
        guard
    }

    /// The room's canonical lock, loading it with `load` if no one holds it
    /// open -- and if someone is already loading it, waiting for theirs.
    ///
    /// One load per room at a time. A cold room of a million events costs
    /// seconds of CPU and hundreds of megabytes while it loads, and after a
    /// restart it was routinely loaded several times at once: by the
    /// warm-up, by the sliding sync whose window held it, and by that
    /// client's retries of the request that was waiting for it -- each a
    /// full, independent load competing for the same cores, every one but
    /// the first thrown away on publication. Now the first caller loads and
    /// the rest wait for its result (as a blocking section: a wait for
    /// someone else's load is a lock wait). If that load fails, a waiter
    /// tries its own, so an error is still met by the caller that can say
    /// what it means.
    ///
    /// Cold I/O and resolution never hold the registry, and a load of one
    /// room never delays a caller for another. Publication rechecks the
    /// registry and keeps any lock already there, so the canonical lock and
    /// anything appended through it survive.
    fn room_or_load(
        &self,
        room_id: &str,
        load: impl FnOnce() -> Result<RoomLog, RoomError>,
    ) -> Result<Arc<RwLock<RoomLog>>, RoomError> {
        // Retires the slot however this ends -- an error or a panic in
        // `load` included -- so no waiter is left waiting for a load that
        // is no longer running.
        let mut leader = match self.claim_or_wait(room_id) {
            Ok(leader) => leader,
            Err(room) => return Ok(room),
        };
        let room = Arc::new(RwLock::new(load()?));
        self.metrics.record_registry_lock(true);
        let started = std::time::Instant::now();
        let mut open = self
            .open
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.metrics
            .observe_lock_wait(crate::metrics::LockKind::Registry, true, started.elapsed());
        let slot = self.slot(room);
        let room = Arc::clone(&open.entry(room_id.to_owned()).or_insert(slot).room);
        drop(open);
        leader.outcome = Some(Arc::clone(&room));
        self.enforce_resident_budget();
        Ok(room)
    }

    /// The turn to load `room_id`, once nobody else is loading it, or the
    /// room if it is resident by then.
    fn claim_or_wait<'a>(&'a self, room_id: &'a str) -> Result<Lead<'a>, Arc<RwLock<RoomLog>>> {
        loop {
            match self.claim_load(room_id) {
                Claim::Resident(room) => return Err(room),
                Claim::Lead(slot) => {
                    return Ok(Lead {
                        rooms: self,
                        room_id,
                        slot,
                        outcome: None,
                    });
                }
                Claim::Follow(slot) => {
                    let outcome = crate::blocking::section(
                        &self.metrics,
                        crate::metrics::BlockingTask::LockWait,
                        || slot.wait(),
                    );
                    if let Some(room) = outcome {
                        return Err(room);
                    }
                    // The leader's load failed: claim again, which loads
                    // here unless another waiter got there first.
                }
            }
        }
    }

    /// [`Self::claim_or_wait`] for a caller that puts a new room here:
    /// `None` if the room is resident.
    fn lead_load<'a>(&'a self, room_id: &'a str) -> Option<Lead<'a>> {
        self.claim_or_wait(room_id).ok()
    }

    /// Who loads `room_id`: nobody, because it is resident; this caller,
    /// because nobody else is; or whoever already is.
    fn claim_load(&self, room_id: &str) -> Claim {
        if let Some(room) = self.resident(room_id) {
            return Claim::Resident(room);
        }
        let mut loading = self
            .loading
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(slot) = loading.get(room_id) {
            return Claim::Follow(Arc::clone(slot));
        }
        // Checked again under `loading`: a leader publishes the room before
        // it retires its slot, so a room in neither place is being loaded
        // by nobody, and one that was published meanwhile is found here.
        if let Some(room) = self.resident(room_id) {
            return Claim::Resident(room);
        }
        let slot = Arc::new(ColdLoad::default());
        loading.insert(room_id.to_owned(), Arc::clone(&slot));
        Claim::Lead(slot)
    }

    /// [`Self::with_room`] for work that only *reads* the log.
    ///
    /// Takes the room's lock shared, so concurrent readers of one room
    /// proceed together -- and readers of *different* rooms never meet at
    /// all, because the registry is released before the room is taken.
    ///
    /// Which calls belong here is decided by the compiler, not by judgement:
    /// `work` gets `&RoomLog`, so anything that mutates the log fails to
    /// build and stays on [`Self::with_room`].
    fn with_room_read<T>(
        &self,
        room_id: &str,
        work: impl FnOnce(&Self, &RoomLog) -> Result<T, RoomError>,
    ) -> Result<T, RoomError> {
        let room = self.room(room_id)?;
        let log = self.read_room(&room);
        work(self, &log)
    }

    fn with_room<T>(
        &self,
        room_id: &str,
        work: impl FnOnce(&Self, &mut RoomLog) -> Result<T, RoomError>,
    ) -> Result<T, RoomError> {
        let before = self.store.journalled();
        let room = self.room(room_id)?;
        let done = {
            let mut log = self.write_room(&room);
            work(self, &mut log)
        };
        // The guard is gone by here, so the barrier below is not holding
        // anyone up. Before `done` is looked at: a failed `work` may still
        // have journalled -- a partial append is exactly what must not be
        // left unsynced and then reported as an error.
        let synced = if self.store.journalled() == before {
            Ok(())
        } else {
            self.sync_or_hold()
        };
        // A write the store refused leaves this room's log ahead of it: the
        // entry is appended in memory before its batch is committed, and a
        // full disk refuses the batch. Kept, the entry is a head whose body
        // was never stored, and every read that reaches it -- `/messages`
        // first -- answers `M_NOT_FOUND` for a room that is fine (#21's
        // disk-full drill). The store is the record, so the room goes back
        // to it: dropped here, reloaded on the next ask.
        //
        // Whatever the sync above did. Another writer's batch can move
        // `journalled` while this one's is refused, and the sync then fails
        // on the same full disk. Returning that error first kept the entry
        // that was never stored (#780).
        //
        // Only when the store has stopped taking writes. A refusal for any
        // other reason (a forbidden event, a contested key) is decided
        // before anything is appended, and evicting a healthy room under
        // concurrent writers would be a race of its own making.
        if done.is_err() && !self.store.accepts_writes() {
            self.evict(room_id, &room);
        }
        synced?;
        done
    }

    /// Forget everything held in memory for `room_id`, so the next ask
    /// loads it from the store.
    ///
    /// `room` is the log the caller held: if the registry has already
    /// moved on to a newer load, that one came from the store and stays.
    /// The caches keyed by room alone go with it, because they were kept
    /// warm by the same appends. The ones keyed by a state root prove
    /// themselves current on every hit and need nothing.
    fn evict(&self, room_id: &str, room: &Arc<RwLock<RoomLog>>) {
        {
            let mut open = self
                .open
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if open
                .get(room_id)
                .is_some_and(|held| Arc::ptr_eq(&held.room, room))
            {
                open.remove(room_id);
            }
        }
        self.forget_room_caches(room_id);
    }

    /// Drop every cache this registry keeps for `room_id`, so the memory
    /// is returned and a reload starts from the store alone.
    ///
    /// Each one is a function of the room's stored log, so a miss is
    /// rebuilt on demand and nothing here is the only copy of anything.
    /// `state_heads` must go with the room, not merely be allowed to:
    /// appends keep it current only while it is present, so one that
    /// outlived a log it was built from would name stale parents.
    ///
    /// Two per-room tables are kept on purpose, because the store cannot
    /// rebuild them. `receipt_marks` is the only record that a receipt
    /// moved at a stream position, which a syncing client may still ask
    /// about. The extremity tracker holds a queue of rooms owed a merge
    /// and the time of the last try, which keeps an unmergeable room from
    /// being retried in a loop. Both are small.
    fn forget_room_caches(&self, room_id: &str) {
        fn clear<V>(cache: &Mutex<HashMap<String, V>>, room_id: &str) {
            cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(room_id);
        }
        clear(&self.unread_index, room_id);
        clear(&self.last_activity, room_id);
        clear(&self.bump_stamps, room_id);
        clear(&self.state_heads, room_id);
        clear(&self.state_render, room_id);
        clear(&self.member_ids, room_id);
        self.server_witnesses
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|(room, _), _| room != room_id);
        clear(&self.destinations, room_id);
        clear(&self.participants, room_id);
        clear(&self.room_versions, room_id);
        clear(&self.auth_graphs, room_id);
        {
            // Together, so that no summary checks a tally from before
            // against the empty list and misses a redaction.
            let mut tallies = self
                .thread_tallies
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            clear(&self.rewrites, room_id);
            tallies.forget_room(room_id);
        }
        self.highlights
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|(room, _), _| room != room_id);
    }

    /// Whether any per-room cache still holds `room_id`, for tests.
    #[doc(hidden)]
    #[must_use]
    pub fn holds_caches_for(&self, room_id: &str) -> bool {
        fn has<V>(cache: &Mutex<HashMap<String, V>>, room_id: &str) -> bool {
            cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains_key(room_id)
        }
        has(&self.unread_index, room_id)
            || has(&self.last_activity, room_id)
            || has(&self.bump_stamps, room_id)
            || has(&self.state_heads, room_id)
            || has(&self.state_render, room_id)
            || has(&self.member_ids, room_id)
            || has(&self.destinations, room_id)
            || has(&self.participants, room_id)
            || has(&self.room_versions, room_id)
            || has(&self.auth_graphs, room_id)
            || has(&self.rewrites, room_id)
            || self
                .thread_tallies
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .holds(room_id)
            || self
                .highlights
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .keys()
                .any(|(room, _)| room == room_id)
    }

    /// Turn the `/search` word index on or off (`[search] index`).
    pub fn set_search_index(&self, on: bool) {
        self.search_index
            .store(on, std::sync::atomic::Ordering::Relaxed);
    }

    fn search_indexed(&self) -> bool {
        self.search_index.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Set `[rooms] forget_on_leave` (MSC4267). Read as each membership
    /// event is indexed, so it is set at startup, before any room loads.
    pub fn set_forget_on_leave(&self, on: bool) {
        self.forget_on_leave
            .store(on, std::sync::atomic::Ordering::Relaxed);
    }

    fn forgets_on_leave(&self) -> bool {
        self.forget_on_leave
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The index rows an entry adds, in its own batch: its words, and the
    /// room's marker when this entry extends the indexed range without a
    /// gap. Nothing when the index is off.
    fn search_rows(
        &self,
        log: &RoomLog,
        room_id: &str,
        entry: &LogEntry,
        json: &Value,
    ) -> Result<Vec<spindle_store::Record>, RoomError> {
        if !self.search_indexed() {
            return Ok(Vec::new());
        }
        let mut rows = crate::search_index::body_of(json)
            .map(|body| crate::search_index::rows(room_id, entry.li, body))
            .unwrap_or_default();
        let previous = entry
            .li
            .get()
            .checked_sub(1)
            .and_then(|before| log.entry_at_or_before(before))
            .map(|candidate| candidate.li.get());
        let current = crate::search_index::marker(self.store.as_ref(), room_id)?;
        if let Some(next) = crate::search_index::next_marker(current, previous, entry.li.get()) {
            rows.push(crate::search_index::marker_row(room_id, next));
        }
        Ok(rows)
    }

    /// Set the most rooms to hold open at once; `0` lifts the limit.
    /// See [`Self::enforce_resident_budget`].
    pub fn set_max_resident_rooms(&self, limit: usize) {
        self.resident_limit
            .store(limit, std::sync::atomic::Ordering::Relaxed);
        self.enforce_resident_budget();
    }

    /// Set how many of a room's newest entries its log keeps in memory
    /// (#816); `0` keeps the whole log resident. Read as each room is
    /// loaded or created, so it is set at startup, beside
    /// [`Self::set_max_resident_rooms`].
    pub fn set_log_tail_window(&self, window: usize) {
        self.log_window
            .store(window, std::sync::atomic::Ordering::Relaxed);
    }

    /// Back a room's log with the store and bound its resident index to
    /// the configured tail window (#816).
    ///
    /// Called where a log's entries are all durable: a restore (the rows
    /// were just read from this store), a creation and a federation join
    /// (every append committed as it landed). With a window of `0` the
    /// log is left as it is, wholly resident.
    fn attach_log_reader(&self, room_id: &str, log: &mut RoomLog) {
        let window = self.log_window.load(std::sync::atomic::Ordering::Relaxed);
        if window > 0 {
            log.attach_reader(self.store.log_reader(room_id), window);
        }
    }

    /// A registry entry for a room just opened, as recently touched as
    /// anything.
    fn slot(&self, room: Arc<RwLock<RoomLog>>) -> Slot {
        let slot = Slot {
            room,
            touched: std::sync::atomic::AtomicU64::new(0),
        };
        self.touch(&slot);
        slot
    }

    /// Mark a room as just used. Skipped without a limit, so a server that
    /// sets none pays nothing on the hot path.
    fn touch(&self, slot: &Slot) {
        if self
            .resident_limit
            .load(std::sync::atomic::Ordering::Relaxed)
            != 0
        {
            let tick = self
                .touch_clock
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                + 1;
            slot.touched
                .store(tick, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// Drop the rooms untouched for longest while more than
    /// `max_resident_rooms` are open.
    ///
    /// A room is dropped only if nothing could notice. The registry is
    /// held for writing, so no one can take a new handle on any room, and
    /// a room whose `Arc` has a count above one is held by a reader, a
    /// writer, a federation task or the load that just published it, and is
    /// skipped. Also skipped are rooms with a load in flight, rooms
    /// mid-resync (`partial`) and rooms with an unmerged fork, which the
    /// merge pass finds only among open rooms. The count may therefore
    /// stay above the limit while rooms are busy; the next load tries
    /// again. The state of a room that is dropped is in the store, so the
    /// next ask loads it as a restart would.
    fn enforce_resident_budget(&self) {
        let limit = self
            .resident_limit
            .load(std::sync::atomic::Ordering::Relaxed);
        if limit == 0
            || self
                .resident_count()
                .is_some_and(|open| open <= limit as u64)
        {
            return;
        }
        // Taken before the registry: `claim_load` takes `loading` and then
        // the registry, and the order is not to be reversed here.
        let loading: HashSet<String> = self
            .loading
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .keys()
            .cloned()
            .collect();
        let dropped: Vec<String> = {
            let mut open = self
                .open
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(excess) = open.len().checked_sub(limit).filter(|excess| *excess > 0) else {
                return;
            };
            let mut idle: Vec<(u64, String)> = open
                .iter()
                .filter(|(room_id, slot)| {
                    Arc::strong_count(&slot.room) == 1
                        && !loading.contains(*room_id)
                        && !self.is_partial_state(room_id)
                        && !slot
                            .room
                            .read()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .is_forked()
                })
                .map(|(room_id, slot)| {
                    (
                        slot.touched.load(std::sync::atomic::Ordering::Relaxed),
                        room_id.clone(),
                    )
                })
                .collect();
            idle.sort_unstable();
            idle.truncate(excess);
            for (_, room_id) in &idle {
                open.remove(room_id);
            }
            idle.into_iter().map(|(_, room_id)| room_id).collect()
        };
        for room_id in &dropped {
            self.forget_room_caches(room_id);
            self.metrics.observe_room_evicted();
        }
    }

    /// Build, sign, append and persist one event.
    #[allow(clippy::too_many_arguments, reason = "an event is what it is")]
    /// Build, sign and authorize one event against the log's head, without
    /// appending it.
    ///
    /// This is the front half of [`Self::append`], split out because the
    /// federated invite handshake needs exactly it: the event must exist and
    /// be signed before the invited user's server has co-signed it, and it
    /// must not be in the log until that server has.
    fn build_event(
        &self,
        log: &mut RoomLog,
        room_id: &str,
        sender: &str,
        key: &Ed25519KeyPair,
        event_type: &str,
        state_key: Option<&str>,
        content: &Value,
        sticky_ms: Option<u64>,
    ) -> Result<(String, Value), RoomError> {
        let depth = log
            .entries()
            .next_back()
            .map_or(0, |entry| entry.depth.saturating_add(1));
        let parents: Vec<EventId> = log.authoring_extremities().cloned().collect();
        let prev: Vec<String> = parents.iter().map(|id| id.as_str().to_owned()).collect();
        // The state the event sits on: its parents' states, resolved by the
        // room version's algorithm when a fork left them different. That is
        // what it is authorized against and what its auth events cite --
        // the room's current state, whenever it names every extremity.
        let (state_before, _) = self.state_for_parents(log, room_id, &parents)?;

        let auth = auth_events_for(
            Some(&state_before),
            &self.rules_in(log, room_id)?.authorization,
            sender,
            event_type,
            state_key,
            content,
        )?;
        // MSC4291: the create event of a room whose ID is that event's
        // hash cannot name the ID, so it is built without one. `create`
        // has already derived the same ID from the same bytes.
        let names_room_id = !(event_type == "m.room.create" && derives_room_id(content));
        // Sign under the room's own version, not this build's default.
        // Event IDs are version-dependent, so signing a v12 room's event
        // under v11 rules mints an ID the rest of that room will not
        // recognise -- the same class of mistake `make_join` made when it
        // answered "this room is version 11" about a room it had never
        // read (#201). The create event is the exception, for the reason
        // `authorize` gives: it is the event that establishes the version,
        // so its own content is the only place the answer exists yet.
        let version = if event_type == "m.room.create" {
            version_in(content)?
        } else {
            self.version_in_log(log, room_id)?
        };
        // MSC4242: the state parents are the state DAG's forward
        // extremities, which in a room this server serializes is the
        // latest accepted state event -- or several, after a fork.
        let state_parents = if is_state_dag(&version) {
            Some(self.state_dag_heads(log, room_id)?)
        } else {
            None
        };
        let mut canonical = build_canonical(
            names_room_id.then_some(room_id),
            sender,
            event_type,
            state_key,
            content,
            &prev,
            &auth,
            depth,
            state_parents.as_deref(),
        )?;
        // v1/v2 name parents by `[id, {"sha256": hash}]` pairs.
        self.link_edges(room_id, &version, &mut canonical)?;
        // Before room v11 a redaction names its target in the top-level
        // `redacts` field. From v11 MSC2174 moved it into content. Keep the
        // route and public API version-neutral, then put the field where this
        // room's own rules require it before hashing and signing.
        if event_type == "m.room.redaction"
            && !rules_of(&version)?.redaction.content_field_redacts
            && let Some(redacts) = canonical
                .get_mut("content")
                .and_then(|content| match content {
                    CanonicalJsonValue::Object(content) => content.remove("redacts"),
                    _ => None,
                })
        {
            canonical.insert("redacts".to_owned(), redacts);
        }
        // MSC4354: the stickiness rides the event as a top-level key. It is
        // outside the redacted form, so it is covered by neither the event
        // ID nor the signature -- a redacted sticky event is an ordinary
        // event, as the MSC intends.
        if let Some(sticky_ms) = sticky_ms {
            let mut sticky = CanonicalJsonObject::new();
            sticky.insert(
                "duration_ms".to_owned(),
                CanonicalJsonValue::Integer(
                    sticky_ms.min(MAX_STICKY_MS).try_into().unwrap_or_default(),
                ),
            );
            // Both names: see `rooms::sticky`.
            canonical.insert(
                UNSTABLE_STICKY_KEY.to_owned(),
                CanonicalJsonValue::Object(sticky.clone()),
            );
            canonical.insert(STICKY_KEY.to_owned(), CanonicalJsonValue::Object(sticky));
        }
        let pdu = Pdu::sign(version, canonical, &self.server_name, key)
            .map_err(|error| RoomError::Build(format!("{error:?}")))?;

        let event_id = pdu.event_id().as_str().to_owned();
        let mut json = canonical_to_json(pdu.canonical());

        // State replacement metadata is unsigned because it describes the
        // local server's view of the state transition, rather than the event
        // the sender signed. Clients still depend on it: in particular,
        // matrix-js-sdk follows a join's previous membership event to retain
        // an invite's `is_direct` hint after the invite is accepted.
        //
        // Keep `replaces_state` as well as the expanded content. Synapse
        // persists the former and expands the latter while reading for a
        // client; storing all three gives every client-facing read path the
        // same complete event without making timeline reads reopen state.
        if let Some(state_key) = state_key
            && let Some(previous_id) = state_before
                .get(&StateKey::new(event_type, state_key))
                .map(str::to_owned)
            && let Ok(previous) = self.read_event(room_id, &EventId::new(previous_id.as_str()))
            && let Some(object) = json.as_object_mut()
        {
            object.insert(
                "unsigned".to_owned(),
                serde_json::json!({
                    "replaces_state": previous_id,
                    "prev_content": previous["content"],
                    "prev_sender": previous["sender"],
                }),
            );
        }

        // Authorized before it is appended, against the state the log already
        // holds materialized. Signing first costs a wasted signature on a
        // refused event and buys something worth more: what gets authorized is
        // exactly the bytes a peer would receive, event ID included.
        self.authorize(log, room_id, &event_id, &json, Some(&state_before))?;
        Ok((event_id, json))
    }

    /// Write `object`'s `prev_events` and `auth_events` the way the room's
    /// version does.
    ///
    /// From v3 a reference is the bare ID and there is nothing to do. In v1
    /// and v2 it is `[event_id, {"sha256": reference_hash}]`: an ID there is
    /// a name the origin chose, so the reference carries the hash that pins
    /// what the parent says, the job a v3+ ID does by being the hash. The
    /// hash is taken over the parent's stored body; redaction does not move
    /// it, because the hash covers the redacted form.
    pub(crate) fn link_edges(
        &self,
        room_id: &str,
        version: &RoomVersionId,
        object: &mut CanonicalJsonObject,
    ) -> Result<(), RoomError> {
        if spindle_core::version::names_events_by_hash(version) {
            return Ok(());
        }
        for field in ["prev_events", "auth_events"] {
            let ids = spindle_core::version::edge_ids(object.get(field));
            let mut edges = Vec::with_capacity(ids.len());
            for id in ids {
                let parent = self.read_event(room_id, &EventId::new(id.as_str()))?;
                let Ok(CanonicalJsonValue::Object(parent)) = CanonicalJsonValue::try_from(parent)
                else {
                    return Err(RoomError::Build(format!(
                        "the stored body of {id} is not canonical JSON"
                    )));
                };
                edges.push(
                    spindle_core::version::edge(&id, &parent, version)
                        .map_err(|error| RoomError::Build(error.to_string()))?,
                );
            }
            if object.contains_key(field) {
                object.insert(field.to_owned(), CanonicalJsonValue::Array(edges));
            }
        }
        Ok(())
    }

    /// The state an event naming `parents` sits on, and whether producing
    /// it took a resolution (the parents held different states).
    ///
    /// One parent, or parents that agree, cost nothing; anything else is
    /// the room version's resolver (`state_res`), whose results are cached
    /// by the roots they resolved.
    fn state_for_parents(
        &self,
        log: &RoomLog,
        room_id: &str,
        parents: &[EventId],
    ) -> Result<(StateSnapshot, bool), RoomError> {
        let mut roots = BTreeSet::new();
        for parent in parents {
            if let Some(entry) = log.get(parent) {
                roots.insert(*entry.state_root.as_bytes());
            } else if let Some(sidelined) = log.sidelined(parent) {
                roots.insert(*sidelined.state_root.as_bytes());
            } else {
                return Err(RoomError::Append(format!(
                    "{:?}",
                    AppendError::UnknownPredecessor(parent.clone())
                )));
            }
        }
        if roots.len() <= 1 {
            let mut load = |root: &StateRoot| self.load_node(root);
            let state = log
                .resolve_parents(parents, &mut spindle_core::Strict, &mut load)
                .map_err(|error| Self::append_error(&error))?;
            return Ok((state, false));
        }
        let state = self.resolve_in(log, room_id, None, |log, resolver, load| {
            log.resolve_parents(parents, resolver, load)
        })?;
        Ok((state, true))
    }

    /// Run `work` with this room's resolver: the room version's algorithm
    /// over the room's bodies, auth DAG and the shared resolution cache.
    ///
    /// `pending` is an event the store does not hold yet -- the one being
    /// appended, whose settling is what the resolution is for -- and its
    /// body is served from the append itself. Everything else the
    /// resolver reads is already stored.
    fn resolve_in<T>(
        &self,
        log: &RoomLog,
        room_id: &str,
        pending: Option<(&str, &Value)>,
        work: impl FnOnce(
            &RoomLog,
            &mut dyn StateResolver,
            &mut dyn FnMut(&StateRoot) -> Option<Vec<u8>>,
        ) -> Result<T, AppendError>,
    ) -> Result<T, RoomError> {
        let rules = self.rules_in(log, room_id)?;
        let graph = self.auth_graph(room_id);
        let body = |id: &str| {
            if let Some((pending_id, pending_json)) = pending
                && id == pending_id
            {
                return Some(pending_json.clone());
            }
            self.read_event(room_id, &EventId::new(id)).ok()
        };
        let mut resolver = crate::state_res::RoomResolver::new(
            &rules,
            room_id,
            log,
            &body,
            &graph,
            &self.resolutions,
        );
        let mut load = |root: &StateRoot| self.load_node(root);
        let started = std::time::Instant::now();
        let result = work(log, &mut resolver, &mut load);
        let stats = resolver.stats;
        self.metrics
            .record_state_res(stats.resolutions, stats.cache_hits, stats.rejections);
        if stats.resolutions > 0 {
            tracing::info!(
                room = room_id,
                elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                rejected = stats.rejections,
                forward_extremities = log.forward_extremities().len(),
                auth_graph = graph
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .len(),
                "resolved a fork's state with the room version's algorithm"
            );
        }
        result.map_err(|error| Self::append_error(&error))
    }

    /// The room's auth DAG, created empty on first use.
    fn auth_graph(&self, room_id: &str) -> Arc<Mutex<crate::state_res::AuthGraph>> {
        Arc::clone(
            self.auth_graphs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .entry(room_id.to_owned())
                .or_default(),
        )
    }

    /// One stored state-trie node, by its content address.
    fn load_node(&self, root: &StateRoot) -> Option<Vec<u8>> {
        spindle_store::ReadView::get(
            self.store.as_ref(),
            &spindle_core::keys::content_addressed(
                spindle_core::keys::Keyspace::StateNode,
                root.as_bytes(),
            ),
        )
        .ok()
        .flatten()
    }

    /// An append failure as a room error, naming a resolution failure as
    /// what it is.
    ///
    /// `NeedsStateResolution` gets no case of its own. Only `Strict` raises
    /// it, and the server hands `Strict` only parents whose state roots are
    /// equal (`state_for_parents`), where it has nothing to refuse; every
    /// other merge -- local, received or current state -- goes to the room
    /// version's resolver, which decides or fails as `ResolutionFailed`
    /// (ADR 0005). So reaching it here is a bug, answered as one: it once
    /// meant "retry later" (503), and retrying a fork never folds it (#738).
    fn append_error(error: &AppendError) -> RoomError {
        match error {
            AppendError::ResolutionFailed(why) => {
                RoomError::Append(format!("state resolution failed: {why}"))
            }
            other => RoomError::Append(format!("{other:?}")),
        }
    }

    /// Bring the room's current state up to date after an append, and say
    /// what it moved.
    ///
    /// With one forward extremity the current state is that event's state.
    /// With several it is their resolution, computed here. It runs inside
    /// [`Self::persist_entry`] before the entry's batch is written, so
    /// the change it finds can be recorded as a row of that batch; the
    /// resolver reads the appended event's body from the append itself,
    /// the store not holding it yet (#819).
    fn resolve_current_state(
        &self,
        log: &mut RoomLog,
        room_id: &str,
        entry: &LogEntry,
        before: &Before<'_>,
        pending: Option<(&str, &Value)>,
    ) -> Settling {
        let (previous_current, previous_tips) = (before.current, before.tips);
        let mut resolved = false;
        if log.forward_extremities().len() > 1 {
            // Every append to a forked room re-resolves its current state
            // over every extremity. A fork no peer's event merges -- tips this
            // server holds that no remote event cites -- costs that on every
            // append for good, so it is noted for the merge pass (#626).
            self.extremities.note_forked(room_id);
            match self.resolve_in(log, room_id, pending, |log, resolver, load| {
                log.resolve_current(resolver, load)
            }) {
                Ok(current) => {
                    log.set_current(current);
                    resolved = true;
                }
                Err(error) => {
                    tracing::warn!(
                        room = room_id,
                        "cannot resolve the room's current state over its forward                          extremities: {error}"
                    );
                }
            }
        }
        let linear = previous_tips.len() == 1
            && entry.prev_events.len() == 1
            && entry
                .prev_events
                .first()
                .is_some_and(|parent| previous_tips.contains(parent))
            && log.forward_extremities().len() == 1;
        let mut moved: BTreeSet<StateKey> = BTreeSet::new();
        let mut changes = Vec::new();
        if !linear && let Some(after) = log.current_state() {
            if let Some(previous) = previous_current {
                moved.extend(previous.diff(after).into_iter().map(|(key, _, _)| key));
            }
            if let Some(key) = entry.state_key.clone() {
                moved.insert(key);
            }
            // The event's own key is listed even when the event lost: the
            // client was told the event, and must be told what the state is
            // instead (#819).
            changes = moved
                .iter()
                .filter_map(|key| {
                    after
                        .get(key)
                        .map(|event_id| (key.clone(), event_id.to_owned()))
                })
                .collect();
        }
        Settling {
            moved,
            changes,
            resolved,
        }
    }

    /// Everything an append does to the room after it is persisted: a
    /// resolved fork is recorded so a restart reopens it, and every
    /// membership the current state moved is re-indexed from it rather than
    /// from the event.
    fn settle(
        &self,
        log: &RoomLog,
        room_id: &str,
        entry: &LogEntry,
        settling: &Settling,
    ) -> Result<(), RoomError> {
        if settling.resolved {
            // So a restart reopens the fork already resolved
            // rather than paying for this again (#724).
            self.record_current(log, room_id);
        }
        let Some(after) = log.current_state() else {
            return Ok(());
        };
        for key in &settling.moved {
            if key.event_type().as_str() != "m.room.member" {
                continue;
            }
            let (content, li) = match after.get(key) {
                Some(id) => {
                    let id = EventId::new(id);
                    let body = self.read_event(room_id, &id)?;
                    let li = log.get(&id).map_or(entry.li.get(), |held| held.li.get());
                    (body["content"].clone(), li)
                }
                None => (serde_json::json!({ "membership": "leave" }), entry.li.get()),
            };
            self.index_membership(room_id, Some(key.state_key()), &content, li)?;
        }
        // After the index above: the class counts live remote members.
        self.note_class(log, room_id, entry, settling.resolved)
    }

    #[allow(clippy::too_many_arguments, reason = "an event is what it is")]
    fn append(
        &self,
        log: &mut RoomLog,
        room_id: &str,
        sender: &str,
        key: &Ed25519KeyPair,
        event_type: &str,
        state_key: Option<&str>,
        content: &Value,
    ) -> Result<String, RoomError> {
        self.append_with(
            log, room_id, sender, key, event_type, state_key, content, None, None,
        )
    }

    #[allow(clippy::too_many_arguments, reason = "an event is what it is")]
    fn append_with(
        &self,
        log: &mut RoomLog,
        room_id: &str,
        sender: &str,
        key: &Ed25519KeyPair,
        event_type: &str,
        state_key: Option<&str>,
        content: &Value,
        sticky_ms: Option<u64>,
        transaction: Option<&ClientTransaction<'_>>,
    ) -> Result<String, RoomError> {
        let (event_id, json) = self.build_event(
            log, room_id, sender, key, event_type, state_key, content, sticky_ms,
        )?;
        self.commit_event(
            log,
            room_id,
            sender,
            event_type,
            state_key,
            content,
            &event_id,
            &json,
            transaction,
        )
    }

    /// Put an already-built, already-authorized event into the log and the
    /// store.
    ///
    /// Split out of [`Self::append`] because the v12 create event cannot be
    /// built by it: the room ID is that event's hash, so the event must be
    /// signed *before* there is a room to append it to. Rebuilding it once
    /// the ID is known does not work -- `origin_server_ts` moves between
    /// the two builds, so the second event hashes differently and the room
    /// ID stops matching the create event it was derived from. (A test
    /// caught exactly that; the two IDs agreed only when both builds landed
    /// in the same millisecond.)
    #[allow(clippy::too_many_arguments, reason = "one event, in one place")]
    fn commit_event(
        &self,
        log: &mut RoomLog,
        room_id: &str,
        sender: &str,
        event_type: &str,
        state_key: Option<&str>,
        content: &Value,
        event_id: &str,
        json: &Value,
        transaction: Option<&ClientTransaction<'_>>,
    ) -> Result<String, RoomError> {
        let event_id = event_id.to_owned();
        self.check_policy_in(log, room_id, json)?;
        let json = json.clone();
        let prev: Vec<EventId> = edge_ids(&json["prev_events"])
            .into_iter()
            .map(EventId::new)
            .collect();

        // Resolved again rather than carried over from `build_event`: the
        // two are the same question, so this is a cache hit, and for an
        // event built before the log moved it is the right answer anyway.
        let (state_before, resolved) = self.state_for_parents(log, room_id, &prev)?;
        let input = EventInput::new(event_id.clone(), prev);
        let input = match state_key {
            Some(state_key) => input.with_state_key(StateKey::new(event_type, state_key)),
            None => input,
        };

        let previous_current = log.current_state().cloned();
        let previous_tips = log.forward_extremities().clone();
        let entry = log
            .append_resolved(input, state_before)
            .map_err(|error| Self::append_error(&error))?
            .clone();
        self.metrics.record_append(
            crate::metrics::Origin::Local,
            case_of(state_key.is_some(), resolved),
        );

        self.persist_entry(
            log,
            room_id,
            &entry,
            &event_id,
            &PersistInput {
                event_type,
                state_key,
                sender,
                content,
                json: &json,
                transaction,
                before: Some(Before {
                    current: previous_current.as_ref(),
                    tips: &previous_tips,
                }),
                recovery: None,
            },
        )?;
        self.prune_stuck_extremities(log, room_id, &entry.event_id, &json);
        self.enqueue_outbound(log, room_id, &event_id, &json, None)?;
        Ok(event_id)
    }

    /// Queue a locally-created event for every remote server with a live
    /// member in the room.
    ///
    /// Only the local path enqueues: each server fans out its own events,
    /// and forwarding what we received would deliver everything twice.
    /// Membership is checked per member — a domain whose only members have
    /// left or been banned gets nothing, because "we used to share a room"
    /// is not an entitlement to what is said now.
    ///
    /// `held_by` is a server that already has the event, because it made it
    /// and handed it here to pass on. It is left out.
    fn enqueue_outbound(
        &self,
        log: &RoomLog,
        room_id: &str,
        event_id: &str,
        json: &Value,
        held_by: Option<&str>,
    ) -> Result<(), RoomError> {
        let live = self.destinations_in(log, room_id)?;

        // A membership event still goes to the domain it is *about*, live
        // or not: the kick is the one event the removed server must hear,
        // and by this point the membership index already says "leave" — the
        // liveness rule would skip exactly the notification that matters.
        //
        // Kept outside the cached set deliberately. It is a property of
        // *this event*, not of the room's state, so caching it would send
        // every later message to a server that has left.
        let departing = json["state_key"]
            .as_str()
            .filter(|_| json["type"].as_str() == Some("m.room.member"))
            .and_then(|user| user.split_once(':'))
            .map(|(_, domain)| domain)
            .filter(|domain| *domain != self.server_name)
            .filter(|domain| !live.iter().any(|known| known == *domain));

        // The room's ACL, read after the event landed so an ACL change
        // applies from itself onward. A denied server neither feeds the
        // room nor hears it: the spec asks for both halves, and a kick of
        // a denied server's user is no exception — the server was told to
        // leave by the ACL already.
        //
        // The ACL event itself also goes to every server the ACL it
        // replaces admitted. Like the kick above, it is the one event a
        // newly denied server must hear: without it, that server's users
        // see nothing change and keep sending into a room that refuses
        // them.
        let acl = self.server_acl_in(log, room_id)?;
        let replaced = if json["type"].as_str() == Some("m.room.server_acl")
            && json["state_key"].as_str() == Some("")
        {
            let parents: Vec<EventId> = edge_ids(&json["prev_events"])
                .into_iter()
                .map(EventId::new)
                .collect();
            let (before, _) = self.state_for_parents(log, room_id, &parents)?;
            Some(self.server_acl_at(Some(&before), room_id)?)
        } else {
            None
        };
        let admitted = |domain: &str| {
            let permits = |acl: &Option<crate::server_acl::ServerAcl>| {
                acl.as_ref().is_none_or(|acl| acl.permits(domain))
            };
            permits(&acl) || replaced.as_ref().is_some_and(permits)
        };

        let destinations: Vec<&str> = live
            .iter()
            .map(String::as_str)
            .chain(departing)
            .filter(|domain| Some(*domain) != held_by && admitted(domain))
            .collect();
        // Nothing to queue is not a batch: a room with no remote member
        // writes nothing, so an event stays one batch (`append_batch.rs`).
        if destinations.is_empty() {
            return Ok(());
        }
        // One batch for every destination, holding only a reference to the
        // body the event's own commit stored. The write guards live until
        // the batch has landed, so no sync passes a sequence whose row is
        // not there yet.
        let writes: Vec<_> = destinations
            .iter()
            .map(|_| self.reserve_stream_id_for(SideNews::Nobody))
            .collect();
        let queued: Vec<(&str, u64)> = destinations
            .iter()
            .copied()
            .zip(writes.iter().map(SideStreamWrite::id))
            .collect();
        self.outbox.enqueue(
            self.store.as_ref(),
            &self.metrics,
            &queued,
            &crate::federation::outbox::reference(room_id, event_id),
        )?;
        Ok(())
    }

    /// Whether an event created here would be queued for any other server:
    /// one with a joined or invited member, before the server ACL.
    ///
    /// # Errors
    /// Returns [`RoomError`] if the room or the membership index cannot be
    /// read.
    pub fn reaches_other_servers(&self, room_id: &str) -> Result<bool, RoomError> {
        self.with_room_read(room_id, |rooms, log| {
            Ok(!rooms.destinations_in(log, room_id)?.is_empty())
        })
    }

    /// Every remote domain with a live member, from a log the caller holds.
    ///
    /// Domains come from member state keys; liveness from the membership
    /// index — a point read per member, no body parses. That per-member read
    /// is why the answer is kept and carried over each change ([`audience`]):
    /// it is asked on every append, and an N-member room paid N reads to send
    /// one message, and later to take one join.
    ///
    /// Takes the log rather than reaching for it, because [`Self::append`]
    /// calls this from inside [`Self::with_room`] and the `open` lock is not
    /// reentrant. Same rule as [`Self::rules_in`], and the same deadlock if
    /// it is broken.
    fn destinations_in(&self, log: &RoomLog, room_id: &str) -> Result<Arc<Vec<String>>, RoomError> {
        let members = self.member_destinations_in(log, room_id)?;
        // A partial-state room (MSC3706) holds few member events, so its
        // members name few servers; the resident's `servers_in_room` names
        // the rest until the resync brings their members in.
        let partial = self.partial_servers(room_id);
        if partial.is_empty() {
            return Ok(members);
        }
        let mut domains: BTreeSet<String> = members.iter().cloned().collect();
        domains.extend(
            partial
                .into_iter()
                .filter(|domain| *domain != self.server_name),
        );
        Ok(Arc::new(domains.into_iter().collect()))
    }

    /// [`Self::destinations_in`] from the members the room's state holds.
    fn member_destinations_in(
        &self,
        log: &RoomLog,
        room_id: &str,
    ) -> Result<Arc<Vec<String>>, RoomError> {
        let Some(state) = log.current_state() else {
            return Ok(Arc::new(Vec::new()));
        };
        let indexed = |user_id: &str| -> Result<bool, RoomError> {
            let membership = spindle_store::ReadView::get(
                self.store.as_ref(),
                &spindle_core::keys::user_room(
                    spindle_core::keys::Keyspace::Membership,
                    user_id,
                    room_id,
                ),
            )?;
            Ok(membership.as_deref().is_some_and(|value| {
                value == JOIN_STR.as_bytes() || value == INVITE_STR.as_bytes()
            }))
        };
        let held = Arc::clone(
            self.destinations
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .entry(room_id.to_owned())
                .or_default(),
        );
        let mut held = held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Taken out, so that one a read failed on is not kept.
        let audience = match held.take() {
            Some(mut audience) => {
                let wrong = audience.follow(state, &self.server_name, indexed)?;
                if !wrong.is_empty() {
                    tracing::error!(
                        room = room_id,
                        servers = ?wrong,
                        "the servers a room's events go to were out of date"
                    );
                }
                audience
            }
            None => audience::Audience::walk(state, &self.server_name, indexed)?,
        };
        let domains = audience.names();
        *held = Some(audience);
        Ok(domains)
    }

    /// The room's `m.room.server_acl`, from a log the caller holds, or
    /// `None` when the room has set none (every server admitted).
    ///
    /// Takes the log for the same reason as [`Self::destinations_in`]: the
    /// append path calls it under the room lock.
    fn server_acl_in(
        &self,
        log: &RoomLog,
        room_id: &str,
    ) -> Result<Option<crate::server_acl::ServerAcl>, RoomError> {
        self.server_acl_at(log.current_state(), room_id)
    }

    /// The `m.room.server_acl` in `state`, or `None` when it holds none.
    fn server_acl_at(
        &self,
        state: Option<&StateSnapshot>,
        room_id: &str,
    ) -> Result<Option<crate::server_acl::ServerAcl>, RoomError> {
        let wanted = StateKey::new("m.room.server_acl", "");
        let Some(event_id) = state.and_then(|state| state.get(&wanted)) else {
            return Ok(None);
        };
        let event = self.read_event(room_id, &EventId::new(event_id))?;
        Ok(Some(crate::server_acl::ServerAcl::from_content(
            &event["content"],
        )))
    }

    /// Whether the room's `m.room.server_acl` admits `domain`. A room with
    /// no ACL admits everyone; an unknown room admits nobody, which is the
    /// answer every read gate already gives a stranger.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the room or the ACL event cannot be read.
    pub fn server_acl_permits(&self, room_id: &str, domain: &str) -> Result<bool, RoomError> {
        self.with_room_read(room_id, |rooms, log| {
            Ok(rooms
                .server_acl_in(log, room_id)?
                .is_none_or(|acl| acl.permits(domain)))
        })
    }

    /// Whether `user_id` is currently joined to `room_id`, by the
    /// membership index alone — the cheap read inbound EDU checks want.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the store cannot be read.
    pub fn is_joined(&self, user_id: &str, room_id: &str) -> Result<bool, RoomError> {
        Ok(spindle_store::ReadView::get(
            self.store.as_ref(),
            &spindle_core::keys::user_room(
                spindle_core::keys::Keyspace::Membership,
                user_id,
                room_id,
            ),
        )?
        .as_deref()
            == Some(JOIN_STR.as_bytes()))
    }

    /// The shared back half of receiving a complete, signed event: the
    /// spec's checks on receipt of a PDU, then append and persist -- and
    /// fan out only when this server is the event's origin, because each
    /// server fans out its own events.
    ///
    /// The checks, in the spec's order
    /// (<https://spec.matrix.org/v1.16/server-server-api/#checks-performed-on-receipt-of-a-pdu>):
    ///
    /// 1. against the event's own auth events -- the state-independent rules
    ///    on the list itself, then the rules against the state it names;
    /// 2. against the state before the event: its parents' states, resolved
    ///    by the room version's algorithm when they differ;
    /// 3. against the room's current state, unless the event's parents are
    ///    exactly the forward extremities (then the two are the same state).
    ///
    /// Failing 1 or 2 rejects the event; failing only 3 soft-fails it. Both
    /// are kept, outside the timeline (`Sideline`): a later event may name
    /// either as a parent, and its state is computed through them. An event
    /// that passes is appended with the state before it, and the room's
    /// current state is re-resolved over the new forward extremities.
    ///
    /// Parents or auth events this server does not hold are refused without
    /// keeping anything: that is a gap to fill, not a verdict.
    fn ingest(
        &self,
        log: &mut RoomLog,
        room_id: &str,
        event_id: &str,
        json: &Value,
        fan_out: FanOut<'_>,
    ) -> Result<(), RoomError> {
        self.ingest_checked(log, room_id, event_id, json, fan_out, false, None)
    }

    #[allow(
        clippy::too_many_lines,
        clippy::too_many_arguments,
        reason = "the receipt checks, in order"
    )]
    fn ingest_checked(
        &self,
        log: &mut RoomLog,
        room_id: &str,
        event_id: &str,
        json: &Value,
        fan_out: FanOut<'_>,
        live_policy: bool,
        transaction: Option<&ClientTransaction<'_>>,
    ) -> Result<(), RoomError> {
        // Redelivery is not an error: transactions retry, and the event
        // is already exactly where it would go. A redelivered event that
        // was refused is refused again, with the same verdict.
        if log.get(&EventId::new(event_id)).is_some() {
            return Ok(());
        }
        if log.historically_rejected(&EventId::new(event_id)) {
            return Err(RoomError::Forbidden(format!(
                "rejected: {event_id} was rejected before migration"
            )));
        }
        if let Some(sidelined) = log.sidelined(&EventId::new(event_id)) {
            return Err(RoomError::Forbidden(match sidelined.kind {
                Sideline::SoftFailed => format!("{event_id} was soft-failed"),
                Sideline::Rejected => format!("{event_id} was rejected"),
            }));
        }
        self.check_state_parents(log, room_id, json)?;

        let event_type = json["type"].as_str().unwrap_or_default().to_owned();
        let state_key = json["state_key"].as_str().map(str::to_owned);
        let sender = json["sender"].as_str().unwrap_or_default().to_owned();
        let prev: Vec<EventId> = edge_ids(&json["prev_events"])
            .into_iter()
            .map(EventId::new)
            .collect();
        if prev.is_empty() {
            return Err(RoomError::Append(format!(
                "{:?}",
                AppendError::MissingPredecessor
            )));
        }
        let (state_before, resolved) = self.state_for_parents(log, room_id, &prev)?;
        let verdict =
            self.receipt_checks(log, room_id, event_id, json, &state_before, &prev, None)?;
        let verdict = if verdict.is_none() && live_policy {
            match self.check_policy_in(log, room_id, json) {
                Ok(()) => None,
                Err(RoomError::Forbidden(reason)) => Some((Sideline::SoftFailed, reason)),
                Err(error) => return Err(error),
            }
        } else {
            verdict
        };

        let input = EventInput::new(event_id, prev.clone());
        let input = match &state_key {
            Some(state_key) => {
                input.with_state_key(StateKey::new(event_type.as_str(), state_key.as_str()))
            }
            None => input,
        };

        if let Some((kind, reason)) = verdict {
            let entry = log
                .sideline(input, state_before, kind)
                .map_err(|error| Self::append_error(&error))?
                .clone();
            let state = log
                .sidelined_state(&entry.event_id)
                .cloned()
                .unwrap_or_else(|| StateSnapshot::new(log.table().clone()));
            let mut load = |root: &StateRoot| self.load_node(root);
            let previous = prev
                .first()
                .and_then(|parent| log.state_after_any(parent, &mut load).ok());
            RoomStore::new(self.store.as_ref(), room_id).journal_sidelined(
                &entry,
                &state,
                previous.as_ref(),
                log,
                &[
                    (event_body_key(room_id, event_id), serde_json::to_vec(json)?),
                    (
                        spindle_core::keys::event_room(event_id),
                        room_id.as_bytes().to_vec(),
                    ),
                ],
            )?;
            self.metrics.record_sidelined(kind == Sideline::Rejected);
            return Err(RoomError::Forbidden(match kind {
                Sideline::SoftFailed => format!("soft-failed against the current state: {reason}"),
                Sideline::Rejected => format!("rejected: {reason}"),
            }));
        }

        let redaction_target = self.redaction_target(log, room_id, json)?;
        // Judged against the state the redaction was sent in, not today's.
        let redaction_power = redaction_target.is_some().then(|| {
            self.redact_power_in(
                room_id,
                &state_before,
                json["sender"].as_str().unwrap_or_default(),
            )
        });

        let previous_current = log.current_state().cloned();
        let previous_tips = log.forward_extremities().clone();
        let entry = log
            .append_resolved(input, state_before)
            .map_err(|error| Self::append_error(&error))?
            .clone();
        self.metrics.record_append(
            crate::metrics::Origin::Federated,
            case_of(state_key.is_some(), resolved),
        );

        let content = json["content"].clone();
        self.persist_entry(
            log,
            room_id,
            &entry,
            event_id,
            &PersistInput {
                event_type: &event_type,
                state_key: state_key.as_deref(),
                sender: &sender,
                content: &content,
                json,
                transaction,
                before: Some(Before {
                    current: previous_current.as_ref(),
                    tips: &previous_tips,
                }),
                recovery: None,
            },
        )?;
        self.prune_stuck_extremities(log, room_id, &entry.event_id, json);
        // A federated redaction has the same effect as one authored here.
        // The target's location changed in v11, so it was resolved above
        // under this room's rules rather than by looking in both places and
        // accepting an ambiguous event. A target that has not arrived yet is
        // left untouched; normal transaction order and the predecessor edge
        // make the already-present case the common one.
        // A target backfilled into a gap's segment is held too; one not held
        // anywhere, in a room whose gap is still being filled, waits for
        // backfill to bring it in (`gaps::note_unheld_redaction`).
        if let Some(target) = redaction_target {
            if log.get(&EventId::new(target.as_str())).is_some()
                || self.gap_position(room_id, &target)?.is_some()
            {
                self.apply_received_redaction(
                    room_id,
                    &target,
                    event_id,
                    &sender,
                    redaction_power.unwrap_or(false),
                )?;
            } else {
                self.note_unheld_redaction(log, room_id, &target, event_id, json)?;
            }
        }
        match fan_out {
            FanOut::Nobody => {}
            FanOut::Room => self.enqueue_outbound(log, room_id, event_id, json, None)?,
            FanOut::AllBut(server) => {
                self.enqueue_outbound(log, room_id, event_id, json, Some(server))?;
            }
        }
        Ok(())
    }

    /// The event a received redaction targets, read from the field the
    /// room version puts it in; `None` for any other event.
    ///
    /// Resolved under this room's rules rather than by looking in both
    /// places, so an ambiguous event is refused instead of guessed at.
    fn redaction_target(
        &self,
        log: &RoomLog,
        room_id: &str,
        json: &Value,
    ) -> Result<Option<String>, RoomError> {
        if json["type"].as_str() != Some("m.room.redaction") {
            return Ok(None);
        }
        let version = self.version_in_log(log, room_id)?;
        let rules = rules_of(&version)?;
        let target = if rules.redaction.content_field_redacts {
            json["content"]["redacts"].as_str()
        } else {
            json["redacts"].as_str()
        }
        .ok_or_else(|| {
            RoomError::Build(format!(
                "a room v{version} redaction has no target in the version's required field"
            ))
        })?;
        Ok(Some(target.to_owned()))
    }

    /// The spec's checks on receipt of a PDU, past signatures and hashes:
    /// `None` to accept, or the verdict and the rule that refused.
    ///
    /// A malformed event, or one whose auth events this server does not
    /// hold, is an error rather than a verdict -- nothing is kept for it.
    ///
    /// `current` stands in for the room's current state in check 3 when
    /// given: an event accepted across a gap is soft-fail checked against
    /// the resolution of our extremities and the state it was sent in,
    /// because our own current state is exactly what a gap makes stale.
    #[allow(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "the checks' inputs, each one named by the spec, and the checks in order"
    )]
    fn receipt_checks(
        &self,
        log: &RoomLog,
        room_id: &str,
        event_id: &str,
        json: &Value,
        state_before: &StateSnapshot,
        prev: &[EventId],
        current: Option<&StateSnapshot>,
    ) -> Result<Option<(Sideline, String)>, RoomError> {
        use ruma::state_res::events::Event as _;

        let candidate = StoredEvent::parse_in(event_id, room_id, json).map_err(|error| {
            RoomError::Build(format!("cannot authorize a malformed event: {error}"))
        })?;
        let rules = self.rules_in(log, room_id)?;
        let fetch =
            |id: &ruma::EventId| -> Option<StoredEvent> {
                let body = self.read_event(room_id, &EventId::new(id.as_str())).ok()?;
                let event = StoredEvent::parse_auth_in(id.as_str(), room_id, &body).ok()?;
                let rejected = log
                    .sidelined(&EventId::new(id.as_str()))
                    .is_some_and(|entry| entry.kind == Sideline::Rejected);
                Some(event.with_rejected(rejected).with_preserved_rejection(
                    log.historically_rejected(&EventId::new(id.as_str())),
                ))
            };

        // 1. The auth events. A state-DAG room (MSC4242) carries none: its
        // events are authorized by the state DAG, which 2 checks.
        let version = self.version_in_log(log, room_id)?;
        let mut named: HashMap<(ruma::events::StateEventType, String), StoredEvent> =
            HashMap::new();
        if !is_state_dag(&version) {
            let missing = std::cell::Cell::new(false);
            if let Err(why) = ruma::state_res::check_state_independent_auth_rules(
                &rules.authorization,
                candidate.clone(),
                |id| {
                    let event = fetch(id);
                    if event.is_none() {
                        missing.set(true);
                    }
                    event
                },
            ) {
                // A known invalid auth entry is already a verdict, even if
                // later entries are absent. Preserve its predecessor state
                // so valid descendants can follow it. An actual missing
                // dependency stays retryable and receives no stored verdict.
                if missing.get() {
                    return Err(RoomError::Append(format!("auth events: {why}")));
                }
                return Ok(Some((Sideline::Rejected, format!("auth events: {why}"))));
            }
            for id in candidate.auth_event_ids() {
                let Some(event) = fetch(id) else {
                    return Err(RoomError::Append(format!(
                        "auth event {id} of {event_id} is not held here"
                    )));
                };
                if let Some(key) = event.state_key() {
                    named.insert(
                        (
                            ruma::events::StateEventType::from(event.event_type().to_string()),
                            key.to_owned(),
                        ),
                        event,
                    );
                }
            }
            if rules.authorization.room_create_event_id_as_room_id
                && let Some(hash) = room_id.strip_prefix('!')
                && let Ok(create_id) = ruma::OwnedEventId::try_from(format!("${hash}"))
                && let Some(create) = fetch(&create_id)
            {
                named.insert(
                    (ruma::events::StateEventType::RoomCreate, String::new()),
                    create,
                );
            }
            if let Err(why) =
                crate::authorize::authorize(&rules.authorization, &candidate, |kind, key| {
                    named
                        .get(&(kind.clone(), key.to_owned()))
                        .filter(|event| !event.rejected())
                        .cloned()
                })
            {
                return Ok(Some((Sideline::Rejected, format!("auth events: {why}"))));
            }
        }

        // 2. The state before the event.
        //
        // In a partial-state room (MSC3706) the state lacks most member
        // events, so a member slot it does not hold is read from the
        // event's own auth events, which 1 has just verified -- Synapse's
        // model, minus its resolution: a slot the room does hold, a ban
        // included, is never overruled by what the event claims
        // (`partial`).
        let partial = self.is_partial_state(room_id);
        let by_state = |state: &StateSnapshot, kind: &ruma::events::StateEventType, key: &str| {
            let Some(id) = state.get(&StateKey::new(kind.to_string().as_str(), key)) else {
                if partial && *kind == ruma::events::StateEventType::RoomMember {
                    return named
                        .get(&(kind.clone(), key.to_owned()))
                        .filter(|event| !event.rejected())
                        .cloned();
                }
                return None;
            };
            fetch(&ruma::OwnedEventId::try_from(id).ok()?).filter(|event| !event.rejected())
        };
        if let Err(why) =
            crate::authorize::authorize(&rules.authorization, &candidate, |kind, key| {
                by_state(state_before, kind, key)
            })
        {
            return Ok(Some((Sideline::Rejected, why)));
        }

        // 3. The room's current state -- skipped when the parents are the
        // forward extremities, because then it is the state before.
        let tips: BTreeSet<&EventId> = log.forward_extremities().iter().collect();
        let parents: BTreeSet<&EventId> = prev.iter().collect();
        if tips != parents
            && let Some(current) = current.or_else(|| log.current_state())
            && let Err(why) =
                crate::authorize::authorize(&rules.authorization, &candidate, |kind, key| {
                    by_state(current, kind, key)
                })
        {
            return Ok(Some((Sideline::SoftFailed, why)));
        }
        Ok(None)
    }

    /// Everything an appended entry writes beside itself, shared by the
    /// local and federation paths so neither can forget an index the other
    /// maintains.
    #[allow(
        clippy::too_many_lines,
        reason = "one batch, and one block for each row of it"
    )]
    fn persist_entry(
        &self,
        log: &mut RoomLog,
        room_id: &str,
        entry: &LogEntry,
        event_id: &str,
        input: &PersistInput<'_>,
    ) -> Result<(), RoomError> {
        // Keep the unread index current while it is warm. Only if cached:
        // a cold room's index is built from the log on first use, so there
        // is nothing to maintain until someone asks.
        // A dummy event is not something to read (#626): it never counts.
        if input.state_key.is_none() && input.event_type != extremities::DUMMY_EVENT_TYPE {
            let mut cache = self
                .unread_index
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(index) = cache.get_mut(room_id) {
                index.push(entry.li.get(), input.sender);
            }
        }

        // A state event in a state-DAG room moves the DAG's heads: it is
        // one, and whatever it named no longer is. Only while warm, like
        // the unread index; a cold room recomputes from the log.
        if input.state_key.is_some()
            && let Some(parents) = input.json["prev_state_events"].as_array()
        {
            let mut heads = self
                .state_heads
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(heads) = heads.get_mut(room_id) {
                for parent in parents.iter().filter_map(Value::as_str) {
                    heads.remove(parent);
                }
                heads.insert(event_id.to_owned());
            }
        }

        self.note_recency(
            room_id,
            input.event_type,
            input.json["origin_server_ts"].as_i64().unwrap_or(0),
        );

        // The signed JSON is stored beside the log entry, in the entry's own
        // batch. The log holds ordering and state; the event body is what a
        // client actually reads back, and reconstructing it from the log
        // would mean re-signing, which would produce a different event ID.
        //
        // In the batch, not a `put` before it (#84 §4). Written separately,
        // the body survived a crash only because fjall keeps one journal
        // that the entry's sync happened to flush -- an ordering nothing
        // stated and nothing tested, whose failure would surface as
        // `MissingBody` on a read far from the cause. One batch has no
        // ordering to get wrong: the body lands if and only if the entry
        // does. `an_append_writes_nothing_outside_its_batch` holds it.
        let room_store = RoomStore::new(self.store.as_ref(), room_id);
        let mut extra = vec![(
            event_body_key(room_id, event_id),
            serde_json::to_vec(input.json)?,
        )];
        // The search index rides the batch for the same reason: a word row
        // without its event, or an event the index skips, would make a search
        // disagree with the log (#830).
        extra.extend(self.search_rows(log, room_id, entry, input.json)?);
        // The client's transaction, for the same reason: a retry finds it if
        // and only if the event is there to be found (#779).
        if let Some(transaction) = input.transaction {
            extra.extend(transaction.rows(event_id));
        }
        // A relation is indexed in the entry's own batch too, and for the same
        // reason: an index entry written separately can outlive a commit that
        // failed, leaving `/relations` pointing at an event the room does not
        // have.
        if let Some((rel_type, target)) = relates_to(input.content) {
            // The type goes in the value, not the key -- see `keys::relation`.
            let mut value = Vec::with_capacity(2 + rel_type.len() + event_id.len());
            value.extend_from_slice(
                &u16::try_from(rel_type.len())
                    .unwrap_or(u16::MAX)
                    .to_be_bytes(),
            );
            value.extend_from_slice(rel_type.as_bytes());
            value.extend_from_slice(event_id.as_bytes());
            extra.push((
                spindle_core::keys::relation(room_id, &target, entry.li),
                value,
            ));
        }

        // The event->room reverse index rides the same batch: federation
        // asks for events by ID alone, and an index row that outlived a
        // failed commit would point at an event the room does not have.
        extra.push((
            spindle_core::keys::event_room(event_id),
            room_id.as_bytes().to_vec(),
        ));

        // The stream id goes in the entry's own batch, so an event is either
        // in the global order or not stored at all. Assigned under the same
        // lock that serialises appends, which is what makes the watermark the
        // counter -- see the field's own note. Through the lease, like
        // every allocation: a failed extension fails the append before a
        // position is taken, so the watermark is left no hole.
        let stream_id = self.allocate_stream_id()?;
        extra.push((
            spindle_core::keys::stream(stream_id),
            StreamRecord {
                room_id: room_id.to_owned(),
                li: entry.li.get(),
            }
            .encode(),
        ));

        // MSC4354: a sticky event is indexed by when it stops being one,
        // from the earlier of when it says it was made and when it got
        // here, so a peer cannot stretch stickiness with a timestamp from
        // the future. Local and federated alike, in the entry's own batch.
        extra.extend(sticky_index_row(room_id, event_id, input.json, stream_id));
        // The same fact keyed the other way round, in the same batch. Two
        // rows that must always agree are written by one commit or by
        // neither: an index row without its forward row would answer a sync
        // with an event the stream does not have, and a forward row without
        // its index row would hide the event from every client whose token
        // predates it.
        extra.push((
            spindle_core::keys::room_stream(room_id, stream_id),
            entry.li.get().to_be_bytes().to_vec(),
        ));
        // In the batch, so that the recovery's range ends at the last event
        // it wrote, wherever the process dies.
        if let Some(row) = input.recovery {
            extra.push(row.reaching(stream_id).record(room_id)?);
        }
        // What the append did to the room's current state is settled
        // before the batch is written, so the record of it can be a row
        // of the batch, under the event's own stream id (#819). It used
        // to be settled after the write -- the resolver reads event
        // bodies from the store -- and recorded with a `put` of its own:
        // a crash between the two kept the event and lost the state it
        // settled, and no sync could ever show it. The resolver now
        // reads the appended event's body from the append itself, which
        // is the one body the store cannot serve yet. A linear append
        // settled nothing and adds no row.
        let settling = input
            .before
            .as_ref()
            .map_or_else(Settling::default, |before| {
                self.resolve_current_state(
                    log,
                    room_id,
                    entry,
                    before,
                    Some((event_id, input.json)),
                )
            });
        if !settling.changes.is_empty() {
            extra.push((
                spindle_core::keys::room_state_delta(room_id, stream_id),
                state_delta::encode(entry.li.get(), &settling.changes),
            ));
        }

        // Timed here rather than around the whole handler: this is the
        // commit SPEC §18.3's local-send target is about, and wrapping
        // the handler would fold request parsing and authorization into
        // a number the target does not describe.
        let started = std::time::Instant::now();
        let landed = room_store.journal_entry_with(entry, log, &extra);
        let took = started.elapsed();
        let published = self.publish_entry(
            log,
            room_id,
            entry,
            event_id,
            stream_id,
            input,
            &settling,
            landed.map_err(Into::into),
        );
        self.metrics.observe_append("group", took);
        published
    }

    /// Release an append's stream position, once everything a sync reads
    /// for it is in place, and wake the waiters it is news for.
    ///
    /// The membership index is derived from the event that just landed, and
    /// only from an event that landed: writing it before the entry would
    /// leave a user joined to a room whose membership event was never
    /// stored. It is written before the position is released, because a
    /// sync reads the rooms it is to describe from the index and hands out
    /// the position as its token. One that saw the position and not the row
    /// would skip the join, and no later sync would go back for it.
    ///
    /// Settling is inside the same gate, for the same reason: state
    /// resolution can move a membership other than this event's own, and
    /// re-indexing that after the position was released left the same gap
    /// one step removed -- a sync could hand out a token covering the
    /// resolution while the index still described the membership it
    /// replaced. Only the live append paths settle (`before` is set);
    /// import and seeding keep the behaviour they had.
    ///
    /// The position is released on *every* outcome, including an index or
    /// settle failure after the entry landed. An allocated id that is
    /// never resolved holds the watermark forever, which does not lose this
    /// event -- it makes every later event invisible to every client. The
    /// commit time is likewise recorded before the release even then:
    /// push may read the event as soon as the position covers it.
    ///
    /// The wake comes after all of it, so a waiter that looks to see
    /// whether the room is any business of its user's finds the index
    /// already saying so, someone this very event brings in included.
    /// It is for everyone when the release also made other writers' ids
    /// visible -- their wakes came too early to show their news, and this
    /// writer is the only one left to say so -- and on a failure after
    /// the entry landed, because the event itself is news however the
    /// indexing went. Abandoning an id that releases others wakes
    /// everyone for the same reason; abandoning one that releases only
    /// itself is no news at all.
    #[allow(clippy::too_many_arguments, reason = "an append is what it is")]
    fn publish_entry(
        &self,
        log: &RoomLog,
        room_id: &str,
        entry: &LogEntry,
        event_id: &str,
        stream_id: u64,
        input: &PersistInput<'_>,
        settling: &Settling,
        landed: Result<(), RoomError>,
    ) -> Result<(), RoomError> {
        if let Err(error) = landed {
            if self.stream.abandon(stream_id) == Released::Others {
                self.wakes.everyone();
            }
            return Err(error);
        }
        let mut outcome = if input.event_type == "m.room.member" {
            self.index_membership(room_id, input.state_key, input.content, entry.li.get())
        } else {
            Ok(())
        };
        if outcome.is_ok() && input.before.is_some() {
            outcome = self.settle(log, room_id, entry, settling);
        }
        self.commit_times.record(event_id);
        let released = self.stream.commit(stream_id);
        if released == Released::Others || outcome.is_err() {
            self.wakes.everyone();
        } else {
            self.wakes.room(room_id);
        }
        outcome
    }

    /// Record `(user, room) -> membership` so `/joined_rooms` need not open
    /// every room the server knows to answer.
    ///
    /// A membership other than `join` is written rather than deleted: the
    /// difference between "left" and "never joined" is one a later invite or
    /// ban check needs, and a delete would erase it.
    fn index_membership(
        &self,
        room_id: &str,
        state_key: Option<&str>,
        content: &Value,
        li: i64,
    ) -> Result<(), RoomError> {
        let (Some(user_id), Some(membership)) = (state_key, content["membership"].as_str()) else {
            return Ok(());
        };
        self.forget_departure(user_id, room_id);
        let written = membership_rows(room_id, user_id, membership, li)
            .iter()
            .try_for_each(|(key, value)| {
                spindle_store::Store::put(self.store.as_ref(), key, value)
            });
        // After the write, so that whoever reads the audience next reads the
        // new row, and on a failure too: the first row may be in.
        let audience = self
            .destinations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(room_id)
            .cloned();
        if let Some(audience) = audience
            && let Some(audience) = audience
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_mut()
        {
            audience.touch(user_id);
        }
        written?;
        // Being brought back into a room undoes forgetting it, and this is the
        // one place every member event passes through -- doing it in the
        // `/join` handler instead would miss an invite, a third-party join and
        // whatever path federation eventually appends through.
        if membership == JOIN_STR || membership == INVITE_STR {
            spindle_store::Store::delete(
                self.store.as_ref(),
                &spindle_core::keys::user_room(
                    spindle_core::keys::Keyspace::Forgotten,
                    user_id,
                    room_id,
                ),
            )?;
        }
        // MSC4267: the same marker `/forget` writes, for a local user the
        // room has just put out. The membership index is the one place
        // every local and federated membership change passes through, so a
        // leave, a kick (also a `leave`, sent by someone else) and a ban
        // are all covered here. A remote user's departure is their own
        // server's business: this server's marker only hides the room from
        // its own accounts.
        if self.forgets_on_leave()
            && self.is_local(user_id)
            && matches!(membership.as_bytes(), b"leave" | b"ban")
        {
            spindle_store::Store::put(
                self.store.as_ref(),
                &spindle_core::keys::user_room(
                    spindle_core::keys::Keyspace::Forgotten,
                    user_id,
                    room_id,
                ),
                &[],
            )?;
        }
        // A membership event in a log this server holds supersedes any
        // out-of-room invite or knock record: the room is here now, and
        // stripped state read from a live log beats a snapshot from the
        // inviter -- or from the server that took the knock.
        for keyspace in [
            spindle_core::keys::Keyspace::PendingInvite,
            spindle_core::keys::Keyspace::PendingKnock,
        ] {
            spindle_store::Store::delete(
                self.store.as_ref(),
                &spindle_core::keys::user_room(keyspace, user_id, room_id),
            )?;
        }
        Ok(())
    }

    /// Refuse the candidate unless ruma's predicate allows it.
    ///
    /// The state lookups go through the snapshot the log already holds, which
    /// is the whole point (`docs/divergence.md` §3): a DAG server has to
    /// compute or fetch the state to check against, and we index into it. Each
    /// hit still costs one keyed read for the event body, because the snapshot
    /// stores event IDs rather than bodies — at most five reads, and none of
    /// them proportional to the room.
    fn authorize(
        &self,
        log: &RoomLog,
        room_id: &str,
        event_id: &str,
        json: &Value,
        state: Option<&StateSnapshot>,
    ) -> Result<(), RoomError> {
        let candidate = StoredEvent::parse_in(event_id, room_id, json).map_err(|error| {
            RoomError::Build(format!("cannot authorize a malformed event: {error}"))
        })?;

        // `state` is what the event sits on: the state before it, which for
        // an event naming every forward extremity is the current state.
        // `None` only for the create event, which the rules check without
        // any state at all.
        let load = |id: &str| -> Option<StoredEvent> {
            let body = self.read_event(room_id, &EventId::new(id)).ok()?;
            StoredEvent::parse_auth_in(id, room_id, &body)
                .ok()
                .map(|event| {
                    event.with_preserved_rejection(log.historically_rejected(&EventId::new(id)))
                })
        };

        // Per-room, for the same reason as redaction above and with more at
        // stake: the authorization rules decide what this server accepts.
        // Judging another version's event by v11's rules is how a server
        // admits an event that version would have refused.
        //
        // The create event is its own exception, and has to be: it is the
        // event that *establishes* the version, so at the moment it is
        // authorized there is no create event in state to read one from.
        // Its own content is the only place the answer exists.
        let rules = if json["type"] == "m.room.create" {
            rules_of(&version_in(&json["content"])?)?
        } else {
            // `rules_in`, not `rules`: this runs inside `with_room`, and the
            // lock is not reentrant. See the note on `rules_in`.
            self.rules_in(log, room_id)?
        };
        crate::authorize::authorize(
            &rules.authorization,
            &candidate,
            |event_type: &ruma::events::StateEventType, state_key: &str| {
                let id = state?.get(&StateKey::new(event_type.to_string().as_str(), state_key))?;
                load(id)
            },
        )
        .map_err(RoomError::Forbidden)
    }

    /// The state DAG's forward extremities in a state-DAG room (MSC4242):
    /// what an event authored now names in `prev_state_events`.
    ///
    /// Cached per room while warm; otherwise one pass over the log's state
    /// entries, reading each body for the parents it names. The result is
    /// sorted, so two servers holding the same log name the same parents.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if a state event's body cannot be read.
    fn state_dag_heads(&self, log: &RoomLog, room_id: &str) -> Result<Vec<String>, RoomError> {
        if let Some(heads) = self
            .state_heads
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(room_id)
        {
            return Ok(heads.iter().cloned().collect());
        }
        let mut heads: BTreeSet<String> = BTreeSet::new();
        let mut named: HashSet<String> = HashSet::new();
        for entry in log.entries().filter(|entry| entry.state_key.is_some()) {
            let event = self.read_event(room_id, &entry.event_id)?;
            if let Some(parents) = event["prev_state_events"].as_array() {
                named.extend(parents.iter().filter_map(Value::as_str).map(str::to_owned));
            }
            heads.insert(entry.event_id.as_str().to_owned());
        }
        heads.retain(|id| !named.contains(id));
        let result: Vec<String> = heads.iter().cloned().collect();
        self.state_heads
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(room_id.to_owned(), heads);
        Ok(result)
    }

    /// MSC4242's receipt checks on `prev_state_events`: in a state-DAG
    /// room every parent must be a state event this server holds in this
    /// room. One it does not hold is a gap, refused the way an unknown
    /// `prev_events` parent is; one that is not a state event is a
    /// malformed event, refused outright.
    fn check_state_parents(
        &self,
        log: &RoomLog,
        room_id: &str,
        json: &Value,
    ) -> Result<(), RoomError> {
        if json["type"] == "m.room.create" || !is_state_dag(&self.version_in_log(log, room_id)?) {
            return Ok(());
        }
        let Some(parents) = json["prev_state_events"].as_array() else {
            return Err(RoomError::Append(
                "a state-DAG event names no prev_state_events".to_owned(),
            ));
        };
        for parent in parents {
            let Some(parent) = parent.as_str() else {
                return Err(RoomError::Append(
                    "prev_state_events holds a non-string".to_owned(),
                ));
            };
            match log.get(&EventId::new(parent)) {
                Some(entry) if entry.state_key.is_some() => {}
                Some(_) => {
                    return Err(RoomError::Append(format!(
                        "prev_state_events names {parent}, which is not a state event"
                    )));
                }
                None => {
                    return Err(RoomError::Append(format!(
                        "prev_state_events names {parent}, which this server does not hold"
                    )));
                }
            }
        }
        Ok(())
    }

    fn read_event(&self, room_id: &str, event_id: &EventId) -> Result<Value, RoomError> {
        let raw = self.stored_body(room_id, event_id.as_str())?;
        Ok(serde_json::from_slice(&raw)?)
    }

    /// The body of a stored event, unparsed: the PDU as it was signed, for
    /// whatever asks, where [`Self::served_body`] is for clients.
    fn stored_body(&self, room_id: &str, event_id: &str) -> Result<Vec<u8>, RoomError> {
        spindle_store::ReadView::get(self.store.as_ref(), &event_body_key(room_id, event_id))?
            .ok_or_else(|| RoomError::MissingBody(event_id.to_owned()))
    }

    /// The `sender` of a stored event, as [`Self::read_event`] followed by
    /// `["sender"].as_str().unwrap_or("")` would give it, without building
    /// the rest of the body. The unread index reads this for every event it
    /// indexes and nothing else, and the event's content is most of its
    /// size.
    ///
    /// `None` for an `org.matrix.dummy_event`, which the unread index leaves
    /// out (#626).
    fn read_sender(&self, room_id: &str, event_id: &EventId) -> Result<Option<String>, RoomError> {
        #[derive(serde::Deserialize)]
        struct Sender<'a> {
            #[serde(borrow, default)]
            sender: Option<std::borrow::Cow<'a, str>>,
            #[serde(borrow, default, rename = "type")]
            kind: Option<std::borrow::Cow<'a, str>>,
        }
        let raw = spindle_store::ReadView::get(
            self.store.as_ref(),
            &event_body_key(room_id, event_id.as_str()),
        )?
        .ok_or_else(|| RoomError::MissingBody(event_id.as_str().to_owned()))?;
        if let Ok(Sender { sender, kind }) = serde_json::from_slice::<Sender<'_>>(&raw) {
            if kind.as_deref() == Some(extremities::DUMMY_EVENT_TYPE) {
                return Ok(None);
            }
            return Ok(Some(
                sender.map(std::borrow::Cow::into_owned).unwrap_or_default(),
            ));
        }
        // Whatever the narrow read refuses -- a sender that is not a
        // string, a repeated key -- is answered the way the whole-body
        // read answers it, errors included.
        let event: Value = serde_json::from_slice(&raw)?;
        if extremities::is_dummy_event(&event) {
            return Ok(None);
        }
        Ok(Some(event["sender"].as_str().unwrap_or("").to_owned()))
    }
}

/// How far back from a room's head [`Rooms::last_activity`] looks past
/// `org.matrix.dummy_event`s for the event that dates the room. Merges are
/// at most one per room per `[rooms] dummy_event_interval_secs`, and any
/// other event ends the walk, so a longer run means a room nobody else has
/// spoken in for that many intervals.
const ACTIVITY_LOOKBACK: usize = 16;

/// How many events past its limit [`Rooms::timeline_tail_for_preview`]
/// reads to find what the dummy events it leaves out displaced.
const TIMELINE_DUMMY_SLACK: usize = 4;

/// The event types MSC4186 counts as activity that moves a room's
/// `bump_stamp`: Synapse's `DEFAULT_BUMP_EVENT_TYPES`.
pub const BUMP_EVENT_TYPES: &[&str] = &[
    "m.room.create",
    "m.room.message",
    "m.room.encrypted",
    "m.sticker",
    "m.call.invite",
    "m.poll.start",
    "m.beacon_info",
];

/// Whether an event of `event_type` bumps a room: by its type alone, as
/// Synapse decides it.
fn is_bump_event(event_type: &str) -> bool {
    BUMP_EVENT_TYPES.contains(&event_type)
}

/// How far back from a room's head [`Rooms::bump_stamp`] looks for a bump
/// event when nothing has cached one. Each room walks it at most once per
/// process, and a state entry along the way costs no body read.
const BUMP_LOOKBACK: usize = 256;

/// One entry near a room's head, as [`Rooms::last_activity`] and
/// [`Rooms::bump_stamp`] read it.
struct TailEntry {
    event_id: String,
    /// Historically rejected: there is no body to date it by.
    rejected: bool,
    /// A state event, which is never a dummy event.
    state: bool,
    /// The type of a state event, from the log, with no body read.
    state_type: Option<String>,
}

/// One open room in the registry, with when it was last used.
struct Slot {
    room: Arc<RwLock<RoomLog>>,
    /// A tick of `touch_clock` at the last use; the smallest is the room
    /// idle the longest. Only kept while a limit is set.
    touched: std::sync::atomic::AtomicU64,
}

/// One cold load in flight ([`Rooms::room_or_load`]): its outcome once it
/// has one, and the waiters waiting for it.
#[derive(Default)]
struct ColdLoad {
    outcome: Mutex<LoadOutcome>,
    finished: std::sync::Condvar,
}

/// Where a [`ColdLoad`] has got to.
#[derive(Default)]
enum LoadOutcome {
    #[default]
    Loading,
    Published(Arc<RwLock<RoomLog>>),
    Failed,
}

impl ColdLoad {
    /// Wait for the load to finish: the room it published, or `None` if it
    /// failed.
    fn wait(&self) -> Option<Arc<RwLock<RoomLog>>> {
        let mut outcome = self
            .outcome
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            match &*outcome {
                LoadOutcome::Loading => {}
                LoadOutcome::Published(room) => return Some(Arc::clone(room)),
                LoadOutcome::Failed => return None,
            }
            outcome = self
                .finished
                .wait(outcome)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }
}

/// See [`Rooms::claim_load`].
enum Claim {
    Resident(Arc<RwLock<RoomLog>>),
    Lead(Arc<ColdLoad>),
    Follow(Arc<ColdLoad>),
}

/// The caller performing a room's cold load. Dropping it -- on success,
/// error or unwind alike -- records the outcome, wakes every waiter and
/// retires the slot, so the next caller after a failure loads afresh.
struct Lead<'a> {
    rooms: &'a Rooms,
    room_id: &'a str,
    slot: Arc<ColdLoad>,
    outcome: Option<Arc<RwLock<RoomLog>>>,
}

impl Drop for Lead<'_> {
    fn drop(&mut self) {
        {
            let mut loading = self
                .rooms
                .loading
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if loading
                .get(self.room_id)
                .is_some_and(|slot| Arc::ptr_eq(slot, &self.slot))
            {
                loading.remove(self.room_id);
            }
        }
        *self
            .slot
            .outcome
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = match self.outcome.take() {
            Some(room) => LoadOutcome::Published(room),
            None => LoadOutcome::Failed,
        };
        self.slot.finished.notify_all();
    }
}

/// What an append did to the room's current state: the keys it moved, the
/// `(key, event)` each now holds, and whether a fork was resolved on the way.
/// Empty for a linear append, where the event is the whole change.
#[derive(Default)]
struct Settling {
    moved: BTreeSet<StateKey>,
    changes: Vec<(StateKey, String)>,
    resolved: bool,
}

/// Which servers an accepted event is queued for.
#[derive(Clone, Copy)]
enum FanOut<'a> {
    /// None: the event's own server sends it to the room.
    Nobody,
    /// Every server in the room.
    Room,
    /// Every server in the room but the one that made the event and handed
    /// it here to pass on.
    AllBut(&'a str),
}

/// The room's current state and forward extremities as they stood before
/// an append: what its effect is measured against.
struct Before<'a> {
    current: Option<&'a StateSnapshot>,
    tips: &'a BTreeSet<EventId>,
}

/// The event-shaped arguments `persist_entry` needs, in one carrier so the
/// two call sites cannot drift on argument order.
struct PersistInput<'a> {
    event_type: &'a str,
    state_key: Option<&'a str>,
    sender: &'a str,
    content: &'a Value,
    json: &'a Value,
    /// The client transaction a local send runs under, if any.
    transaction: Option<&'a ClientTransaction<'a>>,
    /// The room as it stood before the append, so `persist_entry` can
    /// settle the current state and record what the append moved. `None`
    /// for an entry seeded rather than appended.
    before: Option<Before<'a>>,
    /// The journal row of the recovery that writes the entry, if one does.
    recovery: Option<&'a recovered::Row>,
}

/// The rows that say `user_id` has `membership` in `room_id` from `li` on:
/// the newest fact, and the same fact filed by position, so that "what was
/// this user's membership as of that event" is a prefix scan rather than a
/// walk of the room (#268).
fn membership_rows(
    room_id: &str,
    user_id: &str,
    membership: &str,
    li: i64,
) -> [spindle_store::Record; 2] {
    use spindle_core::keys::{Keyspace, member_history, user_room};
    [
        user_room(Keyspace::Membership, user_id, room_id),
        member_history(user_id, room_id, li),
    ]
    .map(|key| (key, membership.as_bytes().to_vec()))
}

/// The client transaction (`txnId`) a `PUT /send` or `PUT /redact` runs
/// under.
///
/// Its rows are written in the event's own batch, so they land if and only
/// if the event does (#779). Written after the event, they were lost
/// whenever the event landed and a later write failed: the send answered
/// 5xx for an event the room holds, and the client's retry with the same
/// transaction ID sent it a second time.
#[derive(Clone, Copy, Debug)]
pub struct ClientTransaction<'a> {
    pub user_id: &'a str,
    pub device_id: &'a str,
    pub txn_id: &'a str,
}

impl ClientTransaction<'_> {
    /// The transaction's key: what a retry looks up.
    #[must_use]
    pub fn key(&self) -> Vec<u8> {
        spindle_core::keys::transaction(self.user_id, self.device_id, self.txn_id)
    }

    /// The rows that record `event_id` as this transaction's event. The
    /// second is the inverse, so the event comes back to this device with
    /// the transaction ID it chose: that is how a client matches the remote
    /// echo to the local one it is still showing.
    fn rows(&self, event_id: &str) -> [(Vec<u8>, Vec<u8>); 2] {
        [
            (self.key(), event_id.as_bytes().to_vec()),
            (
                spindle_core::keys::transaction_echo(self.user_id, event_id),
                spindle_core::keys::transaction_echo_value(self.device_id, self.txn_id),
            ),
        ]
    }
}

/// An event ID with its stored body — federation answers want both, and
/// the ID is known before the body is read.
pub type IdentifiedEvent = (String, Value);

/// Add one reaction to the `(type, key, count)` tally of a bundle.
fn count_annotation(annotations: &mut Vec<(String, String, u64)>, event: &Value) {
    let key = event["content"]["m.relates_to"]["key"]
        .as_str()
        .unwrap_or_default();
    let event_type = event["type"].as_str().unwrap_or_default();
    match annotations
        .iter_mut()
        .find(|(existing_type, existing_key, _)| existing_type == event_type && existing_key == key)
    {
        Some((_, _, count)) => *count += 1,
        None => annotations.push((event_type.to_owned(), key.to_owned(), 1)),
    }
}

/// Read back the `(rel_type, event_id)` a relation row stores.
fn decode_relation(value: &[u8]) -> Option<(&str, &str)> {
    let len = usize::from(u16::from_be_bytes(value.get(..2)?.try_into().ok()?));
    let rel_type = std::str::from_utf8(value.get(2..2 + len)?).ok()?;
    let event_id = std::str::from_utf8(value.get(2 + len..)?).ok()?;
    Some((rel_type, event_id))
}

/// The `(rel_type, event_id)` an event relates to, if it relates to anything.
///
/// Both fields are required: a `m.relates_to` missing either is not a relation
/// this server can index, and indexing it under an empty key would put every
/// such event in one bucket.
fn relates_to(content: &Value) -> Option<(String, String)> {
    let relates = content.get("m.relates_to")?;
    let rel_type = relates.get("rel_type")?.as_str()?;
    let event_id = relates.get("event_id")?.as_str()?;
    if rel_type.is_empty() || event_id.is_empty() {
        return None;
    }
    Some((rel_type.to_owned(), event_id.to_owned()))
}

/// Put the event ID into the body a client sees.
///
/// A v11 event does not carry its own ID -- the ID *is* the hash of the body,
/// so storing it inside would change what it hashes to.
fn stamp(mut json: Value, event_id: &str) -> Value {
    if let Some(object) = json.as_object_mut() {
        object.insert("event_id".to_owned(), Value::String(event_id.to_owned()));
    }
    json
}

/// The event id one state key currently points at.
///
/// The trie is a map, so this is a lookup in it -- not a walk of every key
/// to find one. The difference does not show in a small room and is the
/// whole cost in a large one: every auth check, every power-level read and
/// every sliding-sync `required_state` entry asks this question, and asking
/// it by materialising the room's entire state made each of them scale with
/// the member list.
/// The room version named by an `m.room.create` event's content.
///
/// Absent means v1, per the spec. That is not defensive padding: a room
/// federated from a server old enough to omit the field genuinely *is* v1,
/// and substituting our own default there would apply the wrong rules to
/// someone else's room.
/// Whether a create event with this content names a room whose ID is its
/// own hash (MSC4291).
///
/// Answered from the content rather than from a version list, because this
/// is asked while building the create event -- before the room exists, and
/// therefore before anything else could be asked.
fn derives_room_id(create_content: &Value) -> bool {
    version_in(create_content)
        .ok()
        .and_then(|version| spindle_core::rules_of(&version))
        .is_some_and(|rules| rules.authorization.room_create_event_id_as_room_id)
}

/// A power level as an `m.room.power_levels` event states it.
///
/// Room versions 1 to 9 accept a level written as a string of an integer
/// (`"50"`), and real rooms contain them: older clients and servers wrote
/// them, and the auth rules of those versions read them as numbers. Version
/// 10 made integers mandatory, so a valid v10+ event never has a string
/// here and accepting one costs nothing there.
///
/// The parse is ruma's own (`deserialize_v1_powerlevel`): surrounding
/// whitespace is ignored and one leading `+` is allowed. Anything else,
/// including a float, is not a level, which is the same answer the auth
/// rules give.
pub(crate) fn power_level(value: &Value) -> Option<i64> {
    // `js_int`'s range, which is what ruma parses a string level into.
    const MAX_SAFE: i64 = (1 << 53) - 1;
    if let Some(level) = value.as_i64() {
        return Some(level);
    }
    let text = value.as_str()?.trim();
    let level = match text.strip_prefix('+') {
        Some(unsigned) => unsigned
            .parse::<u64>()
            .ok()
            .and_then(|level| i64::try_from(level).ok())?,
        None => text.parse::<i64>().ok()?,
    };
    (-MAX_SAFE..=MAX_SAFE).contains(&level).then_some(level)
}

/// The event IDs a `prev_events` or `auth_events` value names.
///
/// From v3 a reference is the bare ID; in v1 and v2 it is an
/// `[event_id, {"sha256": hash}]` pair. Every reader of an edge list goes
/// through here, so a v1 event's parents are its parents rather than an
/// empty list -- which is what reading the pairs as strings produced, and
/// which the log then refuses as an event with no predecessor.
pub(crate) fn edge_ids(edges: &Value) -> Vec<String> {
    edges
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|edge| match edge {
            Value::String(id) => Some(id.clone()),
            Value::Array(pair) => pair.first().and_then(Value::as_str).map(str::to_owned),
            _ => None,
        })
        .collect()
}

pub(crate) fn version_in(content: &Value) -> Result<RoomVersionId, RoomError> {
    let named = content
        .get("room_version")
        .and_then(Value::as_str)
        .unwrap_or("1");
    RoomVersionId::try_from(named)
        .map_err(|error| RoomError::Build(format!("unknown room version: {error}")))
}

/// The rule set a version selects, refusing rather than guessing.
///
/// A version `ruma` has no rules for is an error and not a fallback: running
/// an unknown version's events through a known version's rules is how a
/// server accepts something it should have rejected.
fn rules_of(version: &RoomVersionId) -> Result<RoomVersionRules, RoomError> {
    spindle_core::rules_of(version)
        .ok_or_else(|| RoomError::Build(format!("no rules for room version {version}")))
}

/// The scope of a read bounded by one position, or by nothing.
fn bounded(bound: Option<i64>) -> ReadScope {
    bound.map_or(ReadScope::Whole, ReadScope::UpTo)
}

/// One slot of the room's current state: the forward extremities' states,
/// resolved when a fork left several (`RoomLog::current_state`).
fn current_state_id(log: &RoomLog, wanted: &StateKey) -> Option<String> {
    log.current_state()
        .and_then(|state| state.get(wanted).map(str::to_owned))
}

/// The state after `entry`, if the log has it in memory: as the state after
/// one of its newest entries, or as the room's state now.
fn held_state(log: &RoomLog, entry: &LogEntry) -> Option<StateSnapshot> {
    log.state_after(entry.li)
        .or_else(|| log.current_state())
        .filter(|held| held.root() == entry.state_root)
        .cloned()
}

/// The room's current state, as `(key, event_id)` pairs.
fn current_state(log: &RoomLog) -> Vec<(StateKey, String)> {
    let Some(state) = log.current_state() else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(state.len());
    // Key order comes from `for_each`, which sorts. The trie itself places
    // entries by hash, so its raw walk order is an artefact of the digest --
    // sorting again here would be a second copy of a guarantee that already
    // has one, and one that could silently disagree with it.
    state.for_each(|key, event_id| out.push((key.clone(), event_id.to_owned())));
    out
}

/// Which of SPEC §9.2's cases an append took: whether its parents' states
/// had to be resolved (case 3, now the room version's algorithm), and
/// otherwise whether it was a state event.
fn case_of(is_state: bool, resolved: bool) -> crate::metrics::ForkCase {
    if resolved {
        crate::metrics::ForkCase::StateContested
    } else if is_state {
        crate::metrics::ForkCase::StateUncontested
    } else {
        crate::metrics::ForkCase::NonState
    }
}

/// The event-shaped marker a purged entry renders as in a timeline.
///
/// The `event_id` is stamped on by the caller like any other timeline
/// event — it is the one thing the purge kept. Everything content-bearing
/// is honestly absent, and the type is unmistakably not a real event, so
/// clients that do not know it render nothing rather than something wrong.
fn purged_marker() -> Value {
    serde_json::json!({
        "type": "org.spindle.purged",
        "content": {},
    })
}

/// Rooms of at least this many log entries are warmed before the rest,
/// largest first ([`Rooms::warm_candidates`]). Below it a room loads in
/// well under a second -- 98 rooms under a thousand entries took 0.42 s
/// between them on the deployment #724 measured, and none under ten
/// thousand took more than half a second -- so only the rooms above it can
/// set the length of the warm-up.
pub const WARM_FIRST_ENTRIES: u64 = 10_000;

/// Order `(room_id, last activity, entries)` for the warm-up: rooms of at
/// least [`WARM_FIRST_ENTRIES`] entries first, largest first, then the
/// rest by newest activity; the room id breaks ties so the order is
/// deterministic.
fn sort_for_warming(rooms: &mut [(String, i64, u64)]) {
    rooms.sort_by(|a, b| {
        let (a_large, b_large) = (a.2 >= WARM_FIRST_ENTRIES, b.2 >= WARM_FIRST_ENTRIES);
        b_large
            .cmp(&a_large)
            .then_with(|| {
                if a_large {
                    b.2.cmp(&a.2)
                } else {
                    b.1.cmp(&a.1)
                }
            })
            .then_with(|| a.0.cmp(&b.0))
    });
}

/// The `(user_id, room_id)` a membership-index key names, borrowed from
/// the key: a schema byte, a keyspace byte, the user's big-endian length
/// and bytes, then the room.
fn split_user_room(key: &[u8]) -> Option<(&str, &str)> {
    let length = usize::from(u16::from_be_bytes([*key.get(2)?, *key.get(3)?]));
    let user = std::str::from_utf8(key.get(4..4 + length)?).ok()?;
    let room = std::str::from_utf8(key.get(4 + length..)?).ok()?;
    Some((user, room))
}

/// Event bodies live beside the log, keyed by room and event ID.
fn event_body_key(room_id: &str, event_id: &str) -> Vec<u8> {
    spindle_core::keys::event_body(room_id, event_id)
}

/// The state events a new event must cite to be authorizable (room v11's
/// auth-events selection rules).
///
/// `m.room.create` cites nothing — it is the root of the auth chain. Every
/// other event names the create event, the current power levels, and the
/// sender's own membership; a membership event additionally names the join
/// rules and, when it targets somebody else, that person's membership.
///
/// This is not bookkeeping that can wait for the second participant. A v11
/// event with an empty `auth_events` fails `auth_check` on any peer that
/// receives it, whatever the room's size — so a server that omits it is not
/// building a local-only room on purpose, it is minting events nobody else
/// will ever accept.
///
/// Missing state is an error rather than an empty list, because the two are
/// indistinguishable on the wire and only one of them is correct.
/// Client-supplied member content, with the one field a client may not set.
///
/// `join_authorised_via_users_server` is this server's claim that it saw the
/// joiner in a room this one admits (MSC3083). It is not a claim a client
/// can make, and a client that makes it anyway does real damage: the field
/// is inside the signed event, so every server that receives it asks for a
/// signature from the named user's server. A value that is not a user ID
/// cannot even be asked about -- `verify_event` fails to parse it and the
/// event is refused by every peer, while the sending server, which never
/// verifies its own events, sees nothing wrong.
///
/// That is not hypothetical. Complement sends exactly `"unused"` here on a
/// join -> join transition to check it is ignored, and the resulting member
/// event was refused by the far side, taking the *next* event in the same
/// transaction with it -- `UnknownPredecessor` -- so a later leave never
/// applied and the two servers disagreed about a membership from then on.
///
/// Synapse strips it unconditionally on the client path for this reason
/// ("it won't be properly signed... there should be no reason for a client
/// to include it"); Continuwuity clears it on a join -> join transition and
/// refuses it elsewhere. Stripping is the same answer with a shorter
/// argument: the only thing that may write this field is
/// [`Rooms::restricted_join_nominee`].
fn sanitized_member_content(event_type: &str, content: &Value) -> Value {
    if event_type != "m.room.member" {
        return content.clone();
    }
    let mut content = content.clone();
    if let Some(object) = content.as_object_mut() {
        object.remove("join_authorised_via_users_server");
    }
    content
}

fn auth_events_for(
    state: Option<&StateSnapshot>,
    rules: &ruma::room_version_rules::AuthorizationRules,
    sender: &str,
    event_type: &str,
    state_key: Option<&str>,
    content: &Value,
) -> Result<Vec<String>, RoomError> {
    if event_type == "m.room.create" {
        return Ok(Vec::new());
    }
    let state = state
        .filter(|state| !state.is_empty())
        .ok_or_else(|| RoomError::StateUnavailable("the room has no events".to_owned()))?;

    let mut auth = Vec::new();
    let mut cite = |kind: &str, key: &str| {
        if let Some(id) = state.get(&StateKey::new(kind, key)) {
            auth.push(id.to_owned());
        }
    };
    // v12 derives the create event from the room ID and forbids it in
    // auth_events. Earlier versions require an explicit reference.
    if !rules.room_create_event_id_as_room_id {
        cite("m.room.create", "");
    }
    cite("m.room.power_levels", "");
    cite("m.room.member", sender);
    if event_type == "m.room.member" {
        // Only for memberships the join rules have any say over. A leave or a
        // ban is not gated on how the room admits people, so citing the join
        // rules there is not harmless padding -- it is a longer list than the
        // rules call for, and a peer checking the list against its own
        // selection rejects the event. Found by the ruma cross-check
        // disagreeing with what this code originally did, which asserted my
        // reading of the spec rather than the spec.
        if matches!(
            content["membership"].as_str(),
            Some("join" | "invite" | "knock")
        ) {
            cite("m.room.join_rules", "");
        }
        // A membership event that acts on somebody else has to cite what it is
        // acting on: their current membership decides whether the transition is
        // allowed at all.
        if let Some(target) = state_key.filter(|target| *target != sender) {
            cite("m.room.member", target);
        }
        // The one selection that reads the event's *content* rather than only
        // its type and target: a restricted join names the member who vouched
        // for it, and the rules cannot check that nomination without their
        // member event. The version gate is ruma's own -- a room version with
        // no restricted join rule has no such member to cite, and citing one
        // anyway is a longer list than the peer selects.
        if (rules.restricted_join_rule || rules.knock_restricted_join_rule)
            && let Some(nominee) = content["join_authorised_via_users_server"].as_str()
        {
            cite("m.room.member", nominee);
        }
    }
    Ok(auth)
}

#[allow(clippy::too_many_arguments, reason = "an event is what it is")]
fn build_canonical(
    room_id: Option<&str>,
    sender: &str,
    event_type: &str,
    state_key: Option<&str>,
    content: &Value,
    prev_events: &[String],
    auth_events: &[String],
    depth: u64,
    prev_state_events: Option<&[String]>,
) -> Result<CanonicalJsonObject, RoomError> {
    let mut object = CanonicalJsonObject::new();
    // MSC4291: a v12 create event carries no `room_id`, because the room's
    // ID *is* that event's hash -- naming it inside the event it is
    // computed from would be circular. Every other event, in every
    // version, still carries it.
    if let Some(room_id) = room_id {
        object.insert(
            "room_id".to_owned(),
            CanonicalJsonValue::String(room_id.to_owned()),
        );
    }
    object.insert(
        "sender".to_owned(),
        CanonicalJsonValue::String(sender.to_owned()),
    );
    object.insert(
        "type".to_owned(),
        CanonicalJsonValue::String(event_type.to_owned()),
    );
    if let Some(state_key) = state_key {
        object.insert(
            "state_key".to_owned(),
            CanonicalJsonValue::String(state_key.to_owned()),
        );
    }
    object.insert("content".to_owned(), to_canonical(content)?);
    object.insert(
        "prev_events".to_owned(),
        CanonicalJsonValue::Array(
            prev_events
                .iter()
                .map(|id| CanonicalJsonValue::String(id.clone()))
                .collect(),
        ),
    );
    // MSC4242: a state-DAG event names its state parents and carries no
    // `auth_events` -- every server calculates those -- and no `depth`,
    // which the state DAG makes redundant (and which Neutrino omits).
    // Everything else keeps the stock shape.
    if let Some(prev_state_events) = prev_state_events {
        object.insert(
            "prev_state_events".to_owned(),
            CanonicalJsonValue::Array(
                prev_state_events
                    .iter()
                    .map(|id| CanonicalJsonValue::String(id.clone()))
                    .collect(),
            ),
        );
    } else {
        object.insert(
            "auth_events".to_owned(),
            CanonicalJsonValue::Array(
                auth_events
                    .iter()
                    .map(|id| CanonicalJsonValue::String(id.clone()))
                    .collect(),
            ),
        );
        object.insert(
            "depth".to_owned(),
            CanonicalJsonValue::Integer(depth.try_into().unwrap_or_default()),
        );
    }
    object.insert(
        "origin_server_ts".to_owned(),
        CanonicalJsonValue::Integer(now_ms().try_into().unwrap_or_default()),
    );
    Ok(object)
}

fn to_canonical(value: &Value) -> Result<CanonicalJsonValue, RoomError> {
    CanonicalJsonValue::try_from(value.clone()).map_err(|error| RoomError::Build(error.to_string()))
}

fn canonical_to_json(object: &CanonicalJsonObject) -> Value {
    let mut out = Map::new();
    for (key, value) in object {
        out.insert(
            key.clone(),
            serde_json::to_value(value).unwrap_or(Value::Null),
        );
    }
    Value::Object(out)
}

/// MSC4354: the index row for `event` if it is sticky and has not
/// lapsed -- keyed by when it stops being sticky, from the earlier of
/// when it says it was made and now, so a peer cannot stretch stickiness
/// with a timestamp from the future; valued by the stream position a
/// `/sync` compares its token against. `None` for anything else.
pub(super) fn sticky_index_row(
    room_id: &str,
    event_id: &str,
    event: &Value,
    stream_id: u64,
) -> Option<(Vec<u8>, Vec<u8>)> {
    let duration = sticky::duration_of(event)?;
    let now = now_ms();
    let start = event["origin_server_ts"]
        .as_u64()
        .map_or(now, |ts| ts.min(now));
    let expires = start.saturating_add(duration.min(MAX_STICKY_MS));
    (expires > now).then(|| {
        (
            spindle_core::keys::sticky(room_id, expires, event_id),
            stream_id.to_be_bytes().to_vec(),
        )
    })
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|since| u64::try_from(since.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or_default()
}

fn random_id() -> String {
    let mut bytes = [0_u8; 9];
    crate::secrets::fill(&mut bytes);
    bytes
        .iter()
        .map(|byte| char::from(b'A' + (byte % 26)))
        .collect()
}

/// Why a room operation failed.
#[derive(Debug)]
pub enum RoomError {
    /// A room version this server does not advertise. Distinct from
    /// [`RoomError::Build`]'s "no rules for this version": `ruma` may
    /// know a version perfectly well while this server still declines to
    /// create rooms at it, because nothing here has been exercised
    /// against one.
    UnsupportedVersion(String),
    /// A `power_level_content_override` the room could not be born with:
    /// one that names a `users` map without the creator in it, in a
    /// version where the creator's power is that entry and nothing else.
    /// The creator sends the event, so honouring it would have them lock
    /// themself out of the room they are creating. Refused with the
    /// reason rather than sent to the rules, whose refusal would name a
    /// rule rather than the field.
    InvalidPowerLevels(String),
    UnknownRoom(String),
    MissingBody(String),
    Build(String),
    Append(String),
    StateUnavailable(String),
    UnknownState(String),
    Forbidden(String),
    /// An actionable refusal from an external room policy service.
    Policy(Box<crate::errors::MatrixError>),
    Storage(StoreError),
    Codec(String),
}

impl From<StoreError> for RoomError {
    fn from(error: StoreError) -> Self {
        Self::Storage(error)
    }
}

impl From<serde_json::Error> for RoomError {
    fn from(error: serde_json::Error) -> Self {
        Self::Codec(error.to_string())
    }
}

impl std::fmt::Display for RoomError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedVersion(version) => {
                write!(
                    formatter,
                    "this server does not support room version {version}"
                )
            }
            Self::InvalidPowerLevels(why) => {
                write!(formatter, "invalid power_level_content_override: {why}")
            }
            Self::UnknownRoom(id) => write!(formatter, "no such room: {id}"),
            Self::MissingBody(id) => write!(formatter, "the body of {id} is missing"),
            Self::Build(message) => write!(formatter, "cannot build the event: {message}"),
            Self::Append(message) => write!(formatter, "cannot append: {message}"),
            Self::StateUnavailable(message) => {
                write!(formatter, "cannot authorize the event: {message}")
            }
            Self::UnknownState(what) => write!(formatter, "no {what} in this room"),
            Self::Forbidden(rule) => write!(formatter, "{rule}"),
            Self::Policy(error) => write!(formatter, "policy server: {}", error.error),
            Self::Storage(error) => write!(formatter, "storage: {error}"),
            Self::Codec(message) => write!(formatter, "unreadable: {message}"),
        }
    }
}

impl std::error::Error for RoomError {}

/// What one room's scan of a stream range costs, in rows of the stream: how
/// many [`Rooms::moved_rooms`] may read for each room it spares.
/// Starting a scan takes longer than reading eight rows that follow on.
const STREAM_ROWS_PER_ROOM_SCAN: usize = 8;

/// Fewer rooms than this are asked one by one: there is next to nothing to
/// spare, and the stream would be one question more.
const MIN_ROOMS_TO_ASK_THE_STREAM: usize = 4;

/// Whether `moved`, from [`Rooms::moved_rooms`], says that `room_id` had no
/// event in the range. An unknown answer is no.
fn quiet(moved: Option<&HashSet<String>>, room_id: &str) -> bool {
    moved.is_some_and(|moved| !moved.contains(room_id))
}

/// What the global stream stores at each id: which room, and where in it.
///
/// Deliberately not the event itself. The stream exists to give `/sync` a
/// total order across rooms; the events are already in the log, and copying
/// them would make every append write the event twice and every edit to the
/// storage format have two places to change.
struct StreamRecord {
    room_id: String,
    li: i64,
}

impl StreamRecord {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(9 + self.room_id.len());
        out.extend_from_slice(&self.li.to_be_bytes());
        out.extend_from_slice(self.room_id.as_bytes());
        out
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let li = i64::from_be_bytes(bytes.get(..8)?.try_into().ok()?);
        let room_id = String::from_utf8(bytes.get(8..)?.to_vec()).ok()?;
        Some(Self { room_id, li })
    }
}

/// The largest number `of` reads from any row under `prefix`, or 0 when there
/// is none.
///
/// Streamed, so one row is in memory at a time whatever the keyspace holds.
/// The recovery below used to copy whole keyspaces into a `Vec` to take a
/// maximum, and to read a failed scan as an empty one (#815): a counter
/// resumed below ids already on disk re-issues them, so a read error here
/// has to stop the start, not count as zero.
fn max_over(
    store: &dyn spindle_store::ReadView,
    prefix: &[u8],
    of: impl Fn(&[u8], &[u8]) -> Option<u64>,
) -> Result<u64, spindle_store::StoreError> {
    let mut best = 0_u64;
    spindle_store::ReadView::visit_prefix(store, prefix, &mut |key, value| {
        if let Some(number) = of(key, value) {
            best = best.max(number);
        }
        Ok(())
    })?;
    Ok(best)
}

/// The number in the last eight bytes of a key, which is where the
/// side-stream keyspaces keep their big-endian sequence.
fn trailing_u64(key: &[u8]) -> Option<u64> {
    key.get(key.len().checked_sub(8)?..)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u64::from_be_bytes)
}

/// A value that is exactly a big-endian `u64`.
fn value_u64(value: &[u8]) -> Option<u64> {
    value.try_into().map(u64::from_be_bytes).ok()
}

/// The highest id in the forward stream index, or 0 for a fresh store.
///
/// The rows rather than a stored high-water mark: one number that has to be
/// kept in step with the rows it describes is one number that can disagree
/// with them, and the rows are the truth. Stream keys are the id in
/// big-endian, so the highest is the last key: one seek, not a scan of a
/// keyspace that holds a row for every event the server has ever stored.
fn highest_stream_row(
    store: &dyn spindle_store::ReadView,
) -> Result<u64, spindle_store::StoreError> {
    let prefix = spindle_core::keys::stream_prefix();
    // The next keyspace byte is above every key under this one.
    let end = [prefix[0], prefix[1] + 1];
    Ok(spindle_store::ReadView::last_before(store, &prefix, &end)?
        .and_then(|(key, _)| spindle_core::keys::stream_from_key(&key))
        .unwrap_or(0))
}

/// Fill in any reverse-index rows the forward stream has and the index does
/// not, and report how many were written.
///
/// Every append writes both rows in one batch, so in the steady state there
/// is nothing to do, and [`newest_is_indexed`] finds that out with two point
/// reads. The index sorts by room and not by id, so its highest id has no key
/// to seek to, and asking for it instead reads a row for every event the
/// server has ever stored, on every start, before anything is served.
///
/// It is not dead code, though: a store written before the reverse
/// index existed has a forward stream and no index at all, and reading it
/// with this binary must not silently answer `/sync` from an index that stops
/// short. That is the whole migration -- no marker, no version gate, no
/// operator step -- and it is safe to run twice because a row is a pure
/// function of the forward row it comes from.
///
/// The comparison is `max` against `max` rather than a count, because the two
/// keyspaces are written together: any id the index is missing is above the
/// highest id it holds. That is also why the point reads settle it: an index
/// that holds the newest id has a highest id of at least that one.
fn backfill_room_stream_index(
    store: &FjallStore,
    through: u64,
) -> Result<usize, spindle_store::StoreError> {
    if through == 0 || newest_is_indexed(store, through)? {
        return Ok(0);
    }
    let indexed = max_over(
        store,
        &[
            spindle_core::keys::KEY_SCHEMA_VERSION,
            spindle_core::keys::Keyspace::RoomStream as u8,
        ],
        |key, _| spindle_core::keys::room_stream_from_key(key),
    )?;
    if indexed >= through {
        return Ok(0);
    }
    // Only the migration case reaches here, and it writes while it reads, so
    // it takes its rows first.
    let mut written = 0;
    for (key, raw) in
        spindle_store::ReadView::scan_prefix(store, &spindle_core::keys::stream_prefix())?
    {
        let Some(stream_id) = spindle_core::keys::stream_from_key(&key) else {
            continue;
        };
        if stream_id <= indexed {
            continue;
        }
        let Some(record) = StreamRecord::decode(&raw) else {
            continue;
        };
        spindle_store::Store::put(
            store,
            &spindle_core::keys::room_stream(&record.room_id, stream_id),
            &record.li.to_be_bytes(),
        )?;
        written += 1;
    }
    Ok(written)
}

/// Whether the reverse index holds the row of the newest forward stream row,
/// `newest`.
///
/// `false` for a forward row that cannot be read back as a record: the scan
/// in [`backfill_room_stream_index`] then decides, as it always did.
fn newest_is_indexed(
    store: &dyn spindle_store::ReadView,
    newest: u64,
) -> Result<bool, spindle_store::StoreError> {
    let Some(record) = spindle_store::ReadView::get(store, &spindle_core::keys::stream(newest))?
        .and_then(|raw| StreamRecord::decode(&raw))
    else {
        return Ok(false);
    };
    let row = spindle_core::keys::room_stream(&record.room_id, newest);
    Ok(spindle_store::ReadView::get(store, &row)?.is_some())
}

/// How many positions past the one asked for the stream lease reaches.
///
/// One lease write covers this many stream advances, and a restart skips
/// at most this many positions. Postgres pre-logs its sequences the same
/// way, for the same reason: the counter must never go back, and paying
/// a disk barrier for every value it hands out is the expensive way to
/// promise that.
const CHECKPOINT_LEASE: u64 = 1_024;

fn read_stream_checkpoint(
    store: &dyn spindle_store::ReadView,
) -> Result<u64, spindle_store::StoreError> {
    Ok(
        spindle_store::ReadView::get(store, &spindle_core::keys::stream_checkpoint())?
            .and_then(|value| value_u64(&value))
            .unwrap_or(0),
    )
}

/// The allocation lease a previous run established, if it established
/// one. `None` is a store no lease-keeping binary has started on yet;
/// its drawers still have to be scanned ([`highest_stream_id`]).
fn read_stream_lease(
    store: &dyn spindle_store::ReadView,
) -> Result<Option<u64>, spindle_store::StoreError> {
    Ok(
        spindle_store::ReadView::get(store, &spindle_core::keys::stream_allocation_lease())?
            .and_then(|value| value_u64(&value)),
    )
}

/// Write `lease` as both the checkpoint and the allocation lease, in
/// one strict commit: the two rows agreeing is what a later start
/// trusts, so they must never be seen apart.
fn write_stream_lease(store: &FjallStore, lease: u64) -> Result<(), spindle_store::StoreError> {
    spindle_store::Store::commit(
        store,
        &[
            (
                spindle_core::keys::stream_checkpoint(),
                lease.to_be_bytes().to_vec(),
            ),
            (
                spindle_core::keys::stream_allocation_lease(),
                lease.to_be_bytes().to_vec(),
            ),
        ],
        spindle_store::Durability::Strict,
    )
}

/// The counter floors that cost one read rather than a scan: the newest
/// audit record and the push cursor.
///
/// Kept in the leased resume as well as the scanned one. The audit log
/// is the one drawer an offline command writes without going through
/// allocation (`link-identity`, [`next_offline_stream_id`]), so its
/// newest position can sit above the lease; the push cursor is one
/// point read, and a floor that cheap is not worth reasoning about
/// which writers could have moved it.
fn seekable_floor(store: &dyn spindle_store::ReadView) -> Result<u64, spindle_store::StoreError> {
    use spindle_core::keys::{KEY_SCHEMA_VERSION, Keyspace};
    // Audit records are keyed by a position and have no stream row. A
    // counter resumed below the newest would overwrite it. The key ends
    // in the sequence, so the last key is the highest: one seek.
    let from_audit = spindle_store::ReadView::last_before(
        store,
        &[KEY_SCHEMA_VERSION, Keyspace::AuditLog as u8],
        &[KEY_SCHEMA_VERSION, Keyspace::AuditLog as u8 + 1],
    )?
    .and_then(|(key, _)| trailing_u64(&key))
    .unwrap_or(0);
    // A completed fresh import fences historical notifications at this
    // durable global position. Pending side-stream rows can later be
    // consumed/deleted; restarting below the push cursor would assign
    // new events old IDs and silently suppress their notifications.
    let from_push_cursor = spindle_store::ReadView::get(store, &spindle_core::keys::push_cursor())?
        .and_then(|value| value_u64(&value))
        .unwrap_or(0);
    Ok(from_audit.max(from_push_cursor))
}

/// The first stream id nothing on disk holds, for an offline command that
/// writes one row with the server stopped.
///
/// The row goes to the audit log, whose newest position every resume
/// seeks to ([`seekable_floor`]), so an id above the lease is still
/// resumed above. On a leased store that makes this a few seeks; on one
/// without a lease it is the full drawer scan, as it was.
///
/// # Errors
///
/// A read that fails, as [`highest_stream_id`].
pub(crate) fn next_offline_stream_id(
    store: &dyn spindle_store::ReadView,
) -> Result<u64, spindle_store::StoreError> {
    let stream_high = highest_stream_row(store)?;
    let lease = read_stream_lease(store)?;
    let checkpoint = read_stream_checkpoint(store)?;
    let highest = match lease {
        Some(lease) if lease == checkpoint => stream_high.max(lease).max(seekable_floor(store)?),
        _ => highest_stream_id(store, stream_high)?,
    };
    Ok(highest + 1)
}

/// The one field of a pending invite the start-up scan needs. A struct
/// rather than a `Value`: the record holds a whole invite, and building
/// its tree to take one number out of it is the scan's largest
/// allocation per row.
#[derive(serde::Deserialize)]
struct PendingInvite {
    stream_id: Option<u64>,
}

/// The highest stream id already on disk, or 0 for a fresh store, found
/// by scanning every drawer that holds a position without a stream row.
///
/// This is the resume for a store with no allocation lease to trust
/// ([`read_stream_lease`]): a store written before the lease existed, or
/// one another binary wrote to since. A leased store resumes from the
/// lease and the seekable floors instead, and never pays for these
/// scans, which grow with the server's users and queued federation.
///
/// `from_stream` is [`highest_stream_row`], passed in because the caller has
/// already paid for that read.
///
/// # Errors
///
/// A read that fails is an error and never a zero: a counter resumed below
/// an id on disk re-issues it (#815).
fn highest_stream_id(
    store: &dyn spindle_store::ReadView,
    from_stream: u64,
) -> Result<u64, spindle_store::StoreError> {
    use spindle_core::keys::{KEY_SCHEMA_VERSION, Keyspace};
    // Pending to-device messages drew from this counter without writing a
    // stream row, so their sequence numbers are invisible to `from_stream`.
    // A counter resumed below them would eventually re-allocate a pending
    // message's sequence for the same device and overwrite it — silent loss
    // of session-establishment ciphertext. Their keys end in the big-endian
    // sequence, so the maximum is read off the last eight bytes.
    let from_to_device = max_over(
        store,
        &[KEY_SCHEMA_VERSION, Keyspace::ToDevice as u8],
        |key, _| trailing_u64(key),
    )?;
    // Device-list watermarks are the third drawer the counter allocates into
    // without a stream row. The failure a low resume causes here is subtler
    // than an overwrite: `/sync` hands out `next_batch` tokens read off this
    // counter, so a change recorded at a re-used low sequence would sit at or
    // below a token a client already holds — and that client would never hear
    // that a device changed, and keep encrypting to a stale device set.
    let from_device_lists = max_over(
        store,
        &spindle_core::keys::device_list_change_prefix(),
        |_, value| value_u64(value),
    )?;
    // An out-of-band federated invite has no room event and therefore no
    // `Stream` row, but its pending record carries the side-stream position
    // that makes it a one-shot incremental-sync change. Resume above those
    // positions too, or a restart can reuse one and make a later invite sit
    // at or below a token the client already holds.
    let from_pending_invites = max_over(
        store,
        &[KEY_SCHEMA_VERSION, Keyspace::PendingInvite as u8],
        |_, value| {
            serde_json::from_slice::<PendingInvite>(value)
                .ok()?
                .stream_id
        },
    )?;
    let from_account_data = max_over(
        store,
        &[KEY_SCHEMA_VERSION, Keyspace::AccountDataStream as u8],
        |_, value| value_u64(value),
    )?;
    // The federation outbox is the fourth drawer: its rows carry the
    // sequence in the key's last eight bytes and have no stream row, and a
    // counter resumed below one would eventually overwrite a pending
    // delivery for the same destination.
    let from_outbox = max_over(
        store,
        &spindle_core::keys::federation_outbox_all(),
        |key, _| trailing_u64(key),
    )?;
    // An appservice can drain the last to-device row without any Matrix
    // client syncing. Its durable acknowledgement is also a counter floor.
    let from_appservices = max_over(
        store,
        &[KEY_SCHEMA_VERSION, Keyspace::AppserviceCursor as u8],
        |_, value| value_u64(value),
    )?;
    Ok(from_stream
        .max(seekable_floor(store)?)
        .max(read_stream_checkpoint(store)?)
        .max(from_appservices)
        .max(from_to_device)
        .max(from_device_lists)
        .max(from_pending_invites)
        .max(from_account_data)
        .max(from_outbox))
}

#[cfg(test)]
mod stream_index_tests {
    use spindle_store::{FjallStore, ReadView, Store};
    use tempfile::TempDir;

    use super::{StreamRecord, backfill_room_stream_index, highest_stream_id, highest_stream_row};

    /// Write forward stream rows from `first` and no index rows, which is
    /// what a store written before the reverse index looks like.
    fn unindexed(store: &FjallStore, first: u64, rooms: &[&str]) {
        for (offset, room_id) in rooms.iter().enumerate() {
            let offset = u64::try_from(offset).unwrap();
            store
                .put(
                    &spindle_core::keys::stream(first + offset),
                    &StreamRecord {
                        room_id: (*room_id).to_owned(),
                        li: i64::try_from(offset).unwrap(),
                    }
                    .encode(),
                )
                .unwrap();
        }
    }

    #[test]
    fn a_store_with_no_index_gets_one_row_per_stream_row() {
        let dir = TempDir::new().unwrap();
        let store = FjallStore::open(dir.path()).unwrap();
        unindexed(
            &store,
            1,
            &["!a:example.org", "!b:example.org", "!a:example.org"],
        );

        assert_eq!(
            backfill_room_stream_index(&store, highest_stream_row(&store).unwrap()).unwrap(),
            3
        );
        assert_eq!(
            spindle_store::ReadView::scan_prefix(
                &store,
                &spindle_core::keys::room_stream_prefix("!a:example.org")
            )
            .unwrap()
            .len(),
            2,
            "the two rows of one room must land under that room's prefix"
        );
    }

    /// The second open has nothing to write, and does not go looking.
    ///
    /// Two separate claims, and the cheap one is not the interesting one:
    /// the per-row `stream_id <= indexed` skip already keeps a second pass
    /// from rewriting anything, so a count of zero would hold even if every
    /// row were read to reach it. Both indexes hold one row per event the
    /// server has ever accepted, and walking either on every restart to
    /// discover there is nothing to do is a cost that grows with the
    /// server's whole history. So the rows read are asserted too, at two
    /// sizes.
    #[test]
    fn a_second_pass_writes_nothing_and_walks_neither_index() {
        for events in [2_usize, 3_000] {
            let dir = TempDir::new().unwrap();
            let store = FjallStore::open(dir.path()).unwrap();
            let rooms = ["!a:example.org", "!b:example.org"];
            unindexed(&store, 1, &rooms.repeat(events / 2));

            let through = highest_stream_row(&store).unwrap();
            assert_eq!(backfill_room_stream_index(&store, through).unwrap(), events);

            let (scanned, reads) = (store.scanned(), store.reads());
            assert_eq!(backfill_room_stream_index(&store, through).unwrap(), 0);
            assert_eq!(
                store.scanned() - scanned,
                0,
                "a complete index of {events} events was walked to learn it is complete"
            );
            assert_eq!(store.reads() - reads, 2, "the newest row and its index row");
        }
    }

    /// A backfill the process died in is finished by the next start: it
    /// writes in id order, so the newest row is the last one it reaches.
    #[test]
    fn a_backfill_that_stopped_half_way_is_finished() {
        let dir = TempDir::new().unwrap();
        let store = FjallStore::open(dir.path()).unwrap();
        unindexed(&store, 1, &["!a:example.org"; 4]);
        for stream_id in [1_u64, 2] {
            store
                .put(
                    &spindle_core::keys::room_stream("!a:example.org", stream_id),
                    &0_i64.to_be_bytes(),
                )
                .unwrap();
        }
        assert_eq!(
            backfill_room_stream_index(&store, highest_stream_row(&store).unwrap()).unwrap(),
            2
        );
    }

    /// A slice stops at the position the sync will hand back.
    ///
    /// The index is written by the append; the watermark is what `/sync`
    /// reports. Those move apart whenever an id is allocated and not yet
    /// committed, so the room's rows can legitimately run past the position
    /// this response is allowed to describe. Delivering one of them anyway
    /// puts an event above the `next_batch` the client is about to be given,
    /// and the client is sent it a second time on its next request.
    ///
    /// Written against the index directly rather than through two racing
    /// appends: the gap between the two numbers is the *point*, and a test
    /// that has to provoke a race to open it would be testing the scheduler.
    #[test]
    fn a_slice_stops_at_the_position_it_was_given() {
        let dir = TempDir::new().unwrap();
        let store = std::sync::Arc::new(FjallStore::open(dir.path()).unwrap());
        let room = "!a:example.org";
        for (stream_id, li) in [(1u64, 10i64), (2, 11), (3, 12)] {
            store
                .put(
                    &spindle_core::keys::room_stream(room, stream_id),
                    &li.to_be_bytes(),
                )
                .unwrap();
        }
        let rooms = super::Rooms::new(std::sync::Arc::clone(&store), "example.org");

        assert_eq!(rooms.room_slice(room, 0, 3).unwrap(), vec![10, 11, 12]);
        assert_eq!(
            rooms.room_slice(room, 0, 2).unwrap(),
            vec![10, 11],
            "the third row is above the position this sync may describe"
        );
        assert_eq!(rooms.room_slice(room, 1, 2).unwrap(), vec![11]);
    }

    /// Run `write` and stop it as it starts to index the membership it has
    /// just stored, then say what position a sync would answer with there.
    ///
    /// Indexing a membership starts by taking the `departures` lock, so
    /// holding it stops the writer at that point, with no race to win.
    fn position_while_indexing(
        rooms: &super::Rooms,
        store: &FjallStore,
        stream_id: u64,
        write: impl FnOnce() + Send,
    ) -> u64 {
        std::thread::scope(|scope| {
            let held = rooms.departures.lock().unwrap();
            let writer = scope.spawn(write);
            let waiting = std::time::Instant::now();
            while store
                .get(&spindle_core::keys::stream(stream_id))
                .unwrap()
                .is_none()
            {
                assert!(waiting.elapsed().as_secs() < 30, "nothing was stored");
                std::thread::yield_now();
            }
            // Stored. Time for a writer that would publish it already.
            std::thread::sleep(std::time::Duration::from_millis(100));
            let position = rooms.stream_position();
            drop(held);
            writer.join().unwrap();
            position
        })
    }

    fn signing_key() -> ruma::signatures::Ed25519KeyPair {
        let document = ruma::signatures::Ed25519KeyPair::generate();
        ruma::signatures::Ed25519KeyPair::from_der(&document, "0".to_owned()).unwrap()
    }

    fn create_public(rooms: &super::Rooms, key: &ruma::signatures::Ed25519KeyPair) -> String {
        rooms
            .create(
                "@alice:example.org",
                key,
                None,
                None,
                Some("public_chat"),
                &[],
                &[],
                None,
                None,
                None,
                &serde_json::Map::new(),
            )
            .unwrap()
    }

    /// A position covers no part of a room that is still being created. A
    /// sync given one loaded the room half made, went on reading that copy,
    /// and answered with a token past events it had not sent: the client got
    /// the room without its create event and its own join.
    #[test]
    fn a_position_covers_none_of_a_room_still_being_created() {
        let dir = TempDir::new().unwrap();
        let store = std::sync::Arc::new(FjallStore::open(dir.path()).unwrap());
        let rooms = super::Rooms::new(std::sync::Arc::clone(&store), "example.org");
        let key = signing_key();
        // Whether or not a position is set aside for the birth, the first
        // stored event of the room is at one of these two.
        let before = rooms.stream_position();
        let during = position_while_indexing(&rooms, &store, before + 2, || {
            create_public(&rooms, &key);
        });
        assert_eq!(during, before, "a sync was shown part of the room");
        assert!(rooms.stream_position() > before + 2);
    }

    /// Every room with something in a range is among those the stream names
    /// for it, whatever the range, and a range too wide to be worth reading
    /// is answered with "ask them all" and not with a part of it.
    #[test]
    fn the_stream_names_every_room_that_moved() {
        let dir = TempDir::new().unwrap();
        let store = std::sync::Arc::new(FjallStore::open(dir.path()).unwrap());
        let rooms = super::Rooms::new(std::sync::Arc::clone(&store), "example.org");
        let key = signing_key();
        let ids: Vec<String> = (0..4).map(|_| create_public(&rooms, &key)).collect();
        let start = rooms.stream_position();
        for turn in [0, 2, 2, 1, 0, 3] {
            // A position that is nobody's event, as a receipt takes one.
            drop(rooms.reserve_stream_id());
            rooms
                .send(
                    &ids[turn],
                    "@alice:example.org",
                    &key,
                    "m.room.message",
                    &serde_json::json!({ "body": "x" }),
                )
                .unwrap();
        }
        let end = rooms.stream_position();
        for since in start..=end {
            for until in since..=end {
                let moved = rooms.moved_rooms(since, until, 1_000).unwrap().unwrap();
                let asked: std::collections::HashSet<String> = ids
                    .iter()
                    .filter(|id| !rooms.room_slice(id, since, until).unwrap().is_empty())
                    .cloned()
                    .collect();
                assert_eq!(moved, asked, "({since}, {until}]");
            }
        }
        let wide = super::MIN_ROOMS_TO_ASK_THE_STREAM;
        assert!(end > wide as u64 * super::STREAM_ROWS_PER_ROOM_SCAN as u64);
        assert!(rooms.moved_rooms(0, end, wide).unwrap().is_none());
    }

    /// A position covers a join only once the index a sync reads its rooms
    /// from has it. A token handed out in between skips the room.
    #[test]
    fn a_position_covers_no_join_the_index_lacks() {
        let dir = TempDir::new().unwrap();
        let store = std::sync::Arc::new(FjallStore::open(dir.path()).unwrap());
        let rooms = super::Rooms::new(std::sync::Arc::clone(&store), "example.org");
        let (bob, key) = ("@bob:example.org", signing_key());
        let room_id = create_public(&rooms, &key);
        let before = rooms.stream_position();
        let during = position_while_indexing(&rooms, &store, before + 1, || {
            rooms
                .set_membership(&room_id, bob, bob, "join", None, &key)
                .unwrap();
        });
        assert_eq!(during, before, "the position covers an unindexed join");
        assert_eq!(rooms.stream_position(), before + 1);
        assert_eq!(rooms.joined(bob).unwrap(), vec![room_id]);
    }

    /// Settling is inside the same gate. State resolution can move a
    /// membership other than the appended event's own; publishing the
    /// position before re-indexing it would hand out a token covering
    /// the resolution while the index still described the membership it
    /// replaced. Driven through `publish_entry` directly, with the index
    /// first made to disagree with the room's state, so the only writer
    /// that can put it right is the settle under test.
    #[test]
    fn a_position_covers_no_membership_settling_has_not_indexed() {
        let dir = TempDir::new().unwrap();
        let store = std::sync::Arc::new(FjallStore::open(dir.path()).unwrap());
        let rooms = super::Rooms::new(std::sync::Arc::clone(&store), "example.org");
        let (bob, key) = ("@bob:example.org", signing_key());
        let room_id = create_public(&rooms, &key);
        rooms
            .set_membership(&room_id, bob, bob, "join", None, &key)
            .unwrap();
        // The index now disagrees with the state settling reads.
        rooms
            .index_membership(
                &room_id,
                Some(bob),
                &serde_json::json!({ "membership": "leave" }),
                0,
            )
            .unwrap();
        assert!(rooms.joined(bob).unwrap().is_empty());

        let before = rooms.stream_position();
        let stream_id = rooms.stream.allocate();
        assert_eq!(stream_id, before + 1);
        rooms
            .with_room_read(&room_id, |rooms, log| {
                let entry = log.entries().next_back().unwrap();
                let content = serde_json::json!({ "body": "hi" });
                let json = serde_json::json!({ "type": "m.room.message" });
                let tips = std::collections::BTreeSet::new();
                let input = super::PersistInput {
                    event_type: "m.room.message",
                    state_key: None,
                    sender: bob,
                    content: &content,
                    json: &json,
                    transaction: None,
                    before: Some(super::Before {
                        current: None,
                        tips: &tips,
                    }),
                    recovery: None,
                };
                let settling = super::Settling {
                    moved: [super::StateKey::new("m.room.member", bob)]
                        .into_iter()
                        .collect(),
                    changes: Vec::new(),
                    resolved: true,
                };
                std::thread::scope(|scope| {
                    // Indexing starts by taking this lock, so holding it
                    // stops the settle at that point, with no race to win.
                    let held = rooms.departures.lock().unwrap();
                    let writer = scope.spawn(|| {
                        rooms.publish_entry(
                            log,
                            &room_id,
                            &entry,
                            entry.event_id.as_str(),
                            stream_id,
                            &input,
                            &settling,
                            Ok(()),
                        )
                    });
                    std::thread::sleep(std::time::Duration::from_millis(100));
                    assert_eq!(
                        rooms.stream_position(),
                        before,
                        "the position covers a membership settling has not indexed"
                    );
                    drop(held);
                    writer.join().unwrap()
                })
            })
            .unwrap();
        assert_eq!(rooms.stream_position(), before + 1);
        assert_eq!(rooms.joined(bob).unwrap(), vec![room_id]);
    }

    /// A hole above the highest indexed id is filled; the rows below it are
    /// not revisited.
    ///
    /// This is the shape a downgrade leaves behind -- an older binary appends
    /// forward rows and no index rows -- and it is also why the check is
    /// `max` against `max` rather than "is the index empty".
    #[test]
    fn a_gap_left_by_an_older_binary_is_filled() {
        let dir = TempDir::new().unwrap();
        let store = FjallStore::open(dir.path()).unwrap();
        unindexed(&store, 1, &["!a:example.org", "!b:example.org"]);
        assert_eq!(
            backfill_room_stream_index(&store, highest_stream_row(&store).unwrap()).unwrap(),
            2
        );

        unindexed(&store, 3, &["!c:example.org"]);
        assert_eq!(
            backfill_room_stream_index(&store, highest_stream_row(&store).unwrap()).unwrap(),
            1,
            "only the row the older binary missed"
        );
    }

    /// #815: the stream's high-water mark is one seek, not a scan of a
    /// keyspace that holds a row for every event the server has stored.
    #[test]
    fn finding_the_highest_stream_row_does_not_read_every_row() {
        let rows_read = |events: u64| {
            let dir = TempDir::new().unwrap();
            let store = FjallStore::open(dir.path()).unwrap();
            unindexed(
                &store,
                1,
                &vec!["!a:example.org"; usize::try_from(events).unwrap()],
            );
            let before = store.scanned();
            assert_eq!(highest_stream_row(&store).unwrap(), events);
            store.scanned() - before
        };
        let small = rows_read(10);
        let large = rows_read(3_000);
        assert_eq!(
            small, large,
            "the rows read grew with the stream: {small} for 10 events, {large} for 3000"
        );
        assert!(large <= 1, "one seek, not {large} rows");
    }

    /// A store whose every read fails, the way a bad block does.
    struct Unreadable;

    impl spindle_store::ReadView for Unreadable {
        fn get(&self, _: &[u8]) -> Result<Option<Vec<u8>>, spindle_store::StoreError> {
            Err(spindle_store::StoreError::Backend("EIO".to_owned()))
        }
        fn scan_prefix(
            &self,
            _: &[u8],
        ) -> Result<Vec<spindle_store::Record>, spindle_store::StoreError> {
            Err(spindle_store::StoreError::Backend("EIO".to_owned()))
        }
        fn scan_from(
            &self,
            _: &[u8],
            _: &[u8],
        ) -> Result<Vec<spindle_store::Record>, spindle_store::StoreError> {
            Err(spindle_store::StoreError::Backend("EIO".to_owned()))
        }
        fn scan_until(
            &self,
            _: &[u8],
            _: &[u8],
            _: &[u8],
        ) -> Result<Vec<spindle_store::Record>, spindle_store::StoreError> {
            Err(spindle_store::StoreError::Backend("EIO".to_owned()))
        }
        fn key_table(&self) -> std::sync::Arc<dyn spindle_core::StateKeyTable> {
            spindle_core::MemStateKeyTable::shared()
        }
    }

    /// #815: a read that fails is not a position of zero. A counter resumed
    /// below ids already on disk re-issues them and overwrites the entries
    /// they point at, so recovery has to stop the start.
    #[test]
    fn a_failed_read_stops_recovery_instead_of_resuming_at_zero() {
        assert!(highest_stream_row(&Unreadable).is_err());
        assert!(highest_stream_id(&Unreadable, 0).is_err());
        assert!(super::read_stream_checkpoint(&Unreadable).is_err());
    }

    /// Every counter drawer still floors the resumed position, now that they
    /// are read by streaming.
    #[test]
    fn every_drawer_still_sets_the_floor() {
        use spindle_core::keys::{KEY_SCHEMA_VERSION, Keyspace};
        let dir = TempDir::new().unwrap();
        let store = FjallStore::open(dir.path()).unwrap();
        assert_eq!(highest_stream_id(&store, 0).unwrap(), 0);

        // A pending to-device sequence, key ends in it.
        let mut key = vec![KEY_SCHEMA_VERSION, Keyspace::ToDevice as u8, 1, 2, 3];
        key.extend_from_slice(&700_u64.to_be_bytes());
        store.put(&key, b"x").unwrap();
        assert_eq!(highest_stream_id(&store, 0).unwrap(), 700);

        // A device-list watermark, in the value.
        let mut key = spindle_core::keys::device_list_change_prefix();
        key.extend_from_slice(b"@u:example.org");
        store.put(&key, &900_u64.to_be_bytes()).unwrap();
        assert_eq!(highest_stream_id(&store, 0).unwrap(), 900);

        // An audit record, key ends in it.
        store
            .put(&spindle_core::keys::audit_entry(950), b"{}")
            .unwrap();
        assert_eq!(highest_stream_id(&store, 0).unwrap(), 950);

        // The stream's own high-water mark outranks them when it is higher.
        assert_eq!(highest_stream_id(&store, 1_000).unwrap(), 1_000);
    }

    /// Device-list watermarks for `rows` users, at positions `1..=rows`:
    /// a drawer with no stream rows, sized by the user base.
    fn drawer_rows(store: &FjallStore, rows: u64) {
        let batch: Vec<_> = (0..rows)
            .map(|row| {
                (
                    spindle_core::keys::device_list_change(&format!("@user{row}:example.org")),
                    (row + 1).to_be_bytes().to_vec(),
                )
            })
            .collect();
        store
            .commit(&batch, spindle_store::Durability::Relaxed)
            .unwrap();
    }

    /// A store with no lease is scanned once and leased; every start
    /// after that resumes from the lease and reads no drawer rows,
    /// however many the server's users have left there. The count is
    /// the claim, in the shape of
    /// `finding_the_highest_stream_row_does_not_read_every_row`.
    #[test]
    fn a_leased_start_does_not_scan_the_drawers() {
        let dir = TempDir::new().unwrap();
        let store = std::sync::Arc::new(FjallStore::open(dir.path()).unwrap());
        drawer_rows(&store, 3_000);

        // The first start has no lease to trust: it scans, resumes above
        // the drawer, and establishes the lease a lease ahead of it.
        let before = store.scanned();
        let rooms = super::Rooms::new(std::sync::Arc::clone(&store), "example.org");
        assert_eq!(rooms.stream_position(), 3_000);
        assert!(
            store.scanned() - before >= 3_000,
            "the unleased start read {} rows",
            store.scanned() - before
        );
        drop(rooms);

        // The second resumes from the lease alone.
        let before = store.scanned();
        let rooms = super::Rooms::new(std::sync::Arc::clone(&store), "example.org");
        assert_eq!(rooms.stream_position(), 3_000 + super::CHECKPOINT_LEASE);
        let scanned = store.scanned() - before;
        assert!(
            scanned <= 2,
            "the leased start scanned {scanned} rows of a 3,000-row drawer"
        );

        // Allocation past the lease extends it before handing the
        // position out, so the next start is still covered.
        let write = rooms.reserve_stream_id();
        assert_eq!(write.id(), 3_001 + super::CHECKPOINT_LEASE);
        drop(write);
        drop(rooms);
        let before = store.scanned();
        let rooms = super::Rooms::new(std::sync::Arc::clone(&store), "example.org");
        assert!(rooms.stream_position() >= 3_001 + super::CHECKPOINT_LEASE);
        assert!(store.scanned() - before <= 2);
    }

    /// A checkpoint that disagrees with the lease is a store another
    /// binary wrote to since the lease was established. Its allocations
    /// were not lease-bound, so the proof is not trusted and the
    /// drawers are scanned again.
    #[test]
    fn a_checkpoint_that_disagrees_with_the_lease_rescans() {
        let dir = TempDir::new().unwrap();
        let store = std::sync::Arc::new(FjallStore::open(dir.path()).unwrap());
        drawer_rows(&store, 3_000);
        drop(super::Rooms::new(
            std::sync::Arc::clone(&store),
            "example.org",
        ));

        // Another binary: it moved the checkpoint and left a drawer row
        // above the lease, and wrote no lease row of its own.
        let lease = 3_000 + super::CHECKPOINT_LEASE;
        store
            .put(
                &spindle_core::keys::stream_checkpoint(),
                (lease + 5_000).to_be_bytes().as_slice(),
            )
            .unwrap();
        store
            .put(
                &spindle_core::keys::device_list_change("@late:example.org"),
                (lease + 4_000).to_be_bytes().as_slice(),
            )
            .unwrap();

        let before = store.scanned();
        let rooms = super::Rooms::new(std::sync::Arc::clone(&store), "example.org");
        assert_eq!(rooms.stream_position(), lease + 5_000);
        assert!(
            store.scanned() - before >= 3_000,
            "the disagreeing start read {} rows",
            store.scanned() - before
        );
    }

    /// No position is handed out above the durable lease: allocation
    /// extends it first, and the checkpoint row moves with it, so the
    /// two never disagree about a floor this binary wrote.
    #[test]
    fn allocation_never_hands_out_above_the_lease() {
        let dir = TempDir::new().unwrap();
        let store = std::sync::Arc::new(FjallStore::open(dir.path()).unwrap());
        let rooms = super::Rooms::new(std::sync::Arc::clone(&store), "example.org");
        let mut last = 0;
        for _ in 0..super::CHECKPOINT_LEASE + 5 {
            let write = rooms.reserve_stream_id();
            last = write.id();
            drop(write);
        }
        let lease = super::read_stream_lease(store.as_ref())
            .unwrap()
            .expect("the lease is established");
        assert!(lease >= last, "lease {lease} below handed-out {last}");
        assert_eq!(
            super::read_stream_checkpoint(store.as_ref()).unwrap(),
            lease
        );
    }
}

#[cfg(test)]
mod membership_index_tests {
    use std::sync::Arc;

    use spindle_core::keys::{Keyspace, user_room};
    use spindle_store::{FjallStore, Store};
    use tempfile::TempDir;

    use super::Rooms;

    /// `/joined_rooms` must list only rooms the user is *in*. No endpoint can
    /// produce a membership other than `join` yet, so the row is written
    /// directly here — the reader has to be right before the writer that
    /// exercises it exists, or leaving a room would silently keep it in the
    /// list. Delete this in favour of an end-to-end leave once there is a
    /// `/leave` endpoint.
    #[test]
    fn a_room_the_user_left_is_not_a_room_they_are_in() {
        let dir = TempDir::new().unwrap();
        let store = Arc::new(FjallStore::open(dir.path()).unwrap());
        let rooms = Rooms::new(Arc::clone(&store), "example.org");
        let user = "@alice:example.org";

        for (room, membership) in [
            ("!stayed:example.org", "join"),
            ("!left:example.org", "leave"),
            ("!banned:example.org", "ban"),
            ("!invited:example.org", "invite"),
        ] {
            store
                .put(
                    &user_room(Keyspace::Membership, user, room),
                    membership.as_bytes(),
                )
                .unwrap();
        }

        assert_eq!(
            rooms.joined(user).unwrap(),
            vec!["!stayed:example.org".to_owned()]
        );
    }
}

#[cfg(test)]
mod room_version_tests {
    use std::sync::Arc;

    use ruma::RoomVersionId;
    use spindle_store::FjallStore;
    use tempfile::TempDir;

    use super::{RoomError, Rooms, version_in};

    fn rooms() -> (TempDir, Arc<FjallStore>, Rooms) {
        let dir = TempDir::new().unwrap();
        let store = Arc::new(FjallStore::open(dir.path()).unwrap());
        let rooms = Rooms::new(Arc::clone(&store), "example.org");
        (dir, store, rooms)
    }

    fn key() -> ruma::signatures::Ed25519KeyPair {
        let document = ruma::signatures::Ed25519KeyPair::generate();
        ruma::signatures::Ed25519KeyPair::from_der(&document, "0".to_owned()).unwrap()
    }

    /// A version this server does not advertise is refused, not substituted.
    ///
    /// The point is the *refusal*: `create` previously ignored the
    /// requested version entirely and stamped its own default, so a client
    /// asking for one version and receiving another was told it had
    /// succeeded. A lie a client cannot detect until something that depends
    /// on the version fails is worse than an error it can handle.
    #[test]
    fn a_power_level_may_be_a_string_the_way_ruma_reads_one() {
        use serde_json::json;
        for (value, expected) in [
            (json!(50), Some(50)),
            (json!(-5), Some(-5)),
            (json!("50"), Some(50)),
            (json!(" 100 "), Some(100)),
            (json!("+7"), Some(7)),
            (json!("-7"), Some(-7)),
            (json!("+-7"), None),
            (json!("9007199254740992"), None),
            (json!("1.5"), None),
            (json!(1.5), None),
            (json!("fifty"), None),
            (json!(null), None),
        ] {
            assert_eq!(super::power_level(&value), expected, "{value}");
        }
    }

    #[test]
    fn creating_a_room_at_an_unadvertised_version_is_refused() {
        let (_dir, _store, rooms) = rooms();
        let key = key();
        let unsupported: Vec<_> = ["1", "5", "6", "9", "10", "13"]
            .into_iter()
            .filter(|version| !crate::surface::supports_room_version(version))
            .collect();
        assert!(
            !unsupported.is_empty(),
            "the legacy-version refusal fixture needs a newer candidate"
        );
        for unsupported in unsupported {
            let result = rooms.create(
                "@alice:example.org",
                &key,
                None,
                None,
                None,
                &[],
                &[],
                Some(unsupported),
                None,
                None,
                &serde_json::Map::new(),
            );
            assert!(
                matches!(result, Err(RoomError::UnsupportedVersion(ref named)) if named == unsupported),
                "v{unsupported} was not refused: {result:?}",
            );
        }
    }

    /// The one advertised version is accepted, and lands in the room.
    #[test]
    fn creating_a_room_at_an_advertised_version_is_accepted() {
        let (_dir, _store, rooms) = rooms();
        let key = key();
        let room_id = rooms
            .create(
                "@alice:example.org",
                &key,
                None,
                None,
                None,
                &[],
                &[],
                Some("11"),
                None,
                None,
                &serde_json::Map::new(),
            )
            .expect("v11 is advertised and must be accepted");
        assert_eq!(rooms.room_version(&room_id).unwrap(), RoomVersionId::V11);
    }

    /// An append resolves the room's version from a cold cache.
    ///
    /// `build_event` now takes the signing version from the room rather
    /// than from the `ROOM_VERSION` constant, because event IDs are
    /// version-dependent -- signing a v12 room's event under v11 rules
    /// mints an ID the rest of that room will not recognise. That is the
    /// same defect `make_join` had (#201): a statement about a room made
    /// without reading the room.
    ///
    /// **This test does not prove that change**, and cannot yet: only v11
    /// is advertised, so the constant and the room's version are the same
    /// value, and reverting `build_event` to the constant leaves every
    /// test here green. What it does prove is the part that can fail
    /// today -- that the lookup works from a cold cache (a second `Rooms`
    /// over the same store), rather than deadlocking on the re-entrant
    /// `open` lock the way the first version of this lookup did.
    ///
    /// Real coverage for the signing version arrives with the second
    /// advertised version, and belongs in that slice.
    #[test]
    fn an_append_resolves_the_rooms_version_from_a_cold_cache() {
        let (_dir, store, rooms) = rooms();
        let key = key();
        let room_id = rooms
            .create(
                "@alice:example.org",
                &key,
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

        let restarted = Rooms::new(store, "example.org");
        let event_id = restarted
            .send(
                &room_id,
                "@alice:example.org",
                &key,
                "m.room.message",
                &serde_json::json!({ "msgtype": "m.text", "body": "hello" }),
            )
            .expect("a cold cache must resolve the room's version, not deadlock or guess");

        // v11 event IDs are URL-safe-base64 reference hashes behind `$`.
        assert!(event_id.starts_with('$'), "unexpected event id: {event_id}");
        assert_eq!(
            restarted.room_version(&room_id).unwrap(),
            RoomVersionId::V11
        );
    }

    /// MSC4291: a v12 room's ID is its create event's hash.
    ///
    /// This is the CVE-2025-54315 fix. A room ID nobody can name without
    /// producing the event that hashes to it cannot be claimed by
    /// assertion, which is what made room hijacking possible when the ID
    /// was an unrelated random string the create event merely mentioned.
    #[test]
    fn a_v12_rooms_id_is_its_create_events_hash() {
        let (_dir, _store, rooms) = rooms();
        let key = key();
        let room_id = rooms
            .create(
                "@alice:example.org",
                &key,
                None,
                None,
                None,
                &[],
                &[],
                Some("12"),
                None,
                None,
                &serde_json::Map::new(),
            )
            .expect("v12 is advertised");

        let create = rooms
            .state(&room_id)
            .unwrap()
            .into_iter()
            .find(|event| event["type"] == "m.room.create")
            .expect("every room has a create event");
        let event_id = create["event_id"].as_str().unwrap();

        assert_eq!(
            room_id,
            format!("!{}", event_id.strip_prefix('$').unwrap()),
            "the room ID must be the create event's hash",
        );
        assert!(
            !room_id.contains(':'),
            "MSC4291 drops the server suffix: {room_id}",
        );
    }

    /// MSC4291: the create event does not name the room it creates.
    ///
    /// Naming it would be circular -- the ID is computed from these very
    /// bytes. MSC4289 likewise drops `creator`, because the event's own
    /// sender is the creator.
    #[test]
    fn a_v12_create_event_names_neither_the_room_nor_the_creator() {
        let (_dir, _store, rooms) = rooms();
        let key = key();
        let room_id = rooms
            .create(
                "@alice:example.org",
                &key,
                None,
                None,
                None,
                &[],
                &[],
                Some("12"),
                None,
                None,
                &serde_json::Map::new(),
            )
            .unwrap();
        let create = rooms
            .state(&room_id)
            .unwrap()
            .into_iter()
            .find(|event| event["type"] == "m.room.create")
            .unwrap();

        assert!(
            create.get("room_id").is_none(),
            "a v12 create event carries no room_id: {create}",
        );
        assert!(
            create["content"].get("creator").is_none(),
            "MSC4289 drops content.creator: {}",
            create["content"],
        );
        assert_eq!(create["sender"], "@alice:example.org");
    }

    /// v11 keeps the shape it has always had.
    ///
    /// The v12 work is additive: it must not quietly restyle every room
    /// this server has already created, whose IDs are stored, cited by
    /// peers, and bookmarked by clients.
    #[test]
    fn a_v11_room_keeps_its_server_suffix_and_its_create_fields() {
        let (_dir, _store, rooms) = rooms();
        let key = key();
        let room_id = rooms
            .create(
                "@alice:example.org",
                &key,
                None,
                None,
                None,
                &[],
                &[],
                Some("11"),
                None,
                None,
                &serde_json::Map::new(),
            )
            .unwrap();
        assert!(room_id.ends_with(":example.org"), "{room_id}");

        let create = rooms
            .state(&room_id)
            .unwrap()
            .into_iter()
            .find(|event| event["type"] == "m.room.create")
            .unwrap();
        assert_eq!(create["room_id"], room_id.as_str());
        assert_eq!(create["content"]["creator"], "@alice:example.org");
    }

    /// A v12 room takes appends, not just a create event.
    ///
    /// The create event is the interesting one, so it is the easy one to
    /// get right alone -- and a room nobody can speak in is not a room.
    #[test]
    fn a_v12_room_accepts_events_after_its_create() {
        let (_dir, _store, rooms) = rooms();
        let key = key();
        let room_id = rooms
            .create(
                "@alice:example.org",
                &key,
                None,
                None,
                None,
                &[],
                &[],
                Some("12"),
                None,
                None,
                &serde_json::Map::new(),
            )
            .unwrap();
        let event_id = rooms
            .send(
                &room_id,
                "@alice:example.org",
                &key,
                "m.room.message",
                &serde_json::json!({ "msgtype": "m.text", "body": "hello" }),
            )
            .expect("a v12 room must accept messages");
        assert!(event_id.starts_with('$'));
        assert_eq!(rooms.room_version(&room_id).unwrap(), RoomVersionId::V12);
    }

    /// A create event with no `room_version` is a v1 room, per the spec.
    ///
    /// Substituting this server's own default would be the wrong answer for
    /// the case that produces it: a room federated from a server old enough
    /// to omit the field. Guessing there applies one version's rules to
    /// another version's room.
    #[test]
    fn a_create_event_naming_no_version_is_v1() {
        let content = serde_json::json!({ "creator": "@alice:example.org" });
        assert_eq!(version_in(&content).unwrap(), RoomVersionId::V1);
    }

    #[test]
    fn a_create_event_naming_a_version_is_that_version() {
        for named in ["1", "10", "11", "12"] {
            let content = serde_json::json!({ "room_version": named });
            assert_eq!(
                version_in(&content).unwrap(),
                RoomVersionId::try_from(named).unwrap(),
                "{named} did not round-trip",
            );
        }
    }

    /// The room this server creates records the version it was created at,
    /// and reading it back gives that version rather than a constant.
    ///
    /// This is the property the whole slice rests on: the create event is
    /// written with a version, so every later question about the room can be
    /// answered from the room instead of from a module constant.
    #[test]
    fn a_created_room_reports_the_version_it_was_created_at() {
        let (_dir, _store, rooms) = rooms();
        let key = key();
        let room_id = rooms
            .create(
                "@alice:example.org",
                &key,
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

        assert_eq!(
            rooms.room_version(&room_id).unwrap(),
            RoomVersionId::try_from(super::ROOM_VERSION).unwrap(),
        );
        // Cached, and the cached answer is the same answer.
        assert_eq!(
            rooms.room_version(&room_id).unwrap(),
            RoomVersionId::try_from(super::ROOM_VERSION).unwrap(),
        );
    }

    /// The lookup is cached, and the cache must not answer for a room that
    /// does not exist -- an unknown room is an error, not a default.
    #[test]
    fn an_unknown_room_has_no_version_to_report() {
        let (_dir, _store, rooms) = rooms();
        assert!(rooms.room_version("!nonexistent:example.org").is_err());
    }

    /// An append into a room this process has not seen before must not
    /// deadlock on the version lookup.
    ///
    /// The first version of this change called `Rooms::rules` from
    /// `authorize`. `authorize` runs inside `with_room`, holding the `open`
    /// lock; `rules` reaches the create event through `state_event`, which
    /// takes that same lock. `std::sync::Mutex` is not reentrant, so it
    /// hung -- and it hung at 0% CPU rather than failing, which is the worst
    /// way for a bug to present.
    ///
    /// **The second `Rooms` is the entire test.** Creating a room populates
    /// the version cache while no lock is held, because `create` builds its
    /// log locally rather than through `with_room`. Any append that follows
    /// in the same process is then a cache hit and never reaches
    /// `state_event`, so it cannot deadlock. The first attempt at this test
    /// did exactly that and passed against the bug.
    ///
    /// What deadlocks is a **cold cache at an append inside the lock**: a
    /// restarted server, or a room this process did not create. That is what
    /// the federation invite tests were doing when they hung, and a fresh
    /// `Rooms` over the same store is the smallest way to reproduce it.
    #[test]
    fn an_append_with_a_cold_version_cache_does_not_deadlock() {
        let (_dir, store, rooms) = rooms();
        let key = key();
        let room_id = rooms
            .create(
                "@alice:example.org",
                &key,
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

        // Same store, empty caches -- the state a server comes back up in.
        let restarted = Rooms::new(store, "example.org");
        restarted
            .send(
                &room_id,
                "@alice:example.org",
                &key,
                "m.room.message",
                &serde_json::json!({ "msgtype": "m.text", "body": "hello" }),
            )
            .expect("an append with a cold cache must not hang or fail");
    }

    /// #738: a `Strict` refusal reaching the live path is a server bug, not
    /// a fork to wait out. It was answered 503 "retry", which a client
    /// obeys forever because no retry folds the fork.
    #[test]
    fn a_strict_refusal_is_a_bug_not_a_retryable_outage() {
        let error = Rooms::append_error(&spindle_core::AppendError::NeedsStateResolution {
            key: spindle_core::StateKey::new("m.room.topic", ""),
            candidates: Vec::new(),
        });
        assert_eq!(
            crate::routes::room_error(error).status,
            axum::http::StatusCode::INTERNAL_SERVER_ERROR
        );
    }
}

/// The `m.room.create` content: what the server decides, plus what the client
/// asked for, with the server's keys winning.
///
/// `creation_content` is how a client says what *kind* of room this is --
/// `type: "m.space"` above all -- and how it sets `m.federate`.
///
/// Two keys are the server's, and are written *after* the client's so a client
/// cannot claim them:
///
/// - **`room_version`**, negotiated and refused-rather-than-substituted by the
///   caller. A client that could set it here would be describing a room that
///   is not the one being built.
/// - **`creator`**, which before v12 is an authorization input. A client that
///   could set it would be handing itself somebody else's privileges.
///
/// Winning silently rather than refusing is deliberate: the spec says the
/// server should ignore these keys, and a client echoing back the same
/// `room_version` it already asked for in the outer field is not doing
/// anything wrong.
fn build_create_content(
    version: &str,
    creator: &str,
    privileges_creators: bool,
    supplied: Option<&serde_json::Map<String, Value>>,
) -> Value {
    let reserved = if privileges_creators {
        serde_json::json!({ "room_version": version })
    } else {
        serde_json::json!({ "room_version": version, "creator": creator })
    };
    let Some(supplied) = supplied else {
        return reserved;
    };
    let mut content = supplied.clone();
    if let Value::Object(reserved) = reserved {
        content.extend(reserved);
    }
    Value::Object(content)
}

/// The state the rest of the spec's preset table writes, beyond the join
/// rule. Without these events a client falls back to the spec's defaults,
/// which is not what Synapse writes, so the same room showed different
/// settings on each server (#906). A key the client sets in `initial_state`
/// is left to it, as Synapse does, rather than written twice.
fn preset_state(
    preset: Option<&str>,
    initial_state: &[(String, String, Value)],
) -> Vec<(&'static str, String, Value)> {
    let client_sets = |event_type: &str| {
        initial_state
            .iter()
            .any(|(kind, state_key, _)| kind == event_type && state_key.is_empty())
    };
    let mut events = Vec::new();
    let Some(bundle) = preset.and_then(PresetBundle::of) else {
        return events;
    };
    if !client_sets("m.room.history_visibility") {
        events.push((
            "m.room.history_visibility",
            String::new(),
            serde_json::json!({ "history_visibility": bundle.history_visibility }),
        ));
    }
    if let Some(guest_access) = bundle.guest_access
        && !client_sets("m.room.guest_access")
    {
        events.push((
            "m.room.guest_access",
            String::new(),
            serde_json::json!({ "guest_access": guest_access }),
        ));
    }
    events
}

/// The state a `createRoom` preset writes beyond the join rule, from the
/// spec's preset table.
#[derive(Debug, PartialEq, Eq)]
struct PresetBundle {
    history_visibility: &'static str,
    /// `None` leaves the event out: `forbidden` is what a room without one
    /// means, and Synapse does not write it for `public_chat`.
    guest_access: Option<&'static str>,
}

impl PresetBundle {
    /// The bundle of a preset the spec names. An unknown preset gets none,
    /// so a room is never given settings that nobody asked for.
    fn of(preset: &str) -> Option<Self> {
        match preset {
            "private_chat" | "trusted_private_chat" => Some(Self {
                history_visibility: "shared",
                guest_access: Some("can_join"),
            }),
            "public_chat" => Some(Self {
                history_visibility: "shared",
                guest_access: None,
            }),
            _ => None,
        }
    }
}

/// `supplied` with `invitees` named as additional creators (MSC4289).
///
/// Keeps whatever the request already named, and never repeats a name: a
/// creator who invites themself or lists the same user twice gets one
/// entry, because the auth rules read the array and a duplicate is not
/// obviously harmless to every implementation of them.
fn with_additional_creators(
    supplied: Option<&serde_json::Map<String, Value>>,
    creator: &str,
    invitees: &[String],
) -> Option<serde_json::Map<String, Value>> {
    if invitees.is_empty() {
        return supplied.cloned();
    }
    let mut content = supplied.cloned().unwrap_or_default();
    let mut creators: Vec<Value> = content
        .get("additional_creators")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    for invitee in invitees {
        if invitee != creator
            && !creators
                .iter()
                .any(|named| named.as_str() == Some(invitee.as_str()))
        {
            creators.push(Value::String(invitee.clone()));
        }
    }
    content.insert("additional_creators".to_owned(), Value::Array(creators));
    Some(content)
}

/// The `m.room.power_levels` content a new room is born with.
///
/// The spec's defaults, then what the request asked for on top -- and the
/// request is load-bearing for `MatrixRTC` (#40). A fresh room's
/// `state_default` is 50, so at the defaults nobody but the creator may
/// write the per-device call membership Element Call keeps in state
/// (`org.matrix.msc3401.call.member`, keyed `_@user:server_DEVICE…`). The
/// reference clients do not expect the server to know that: Element X
/// sends `power_level_content_override` naming that type at 0 on every
/// room it creates, and its DMs use `trusted_private_chat`, the preset
/// that makes the other party as powerful as the creator. Honouring both
/// is what "default power levels correct for a call" means on the server;
/// the defaults themselves stay the spec's, and MSC4196 keeps it that way
/// by riding its slot event in `initial_state` for the same reason.
///
/// The override is applied a key at a time, which is how the spec's
/// "applied on top of the generated content" reads and how Synapse does
/// it: a client that sends `events` sends the whole map it wants. Two
/// rules keep the result one the auth rules will accept. Before v12, a
/// `users` map that drops the creator is refused rather than honoured,
/// because the creator sends this event and would be locking themself out
/// of the room they are creating. From v12 the creators are struck from
/// `users` however they got there -- MSC4289 forbids naming them, and a
/// client whose habit is `users: { self: 100 }` should get its room, not
/// a refusal citing a rule it has never heard of.
fn power_levels_content(
    creator: &str,
    create_content: &Value,
    privileges_creators: bool,
    trusted_invitees: &[String],
    supplied: Option<&serde_json::Map<String, Value>>,
) -> Result<Value, RoomError> {
    let mut users = serde_json::Map::new();
    if !privileges_creators {
        users.insert(creator.to_owned(), serde_json::json!(100));
        for invitee in trusted_invitees {
            users.insert(invitee.clone(), serde_json::json!(100));
        }
    }
    let mut content = serde_json::json!({
        "users": users,
        "users_default": 0,
        "events_default": 0,
        "state_default": 50,
        "ban": 50, "kick": 50, "redact": 50, "invite": 0,
    });
    if let Some(supplied) = supplied {
        if !privileges_creators
            && let Some(named) = supplied.get("users").and_then(Value::as_object)
            && !named.contains_key(creator)
        {
            return Err(RoomError::InvalidPowerLevels(format!(
                "`users` does not name the creator {creator}"
            )));
        }
        if let Value::Object(content) = &mut content {
            content.extend(
                supplied
                    .iter()
                    .map(|(key, value)| (key.clone(), value.clone())),
            );
        }
    }
    if privileges_creators && let Some(users) = content["users"].as_object_mut() {
        users.remove(creator);
        let additional = create_content["additional_creators"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect::<Vec<_>>();
        for named in additional {
            users.remove(&named);
        }
    }
    Ok(content)
}

#[cfg(test)]
mod cold_registry_tests {
    use super::*;
    use spindle_core::MemStateKeyTable;
    use std::sync::mpsc;
    use std::time::Duration;

    fn rooms() -> (tempfile::TempDir, Arc<Rooms>) {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(FjallStore::open(dir.path()).unwrap());
        let rooms = Arc::new(Rooms::new(store, "test"));
        (dir, rooms)
    }

    #[test]
    fn blocked_cold_load_does_not_block_an_unrelated_warm_room() {
        let (_dir, rooms) = rooms();
        rooms
            .room_or_load("!warm:test", || {
                Ok(RoomLog::new(MemStateKeyTable::shared()))
            })
            .unwrap();
        let (entered, inside) = mpsc::channel();
        let (release, held) = mpsc::channel();
        let cold = Arc::clone(&rooms);
        let thread = std::thread::spawn(move || {
            cold.room_or_load("!cold:test", || {
                entered.send(()).unwrap();
                held.recv().unwrap();
                Ok(RoomLog::new(MemStateKeyTable::shared()))
            })
            .unwrap()
        });
        inside.recv_timeout(Duration::from_secs(2)).unwrap();
        let warm = Arc::clone(&rooms);
        let (done, result) = mpsc::channel();
        let reader = std::thread::spawn(move || {
            warm.room("!warm:test").unwrap();
            done.send(()).unwrap();
        });
        let progressed = result.recv_timeout(Duration::from_secs(2));
        release.send(()).unwrap();
        thread.join().unwrap();
        reader.join().unwrap();
        assert!(
            progressed.is_ok(),
            "warm room blocked behind unrelated cold I/O"
        );
    }

    /// A cold room is loaded once however many callers want it at once:
    /// the second waits for the first's load and is handed the same lock.
    #[test]
    fn concurrent_cold_loads_of_one_room_share_one_load() {
        let (_dir, rooms) = rooms();
        let (entered, inside) = mpsc::channel();
        let (release, held) = mpsc::channel();
        let first = Arc::clone(&rooms);
        let leader = std::thread::spawn(move || {
            first
                .room_or_load("!same:test", || {
                    entered.send(()).unwrap();
                    held.recv().unwrap();
                    Ok(RoomLog::new(MemStateKeyTable::shared()))
                })
                .unwrap()
        });
        inside.recv_timeout(Duration::from_secs(2)).unwrap();
        let second_loads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (done, finished) = mpsc::channel();
        let second = Arc::clone(&rooms);
        let counted = Arc::clone(&second_loads);
        let follower = std::thread::spawn(move || {
            let room = second
                .room_or_load("!same:test", || {
                    counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    Ok(RoomLog::new(MemStateKeyTable::shared()))
                })
                .unwrap();
            done.send(()).unwrap();
            room
        });
        assert!(
            finished.recv_timeout(Duration::from_millis(200)).is_err(),
            "the second caller waits for the load in flight"
        );
        release.send(()).unwrap();
        let first_room = leader.join().unwrap();
        let second_room = follower.join().unwrap();
        assert!(Arc::ptr_eq(&first_room, &second_room));
        assert_eq!(
            second_loads.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "the room was loaded once"
        );
        assert!(rooms.loading.lock().unwrap().is_empty());
    }

    /// A load that fails, or panics, releases its waiters to load for
    /// themselves rather than handing them its failure or stranding them.
    #[test]
    fn a_failed_or_panicked_cold_load_lets_a_waiter_load() {
        for panics in [false, true] {
            let (_dir, rooms) = rooms();
            let (entered, inside) = mpsc::channel();
            let (release, held) = mpsc::channel::<()>();
            let first = Arc::clone(&rooms);
            let leader = std::thread::spawn(move || {
                first.room_or_load("!flaky:test", || {
                    entered.send(()).unwrap();
                    held.recv().unwrap();
                    assert!(!panics, "the leader's load panicked");
                    Err(RoomError::UnknownRoom("!flaky:test".to_owned()))
                })
            });
            inside.recv_timeout(Duration::from_secs(2)).unwrap();
            let second = Arc::clone(&rooms);
            let follower = std::thread::spawn(move || {
                second.room_or_load("!flaky:test", || {
                    let mut log = RoomLog::new(MemStateKeyTable::shared());
                    log.append_local("$second", None).unwrap();
                    Ok(log)
                })
            });
            std::thread::sleep(Duration::from_millis(50));
            release.send(()).unwrap();
            let first_outcome = leader.join();
            if panics {
                assert!(first_outcome.is_err());
            } else {
                assert!(matches!(
                    first_outcome.unwrap(),
                    Err(RoomError::UnknownRoom(_))
                ));
            }
            let room = follower.join().unwrap().unwrap();
            assert_eq!(room.read().unwrap().len(), 1);
            assert!(Arc::ptr_eq(&room, &rooms.resident("!flaky:test").unwrap()));
            assert!(rooms.loading.lock().unwrap().is_empty());
        }
    }

    /// Publication never replaces a lock already in the registry: a room
    /// another path installed while this load ran keeps its lock and what
    /// was appended through it.
    #[test]
    fn cold_load_publication_keeps_the_canonical_arc_and_its_appends() {
        let (_dir, rooms) = rooms();
        let (entered, inside) = mpsc::channel();
        let (release, held) = mpsc::channel();
        let first = Arc::clone(&rooms);
        let thread = std::thread::spawn(move || {
            first
                .room_or_load("!same:test", || {
                    entered.send(()).unwrap();
                    held.recv().unwrap();
                    Ok(RoomLog::new(MemStateKeyTable::shared()))
                })
                .unwrap()
        });
        inside.recv_timeout(Duration::from_secs(2)).unwrap();
        let published = Arc::new(RwLock::new(RoomLog::new(MemStateKeyTable::shared())));
        rooms
            .open
            .write()
            .unwrap()
            .insert("!same:test".to_owned(), rooms.slot(Arc::clone(&published)));
        published
            .write()
            .unwrap()
            .append_local("$new", None)
            .unwrap();
        release.send(()).unwrap();
        let late = thread.join().unwrap();
        assert!(Arc::ptr_eq(&published, &late));
        assert_eq!(late.read().unwrap().len(), 1);
        assert_eq!(
            late.read()
                .unwrap()
                .entries()
                .next_back()
                .unwrap()
                .event_id
                .as_str(),
            "$new"
        );
    }
}

#[cfg(test)]
mod warm_order_tests {
    use super::{WARM_FIRST_ENTRIES, sort_for_warming};

    /// The rooms that can set the warm-up's length start it, largest
    /// first, whatever their activity; every other room keeps the
    /// newest-activity order a client's room list has.
    #[test]
    fn large_rooms_are_warmed_first_and_the_rest_by_activity() {
        let large = WARM_FIRST_ENTRIES;
        let mut rooms = vec![
            ("!busy-small".to_owned(), 900, 40),
            ("!quiet-huge".to_owned(), 1, large * 9),
            ("!idle-small".to_owned(), 10, 5),
            ("!busy-large".to_owned(), 800, large),
            ("!mid".to_owned(), 500, large - 1),
        ];
        sort_for_warming(&mut rooms);
        let order: Vec<&str> = rooms.iter().map(|room| room.0.as_str()).collect();
        assert_eq!(
            order,
            [
                "!quiet-huge",
                "!busy-large",
                "!busy-small",
                "!mid",
                "!idle-small"
            ]
        );
    }
}

#[cfg(test)]
mod hero_order_tests {
    use super::{Hero, keep_earliest};

    #[test]
    fn the_heroes_are_the_six_members_who_came_first() {
        let mut kept = Vec::new();
        for li in [9, 3, 8, 1, 7, 6, 2, 5, 4] {
            keep_earliest(&mut kept, li, || Hero {
                user_id: format!("@{li}:x"),
                displayname: None,
                avatar_url: None,
            });
        }
        let mut order: Vec<i64> = kept.iter().map(|(li, _)| *li).collect();
        order.sort_unstable();
        assert_eq!(order, vec![1, 2, 3, 4, 5, 6]);
        assert!(
            kept.iter()
                .all(|(li, hero)| hero.user_id == format!("@{li}:x"))
        );
    }
}

/// A roster carried over from the room's last state has to be the one a
/// reading of every member gives.
#[cfg(test)]
mod roster_advance_tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use serde_json::{Map, Value};
    use spindle_store::FjallStore;
    use tempfile::TempDir;

    use super::{Rooms, move_members};
    use crate::signing::ServerKey;

    const OWNER: &str = "@owner:example.org";

    #[test]
    fn members_moved_in_a_sorted_list_keep_it_sorted() {
        let ids = |list: &[&str]| Arc::new(list.iter().map(ToString::to_string).collect());
        let held = ids(&["b", "d", "f"]);
        let at = [2, 4, 6];

        // Someone in place, and somebody absent who stays so.
        let moved = BTreeMap::from([("d", Some(40)), ("x", None)]);
        let (same, places) = move_members(&held, &at, &moved);
        assert!(Arc::ptr_eq(&same, &held), "nobody came or went");
        assert_eq!(*places, [2, 40, 6]);

        // First, middle and last come; one goes; one moves; one is no news.
        let moved = BTreeMap::from([
            ("a", Some(1)),
            ("b", None),
            ("c", Some(3)),
            ("d", Some(40)),
            ("e", None),
            ("g", Some(7)),
        ]);
        let (now, places) = move_members(&held, &at, &moved);
        assert_eq!(now, ids(&["a", "c", "d", "f", "g"]));
        assert_eq!(*places, [1, 3, 40, 6, 7]);
    }

    /// Joins, invites, leaves, bans, names and state that is nobody's, each
    /// followed by both ways to the roster.
    #[test]
    fn a_carried_roster_is_the_one_every_member_gives() {
        let dir = TempDir::new().unwrap();
        let store = Arc::new(FjallStore::open(dir.path()).unwrap());
        let key = ServerKey::load_or_create(store.as_ref()).unwrap();
        let rooms = Rooms::new(Arc::clone(&store), "example.org");
        let room = rooms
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
        let check = |step: &str| {
            let carried = rooms.roster(&room).unwrap();
            let (_, read) = rooms.read_roster(&room).unwrap().unwrap();
            assert_eq!(carried.joined, read.joined, "{step}");
            assert_eq!(carried.invited, read.invited, "{step}");
            assert_eq!(carried.heroes, read.heroes, "{step}");
            assert_eq!(carried.joined_at, read.joined_at, "{step}");
            assert_eq!(carried.invited_at, read.invited_at, "{step}");
        };
        let set = |by: &str, whom: &str, membership: &str| {
            rooms
                .set_membership(&room, by, whom, membership, None, key.pair())
                .unwrap();
            check(&format!("{membership} {whom} by {by}"));
        };
        check("new");
        // Not in the order of their names, which is the order of the lists.
        let users: Vec<String> = [7, 2, 9, 4, 1, 8, 3, 6, 5]
            .iter()
            .map(|index| format!("@m{index}:example.org"))
            .collect();
        for user in &users[..3] {
            set(OWNER, user, "invite");
        }
        for user in &users {
            set(user, user, "join");
        }
        // A hero goes, and the seventh to come takes the place.
        set(&users[0], &users[0], "leave");
        set(OWNER, &users[1], "ban");
        set(&users[0], &users[0], "join");
        set(OWNER, "@late:example.org", "invite");
        for round in 0..3 {
            let named: Value = serde_json::json!({
                "membership": "join",
                "displayname": format!("name {round}"),
            });
            rooms
                .set_state(
                    &room,
                    &users[2],
                    key.pair(),
                    "m.room.member",
                    &users[2],
                    &named,
                )
                .unwrap();
            check("a new name");
            let topic = serde_json::json!({ "topic": format!("{round}") });
            rooms
                .set_state(&room, OWNER, key.pair(), "m.room.topic", "", &topic)
                .unwrap();
            check("a topic");
        }
        // Several changes between two askings.
        for user in &users[3..] {
            rooms
                .set_membership(&room, user, user, "leave", None, key.pair())
                .unwrap();
        }
        check("many at once");
    }
}

#[cfg(test)]
mod seeding_tests {
    use std::sync::{Arc, Mutex};

    use serde_json::Value;
    use spindle_store::FjallStore;
    use tempfile::TempDir;

    use super::Rooms;
    use crate::signing::ServerKey;

    /// A remote join writes the room's whole state, seconds of it for a large
    /// room. Every request that touches any room reads the registry, so the
    /// registry has to stay readable meanwhile: `resident_count` is `None`
    /// while someone holds it exclusively.
    #[test]
    fn seeding_a_joined_room_leaves_the_registry_free() {
        let resident_dir = TempDir::new().unwrap();
        let resident_store = Arc::new(FjallStore::open(resident_dir.path()).unwrap());
        let key = ServerKey::load_or_create(resident_store.as_ref()).unwrap();
        let resident = Rooms::new(Arc::clone(&resident_store), "resident.example");
        let alice = "@alice:resident.example";
        let nothing = serde_json::Map::new();
        let room = resident
            .create(
                alice,
                key.pair(),
                None,
                None,
                Some("public_chat"),
                &[],
                &[],
                Some("11"),
                None,
                None,
                &nothing,
            )
            .unwrap();
        let mut join_id = String::new();
        for index in 0..20 {
            let user = format!("@m{index}:resident.example");
            join_id = resident
                .set_membership(&room, &user, &user, "join", None, key.pair())
                .unwrap();
        }
        let (state, auth) = resident.federation_state(&room, &join_id).unwrap();
        let bodies = |events: Vec<(String, Value)>| -> Vec<Value> {
            events.into_iter().map(|(_, body)| body).collect()
        };
        let (state, auth) = (bodies(state), bodies(auth));
        let join = resident.pdu(&room, &join_id).unwrap();

        let dir = TempDir::new().unwrap();
        let store = Arc::new(FjallStore::open(dir.path()).unwrap());
        let joining = Rooms::new(Arc::clone(&store), "joining.example");
        let before = store.journalled();
        let seen = Arc::new(Mutex::new(None));
        let look = Arc::clone(&seen);
        let journal = Arc::clone(&store);
        let _ = joining.seeded.set(Box::new(move |rooms| {
            *look.lock().unwrap() = Some((journal.journalled() > before, rooms.resident_count()));
        }));
        joining
            .join_remote(&room, &state, &auth, &join, &join_id, None)
            .unwrap();
        // The rows were written, the room was not yet registered, and the
        // registry could be read.
        assert_eq!(*seen.lock().unwrap(), Some((true, Some(0))));
        assert_eq!(joining.resident_count(), Some(1));
        assert_eq!(joining.state(&room).unwrap().len(), state.len() + 1);
    }
}

#[cfg(test)]
mod roster_turn_tests {
    use super::*;
    use serde_json::json;
    use std::sync::atomic::Ordering;

    const OWNER: &str = "@owner:test";

    struct Room {
        _dir: tempfile::TempDir,
        rooms: Arc<Rooms>,
        key: Ed25519KeyPair,
        id: String,
    }

    impl Room {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let store = Arc::new(FjallStore::open(dir.path()).unwrap());
            let rooms = Arc::new(Rooms::new(store, "test"));
            let document = Ed25519KeyPair::generate();
            let key = Ed25519KeyPair::from_der(&document, "1".to_owned()).unwrap();
            let id = rooms
                .create(
                    OWNER,
                    &key,
                    None,
                    None,
                    Some("public_chat"),
                    &[],
                    &[],
                    None,
                    None,
                    None,
                    &serde_json::Map::new(),
                )
                .unwrap();
            Self {
                _dir: dir,
                rooms,
                key,
                id,
            }
        }

        fn topic(&self, topic: &str) {
            let content = json!({ "topic": topic });
            self.rooms
                .set_state(&self.id, OWNER, &self.key, "m.room.topic", "", &content)
                .unwrap();
        }

        fn join(&self, user: &str) {
            self.rooms
                .set_membership(&self.id, user, user, "join", None, &self.key)
                .unwrap();
        }

        /// `count` callers, once each of them waits for `turn`.
        fn askers(
            &self,
            turn: &Arc<RosterTurn>,
            count: usize,
        ) -> Vec<std::thread::JoinHandle<Arc<Roster>>> {
            let before = Arc::strong_count(turn);
            let askers = (0..count)
                .map(|_| {
                    let (rooms, id) = (Arc::clone(&self.rooms), self.id.clone());
                    std::thread::spawn(move || rooms.roster(&id).unwrap())
                })
                .collect();
            while Arc::strong_count(turn) < before + count {
                std::thread::yield_now();
            }
            // The last of them has the count too once it lets go of this.
            drop(self.rooms.roster_turns.lock().unwrap());
            askers
        }
    }

    /// A build that started after they asked answers everyone who waited
    /// for it, although the state has moved again by the time it is done.
    #[test]
    fn who_waited_through_a_build_does_not_build_again() {
        let room = Room::new();
        let (turn, _) = room.rooms.roster_turn(&room.id);
        let mut last = turn.last.lock().unwrap();
        let askers = room.askers(&turn, 8);
        room.rooms.build_roster(&room.id, &turn, &mut last).unwrap();
        room.topic("moved on");
        drop(last);
        for asker in askers {
            assert_eq!(asker.join().unwrap().joined.as_slice(), [OWNER]);
        }
        assert_eq!(turn.started.load(Ordering::SeqCst), 1);
    }

    /// One who asks after a change is not given a build from before it.
    #[test]
    fn who_came_during_a_build_is_told_of_what_it_missed() {
        let room = Room::new();
        let (turn, _) = room.rooms.roster_turn(&room.id);
        let mut last = turn.last.lock().unwrap();
        room.rooms.build_roster(&room.id, &turn, &mut last).unwrap();
        room.join("@late:test");
        let askers = room.askers(&turn, 4);
        drop(last);
        for asker in askers {
            assert_eq!(asker.join().unwrap().joined.len(), 2);
        }
        assert_eq!(turn.started.load(Ordering::SeqCst), 2, "one more, shared");
    }
}

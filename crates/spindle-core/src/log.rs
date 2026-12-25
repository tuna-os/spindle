use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque},
    ops::Bound,
    sync::Arc,
};

use crate::state::VerifiedNodeCache;
use crate::state_table::StateKeyTable;
use crate::{StateKey, StateRoot, StateSnapshot};

/// Matrix caps `prev_events` at 20 references per event.
const MAX_PREV_EVENTS: usize = 20;

/// Domain separator for the log chain, matching the convention the state trie
/// uses so no two hash inputs in this codebase can ever collide by accident.
const CHAIN_DOMAIN: &[u8] = b"spindle-log-chain-v1\0";

/// One bit per tip tracks which tips reach a node, so the tip set must fit a
/// `u64`. Matrix caps `prev_events` at 20, so a real fork is far below this.
const MAX_TIPS: usize = u64::BITS as usize;

/// How many recent entries keep their materialized state resident, by default.
///
/// A bound on memory, not on which forks can be resolved: an older parent's
/// state is rehydrated from the store by its root ([`RoomLog::state_after_any`]),
/// so the window only decides which forks pay a store read. 512 was SPEC
/// §9.1's old `max_fork_window`; ADR 0005 retired that cap, and nothing caps
/// fork depth now.
pub const DEFAULT_RESIDENT_WINDOW: usize = 512;

/// How many of a room's newest entries keep their [`LogEntry`] in memory
/// when the log is backed by a [`LogReader`], by default.
///
/// The same bargain as [`DEFAULT_RESIDENT_WINDOW`], one level down: the
/// bound is on memory, not on what can be answered. An entry outside the
/// window is read back through the reader, so the window only decides
/// which reads pay for the store. Entries are far cheaper than snapshots
/// -- an index row and its parents, not a materialized state -- so the
/// window is far larger. `0` on a log means no window: the whole index
/// stays resident, which is every log without a reader.
pub const DEFAULT_INDEX_WINDOW: usize = 8192;

/// One room's persisted log rows, read back on demand (#816).
///
/// A [`RoomLog`] holds only a tail window of its entries in memory; this
/// is how it answers for the rest. The store implements it over the
/// room's `Log` rows. The core defines it because the log is the core's,
/// and the dependency runs the other way: the store depends on the core.
///
/// Reads collapse failure into `None`, the convention the state loader
/// already uses ([`RoomLog::state_before`]'s `load`): a row that cannot
/// be read is answered as absent, and the caller surfaces that as the
/// missing predecessor or entry it is, never as a wrong one. An
/// implementation must only ever serve its own room's rows.
pub trait LogReader: std::fmt::Debug + Send + Sync {
    /// The entry at exactly `li`, as the store holds it.
    fn entry_at(&self, li: i64) -> Option<LogEntry>;

    /// The newest entry at or before `li`, as the store holds it.
    fn entry_at_or_before(&self, li: i64) -> Option<LogEntry>;

    /// The oldest `limit` entries with indices in `start..=end`, oldest
    /// first. Fewer than `limit` means there are no more.
    ///
    /// Bounded because a walk usually stops after a page, and a read of
    /// the whole range would cost the room's history in memory (#1313).
    /// A row that does not decode ends the scan, rather than a hole being
    /// invented in the middle of the room's history.
    fn first_in(&self, start: i64, end: i64, limit: usize) -> Vec<LogEntry>;

    /// The newest `limit` entries with indices in `start..=end`, still
    /// oldest first: [`Self::first_in`] from the other end.
    fn last_in(&self, start: i64, end: i64, limit: usize) -> Vec<LogEntry>;

    /// The position of `event_id` in this room, as the store's
    /// event-to-position index holds it.
    ///
    /// The `Log` rows are keyed by position, so an event's position
    /// cannot be read off them; the store keeps a row per entry for it
    /// (#816). The answer must agree with the entries this reader
    /// serves: a position for an entry, and no position for an event
    /// the room does not hold -- a removed entry's row is deleted with
    /// it, so a position never outlives the entry it names.
    fn position_of(&self, event_id: &EventId) -> Option<i64>;
}

/// A Matrix event ID, treated as an opaque value.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct EventId(Box<str>);

impl EventId {
    #[must_use]
    pub fn new(value: impl Into<Box<str>>) -> Self {
        Self(value.into())
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Spindle's durable, per-room storage order.
///
/// Signed, because backfill needs somewhere to put history that arrives later
/// but belongs earlier. Live events ascend from `1`; backfilled history
/// descends from `0`. Backfill always proceeds strictly backwards from the
/// earliest event we hold, so an insertion *between* two stored events is never
/// required and a plain integer suffices — no fractional indexing, no
/// rebalancing.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct LinearIndex(i64);

impl LinearIndex {
    #[must_use]
    pub fn get(self) -> i64 {
        self.0
    }

    /// Build an index from a raw value.
    ///
    /// The log allocates indices itself; this exists for storage round-trips
    /// and for tests that need to probe the encoding at the extremes.
    #[must_use]
    pub fn from_raw(value: i64) -> Self {
        Self(value)
    }
}

/// An already authenticated event ready to enter the room log.
#[derive(Clone, Debug)]
pub struct EventInput {
    pub event_id: EventId,
    /// The event's real signed Matrix DAG parents. These are never rewritten.
    pub prev_events: Vec<EventId>,
    /// Present when this event replaces a room-state slot.
    pub state_key: Option<StateKey>,
}

impl EventInput {
    #[must_use]
    pub fn new(event_id: impl Into<Box<str>>, prev_events: Vec<EventId>) -> Self {
        Self {
            event_id: EventId::new(event_id),
            prev_events,
            state_key: None,
        }
    }

    #[must_use]
    pub fn with_state_key(mut self, state_key: StateKey) -> Self {
        self.state_key = Some(state_key);
        self
    }
}

/// A running hash over everything this server has sequenced in a room.
///
/// `chain[li] = H(CHAIN_DOMAIN || chain[li-1] || event_id[li])`, seeded from the
/// domain separator alone. Each value therefore commits to the entire ordered
/// history before it, so a server cannot restate what it once served without
/// producing a different chain — which is what turns "trust the serializer for
/// ordering" into "detect the serializer changing its mind" (SPEC §13.3).
///
/// Only forward-appended entries carry one. Backfilled history was sequenced by
/// somebody else and arrives with its own provenance; attesting to an order we
/// did not choose would be a claim we cannot back.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct ChainHash([u8; 32]);

impl ChainHash {
    /// The value the chain starts from, before any event is sequenced.
    #[must_use]
    pub fn seed() -> Self {
        Self(*blake3::hash(CHAIN_DOMAIN).as_bytes())
    }

    /// Extend the chain with one event.
    #[must_use]
    pub fn extend(self, event_id: &EventId) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(CHAIN_DOMAIN);
        hasher.update(&self.0);
        hasher.update(event_id.as_str().as_bytes());
        Self(*hasher.finalize().as_bytes())
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

/// Where a truncated room's hash chain restarts (#817, SPEC §14.3).
///
/// Deleting the log entries below a watermark removes the values the chain
/// was computed from, so the value just before the first retained entry is
/// kept instead. Every entry below `floor` is gone or ignored, and the chain
/// of the entries at or above it extends from `chain`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChainCheckpoint {
    /// The lowest `li` that still has a chain value.
    pub floor: i64,
    /// `chain[floor - 1]`: the value the first retained chain entry extends.
    pub chain: ChainHash,
}

/// A chain value recorded partway along the log (#816).
///
/// Appends record the chain every so often, so a restore can start its
/// checking from the newest recorded value instead of from the first
/// entry. The record is a hint about the rows, never a replacement for
/// them: [`LogRestore::with_periodic_checkpoint`] says what happens when
/// it and the rows disagree.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeriodicChainCheckpoint {
    /// The index of the entry the recorded value belongs to.
    pub at: i64,
    /// `chain[at]`: the chain value that entry carries.
    pub chain: ChainHash,
}

/// What [`RoomLog::truncate_below`] changed in memory, for the caller to
/// make durable.
#[derive(Clone, Debug)]
pub struct Truncation {
    /// The chain restart point now in force.
    pub checkpoint: ChainCheckpoint,
    /// Entries removed from the log, oldest first.
    pub removed: Vec<LogEntry>,
    /// Entries kept below the floor, rewritten without a chain value
    /// because the checkpoint no longer covers them.
    pub kept: Vec<LogEntry>,
}

/// One event in storage order, with its Matrix DAG relationship intact.
#[derive(Clone, Debug)]
pub struct LogEntry {
    pub li: LinearIndex,
    pub event_id: EventId,
    pub prev_events: Vec<EventId>,
    pub depth: u64,
    /// The state slot this entry wrote, if it wrote one.
    ///
    /// Retained so the log is self-describing: a reader with only the log can
    /// rebuild room state by folding forward, without a separate state index.
    pub state_key: Option<StateKey>,
    /// This server's attestation to the order, for entries it sequenced.
    ///
    /// `None` for backfilled history, which it did not.
    pub chain: Option<ChainHash>,
    /// Content address of the room state after this entry applied.
    ///
    /// The address, not the state. A 32-byte root is what every entry can
    /// afford to keep forever; the materialized [`StateSnapshot`] it names is
    /// held only while it is recent enough to be reachable by a fork, and is
    /// otherwise rehydrated from the store (SPEC §6.4).
    pub state_root: StateRoot,
}

/// The ancestry that differs between a set of forward extremities.
///
/// Events are returned in Spindle's topological storage order. The nearest
/// common ancestor is a diagnostic anchor; all history common to every tip is
/// excluded from `events`, including DAGs with more than one maximal common
/// ancestor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ForkWindow {
    pub nearest_common_ancestor: EventId,
    pub events: Vec<EventId>,
    /// Entries the search touched. Proportional to the window, not to room
    /// history — assert on this to catch a regression back to a full scan, and
    /// report it as the fork-cost metric.
    pub visited: usize,
}

/// Why an event that is part of the room's DAG is kept out of its timeline.
///
/// The spec's checks on receipt of a PDU have three outcomes, and only one
/// of them is "append to the room". The other two still keep the event:
/// a later event may name it in `prev_events`, and the state at that later
/// event is computed from it like any other parent's.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Sideline {
    /// Allowed by the state before it, refused by the room's current state.
    /// Its state is the state before it with it applied, but it is not a
    /// forward extremity and no client is shown it.
    SoftFailed,
    /// Refused by its auth events or by the state before it. It changes no
    /// state: the state after it is the state before it.
    Rejected,
}

/// An event held for the DAG but not in the timeline: soft-failed or
/// rejected (see [`Sideline`]).
///
/// Kept outside the linear log on purpose. Nothing that walks the log --
/// pagination, sync, search, the stream -- can show it to a client by
/// mistake, because nothing that walks the log sees it.
#[derive(Clone, Debug)]
pub struct SidelinedEntry {
    pub event_id: EventId,
    pub prev_events: Vec<EventId>,
    pub depth: u64,
    pub state_key: Option<StateKey>,
    pub kind: Sideline,
    /// The state after it: the state before it, plus the event itself when
    /// it soft-failed.
    pub state_root: StateRoot,
}

/// What [`RoomLog::fill_partial_state`] changed: the entries and sidelined
/// events whose state moved, each with the state it replaced, so the store
/// writes only the trie nodes the fill created.
#[derive(Clone, Debug, Default)]
pub struct FilledStates {
    pub entries: Vec<FilledEntry>,
    pub sidelined: Vec<FilledSidelined>,
}

/// One entry whose state [`RoomLog::fill_partial_state`] filled.
#[derive(Clone, Debug)]
pub struct FilledEntry {
    /// The entry as it now reads, its `state_root` the filled state's.
    pub entry: LogEntry,
    pub state: StateSnapshot,
    pub replaced: StateSnapshot,
}

/// One sidelined event whose state [`RoomLog::fill_partial_state`] filled.
#[derive(Clone, Debug)]
pub struct FilledSidelined {
    pub entry: SidelinedEntry,
    pub state: StateSnapshot,
    pub replaced: StateSnapshot,
}

/// The room version's state resolution algorithm, supplied from above.
///
/// The core holds the states; what to do when they disagree is the room
/// version's call, and the rules, the event bodies and the auth DAG that
/// call reads live above the core (ADR 0002). [`RoomLog`] asks only when it
/// must: never for a single parent, and never when every parent holds the
/// same state.
pub trait StateResolver {
    /// Resolve two or more pairwise-different states into one.
    ///
    /// # Errors
    ///
    /// Returns [`AppendError`] when the states cannot be resolved -- an
    /// event a candidate needs cannot be read, or this resolver declines
    /// to resolve a conflict at all ([`Strict`]).
    ///
    /// `table` is the table an empty answer is built against. It is only
    /// used when `states` is empty: any snapshot the resolver returns
    /// otherwise is cloned or folded from its inputs and keeps their
    /// table.
    fn resolve(
        &mut self,
        states: &[StateSnapshot],
        table: &Arc<dyn StateKeyTable>,
    ) -> Result<StateSnapshot, AppendError>;
}

/// The resolver that resolves nothing: parents that disagree are refused
/// with [`AppendError::NeedsStateResolution`], naming the first slot they
/// disagree on.
///
/// For callers with no room version behind them -- the log's own
/// restore-time refold and tests -- and for the importer, whose answer to a
/// contested fork is the state its source already resolved.
#[derive(Clone, Copy, Debug, Default)]
pub struct Strict;

impl StateResolver for Strict {
    fn resolve(
        &mut self,
        states: &[StateSnapshot],
        table: &Arc<dyn StateKeyTable>,
    ) -> Result<StateSnapshot, AppendError> {
        let Some((first, rest)) = states.split_first() else {
            return Ok(StateSnapshot::new(Arc::clone(table)));
        };
        for other in rest {
            if let Some((key, _, _)) = first.diff(other).into_iter().next() {
                let candidates = states
                    .iter()
                    .filter_map(|state| state.get(&key))
                    .map(EventId::new)
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                return Err(AppendError::NeedsStateResolution {
                    key: key.clone(),
                    candidates,
                });
            }
        }
        Ok(first.clone())
    }
}

/// How many forward extremities a locally authored event names, newest
/// first. Synapse's figure: enough to collapse an ordinary fork in one
/// event, few enough that a peer flooding stale extremities cannot make
/// every local event resolve twenty states.
pub const MAX_AUTHORED_PREV_EVENTS: usize = 10;

/// A per-room log in linear-index order, plus the minimal DAG overlay
/// federation requires.
///
/// Entries are keyed by [`LinearIndex`] rather than held in arrival order: this
/// is the in-memory analogue of the ordered key-value store the events are
/// destined for, so backfill lands in the right place without renumbering.
#[derive(Clone, Debug)]
pub struct RoomLog {
    entries: BTreeMap<i64, LogEntry>,
    /// The resident half of the event-to-position index: the positions
    /// of the entries `entries` holds, no more. A position outside it is
    /// read back through the reader, whose store keeps a row for every
    /// entry (#816), so the map windows down with the entries instead
    /// of growing with the room. A readerless log holds them all, as it
    /// holds all its entries.
    positions: HashMap<EventId, i64>,
    /// How many entries the log holds, resident or not. Counted apart
    /// from `positions` because the window makes that map's length the
    /// window's, not the log's; every place that takes or drops an
    /// entry keeps this in step.
    held_entries: usize,
    forward_extremities: BTreeSet<EventId>,
    /// Soft-failed and rejected events: in the DAG, out of the timeline.
    sidelined: HashMap<EventId, SidelinedEntry>,
    /// Their states, for the ones this process sidelined: a child naming
    /// one usually arrives right behind it. A restored room leaves them
    /// out ([`RoomLog::restore_sidelined_entry`]) and reads one through
    /// [`RoomLog::state_after_any`] when something names it: a busy room
    /// accumulates thousands, almost none of which anything names again,
    /// and hydrating each was a quarter of a large room's cold load (#724).
    sidelined_state: HashMap<EventId, StateSnapshot>,
    /// Rejection decisions imported from a former homeserver and preserved
    /// by operator choice. These IDs remain auth-graph references, never
    /// candidates for insertion into resolved state or the client log.
    historical_rejections: BTreeSet<EventId>,
    historical_rejection_policy_id: [u8; 32],
    native_rejection_policy_id: [u8; 32],
    /// The room's current state when it has several forward extremities:
    /// their states resolved by the room version's algorithm. With one
    /// extremity it is that extremity's state, and this is `None`. Set by
    /// whoever holds the resolver ([`RoomLog::set_current`]); see
    /// [`RoomLog::current_state`].
    current: Option<StateSnapshot>,
    next_forward: i64,
    next_backward: i64,
    head_chain: ChainHash,
    /// Where the chain restarts after a truncation; `None` for a room that
    /// still holds its whole history.
    checkpoint: Option<ChainCheckpoint>,
    /// Materialized state for the entries that can still be asked for it.
    ///
    /// Bounded, because the alternative is not: a snapshot per entry retains
    /// every version of every path the trie ever copied, so a long-lived room
    /// grows without limit even though the trie shares structure perfectly.
    resident: BTreeMap<i64, StateSnapshot>,
    resident_window: usize,
    /// Whose ids the resident snapshots hold. Every snapshot a log hands
    /// out shares this table, so diffs and persists across entries stay
    /// within one id space. Cloned, never rebuilt, on every `Clone`.
    table: Arc<dyn StateKeyTable>,
    /// The store this log's entries were persisted to, when it has one:
    /// how an entry outside the resident window is read back (#816).
    /// `None` for a log that lives only in memory -- a test's, the
    /// importer's -- whose whole index is resident by construction.
    reader: Option<Arc<dyn LogReader>>,
    /// How many of the newest entries stay in `entries`. Only binds with
    /// a reader: trimming an entry nothing can read back would lose it,
    /// so a readerless log never trims. An entry's position trims with
    /// it: the reader's store holds a position row for every entry, so
    /// what the window drops here it can still answer for.
    index_window: usize,
    /// The newest index the window has trimmed out of `entries`, or
    /// `None` while it has trimmed nothing. Every entry the log holds
    /// above it is resident: only the trim makes an entry cold, and this
    /// is the newest it ever took. So the reader is asked only about the
    /// stretch at or below it, and a log the window has not reached --
    /// every room shorter than the window -- never asks the reader at
    /// all. Asking it anyway read rows the log already held and threw
    /// them away, a whole-log scan per forward walk and a store probe
    /// per step of a backward one (#1160).
    trimmed_through: Option<i64>,
}

impl RoomLog {
    /// An empty log against `table`: production passes the store's table,
    /// tests pass a shared [`crate::state_table::MemStateKeyTable`].
    #[must_use]
    pub fn new(table: Arc<dyn StateKeyTable>) -> Self {
        Self {
            entries: BTreeMap::new(),
            positions: HashMap::new(),
            held_entries: 0,
            forward_extremities: BTreeSet::new(),
            sidelined: HashMap::new(),
            sidelined_state: HashMap::new(),
            historical_rejections: BTreeSet::new(),
            historical_rejection_policy_id: [0; 32],
            native_rejection_policy_id: [0; 32],
            current: None,
            next_forward: 1,
            next_backward: 0,
            head_chain: ChainHash::seed(),
            checkpoint: None,
            resident: BTreeMap::new(),
            resident_window: DEFAULT_RESIDENT_WINDOW,
            table,
            reader: None,
            index_window: 0,
            trimmed_through: None,
        }
    }

    /// Whether the log has several forward extremities: a fork nobody has
    /// merged yet.
    #[must_use]
    pub fn is_forked(&self) -> bool {
        self.forward_extremities.len() > 1
    }

    /// The table this log's snapshots belong to.
    #[must_use]
    pub fn table(&self) -> &Arc<dyn StateKeyTable> {
        &self.table
    }

    /// A log that keeps `window` recent snapshots resident instead of the
    /// default [`DEFAULT_RESIDENT_WINDOW`].
    ///
    /// Set this to at least the `max_events` passed to [`RoomLog::fork_window`]
    /// — below that, a fork the design says is cheap has to reach the store for
    /// state the design says should be in hand.
    #[must_use]
    pub fn with_resident_window(window: usize, table: Arc<dyn StateKeyTable>) -> Self {
        let mut log = Self::new(table);
        log.resident_window = window;
        log
    }

    /// Back this log with a store reader and bound its resident index to
    /// the newest `window` entries (#816).
    ///
    /// From here on, an entry the window no longer holds is read back
    /// through `reader` by [`Self::entry_at`], [`Self::get`] and the
    /// iterators, and answers exactly as a resident one does. The caller
    /// attaches the reader only once every entry the log holds is durable
    /// in the reader's store -- a restore, or a room whose appends commit
    /// as they go -- because an entry trimmed before its row exists would
    /// read back as absent. The same goes for positions: an entry's
    /// position trims with it, so the store's position index must hold a
    /// row for every entry the log holds before the reader is attached.
    /// `window` of 0 keeps the whole index resident and the reader is
    /// never consulted; nor is it while the log is shorter than the
    /// window, because nothing has been trimmed for it to answer.
    pub fn attach_reader(&mut self, reader: Arc<dyn LogReader>, window: usize) {
        self.reader = Some(reader);
        self.index_window = window;
        self.trim_index(i64::MIN);
    }

    /// How many entries the resident index currently holds.
    ///
    /// Exposed for the same reason as [`Self::resident_len`]: so a test
    /// can assert the window's bound holds rather than assume it.
    #[must_use]
    pub fn resident_index_len(&self) -> usize {
        self.entries.len()
    }

    /// How many event positions the resident index currently holds.
    ///
    /// Exposed for the same reason as [`Self::resident_index_len`]: the
    /// positions window down with the entries, and a test asserts the
    /// bound rather than assuming it.
    #[must_use]
    pub fn resident_position_len(&self) -> usize {
        self.positions.len()
    }

    /// The position of `event_id` in this log: the resident index, or
    /// the reader's stored one for an entry the window no longer holds
    /// (#816).
    ///
    /// The one way anything in this log asks where an event sits, so
    /// the two halves of the index cannot drift apart in what they
    /// answer: the reader's row for an entry is written and deleted
    /// with the entry, and a position it serves is checked by the
    /// callers that act on it exactly as a resident one is ([`Self::get`]
    /// compares the entry it reads back).
    #[must_use]
    pub fn position_of(&self, event_id: &EventId) -> Option<i64> {
        if let Some(li) = self.positions.get(event_id) {
            return Some(*li);
        }
        // Untrimmed, the resident map holds every position the log has,
        // so a miss is an event the room does not hold.
        self.trimmed_through?;
        self.reader.as_ref()?.position_of(event_id)
    }

    /// The part of `range` that only the reader can hold, as inclusive
    /// bounds, or `None` when that part is empty. It starts at the
    /// truncation floor, because below it the resident index is the
    /// log's only truth ([`Self::below_floor`]), and it ends at
    /// `trimmed_through`, because above that every entry the log holds
    /// is resident.
    fn cold_part(&self, range: (Bound<i64>, Bound<i64>)) -> Option<(i64, i64)> {
        self.reader.as_ref()?;
        let top = self.trimmed_through?;
        let start = match range.0 {
            Bound::Included(li) => li,
            Bound::Excluded(li) => li.checked_add(1)?,
            Bound::Unbounded => i64::MIN,
        };
        let end = match range.1 {
            Bound::Included(li) => li,
            Bound::Excluded(li) => li.checked_sub(1)?,
            Bound::Unbounded => i64::MAX,
        };
        let floor = self.checkpoint.map_or(i64::MIN, |point| point.floor);
        let (start, end) = (start.max(floor), end.min(top));
        (start <= end).then_some((start, end))
    }

    /// Drop the oldest resident entries past the index window.
    ///
    /// `keep` is the entry just placed, spared however old it is: a
    /// backfill prepend takes an index below everything held, and its
    /// caller is still holding the entry to persist it -- the same rule
    /// [`Self::make_resident`] keeps for snapshots. Entries below a
    /// truncation checkpoint's floor are never dropped: they are the
    /// entries the truncation deliberately kept, and the accessor does
    /// not serve below the floor from the reader (the rows there are
    /// condemned or rewritten, and the resident map is the log's truth
    /// for them), so dropping one would lose it.
    fn trim_index(&mut self, keep: i64) {
        if self.reader.is_none() || self.index_window == 0 {
            return;
        }
        let floor = self.checkpoint.map(|point| point.floor);
        while self.entries.len() > self.index_window {
            let victim = self
                .entries
                .keys()
                .find(|&&li| li != keep && floor.is_none_or(|floor| li >= floor))
                .copied();
            match victim {
                Some(li) => {
                    // The position goes with the entry: the resident
                    // index holds exactly the positions of the entries
                    // it holds, so the floor rule above spares a kept
                    // entry's position with the entry, and the reader
                    // answers for every position dropped here.
                    if let Some(entry) = self.entries.remove(&li) {
                        self.positions.remove(&entry.event_id);
                        self.trimmed_through = self.trimmed_through.max(Some(li));
                    }
                }
                None => break,
            }
        }
    }

    /// Materialized state after the entry at `li`, if it is still resident.
    ///
    /// `None` means evicted, not absent: the state exists, addressed by that
    /// entry's `state_root`, and is rehydrated from the store. Callers on the
    /// fast path never see `None`, because everything a fork can reach is
    /// pinned.
    #[must_use]
    pub fn state_after(&self, li: LinearIndex) -> Option<&StateSnapshot> {
        self.resident.get(&li.get())
    }

    /// Materialized state after `event_id`, if it is still resident.
    #[must_use]
    pub fn state_after_event(&self, event_id: &EventId) -> Option<&StateSnapshot> {
        self.position_of(event_id)
            .and_then(|li| self.resident.get(&li))
    }

    /// The state before `event_id`: its parents' states resolved by the
    /// room version's algorithm, which is what the event was authorized
    /// against and what federation's `/state` and `/state_ids` answer for it.
    ///
    /// Not the state after the entry before it in this server's order. The
    /// two agree in a linear room and part after a fork: the entry before
    /// the event that merges two branches belongs to one of them, while the
    /// merge event was authorized against the resolution of both (#16).
    ///
    /// Resident snapshots serve where the window still holds them; older
    /// ones are rehydrated through `load`, the store's content-addressed
    /// read, because a peer may ask about an event older than the window.
    ///
    /// Parents this server does not hold are outside its history, not a
    /// corrupt index -- the frontier of a backfill names them -- and are
    /// left out. An event none of whose parents is held answers the state
    /// after the entry before it in linear order, which for backfilled
    /// history is the older event.
    ///
    /// # Errors
    ///
    /// Returns [`AppendError::UnknownPredecessor`] for an event the log does
    /// not hold, [`AppendError::StateNotResident`] for a parent whose state
    /// is neither resident nor rehydratable, and whatever `resolver` returns
    /// for parents it cannot resolve.
    pub fn state_before(
        &self,
        event_id: &EventId,
        resolver: &mut dyn StateResolver,
        load: &mut dyn FnMut(&StateRoot) -> Option<Vec<u8>>,
    ) -> Result<StateSnapshot, AppendError> {
        let (prev_events, li) = if let Some(entry) = self.get(event_id) {
            (entry.prev_events, Some(entry.li))
        } else if let Some(sidelined) = self.sidelined.get(event_id) {
            (sidelined.prev_events.clone(), None)
        } else {
            return Err(AppendError::UnknownPredecessor(event_id.clone()));
        };
        let held: Vec<EventId> = prev_events
            .iter()
            .filter(|parent| self.holds(parent))
            .cloned()
            .collect();
        if held.is_empty() {
            let Some(li) = li else {
                return Ok(StateSnapshot::new(Arc::clone(&self.table)));
            };
            return match self
                .entry_at_or_before(li.get().saturating_sub(1))
                .filter(|previous| previous.li < li)
            {
                Some(previous) => self.state_after_any(&previous.event_id, load),
                None => Ok(StateSnapshot::new(Arc::clone(&self.table))),
            };
        }
        self.resolve_parents(&held, resolver, load)
    }

    /// The state an event naming `prev_events` sits on: their states,
    /// resolved when they differ.
    ///
    /// This is the only place state resolution is entered from. One parent,
    /// or several holding the same state, is answered without it -- the
    /// one case where SPEC 9.2's fork merge provably equals every room
    /// version's algorithm, since states that do not differ have nothing to
    /// resolve and both algorithms return them unchanged. Anything else goes
    /// to `resolver`, which is the room version's algorithm (ADR 0005).
    ///
    /// # Errors
    ///
    /// Returns [`AppendError::UnknownPredecessor`] for a parent this log does
    /// not hold (as an entry or sidelined), [`AppendError::StateNotResident`]
    /// for a parent whose state cannot be read, and the resolver's error.
    pub fn resolve_parents(
        &self,
        prev_events: &[EventId],
        resolver: &mut dyn StateResolver,
        load: &mut dyn FnMut(&StateRoot) -> Option<Vec<u8>>,
    ) -> Result<StateSnapshot, AppendError> {
        let mut states: Vec<StateSnapshot> = Vec::with_capacity(prev_events.len());
        for parent in prev_events {
            let state = self.state_after_any(parent, load)?;
            if !states.iter().any(|held| held.root() == state.root()) {
                states.push(state);
            }
        }
        match states.len() {
            0 => Ok(StateSnapshot::new(Arc::clone(&self.table))),
            // `pop` cannot miss on a one-element vector; the empty shape
            // below is unreachable, and an unreachable empty keeps the
            // table the caller would otherwise lose.
            1 => match states.pop() {
                Some(state) => Ok(state),
                None => Ok(StateSnapshot::new(Arc::clone(&self.table))),
            },
            _ => resolver.resolve(&states, &self.table),
        }
    }

    /// The state after `event_id`, an entry or a sidelined event: from the
    /// window if it is still there and from the store through `load` if not.
    ///
    /// # Errors
    ///
    /// Returns [`AppendError::UnknownPredecessor`] for an event this log does
    /// not hold and [`AppendError::StateNotResident`] for state that cannot
    /// be rehydrated.
    pub fn state_after_any(
        &self,
        event_id: &EventId,
        load: &mut dyn FnMut(&StateRoot) -> Option<Vec<u8>>,
    ) -> Result<StateSnapshot, AppendError> {
        if let Some(entry) = self.get(event_id) {
            if let Some(state) = self.resident.get(&entry.li.get()) {
                return Ok(state.clone());
            }
            return StateSnapshot::rehydrate(
                entry.state_root,
                &mut |root: &StateRoot| load(root),
                Arc::clone(&self.table),
            )
            .map_err(|_| AppendError::StateNotResident {
                li: entry.li,
                event_id: event_id.clone(),
            });
        }
        if let Some(sidelined) = self.sidelined.get(event_id) {
            if let Some(state) = self.sidelined_state.get(event_id) {
                return Ok(state.clone());
            }
            return StateSnapshot::rehydrate(
                sidelined.state_root,
                &mut |root: &StateRoot| load(root),
                Arc::clone(&self.table),
            )
            .map_err(|_| AppendError::StateNotResident {
                li: LinearIndex(0),
                event_id: event_id.clone(),
            });
        }
        Err(AppendError::UnknownPredecessor(event_id.clone()))
    }

    /// Whether this log holds `event_id`, in the timeline or sidelined.
    #[must_use]
    pub fn holds(&self, event_id: &EventId) -> bool {
        self.position_of(event_id).is_some() || self.sidelined.contains_key(event_id)
    }

    /// A soft-failed or rejected event this log holds, if `event_id` is one.
    #[must_use]
    pub fn sidelined(&self, event_id: &EventId) -> Option<&SidelinedEntry> {
        self.sidelined.get(event_id)
    }

    /// Preserve a former homeserver's rejection of an imported historical event.
    pub fn preserve_historical_rejection(&mut self, event_id: EventId) {
        if !self.historical_rejections.contains(&event_id) {
            let mut hash = blake3::Hasher::new();
            hash.update(b"spindle historical rejection policy v1");
            hash.update(&self.historical_rejection_policy_id);
            hash.update(event_id.as_str().as_bytes());
            self.historical_rejection_policy_id = *hash.finalize().as_bytes();
            self.historical_rejections.insert(event_id);
        }
    }

    /// Identity for cached resolutions under the imported rejection policy.
    ///
    /// Repeated markers do not change it. A different insertion order may
    /// create a safe cache miss; a changed policy must never reuse old state.
    #[must_use]
    pub fn historical_rejection_policy_id(&self) -> [u8; 32] {
        self.historical_rejection_policy_id
    }

    /// Identity of rejection decisions that can affect cached resolution.
    #[must_use]
    pub fn resolution_policy_id(&self) -> [u8; 32] {
        let mut hash = blake3::Hasher::new();
        hash.update(b"spindle-resolution-policy-v1");
        hash.update(&self.historical_rejection_policy_id);
        hash.update(&self.native_rejection_policy_id);
        *hash.finalize().as_bytes()
    }

    /// Whether an imported historical rejection must remain rejected.
    #[must_use]
    pub fn historically_rejected(&self, event_id: &EventId) -> bool {
        self.historical_rejections.contains(event_id)
    }

    /// Imported rejection decisions, including IDs whose PDU is unavailable.
    pub fn historical_rejections(&self) -> impl Iterator<Item = &EventId> {
        self.historical_rejections.iter()
    }

    /// Every soft-failed or rejected event this log holds.
    pub fn sidelined_entries(&self) -> impl Iterator<Item = &SidelinedEntry> {
        self.sidelined.values()
    }

    /// The room's current state: the state of its one forward extremity,
    /// or -- with several -- their states resolved, as last set by
    /// [`Self::set_current`].
    ///
    /// This, not the state after the newest entry, is what local events
    /// are authorized against, what soft-fail checks read, and what a
    /// client is told the room's state is. The two agree whenever the room
    /// has one extremity, which is the linear case and almost always the
    /// real one; after a fork the newest entry belongs to one branch.
    ///
    /// `None` only for an empty room, or when a fork is open and no
    /// resolution has been recorded; readers that need an answer then fall
    /// back to the newest entry's state, which is what this returned before
    /// the resolver existed.
    #[must_use]
    pub fn current_state(&self) -> Option<&StateSnapshot> {
        if self.forward_extremities.len() == 1 {
            let tip = self.forward_extremities.first()?;
            return self.state_after_event(tip);
        }
        self.current.as_ref().or_else(|| {
            self.entries
                .keys()
                .next_back()
                .and_then(|li| self.resident.get(li))
        })
    }

    /// Whether [`Self::current_state`] is a recorded resolution, or the
    /// single extremity's state. `false` means a fork is open and nobody
    /// has resolved it yet.
    #[must_use]
    pub fn current_is_settled(&self) -> bool {
        self.forward_extremities.len() <= 1 || self.current.is_some()
    }

    /// Resolve the forward extremities' states into the room's current
    /// state. Pure: record the answer with [`Self::set_current`].
    ///
    /// # Errors
    ///
    /// As [`Self::resolve_parents`].
    pub fn resolve_current(
        &self,
        resolver: &mut dyn StateResolver,
        load: &mut dyn FnMut(&StateRoot) -> Option<Vec<u8>>,
    ) -> Result<StateSnapshot, AppendError> {
        let tips: Vec<EventId> = self.forward_extremities.iter().cloned().collect();
        self.resolve_parents(&tips, resolver, load)
    }

    /// Record the room's current state, as [`Self::resolve_current`]
    /// computed it. Ignored while the room has one extremity, whose own
    /// state is the current state by definition.
    pub fn set_current(&mut self, state: StateSnapshot) {
        if self.forward_extremities.len() > 1 {
            self.current = Some(state);
        } else {
            self.current = None;
        }
    }

    /// Keep only `keep` of the forward extremities and forget the rest.
    ///
    /// For tips the server has shown to be stuck (#626): extremities no
    /// event will cite, whose states lost the room's resolution to the
    /// others'. Every kept tip must hold one and the same state. That state
    /// is the room's current state, with no resolution to record, and an
    /// event built on the kept tips is linear again instead of one more
    /// resolution against the stuck branch. The dropped events stay in the
    /// log; only the extremity set forgets them.
    ///
    /// Returns `false` and changes nothing unless `keep` is a non-empty
    /// subset of the extremities whose states are resident and equal.
    pub fn retain_forward_extremities(&mut self, keep: &BTreeSet<EventId>) -> bool {
        if keep.is_empty() || !keep.is_subset(&self.forward_extremities) {
            return false;
        }
        let mut states = keep.iter().map(|tip| self.state_after_event(tip));
        let Some(Some(state)) = states.next() else {
            return false;
        };
        let root = state.root();
        if !states.all(|other| other.is_some_and(|other| other.root() == root)) {
            return false;
        }
        self.current = (keep.len() > 1).then(|| state.clone());
        self.forward_extremities.clone_from(keep);
        true
    }

    /// What the resolution of this room's forward extremities depends on,
    /// as one digest: each tip with the root of its state, the native
    /// rejections and the imported ones. `None` with one extremity or
    /// none, where there is nothing to resolve.
    ///
    /// A recorded resolution whose digest equals this one is the answer
    /// the resolver would give again, so a reopened room can take it
    /// instead of resolving its fork afresh (#724). The rejection sets are
    /// hashed sorted rather than taken from
    /// [`Self::resolution_policy_id`], which chains decisions in the order
    /// they arrived: a restore replays them in key order, and a digest
    /// that depended on arrival order would never match across a restart.
    #[must_use]
    pub fn current_inputs(&self) -> Option<[u8; 32]> {
        if self.forward_extremities.len() <= 1 {
            return None;
        }
        let framed = |hash: &mut blake3::Hasher, bytes: &[u8]| {
            hash.update(&(bytes.len() as u64).to_be_bytes());
            hash.update(bytes);
        };
        let mut hash = blake3::Hasher::new();
        hash.update(b"spindle current-state inputs v1");
        hash.update(&(self.forward_extremities.len() as u64).to_be_bytes());
        for tip in &self.forward_extremities {
            let entry = self.get(tip)?;
            framed(&mut hash, tip.as_str().as_bytes());
            hash.update(entry.state_root.as_bytes());
        }
        let mut rejected: Vec<&str> = self
            .sidelined
            .values()
            .filter(|entry| entry.kind == Sideline::Rejected)
            .map(|entry| entry.event_id.as_str())
            .collect();
        rejected.sort_unstable();
        hash.update(&(rejected.len() as u64).to_be_bytes());
        for id in rejected {
            framed(&mut hash, id.as_bytes());
        }
        hash.update(&(self.historical_rejections.len() as u64).to_be_bytes());
        for id in &self.historical_rejections {
            framed(&mut hash, id.as_str().as_bytes());
        }
        Some(*hash.finalize().as_bytes())
    }

    /// The recorded resolution of an open fork, if there is one: what
    /// [`Self::set_current`] last stored while the room had several
    /// extremities. `None` in a linear room, whose current state is its
    /// tip's and needs no record.
    #[must_use]
    pub fn resolved_current(&self) -> Option<&StateSnapshot> {
        if self.forward_extremities.len() > 1 {
            self.current.as_ref()
        } else {
            None
        }
    }

    /// How many snapshots are currently held in memory.
    ///
    /// Exposed so a test can assert the bound holds rather than assume it. A
    /// room whose resident count tracks its length has lost the bound, which is
    /// the regression this whole mechanism exists to prevent.
    #[must_use]
    pub fn resident_len(&self) -> usize {
        self.resident.len()
    }

    /// Record a snapshot and drop whatever the window no longer covers.
    ///
    /// The entry just written always survives this call, whatever its index.
    /// That is what lets a backfill prepend — which takes an index far below
    /// the window floor — hand its `/state_ids` state to the caller for
    /// persistence before it is dropped again on the next append.
    fn make_resident(&mut self, li: i64, state: StateSnapshot) {
        self.resident.insert(li, state);
        self.evict(li);
    }

    /// Places one restored entry: its position, its payload slot and its
    /// state, the entry counted once however the restore arrived.
    fn insert_restored(&mut self, entry: LogEntry, state: StateSnapshot) {
        let li = entry.li.get();
        if self.positions.insert(entry.event_id.clone(), li).is_none() {
            self.held_entries += 1;
        }
        self.entries.insert(li, entry);
        self.make_resident(li, state);
    }

    /// Retain the window, `keep`, and every forward extremity at any age.
    ///
    /// The extremity rule is the one that is not obvious and is load-bearing:
    /// a class-D stale peer event can leave an extremity arbitrarily far back
    /// (ADR 0001), and the next local event has to merge that extremity's state
    /// with the head's. Evicting it by age would turn an ordinary federation
    /// append into a store read at best, and an unresolvable merge at worst.
    ///
    /// The floor comes from the highest resident index rather than from `keep`,
    /// so a backfill prepend cannot drag the window down and resurrect the
    /// whole room.
    fn evict(&mut self, keep: i64) {
        let Some(&newest) = self.resident.keys().next_back() else {
            return;
        };
        let floor = newest.saturating_sub_unsigned(self.resident_window as u64);
        if self
            .resident
            .first_key_value()
            .is_none_or(|(&li, _)| li >= floor)
        {
            return;
        }
        let pinned: BTreeSet<i64> = self
            .forward_extremities
            .iter()
            .filter_map(|id| self.position_of(id))
            .collect();
        self.resident
            .retain(|&li, _| li >= floor || li == keep || pinned.contains(&li));
    }

    /// Every entry in linear-index order, oldest first.
    ///
    /// Entries outside the resident window are read back through the
    /// reader, so the walk is the whole log whether or not the whole
    /// log is in memory (#816). It yields owned entries for the same
    /// reason: a read-back entry has nothing resident to borrow.
    #[must_use]
    pub fn entries(&self) -> LogEntries<'_> {
        self.entries_in((Bound::<i64>::Unbounded, Bound::<i64>::Unbounded))
    }

    /// The entries whose linear index falls in `range`, oldest first.
    ///
    /// A page that starts deep in a room's history does not first walk
    /// past everything on the other side of it: the resident part is a
    /// `BTreeMap` range probe, and the part only the store holds is one
    /// range read, taken when the walk reaches it.
    pub fn entries_in(&self, range: impl std::ops::RangeBounds<i64>) -> LogEntries<'_> {
        let range = (
            owned_bound(range.start_bound()),
            owned_bound(range.end_bound()),
        );
        LogEntries::new(self, range)
    }

    /// How many entries the log holds, resident or not.
    ///
    /// Counted in `held_entries`, apart from either resident index, so
    /// the count is the log's length and not the window's.
    #[must_use]
    pub fn len(&self) -> usize {
        self.held_entries
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.held_entries == 0
    }

    /// Look one entry up by event ID.
    ///
    /// The position is the log's own; the entry is resident or read back
    /// through the reader, and an answer that does not name the event
    /// asked for -- a reader serving another room's rows -- is refused
    /// rather than served as this room's history.
    #[must_use]
    pub fn get(&self, event_id: &EventId) -> Option<LogEntry> {
        let li = self.position_of(event_id)?;
        let entry = self.entry_at(li)?;
        (entry.event_id == *event_id).then_some(entry)
    }

    /// The entry at exactly `li`, if the log still holds it: resident,
    /// or read back through the reader (#816).
    ///
    /// Worth its own method because the alternative reads naturally and
    /// is not: `entries().find(|e| e.li.get() == li)` is a linear scan
    /// of the room, and on a path that runs per event it makes the
    /// whole read quadratic in the room's length.
    #[must_use]
    pub fn entry_at(&self, li: i64) -> Option<LogEntry> {
        if let Some(entry) = self.entries.get(&li) {
            return Some(entry.clone());
        }
        self.cold_part((Bound::Included(li), Bound::Included(li)))?;
        let entry = self.reader.as_ref()?.entry_at(li)?;
        (entry.li.get() == li).then_some(entry)
    }

    /// The newest entry at or before `li` — the seek behind "what did
    /// this room look like at that point" (SPEC §17.4). `None` means the
    /// log starts after that point.
    ///
    /// The resident candidate and the reader's are both considered and
    /// the newer taken: either can hold the answer the other cannot,
    /// the reader when the point is older than the window, the resident
    /// index when it holds a kept entry below the truncation floor.
    #[must_use]
    pub fn entry_at_or_before(&self, li: i64) -> Option<LogEntry> {
        let resident = self
            .entries
            .range(..=li)
            .next_back()
            .map(|(_, entry)| entry.clone());
        if resident.as_ref().is_some_and(|entry| entry.li.get() == li) {
            return resident;
        }
        // A cold entry newer than the resident candidate would have to
        // lie between the two, in the stretch the window trimmed.
        let lowest = resident
            .as_ref()
            .map_or(Bound::Unbounded, |entry| Bound::Excluded(entry.li.get()));
        let Some((_, end)) = self.cold_part((lowest, Bound::Included(li))) else {
            return resident;
        };
        let read = self
            .reader
            .as_ref()
            .and_then(|reader| reader.entry_at_or_before(end));
        let read = read.filter(|entry| !self.below_floor(entry.li.get()));
        match (resident, read) {
            (Some(resident), Some(read)) => Some(if read.li > resident.li {
                read
            } else {
                resident
            }),
            (resident, read) => resident.or(read),
        }
    }

    /// The entry at `li` if it is in the resident index, without
    /// consulting the reader.
    ///
    /// For bookkeeping that asks what the log itself still holds, not
    /// what it can answer for: retention deciding which stored rows a
    /// truncation has condemned needs the log's own view, because a
    /// condemned row is still in the store until the deletion lands and
    /// the accessor would read it back as live.
    #[must_use]
    pub fn resident_entry(&self, li: i64) -> Option<&LogEntry> {
        self.entries.get(&li)
    }

    /// Whether `li` is below the truncation checkpoint's floor: the
    /// stretch where the resident index is the log's only truth, because
    /// the rows there are the ones a truncation kept (rewritten, and
    /// resident) or condemned (still stored until the deletion lands,
    /// and never to be served again).
    fn below_floor(&self, li: i64) -> bool {
        self.checkpoint.is_some_and(|point| li < point.floor)
    }

    /// Every tip of the federation DAG, including any beyond the newest
    /// [`MAX_AUTHORED_PREV_EVENTS`] that a local event leaves unnamed.
    ///
    /// This is what a peer would compute from the same events, and what
    /// the store persists. It is not what a local event names -- that is
    /// [`Self::authoring_extremities`].
    #[must_use]
    pub fn forward_extremities(&self) -> &BTreeSet<EventId> {
        &self.forward_extremities
    }

    /// The forward extremities a locally authored event names: the newest
    /// [`MAX_AUTHORED_PREV_EVENTS`] tips, in linear order.
    ///
    /// In a linear room this is exactly one entry, the head. After a fork
    /// it is both tips, and the event that names them is the merge.
    pub fn authoring_extremities(&self) -> impl Iterator<Item = &EventId> {
        let mut tips: Vec<(i64, &EventId)> = self
            .forward_extremities
            .iter()
            .map(|tip| (self.position_of(tip).unwrap_or(i64::MIN), tip))
            .collect();
        tips.sort_unstable_by(|left, right| right.cmp(left));
        tips.truncate(MAX_AUTHORED_PREV_EVENTS);
        tips.sort_unstable();
        tips.into_iter().map(|(_, tip)| tip)
    }

    /// Next index a live append will take. Durable state; a reopen must
    /// restore it or the log will reissue indices it has already used.
    #[must_use]
    pub fn next_forward(&self) -> i64 {
        self.next_forward
    }

    /// Next index a backfill prepend will take.
    #[must_use]
    pub fn next_backward(&self) -> i64 {
        self.next_backward
    }

    /// The chain value covering everything this server has sequenced so far.
    ///
    /// This is what a server signs and publishes to attest to its ordering.
    #[must_use]
    pub fn head_chain(&self) -> ChainHash {
        self.head_chain
    }

    /// Where the chain restarts, if the room has been truncated.
    #[must_use]
    pub fn chain_checkpoint(&self) -> Option<ChainCheckpoint> {
        self.checkpoint
    }

    /// The chain value just before `floor`: what the first entry at or
    /// above it extends.
    ///
    /// The newest chain value among the entries below `floor`, or the
    /// current checkpoint's when none is left, or the seed for a room that
    /// was never truncated and has none.
    #[must_use]
    pub fn chain_before(&self, floor: i64) -> ChainHash {
        // Walk down through the accessor, not the resident index: below
        // a window the newest chained entry may only be in the store,
        // and the walk is over entries with no chain value, which a
        // truncated room has in bulk, so each step seeks rather than
        // scans.
        let mut before = floor.checked_sub(1);
        while let Some(li) = before {
            let Some(entry) = self.entry_at_or_before(li) else {
                break;
            };
            if let Some(chain) = entry.chain {
                return chain;
            }
            before = entry.li.get().checked_sub(1);
        }
        self.checkpoint
            .map_or_else(ChainHash::seed, |point| point.chain)
    }

    /// Drop every entry below `floor` except those in `keep`, which stay
    /// without a chain value (#817).
    ///
    /// Returns `None` when there is nothing to do: the floor is not above
    /// the checkpoint already in force. The caller makes the result
    /// durable, checkpoint first. Refuses to remove an entry that is a
    /// forward extremity, since the next append names it.
    pub fn truncate_below(
        &mut self,
        floor: i64,
        keep: &BTreeSet<LinearIndex>,
    ) -> Option<Truncation> {
        if self.checkpoint.is_some_and(|point| floor <= point.floor) {
            return None;
        }
        let tips: BTreeSet<i64> = self
            .forward_extremities
            .iter()
            .filter_map(|id| self.position_of(id))
            .collect();
        let checkpoint = ChainCheckpoint {
            floor,
            chain: self.chain_before(floor),
        };
        // The whole stretch below the floor, through the accessor: an
        // entry outside the resident window is just as doomed, and just
        // as kept, as a resident one, and its position has to go with it
        // or the log would go on answering for an event it dropped.
        let below: Vec<LogEntry> = self.entries_in(..floor).collect();
        let mut removed = Vec::new();
        let mut kept = Vec::new();
        for entry in below {
            if keep.contains(&entry.li) || tips.contains(&entry.li.get()) {
                kept.push(entry);
            } else {
                removed.push(entry);
            }
        }
        for entry in &removed {
            self.entries.remove(&entry.li.get());
            self.positions.remove(&entry.event_id);
            self.held_entries -= 1;
            self.resident.remove(&entry.li.get());
        }
        for entry in &mut kept {
            entry.chain = None;
            // A kept entry is resident from here on, whether it was or
            // not: below the floor the resident index is the log's only
            // truth (see `below_floor`), so a kept entry that stayed
            // only in the store would be one the log could no longer
            // answer for.
            self.entries.insert(entry.li.get(), entry.clone());
        }
        self.checkpoint = Some(checkpoint);
        Some(Truncation {
            checkpoint,
            removed,
            kept,
        })
    }

    /// The entry at a position this log issued.
    ///
    /// Every `li` that reaches this came from this log: read out of
    /// `positions`, or inserted a few lines above the call. The lookup
    /// cannot miss, and an index says so more plainly than an error nobody
    /// could give a reason for. `expect` rather than `allow`, so this stops
    /// compiling the day the lookup can be written without indexing instead
    /// of quietly outliving its reason. No parsed byte reaches this; it is
    /// the one indexed lookup the crate keeps, kept in one place.
    #[expect(
        clippy::indexing_slicing,
        reason = "`li` was issued by this log; see the doc comment"
    )]
    fn issued_entry(&self, li: i64) -> &LogEntry {
        &self.entries[&li]
    }

    /// Find the bounded divergent ancestry behind a set of event tips.
    ///
    /// This walks signed `prev_events`; linear-index proximity is never used to
    /// decide ancestry. The index supplies only the order the walk runs in.
    ///
    /// The search is bounded by the fork, not by room history. Every event's
    /// `li` is strictly greater than each of its parents' — appends allocate
    /// above everything held and backfill below it — so descending `li` is a
    /// valid reverse-topological order. Visiting in that order means a node's
    /// set of reaching tips is final when it is popped, so the walk can stop
    /// the moment every frontier entry is reachable from every tip: everything
    /// below that is common ancestry by definition and cannot affect the
    /// answer.
    ///
    /// Work is therefore `O(window x MAX_PREV_EVENTS)`. Each entry visited is
    /// either divergent, and so charged against `max_events`, or one of the
    /// bounded frontier that ends the walk.
    ///
    /// # Errors
    ///
    /// Returns [`ForkWindowError`] for an empty or oversized tip set, an
    /// unknown tip, a DAG without common history, or a divergent window larger
    /// than `max_events`.
    pub fn fork_window(
        &self,
        tips: &[EventId],
        max_events: usize,
    ) -> Result<ForkWindow, ForkWindowError> {
        if tips.is_empty() {
            return Err(ForkWindowError::EmptyTips);
        }
        if tips.len() > MAX_TIPS {
            return Err(ForkWindowError::TooManyTips(tips.len()));
        }

        // One bit per tip; a node reachable from all of them is common ancestry.
        let full = if tips.len() == u64::BITS as usize {
            u64::MAX
        } else {
            (1_u64 << tips.len()) - 1
        };

        let mut reached: HashMap<i64, u64> = HashMap::new();
        let mut cache: HashMap<i64, LogEntry> = HashMap::new();
        let mut frontier: BTreeSet<i64> = BTreeSet::new();
        for (index, tip) in tips.iter().enumerate() {
            let Some(li) = self.position_of(tip) else {
                return Err(ForkWindowError::UnknownTip(tip.clone()));
            };
            *reached.entry(li).or_default() |= 1_u64 << index;
            frontier.insert(li);
        }

        let mut divergent: BTreeSet<i64> = BTreeSet::new();
        let mut visited = 0_usize;

        // Reach is propagated all the way down, including through entries
        // already known common: an entry can also be reachable by a longer path
        // that has not been walked yet, and truncating there would leave its
        // reach understated and mis-report it as divergent.
        //
        // Popping by descending `li` is a reverse-topological order, so an
        // entry's reach is final when it is popped, and the first entry popped
        // that every tip reaches has the greatest `li` of any such entry — the
        // nearest common ancestor.
        let mut nearest: Option<i64> = None;

        while let Some(li) = frontier.iter().next_back().copied() {
            // Once every frontier entry is reachable from every tip, all
            // remaining history is common ancestry and cannot affect the
            // answer. This is what keeps an ordinary tip fork from walking the
            // room: it fires one pop after the fork closes.
            // A miss cannot happen -- every entry joins `frontier` and
            // `reached` in the same statement -- and reading one as "not yet
            // fully reached" keeps walking, which is the safe direction.
            if frontier
                .iter()
                .all(|entry| reached.get(entry).is_some_and(|mask| *mask == full))
            {
                nearest = nearest.or(Some(li));
                break;
            }

            frontier.remove(&li);
            visited += 1;

            let mask = reached.get(&li).copied().unwrap_or(0);
            if mask == full {
                nearest = nearest.or(Some(li));
            } else {
                divergent.insert(li);
                if divergent.len() > max_events {
                    return Err(ForkWindowError::TooLarge {
                        limit: max_events,
                        event_count: divergent.len(),
                    });
                }
            }

            // A backfill frontier names parents older than anything we hold.
            // Those are outside our history, not a corrupt index.
            // The entry comes through the accessor, cached per walk: a
            // divergent entry outside the resident window is in the
            // store, and the walk may name it again as another tip's
            // ancestor.
            if let Some(entry) = self.cached_entry(&mut cache, li) {
                for parent in &entry.prev_events {
                    if let Some(parent_li) = self.position_of(parent) {
                        *reached.entry(parent_li).or_default() |= mask;
                        frontier.insert(parent_li);
                    }
                }
            }
        }

        let Some(nearest) = nearest else {
            return Err(ForkWindowError::NoCommonAncestor);
        };

        let Some(nearest) = self.cached_entry(&mut cache, nearest) else {
            return Err(ForkWindowError::NoCommonAncestor);
        };
        let mut events = Vec::with_capacity(divergent.len());
        for li in divergent {
            let Some(entry) = self.cached_entry(&mut cache, li) else {
                return Err(ForkWindowError::NoCommonAncestor);
            };
            events.push(entry.event_id);
        }
        Ok(ForkWindow {
            nearest_common_ancestor: nearest.event_id,
            events,
            visited,
        })
    }

    /// [`Self::entry_at`] through a per-walk cache, for walks that name
    /// the same entry repeatedly -- a fork walk's ancestors above all.
    fn cached_entry(&self, cache: &mut HashMap<i64, LogEntry>, li: i64) -> Option<LogEntry> {
        if let Some(entry) = cache.get(&li) {
            return Some(entry.clone());
        }
        let entry = self.entry_at(li)?;
        cache.insert(li, entry.clone());
        Some(entry)
    }

    /// Append a received event without changing its signed `prev_events`.
    ///
    /// Parents that disagree are refused ([`Strict`]): this is the form for
    /// callers with no resolver. The server appends through
    /// [`Self::resolve_parents`] and [`Self::append_resolved`].
    ///
    /// # Errors
    ///
    /// Returns [`AppendError`] when the event is duplicated, has invalid or
    /// unknown predecessors, exceeds the Matrix parent limit, or its parents'
    /// states differ.
    pub fn append_remote(&mut self, input: EventInput) -> Result<&LogEntry, AppendError> {
        self.append(input)
    }

    /// Author an event on the current extremities ([`Self::authoring_extremities`]).
    ///
    /// In a linear room this is exactly one parent. After a stale class-D PDU it
    /// is a bounded set of parents, which collapses the federation DAG back to
    /// one extremity while the event still receives one linear storage index.
    ///
    /// # Errors
    ///
    /// Returns [`AppendError`] when the new event is duplicated, the room has
    /// invalid predecessor state, or the parents' states differ ([`Strict`]).
    pub fn append_local(
        &mut self,
        event_id: impl Into<Box<str>>,
        state_key: Option<StateKey>,
    ) -> Result<&LogEntry, AppendError> {
        let input = EventInput {
            event_id: EventId::new(event_id),
            prev_events: self.authoring_extremities().cloned().collect(),
            state_key,
        };
        self.append(input)
    }

    /// Validate an event's parents and compute its depth.
    fn check_parents(&self, input: &EventInput) -> Result<u64, AppendError> {
        if self.holds(&input.event_id) {
            return Err(AppendError::DuplicateEvent(input.event_id.clone()));
        }
        if input.prev_events.len() > MAX_PREV_EVENTS {
            return Err(AppendError::TooManyPredecessors(input.prev_events.len()));
        }
        if let Some(first) = input.prev_events.first()
            && self.is_empty()
            && self.sidelined.is_empty()
        {
            return Err(AppendError::UnknownPredecessor(first.clone()));
        }
        if !self.is_empty() && input.prev_events.is_empty() {
            return Err(AppendError::MissingPredecessor);
        }
        let mut depth = 0_u64;
        for parent in &input.prev_events {
            let parent_depth = if let Some(entry) = self.get(parent) {
                entry.depth
            } else if let Some(sidelined) = self.sidelined.get(parent) {
                sidelined.depth
            } else {
                return Err(AppendError::UnknownPredecessor(parent.clone()));
            };
            depth = depth.max(parent_depth.saturating_add(1));
        }
        Ok(depth)
    }

    fn append(&mut self, input: EventInput) -> Result<&LogEntry, AppendError> {
        self.check_parents(&input)?;
        let state_before =
            self.resolve_parents(&input.prev_events, &mut Strict, &mut |_: &StateRoot| None)?;
        self.append_resolved(input, state_before)
    }

    /// Append an accepted event whose state before it the caller resolved
    /// ([`Self::resolve_parents`]).
    ///
    /// The event becomes a forward extremity and its parents stop being
    /// ones. With one extremity left, the room's current state is that
    /// event's; with several, the caller records their resolution with
    /// [`Self::set_current`].
    ///
    /// # Errors
    ///
    /// Returns [`AppendError`] when the event is duplicated, names too many
    /// or unknown parents, or the index space is exhausted.
    pub fn append_resolved(
        &mut self,
        input: EventInput,
        state_before: StateSnapshot,
    ) -> Result<&LogEntry, AppendError> {
        let depth = self.check_parents(&input)?;
        self.place_forward(input, state_before, depth)
    }

    /// Append an accepted event whose predecessors this log does not all
    /// hold, on the state before it that a participating server named
    /// (`/state_ids`) and the receiver verified -- the forward half of
    /// accepting a federation gap.
    ///
    /// A server that was offline longer than dependency recovery can span
    /// still has to take the room's new events; refusing them freezes the
    /// room forever, because every later event descends from the ones it
    /// cannot place. So the event is placed as a forward event across the
    /// gap: its `prev_events` are kept exactly as signed, the held ones stop
    /// being forward extremities as on any append, and the unknown ones are
    /// simply absent -- the gap between them and this log's history is
    /// backfill's to fill later. Every other extremity stays one, unlike
    /// [`Self::append_seeded`]: the room's own head and the new event are
    /// both tips, and the next event authored here names both, which is
    /// the merge that resolves their states.
    ///
    /// `depth` is the event's signed depth, raised above any held parent's
    /// so the log's depth stays monotonic along the edges it can see.
    ///
    /// The entry carries a chain value: this server sequenced it live, which
    /// is what the chain attests, unlike seeded or backfilled history.
    ///
    /// # Errors
    ///
    /// Returns [`AppendError::DuplicateEvent`] for an event already held,
    /// [`AppendError::MissingPredecessor`] for an event naming no parents,
    /// [`AppendError::TooManyPredecessors`], [`AppendError::EmptyRoom`] when
    /// there is no history to be beside, or
    /// [`AppendError::IndexSpaceExhausted`].
    pub fn append_across_gap(
        &mut self,
        input: EventInput,
        state_before: StateSnapshot,
        depth: u64,
    ) -> Result<&LogEntry, AppendError> {
        if self.holds(&input.event_id) {
            return Err(AppendError::DuplicateEvent(input.event_id));
        }
        if input.prev_events.len() > MAX_PREV_EVENTS {
            return Err(AppendError::TooManyPredecessors(input.prev_events.len()));
        }
        if input.prev_events.is_empty() {
            return Err(AppendError::MissingPredecessor);
        }
        if self.is_empty() {
            return Err(AppendError::EmptyRoom);
        }
        let mut depth = depth;
        for parent in &input.prev_events {
            let held = self
                .get(parent)
                .map(|entry| entry.depth)
                .or_else(|| self.sidelined.get(parent).map(|entry| entry.depth));
            if let Some(parent_depth) = held {
                depth = depth.max(parent_depth.saturating_add(1));
            }
        }
        self.place_forward(input, state_before, depth)
    }

    /// The shared tail of a live append: index, chain, extremities and the
    /// resident state after the event. Parents not held are no extremity,
    /// so removing them is a no-op, which is what lets the gap path share it.
    fn place_forward(
        &mut self,
        input: EventInput,
        state_before: StateSnapshot,
        depth: u64,
    ) -> Result<&LogEntry, AppendError> {
        let mut state_after = state_before;
        let state_key = input.state_key;
        if let Some(state_key) = &state_key {
            state_after = state_after.apply(state_key, input.event_id.as_str());
        }

        let li = self.next_forward;
        self.next_forward = self
            .next_forward
            .checked_add(1)
            .ok_or(AppendError::IndexSpaceExhausted)?;

        let chain = self.head_chain.extend(&input.event_id);
        let entry = LogEntry {
            li: LinearIndex(li),
            event_id: input.event_id,
            prev_events: input.prev_events,
            depth,
            state_key,
            chain: Some(chain),
            state_root: state_after.root(),
        };
        self.head_chain = chain;

        for parent in &entry.prev_events {
            self.forward_extremities.remove(parent);
        }
        self.forward_extremities.insert(entry.event_id.clone());
        if self.forward_extremities.len() == 1 {
            self.current = None;
        }
        if self.positions.insert(entry.event_id.clone(), li).is_none() {
            self.held_entries += 1;
        }
        self.entries.insert(li, entry);
        self.trim_index(li);
        // After the extremity set is updated, so a parent that just stopped
        // being an extremity stops being pinned by it.
        self.make_resident(li, state_after);
        Ok(self.issued_entry(li))
    }

    /// Hold a soft-failed or rejected event for the DAG, outside the
    /// timeline ([`Sideline`]).
    ///
    /// A rejected event's state is the state before it; a soft-failed
    /// event's is that state with the event applied, because the spec only
    /// keeps a soft-failed event from clients and extremities, not from
    /// the state of whatever later names it. Neither changes the forward
    /// extremities: the event is not one, and its parents stay what they
    /// were.
    ///
    /// # Errors
    ///
    /// Returns [`AppendError`] when the event is duplicated or names too many
    /// or unknown parents.
    pub fn sideline(
        &mut self,
        input: EventInput,
        state_before: StateSnapshot,
        kind: Sideline,
    ) -> Result<&SidelinedEntry, AppendError> {
        let depth = self.check_parents(&input)?;
        let state_after = match (&input.state_key, kind) {
            (Some(key), Sideline::SoftFailed) => state_before.apply(key, input.event_id.as_str()),
            _ => state_before,
        };
        let entry = SidelinedEntry {
            event_id: input.event_id.clone(),
            prev_events: input.prev_events,
            depth,
            state_key: input.state_key,
            kind,
            state_root: state_after.root(),
        };
        self.restore_sidelined(entry, state_after);
        self.sidelined
            .get(&input.event_id)
            .ok_or(AppendError::UnknownPredecessor(input.event_id))
    }

    /// Put back a sidelined event read from storage, with its state.
    pub fn restore_sidelined(&mut self, entry: SidelinedEntry, state: StateSnapshot) {
        // A log's states share its numbering: a foreign snapshot is rebased
        // at the door, so everything this log persists resolves through one
        // table. Same table is a no-op clone.
        let state = state.with_table(&self.table);
        self.sidelined_state.insert(entry.event_id.clone(), state);
        self.record_sidelined(entry);
    }

    /// Put back a sidelined event read from storage without its state,
    /// which [`Self::state_after_any`] reads from the store, verified, if
    /// anything names the event. What a runtime restore does: the root is
    /// the record's, so nothing is lost but the hydration nobody asked for.
    pub fn restore_sidelined_entry(&mut self, entry: SidelinedEntry) {
        self.sidelined_state.remove(&entry.event_id);
        self.record_sidelined(entry);
    }

    fn record_sidelined(&mut self, entry: SidelinedEntry) {
        let previous = self.sidelined.get(&entry.event_id).map(|old| old.kind);
        if previous != Some(entry.kind)
            && (entry.kind == Sideline::Rejected || previous == Some(Sideline::Rejected))
        {
            let mut hash = blake3::Hasher::new();
            hash.update(b"spindle-native-rejection-policy-v1");
            hash.update(&self.native_rejection_policy_id);
            hash.update(entry.event_id.as_str().as_bytes());
            hash.update(&[u8::from(entry.kind == Sideline::Rejected)]);
            self.native_rejection_policy_id = *hash.finalize().as_bytes();
        }
        self.sidelined.insert(entry.event_id.clone(), entry);
    }

    /// The sidelined event's state, when it is resident.
    #[must_use]
    pub fn sidelined_state(&self, event_id: &EventId) -> Option<&StateSnapshot> {
        self.sidelined_state.get(event_id)
    }

    /// Append an event whose state is supplied rather than derived — the
    /// seeding path for a room joined over federation.
    ///
    /// A remote join hands this server a state set and a join event with no
    /// shared history behind them: the parents the events name live on the
    /// resident server, not here. Deriving state by folding parents is
    /// therefore impossible, and the caller supplies each event's
    /// state-after instead, built by replaying the remote state in
    /// dependency order. `chain` stays `None` for the same reason it does
    /// on backfill: this history was sequenced by somebody else.
    ///
    /// The appended event becomes the sole forward extremity, so seeding a
    /// room is a run of these calls ending with the join, after which
    /// ordinary appends continue from it.
    ///
    /// # Errors
    ///
    /// Returns [`AppendError::DuplicateEvent`] for an event already held,
    /// or [`AppendError::IndexSpaceExhausted`].
    pub fn append_seeded(
        &mut self,
        input: EventInput,
        state_after: StateSnapshot,
        depth: u64,
    ) -> Result<&LogEntry, AppendError> {
        if self.position_of(&input.event_id).is_some() {
            return Err(AppendError::DuplicateEvent(input.event_id));
        }
        if input.prev_events.len() > MAX_PREV_EVENTS {
            return Err(AppendError::TooManyPredecessors(input.prev_events.len()));
        }
        let state_after = state_after.with_table(&self.table);

        let li = self.next_forward;
        self.next_forward = self
            .next_forward
            .checked_add(1)
            .ok_or(AppendError::IndexSpaceExhausted)?;

        let entry = LogEntry {
            li: LinearIndex(li),
            event_id: input.event_id,
            prev_events: input.prev_events,
            depth,
            state_key: input.state_key,
            chain: None,
            state_root: state_after.root(),
        };

        self.forward_extremities.clear();
        self.current = None;
        self.forward_extremities.insert(entry.event_id.clone());
        if self.positions.insert(entry.event_id.clone(), li).is_none() {
            self.held_entries += 1;
        }
        self.entries.insert(li, entry);
        self.trim_index(li);
        self.make_resident(li, state_after);
        Ok(self.issued_entry(li))
    }

    /// Fill the state slots a partial-state join left empty (MSC3706), in
    /// the state after every entry from `from` on, every sidelined event,
    /// and the recorded resolution of a fork.
    ///
    /// A resident answering `send_join` with `members_omitted` leaves most
    /// member events out of the state before the join, so every snapshot
    /// this server built from the join onward lacks them. The full state at
    /// the join, fetched later, names them; each snapshot then gains the
    /// ones it has no value for. A slot it does hold is kept: an event at or
    /// after the join wrote it, and that is newer than anything the state
    /// *before* the join can say. This is Synapse's de-partial-stating of
    /// each partial-state event, done in place: the order, the chain and
    /// the events are untouched, only the content address of the state
    /// after each entry moves.
    ///
    /// The first snapshot is filled whole; each later one is the previous
    /// filled snapshot patched with only the slots that changed between the
    /// two old snapshots, so the cost is the fill once plus the room's state
    /// changes since the join -- not the fill once per entry.
    ///
    /// # Errors
    ///
    /// [`AppendError::StateNotResident`] for a snapshot that is neither
    /// resident nor readable through `load`; nothing has changed then.
    pub fn fill_partial_state(
        &mut self,
        from: LinearIndex,
        fill: &BTreeMap<StateKey, EventId>,
        load: &mut dyn FnMut(&StateRoot) -> Option<Vec<u8>>,
    ) -> Result<FilledStates, AppendError> {
        let filled_whole = |state: &StateSnapshot| -> StateSnapshot {
            let mut out = state.clone();
            for (key, id) in fill {
                if out.get(key).is_none() {
                    out = out.apply(key, id.as_str());
                }
            }
            out
        };

        // Read every old snapshot first and change nothing until all of
        // them are in hand, so a failed rehydration leaves the log as it
        // was rather than half filled.
        let ids: Vec<(i64, EventId)> = self
            .entries_in(from.get()..)
            .map(|entry| (entry.li.get(), entry.event_id))
            .collect();
        let mut old: Vec<(i64, StateSnapshot)> = Vec::with_capacity(ids.len());
        for (li, id) in &ids {
            old.push((*li, self.state_after_any(id, load)?));
        }
        let sidelined_ids: Vec<EventId> = self.sidelined.keys().cloned().collect();
        let mut old_sidelined = Vec::with_capacity(sidelined_ids.len());
        for id in sidelined_ids {
            let state = self.state_after_any(&id, load)?;
            old_sidelined.push((id, state));
        }

        let mut entries = Vec::with_capacity(old.len());
        let mut previous: Option<(StateSnapshot, StateSnapshot)> = None;
        for (li, replaced) in old {
            let state = match &previous {
                None => filled_whole(&replaced),
                Some((old_previous, new_previous)) => {
                    let mut state = new_previous.clone();
                    for (key, _, now) in old_previous.diff(&replaced) {
                        state = match now.or_else(|| fill.get(&key).map(EventId::as_str)) {
                            Some(id) => state.apply(&key, id),
                            None => state.remove(&key),
                        };
                    }
                    state
                }
            };
            previous = Some((replaced.clone(), state.clone()));
            if state.root() == replaced.root() {
                continue;
            }
            // The entry may be outside the resident window: then there
            // is no in-memory copy to move, and the filled entry the
            // caller persists carries the new root on its own. Either
            // way the entry is read back through the accessor and its
            // root set on the copy, so the persisted record is the
            // filled one.
            if let Some(entry) = self.entries.get_mut(&li) {
                entry.state_root = state.root();
            }
            if let Some(resident) = self.resident.get_mut(&li) {
                *resident = state.clone();
            }
            let Some(mut entry) = self.entry_at(li) else {
                continue;
            };
            entry.state_root = state.root();
            entries.push(FilledEntry {
                entry,
                state,
                replaced,
            });
        }

        let mut sidelined = Vec::with_capacity(old_sidelined.len());
        for (id, replaced) in old_sidelined {
            let state = filled_whole(&replaced);
            if state.root() == replaced.root() {
                continue;
            }
            let Some(entry) = self.sidelined.get_mut(&id) else {
                continue;
            };
            entry.state_root = state.root();
            let entry = entry.clone();
            self.sidelined_state.insert(id, state.clone());
            sidelined.push(FilledSidelined {
                entry,
                state,
                replaced,
            });
        }

        if let Some(current) = self.current.take() {
            self.current = Some(filled_whole(&current));
        }
        Ok(FilledStates { entries, sidelined })
    }

    /// Place one backfilled event before everything currently held.
    ///
    /// Backfill walks strictly backwards from the earliest event we have, so
    /// these take descending non-positive indices and never collide with live
    /// history. Two things are supplied by the caller rather than derived:
    ///
    /// - `state_after`, because the state of backfilled history is established
    ///   per chunk from one `/state_ids` call folded forward (SPEC §6.5), not
    ///   by walking parents we may not hold.
    /// - `depth`, because a backfilled PDU carries its own signed depth.
    ///
    /// The event's `prev_events` may name events older than anything we hold;
    /// that is ordinary at a backfill frontier, not an error.
    ///
    /// # Errors
    ///
    /// Returns [`AppendError`] when the event is already present, exceeds the
    /// Matrix parent limit, the room is empty, or the index space is exhausted.
    pub fn prepend_remote(
        &mut self,
        input: EventInput,
        state_after: StateSnapshot,
        depth: u64,
    ) -> Result<&LogEntry, AppendError> {
        if self.position_of(&input.event_id).is_some() {
            return Err(AppendError::DuplicateEvent(input.event_id));
        }
        if input.prev_events.len() > MAX_PREV_EVENTS {
            return Err(AppendError::TooManyPredecessors(input.prev_events.len()));
        }
        if self.is_empty() {
            return Err(AppendError::EmptyRoom);
        }
        let state_after = state_after.with_table(&self.table);

        let li = self.next_backward;
        self.next_backward = self
            .next_backward
            .checked_sub(1)
            .ok_or(AppendError::IndexSpaceExhausted)?;

        let entry = LogEntry {
            li: LinearIndex(li),
            event_id: input.event_id,
            prev_events: input.prev_events,
            depth,
            state_key: input.state_key,
            // Backfilled history was sequenced by somebody else.
            chain: None,
            state_root: state_after.root(),
        };

        // Backfilled history is never a forward extremity: it is, by
        // construction, behind everything we already hold.
        if self.positions.insert(entry.event_id.clone(), li).is_none() {
            self.held_entries += 1;
        }
        self.entries.insert(li, entry);
        self.trim_index(li);
        // Backfill takes descending indices, so it is always below the window
        // floor and this snapshot is dropped again immediately. That is correct
        // and deliberate: backfilled state came from `/state_ids`, is persisted
        // by the commit, and is rehydrated rather than refolded on reopen.
        self.make_resident(li, state_after);
        Ok(self.issued_entry(li))
    }
}

fn owned_bound(bound: Bound<&i64>) -> Bound<i64> {
    match bound {
        Bound::Included(li) => Bound::Included(*li),
        Bound::Excluded(li) => Bound::Excluded(*li),
        Bound::Unbounded => Bound::Unbounded,
    }
}

/// How many cold rows a walk reads first: a `/messages` page of ten and
/// its token fit, so the common page is one read.
const FIRST_COLD_BATCH: usize = 16;

/// Where the doubling stops, which bounds what a full walk holds at once.
const MAX_COLD_BATCH: usize = 1024;

/// The part of a walk only the reader holds, read from either end.
struct ColdRows {
    /// Indices, inclusive, neither end has read yet.
    unread: Option<(i64, i64)>,
    /// Read by the forward walk and not yet taken, oldest first.
    front: VecDeque<LogEntry>,
    /// Read by the backward walk and not yet taken, oldest first.
    back: VecDeque<LogEntry>,
    /// The next read's size.
    batch: usize,
}

/// A walk over a [`RoomLog`]'s entries in a range, oldest first: the
/// resident ones from the index, the rest read back through the log's
/// reader (#816).
///
/// The read-back part is taken in growing batches as the walk reaches it
/// ([`ColdRows`]), and a walk that stays in the resident tail -- `.rev().take(..)` over
/// recent history is the common one -- never pays for it: from the back,
/// the reader is only probed for its newest index in the range, and the
/// scan itself waits until the resident tail is drained past it. The
/// reader is only ever asked about the part of the range the window has
/// trimmed ([`RoomLog::cold_part`]); a walk with no such part is a walk
/// over the resident index alone.
pub struct LogEntries<'a> {
    log: &'a RoomLog,
    /// The part of the range only the reader holds, inclusive at both
    /// ends; `None` when the window has trimmed nothing in range.
    cold_range: Option<(i64, i64)>,
    /// The resident side's live bounds, shrinking as the walk consumes
    /// entries from either end. Probing the map with them per step is
    /// O(log n), the same cost the map's own range iterator pays.
    front_bound: Bound<i64>,
    back_bound: Bound<i64>,
    /// The reader's side of the walk; `None` until the walk reaches it.
    cold: Option<ColdRows>,
    /// The reader's newest index in range, probed once, so a backward
    /// walk knows when the resident tail stops being the whole answer.
    /// The outer `Option` is "not probed yet"; the inner is the probe's
    /// answer, where `None` means the reader holds nothing in range.
    #[allow(
        clippy::option_option,
        reason = "unprobed and probed-empty are different states of the walk"
    )]
    ceiling: Option<Option<i64>>,
    /// The smallest resident index in range, probed once, so a backward
    /// walk that has drained the resident side knows whether anything
    /// cold is left below it before it pays for the scan.
    #[allow(
        clippy::option_option,
        reason = "unprobed and probed-empty are different states of the walk"
    )]
    bottom: Option<Option<i64>>,
}

impl<'a> LogEntries<'a> {
    fn new(log: &'a RoomLog, range: (Bound<i64>, Bound<i64>)) -> Self {
        // The probe validates the range the way the map range this
        // replaces did: an inverted range is a caller bug and panics
        // here, at the call, not midway through a walk.
        let _ = log.entries.range(range);
        Self {
            log,
            cold_range: log.cold_part(range),
            front_bound: range.0,
            back_bound: range.1,
            cold: None,
            ceiling: None,
            bottom: None,
        }
    }

    /// Whether the resident bounds have met: nothing resident is left
    /// between them, and probing the map with them would be the
    /// both-excluded range it refuses.
    fn resident_spent(&self) -> bool {
        match (self.front_bound, self.back_bound) {
            (Bound::Included(lo), Bound::Included(hi)) => lo > hi,
            (
                Bound::Included(lo) | Bound::Excluded(lo),
                Bound::Included(hi) | Bound::Excluded(hi),
            ) => lo >= hi,
            _ => false,
        }
    }

    fn resident_front(&self) -> Option<(i64, LogEntry)> {
        if self.resident_spent() {
            return None;
        }
        self.log
            .entries
            .range((self.front_bound, self.back_bound))
            .next()
            .map(|(li, entry)| (*li, entry.clone()))
    }

    fn resident_back(&self) -> Option<(i64, LogEntry)> {
        if self.resident_spent() {
            return None;
        }
        self.log
            .entries
            .range((self.front_bound, self.back_bound))
            .next_back()
            .map(|(li, entry)| (*li, entry.clone()))
    }

    fn materialize(&mut self) {
        if self.cold.is_none() {
            self.cold = Some(ColdRows {
                unread: self.cold_range,
                front: VecDeque::new(),
                back: VecDeque::new(),
                batch: FIRST_COLD_BATCH,
            });
        }
    }

    /// The next batch of the unread cold range from one end.
    ///
    /// The reader serves rows, not the log's view of them: what is
    /// resident is dropped, because the index's copy is the live one.
    /// Nothing below the floor is here to drop -- the cold part starts
    /// at it.
    fn read_cold(&mut self, from_back: bool) {
        let (Some(cold), Some(reader)) = (&mut self.cold, &self.log.reader) else {
            return;
        };
        let Some((start, end)) = cold.unread else {
            return;
        };
        let limit = cold.batch;
        cold.batch = (limit * 2).min(MAX_COLD_BATCH);
        let mut rows = if from_back {
            reader.last_in(start, end, limit)
        } else {
            reader.first_in(start, end, limit)
        };
        // A short batch is the last one there is.
        cold.unread = if rows.len() < limit {
            None
        } else if from_back {
            rows.first()
                .and_then(|entry| entry.li.get().checked_sub(1))
                .map(|end| (start, end))
                .filter(|(start, end)| start <= end)
        } else {
            rows.last()
                .and_then(|entry| entry.li.get().checked_add(1))
                .map(|start| (start, end))
                .filter(|(start, end)| start <= end)
        };
        rows.retain(|entry| !self.log.entries.contains_key(&entry.li.get()));
        if from_back {
            cold.back = rows.into();
        } else {
            cold.front = rows.into();
        }
    }

    fn probe_ceiling(&self) -> Option<i64> {
        let reader = self.log.reader.as_ref()?;
        let (_, end) = self.cold_range?;
        reader.entry_at_or_before(end).map(|entry| entry.li.get())
    }

    /// The smallest resident index in range, probed once.
    fn resident_bottom(&mut self) -> Option<i64> {
        if let Some(bottom) = self.bottom {
            return bottom;
        }
        let bottom = self.resident_front().map(|(li, _)| li);
        self.bottom = Some(bottom);
        bottom
    }

    /// Whether the reader holds an entry in the cold part of the range
    /// below `bottom` that the walk has not reached: the newest store
    /// row under the resident bottom, checked against the cold part's
    /// start, which is at or above the truncation floor, below which
    /// rows are not the log's to serve.
    fn cold_remains_below(&self, bottom: i64) -> bool {
        let (Some(reader), Some((start, end))) = (&self.log.reader, self.cold_range) else {
            return false;
        };
        let Some(below) = bottom.checked_sub(1) else {
            return false;
        };
        reader
            .entry_at_or_before(end.min(below))
            .is_some_and(|entry| entry.li.get() >= start)
    }

    /// The reader's newest index in the cold part below `li`: the
    /// ceiling for the steps after the entry at `li` has been taken
    /// from the back.
    fn probe_ceiling_below(&self, li: i64) -> Option<i64> {
        let reader = self.log.reader.as_ref()?;
        let (_, end) = self.cold_range?;
        let end = end.min(li.checked_sub(1)?);
        reader.entry_at_or_before(end).map(|entry| entry.li.get())
    }

    /// The oldest cold entry not yet taken, reading on as needed. Once
    /// nothing is unread, that is the oldest of what the back end read.
    fn cold_front_li(&mut self) -> Option<LinearIndex> {
        loop {
            let cold = self.cold.as_ref()?;
            if let Some(entry) = cold.front.front() {
                return Some(entry.li);
            }
            if cold.unread.is_none() {
                return cold.back.front().map(|entry| entry.li);
            }
            self.read_cold(false);
        }
    }

    /// [`Self::cold_front_li`] from the other end.
    fn cold_back_li(&mut self) -> Option<LinearIndex> {
        loop {
            let cold = self.cold.as_ref()?;
            if let Some(entry) = cold.back.back() {
                return Some(entry.li);
            }
            if cold.unread.is_none() {
                return cold.front.back().map(|entry| entry.li);
            }
            self.read_cold(true);
        }
    }

    /// The entry [`Self::cold_front_li`] just named.
    fn take_cold_front(&mut self) -> Option<LogEntry> {
        let cold = self.cold.as_mut()?;
        cold.front.pop_front().or_else(|| cold.back.pop_front())
    }

    /// The entry [`Self::cold_back_li`] just named.
    fn take_cold_back(&mut self) -> Option<LogEntry> {
        let cold = self.cold.as_mut()?;
        cold.back.pop_back().or_else(|| cold.front.pop_back())
    }

    fn take_resident_back(&mut self) -> Option<LogEntry> {
        let (li, entry) = self.resident_back()?;
        self.back_bound = Bound::Excluded(li);
        Some(entry)
    }
}

impl Iterator for LogEntries<'_> {
    type Item = LogEntry;

    fn next(&mut self) -> Option<LogEntry> {
        if self.cold_range.is_some() {
            self.materialize();
        }
        let front = self.resident_front();
        match (self.cold_front_li(), front) {
            (Some(cold), Some((li, _))) if cold < LinearIndex(li) => self.take_cold_front(),
            (_, Some((li, entry))) => {
                self.front_bound = Bound::Excluded(li);
                Some(entry)
            }
            (Some(_), None) => self.take_cold_front(),
            (None, None) => None,
        }
    }
}

impl DoubleEndedIterator for LogEntries<'_> {
    fn next_back(&mut self) -> Option<LogEntry> {
        if self.cold.is_none() && self.cold_range.is_some() {
            // Stay out of the store while the resident tail is above
            // everything the reader holds in range: probe the reader's
            // newest index once, and only scan when the walk reaches it.
            let ceiling = if let Some(ceiling) = self.ceiling {
                ceiling
            } else {
                let ceiling = self.probe_ceiling();
                self.ceiling = Some(ceiling);
                ceiling
            };
            // Captured before the walk drains anything: at the end the
            // resident side is spent and its bottom can no longer be
            // probed, which is exactly when the answer is needed.
            self.resident_bottom();
            let resident_back = self.resident_back().map(|(li, _)| li);
            match (resident_back, ceiling) {
                (Some(_), None) => return self.take_resident_back(),
                (None, None) => return None,
                (None, Some(_)) => {
                    // The resident side is drained. What is left, if
                    // anything, is cold and below the resident bottom;
                    // probe for it rather than scanning on the chance.
                    match self.resident_bottom() {
                        None => self.materialize(),
                        Some(bottom) if self.cold_remains_below(bottom) => {
                            self.materialize();
                        }
                        Some(_) => return None,
                    }
                }
                (Some(li), Some(newest)) if li > newest => {
                    return self.take_resident_back();
                }
                (Some(li), Some(newest)) if li == newest => {
                    // The reader's newest in range is this very entry's
                    // row, so the resident copy is the answer and the
                    // cold part is all below it. Step the probe down past
                    // it, so the next step compares against the reader's
                    // next newest rather than this one again.
                    let taken = self.take_resident_back();
                    self.ceiling = Some(self.probe_ceiling_below(li));
                    return taken;
                }
                _ => self.materialize(),
            }
        }
        let back = self.resident_back();
        match (self.cold_back_li(), back) {
            (Some(cold), Some((li, _))) if cold > LinearIndex(li) => self.take_cold_back(),
            (_, Some((li, entry))) => {
                self.back_bound = Bound::Excluded(li);
                Some(entry)
            }
            (Some(_), None) => self.take_cold_back(),
            (None, None) => None,
        }
    }
}

/// Loads a stored state-trie node by its content address.
pub type NodeLoader<'a> = &'a mut dyn FnMut(&StateRoot) -> Option<Vec<u8>>;

/// One entry read back from storage, ready to be replayed.
#[derive(Clone, Debug)]
pub struct RestoredEntry {
    pub li: LinearIndex,
    pub event_id: EventId,
    pub prev_events: Vec<EventId>,
    pub depth: u64,
    pub state_key: Option<StateKey>,
    /// The state root recorded when this entry was first written.
    pub expected_state_root: [u8; 32],
    /// The chain value recorded when this entry was sequenced, if this server
    /// sequenced it.
    pub chain: Option<[u8; 32]>,
}

/// A runtime log whose selected resident roots and complete chain were checked.
/// Older state roots remain recorded and are verified when requested; this is
/// deliberately distinct from an exhaustive restoration result.
#[derive(Clone, Debug)]
pub struct RuntimeRestoredLog {
    pub log: RoomLog,
}

/// A log rebuilt from storage, plus whichever entries could not be verified.
#[derive(Clone, Debug)]
pub struct RestoredLog {
    pub log: RoomLog,
    /// Entries whose recorded chain value does not match the one recomputed
    /// from the entries before them.
    ///
    /// The chain commits to the whole ordered history, so a break here means
    /// the log was altered after it was sequenced — an event edited, removed,
    /// or reordered. Unlike `unverified`, there is no benign explanation: this
    /// is the tamper signal (SPEC §13.3), and the first broken index is where
    /// the history stopped matching what was attested.
    pub broken_chain: Vec<LinearIndex>,

    /// Entries whose refolded state disagrees with the root recorded at write
    /// time.
    ///
    /// Expected for backfilled ranges, whose state was supplied by the caller
    /// from `/state_ids` (SPEC §6.5) rather than derived from parents this log
    /// holds — re-establishing it is a fetch, not a replay. Anything else in
    /// here is corruption, and the caller must treat it as such rather than
    /// serving state it could not reproduce.
    pub unverified: Vec<LinearIndex>,
}

/// Why a log could not be rebuilt from storage.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RestoreError {
    /// Entries were not supplied in ascending linear-index order.
    OutOfOrder { expected_after: i64, found: i64 },
    /// Two entries claim the same index.
    DuplicateIndex(i64),
    /// Two positions cannot identify the same event.
    DuplicateEvent(EventId),
    /// A next-position counter would collide with an existing index.
    InvalidCounters {
        next_forward: i64,
        next_backward: i64,
    },
    /// A selected persisted root could not be completely read and hash-verified.
    UnreadableState(i64),
    /// A restored sidelined event has an unreadable persisted state root.
    UnreadableSidelined(EventId),
    /// The recorded attestation disagreed with the ordered event history.
    BrokenChain(i64),
    /// Metadata names a tip that is not present in the accepted log.
    MissingExtremity(EventId),
    /// A windowed restore ([`LogRestore::with_window`]) was asked for a
    /// check that needs entries it had already let go. Not damage: the
    /// caller restores again without a window.
    WindowTooNarrow,
}

/// The most entries a restore reserves index space for up front.
///
/// The hint comes from the room's counters, which are read from disk: a
/// corrupt counter must not become a multi-gigabyte allocation, so the
/// reservation is capped and a larger room simply grows past it.
const MAX_RESTORE_RESERVATION: usize = 1 << 21;

/// What a windowed [`LogRestore`] keeps besides the newest entries.
#[derive(Debug)]
struct RestoreWindow {
    /// How many of the newest entries to hold.
    held: usize,
    /// A digest per event, for the duplicate check.
    seen: HashSet<u128>,
    /// Older entries spared from eviction, in ascending order.
    tips: Vec<(i64, LogEntry)>,
    /// The first position seen, for the counter check.
    lowest: Option<i64>,
    evicted: bool,
}

/// [`RoomLog::restore_runtime`] and [`RoomLog::restore_exhaustive`], fed
/// one record at a time.
///
/// The batch forms take an iterator, which forces a store to materialize
/// every record before the first is checked -- for a room of a million
/// events, a second full copy of its log held only to be walked once.
/// This lets the store decode each row straight out of its own scan and
/// hand it over, with every check the batch forms make applied in the same
/// order: ascending unique positions, unique events, the recomputed chain,
/// and, in [`Self::finish_runtime`], the counters, the tips and the
/// selected roots.

#[derive(Debug)]
pub struct LogRestore {
    log: RoomLog,
    /// The accepted entries, in ascending order, until [`Self::finish`]
    /// builds the log's map from them in one pass. Inserting a million
    /// ascending keys one at a time splits every node at its middle and
    /// leaves the map half empty; building it from the sorted run packs
    /// each node full, which is most of the memory the log's index costs
    /// and a good part of the time.
    entries: VecDeque<(i64, LogEntry)>,
    /// Set for a windowed restore ([`Self::with_window`]).
    window: Option<RestoreWindow>,
    /// A recorded chain value the restore has not reached yet (#816):
    /// entries below it are accepted without re-hashing, and the entry
    /// at it decides whether that was sound. See
    /// [`Self::with_periodic_checkpoint`].
    fast_forward: Option<PeriodicChainCheckpoint>,
    previous: Option<i64>,
    /// A recorded resolution of the room's fork: the digest of what it
    /// resolved ([`RoomLog::current_inputs`]) and its state's root.
    current: Option<([u8; 32], StateRoot)>,
}

impl LogRestore {
    /// Begin a restore. `expected_entries` only sizes the event index; it
    /// is a hint, and any count of entries may follow.
    #[must_use]
    pub fn new(
        next_forward: i64,
        next_backward: i64,
        forward_extremities: impl IntoIterator<Item = EventId>,
        expected_entries: usize,
        table: Arc<dyn StateKeyTable>,
    ) -> Self {
        let mut log = RoomLog::new(table);
        log.next_forward = next_forward;
        log.next_backward = next_backward;
        log.forward_extremities = forward_extremities.into_iter().collect();
        let reserve = expected_entries.min(MAX_RESTORE_RESERVATION);
        log.positions.reserve(reserve);
        Self {
            log,
            entries: VecDeque::with_capacity(reserve),
            window: None,
            fast_forward: None,
            previous: None,
            current: None,
        }
    }

    /// Hold only the newest entries while restoring, instead of building
    /// the whole log and trimming it at [`RoomLog::attach_reader`] (#816).
    /// Every row is still checked. Without this a room of millions of
    /// events costs gigabytes to load although a few thousand entries stay.
    ///
    /// `reader` must answer for every entry and its position, as
    /// [`RoomLog::attach_reader`] requires. Call before the first
    /// [`Self::push`]; a `window` of 0 changes nothing.
    #[must_use]
    pub fn with_window(mut self, reader: Arc<dyn LogReader>, window: usize) -> Self {
        if window == 0 {
            return self;
        }
        // At least what `finish` hydrates states for, so a narrow window
        // ends with the same resident states as a wide one.
        let held = window.max(DEFAULT_RESIDENT_WINDOW);
        self.log.reader = Some(reader);
        self.log.index_window = window;
        self.log.positions = HashMap::new();
        self.entries = VecDeque::new();
        self.window = Some(RestoreWindow {
            held,
            seen: HashSet::new(),
            tips: Vec::new(),
            lowest: None,
            evicted: false,
        });
        self
    }

    /// Let go of the oldest entries past a windowed restore's bound. The
    /// same entries are spared as by [`RoomLog::attach_reader`]'s trim
    /// (those below a truncation floor), and the tips, which `finish`
    /// reads.
    fn evict(&mut self) {
        let Some(window) = self.window.as_mut() else {
            return;
        };
        let floor = self.log.checkpoint.map(|point| point.floor);
        while self.entries.len() > window.held {
            let Some((li, entry)) = self.entries.pop_front() else {
                break;
            };
            if floor.is_some_and(|floor| li < floor)
                || self.log.forward_extremities.contains(&entry.event_id)
            {
                window.tips.push((li, entry));
                continue;
            }
            self.log.positions.remove(&entry.event_id);
            self.log.trimmed_through = self.log.trimmed_through.max(Some(li));
            window.evicted = true;
        }
    }

    /// Recompute the chain over the entries a periodic point covered,
    /// which needs all of them still in hand.
    fn recheck(&self) -> Result<ChainHash, RestoreError> {
        if self.window.as_ref().is_some_and(|window| window.evicted) {
            return Err(RestoreError::WindowTooNarrow);
        }
        let kept = self.window.iter().flat_map(|window| &window.tips);
        recheck_chain(kept.chain(&self.entries), self.log.head_chain)
    }

    /// Start the chain from a truncated room's checkpoint (#817).
    ///
    /// Entries below the checkpoint that still carry a chain value are the
    /// leftovers of a truncation a crash interrupted: the checkpoint was
    /// written first, so they are already gone as far as the room is
    /// concerned, and [`Self::push`] drops them. Entries below it without
    /// one are the ones the truncation kept on purpose.
    #[must_use]
    pub fn with_chain_checkpoint(mut self, checkpoint: ChainCheckpoint) -> Self {
        self.log.head_chain = checkpoint.chain;
        self.log.checkpoint = Some(checkpoint);
        self
    }

    /// Trust a recorded chain value partway along the log (#816), so the
    /// entries below it are not hashed again: a room of a million entries
    /// pays a hash per entry on every cold load, and the value the
    /// appends recorded is the one those hashes would recompute.
    ///
    /// The record is a hint, and the rows outrank it. The entry at the
    /// recorded index must carry the recorded value; if it does, checking
    /// resumes from there. If it does not -- the entry is missing, or
    /// carries another value, or none -- the record is ignored and the
    /// stretch it covered is checked from the rows, exactly as if it had
    /// never been recorded. A point below a truncation checkpoint's
    /// floor is ignored outright: those entries are gone, and the
    /// checkpoint already says where the chain restarts.
    #[must_use]
    pub fn with_periodic_checkpoint(mut self, point: PeriodicChainCheckpoint) -> Self {
        if self
            .log
            .checkpoint
            .is_none_or(|floor_point| point.at >= floor_point.floor)
        {
            self.fast_forward = Some(point);
        }
        self
    }

    /// Offer a recorded resolution of the room's fork. [`Self::finish`]
    /// adopts it as the current state only if `inputs` is still what the
    /// restored room's resolution depends on and its root reads back
    /// verified; anything else leaves the fork unresolved, for the caller
    /// to resolve as it would have without the record.
    #[must_use]
    pub fn with_current(mut self, inputs: [u8; 32], root: StateRoot) -> Self {
        self.current = Some((inputs, root));
        self
    }

    /// Restore a sidelined event without its state (see
    /// [`RoomLog::restore_sidelined_entry`]). Before [`Self::finish`], so
    /// the rejections it carries are part of what a recorded resolution
    /// is checked against.
    pub fn sideline(&mut self, entry: SidelinedEntry) {
        self.log.restore_sidelined_entry(entry);
    }

    /// Restore an imported historical rejection, as
    /// [`RoomLog::preserve_historical_rejection`]. Before [`Self::finish`]
    /// for the reason [`Self::sideline`] is.
    pub fn preserve_historical_rejection(&mut self, event_id: EventId) {
        self.log.preserve_historical_rejection(event_id);
    }

    /// Whether an accepted record holds `event_id`.
    #[must_use]
    pub fn holds_entry(&self, event_id: &EventId) -> bool {
        self.log.position_of(event_id).is_some()
    }

    /// Accept the next record, which must sort after every one before it.
    ///
    /// # Errors
    ///
    /// Returns an error for a record out of order, a repeated position or
    /// event, or a chain value that disagrees with the history before it.
    pub fn push(&mut self, restored: RestoredEntry) -> Result<(), RestoreError> {
        let li = restored.li.get();
        if let Some(previous) = self.previous {
            if li == previous {
                return Err(RestoreError::DuplicateIndex(li));
            }
            if li < previous {
                return Err(RestoreError::OutOfOrder {
                    expected_after: previous,
                    found: li,
                });
            }
        }
        self.previous = Some(li);
        if self
            .log
            .checkpoint
            .is_some_and(|point| li < point.floor && restored.chain.is_some())
        {
            return Ok(());
        }
        let chain = match self.fast_forward {
            Some(point) if li < point.at => {
                // Below the recorded point (#816): the entry is taken as
                // it stands and its chain is not recomputed. The point
                // attests this stretch, and it is checked against its own
                // entry when that entry arrives; if it disagrees, the
                // stretch is checked then, from the rows.
                restored.chain.map(ChainHash::from_bytes)
            }
            Some(point) => {
                // This entry decides the point, one way or the other.
                self.fast_forward = None;
                if li == point.at
                    && restored
                        .chain
                        .is_some_and(|stored| stored == *point.chain.as_bytes())
                {
                    // The point and the rows agree: checking resumes from
                    // the recorded value, and every entry above this one
                    // is checked as it always was.
                    self.log.head_chain = point.chain;
                    Some(point.chain)
                } else {
                    // The point disagrees with the rows: it names an
                    // entry that is not here, or a value that entry does
                    // not carry. The point is ignored -- the stretch it
                    // covered is checked now, from the rows -- and this
                    // entry is checked the same way.
                    self.log.head_chain = self.recheck()?;
                    verify_chain(&mut self.log.head_chain, &restored)?
                }
            }
            None => verify_chain(&mut self.log.head_chain, &restored)?,
        };
        let entry = LogEntry {
            li: restored.li,
            event_id: restored.event_id,
            prev_events: restored.prev_events,
            depth: restored.depth,
            state_key: restored.state_key,
            chain,
            state_root: StateRoot::from_bytes(restored.expected_state_root),
        };
        // A windowed restore forgets positions, so it keeps a short digest
        // of every event instead: 16 bytes against a map entry and string.
        let repeated = self.window.as_mut().is_some_and(|window| {
            window.lowest.get_or_insert(li);
            let digest = blake3::hash(entry.event_id.as_str().as_bytes());
            let mut short = [0; 16];
            short.copy_from_slice(&digest.as_bytes()[..16]);
            !window.seen.insert(u128::from_le_bytes(short))
        });
        if repeated
            || self
                .log
                .positions
                .insert(entry.event_id.clone(), li)
                .is_some()
        {
            return Err(RestoreError::DuplicateEvent(entry.event_id));
        }
        self.log.held_entries += 1;
        self.entries.push_back((li, entry));
        self.evict();
        Ok(())
    }

    /// How many records have been accepted.
    #[must_use]
    pub fn len(&self) -> usize {
        self.log.held_entries
    }

    /// Whether no record has been accepted yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.log.held_entries == 0
    }

    /// Finish as [`RoomLog::restore_runtime`] does: counters and tips
    /// checked, the resident window and every tip hydrated and verified.
    ///
    /// # Errors
    ///
    /// Returns an error for counters that collide with the log, a tip the
    /// log does not hold, or a selected root that cannot be read and
    /// verified completely.
    pub fn finish_runtime(
        self,
        load_node: NodeLoader<'_>,
    ) -> Result<RuntimeRestoredLog, RestoreError> {
        self.finish(load_node, false)
            .map(|log| RuntimeRestoredLog { log })
    }

    /// Finish as [`RoomLog::restore_exhaustive`] does: every persisted root
    /// read and verified, at any age.
    ///
    /// # Errors
    ///
    /// As [`Self::finish_runtime`], for any root rather than the selected.
    pub fn finish_exhaustive(self, load_node: NodeLoader<'_>) -> Result<RestoredLog, RestoreError> {
        self.finish(load_node, true).map(|log| RestoredLog {
            log,
            broken_chain: Vec::new(),
            unverified: Vec::new(),
        })
    }

    fn finish(
        mut self,
        load_node: NodeLoader<'_>,
        exhaustive: bool,
    ) -> Result<RoomLog, RestoreError> {
        if self.fast_forward.is_some() {
            // The recorded point was never reached: it named an entry
            // the rows do not have, so it is ignored and the stretch it
            // would have covered is checked from the rows (#816).
            self.log.head_chain = self.recheck()?;
        }
        // An exhaustive restoration verifies every root, so it needs
        // every entry.
        if exhaustive && self.window.as_ref().is_some_and(|window| window.evicted) {
            return Err(RestoreError::WindowTooNarrow);
        }
        let mut log = self.log;
        let lowest = self.window.as_ref().and_then(|window| window.lowest);
        // Already strictly ascending -- `push` refused anything else -- so
        // the sort inside `collect` is one linear pass that finds a single
        // run, and the map is bulk-built from it.
        let kept = self.window.into_iter().flat_map(|window| window.tips);
        log.entries = kept.chain(self.entries).collect();
        let (next_forward, next_backward) = (log.next_forward, log.next_backward);
        if log
            .entries
            .last_key_value()
            .is_some_and(|(&li, _)| li >= next_forward)
            || lowest
                .or_else(|| log.entries.first_key_value().map(|(&li, _)| li))
                .is_some_and(|li| li <= next_backward)
        {
            return Err(RestoreError::InvalidCounters {
                next_forward,
                next_backward,
            });
        }
        let mut selected: BTreeSet<i64> = log
            .entries
            .keys()
            .rev()
            .take(DEFAULT_RESIDENT_WINDOW)
            .copied()
            .collect();
        for tip in &log.forward_extremities {
            let li = log
                .position_of(tip)
                .ok_or_else(|| RestoreError::MissingExtremity(tip.clone()))?;
            selected.insert(li);
        }
        let mut verified_nodes = VerifiedNodeCache::new(64 * 1024 * 1024);
        let table = log.table().clone();
        let mut hydrate = |root: StateRoot, li: i64, cache: &mut VerifiedNodeCache| {
            StateSnapshot::rehydrate_cached(
                root,
                &mut |root: &StateRoot| load_node(root),
                cache,
                Arc::clone(&table),
            )
            .map_err(|_| RestoreError::UnreadableState(li))
        };
        if exhaustive {
            // Weak cache entries need live owners during an exhaustive
            // traversal. The processing window is independent of the final
            // resident indexes: old roots share subtrees even before the
            // selected head window starts.
            let mut processing = VecDeque::new();
            let mut resident = Vec::with_capacity(selected.len());
            for (&li, entry) in &log.entries {
                let state = hydrate(entry.state_root, li, &mut verified_nodes)?;
                if selected.contains(&li) {
                    resident.push((li, state.clone()));
                }
                processing.push_back(state);
                if processing.len() > DEFAULT_RESIDENT_WINDOW {
                    processing.pop_front();
                }
            }
            log.resident.extend(resident);
        } else {
            // Only the selected positions, in ascending order so shared
            // subtrees are verified once. Walking every entry to skip all
            // but these was a set probe per entry -- a million of them in
            // the rooms this path exists for.
            for li in selected {
                let root = log
                    .entries
                    .get(&li)
                    .map(|entry| entry.state_root)
                    .ok_or(RestoreError::UnreadableState(li))?;
                let state = hydrate(root, li, &mut verified_nodes)?;
                log.resident.insert(li, state);
            }
        }
        // After the tips, so the resolved state -- built on one tip's state
        // and differing from it in the contested slots only -- reads back
        // as those slots' paths rather than a second walk of the whole
        // trie. A record that no longer matches, or will not read back
        // verified, is a stale cache, not damage: the fork stays open and
        // the caller resolves it.
        if let Some((inputs, root)) = self.current
            && log.current_inputs() == Some(inputs)
            && let Ok(state) = hydrate(root, 0, &mut verified_nodes)
        {
            log.current = Some(state);
        }
        Ok(log)
    }
}

/// Check one restored entry's chain against the running value, and
/// advance the value. A chain-less entry -- backfilled history, which
/// carries no attestation from this server -- checks nothing and
/// advances nothing.
///
/// # Errors
///
/// Returns [`RestoreError::BrokenChain`] for an entry whose stored value
/// is not the running value extended by its event.
fn verify_chain(
    head: &mut ChainHash,
    restored: &RestoredEntry,
) -> Result<Option<ChainHash>, RestoreError> {
    match restored.chain {
        Some(stored) => {
            let recomputed = head.extend(&restored.event_id);
            if *recomputed.as_bytes() != stored {
                return Err(RestoreError::BrokenChain(restored.li.get()));
            }
            *head = recomputed;
            Ok(Some(recomputed))
        }
        None => Ok(None),
    }
}

/// Recompute the chain over entries a periodic point covered, starting
/// from `seed`, the value the first of them extends: the fallback when a
/// recorded point disagrees with the rows (#816). The point is ignored
/// and the rows are checked exactly as if it had never been recorded.
///
/// # Errors
///
/// Returns [`RestoreError::BrokenChain`] for the first entry whose
/// stored value the recomputation does not reach.
fn recheck_chain<'a>(
    entries: impl IntoIterator<Item = &'a (i64, LogEntry)>,
    seed: ChainHash,
) -> Result<ChainHash, RestoreError> {
    let mut head = seed;
    for (_, entry) in entries {
        if let Some(stored) = entry.chain {
            let recomputed = head.extend(&entry.event_id);
            if recomputed != stored {
                return Err(RestoreError::BrokenChain(entry.li.get()));
            }
            head = recomputed;
        }
    }
    Ok(head)
}

impl RoomLog {
    /// Rebuild a log from durable records, supplied in ascending `li` order.
    ///
    /// State is refolded rather than stored per entry, then checked against the
    /// root recorded at write time. A disagreement is reported, never silently
    /// accepted: serving state we could not reproduce is worse than admitting
    /// we could not.
    ///
    /// # Errors
    ///
    /// Returns [`RestoreError`] if the records are out of order or duplicated.
    pub fn restore(
        entries: impl IntoIterator<Item = RestoredEntry>,
        next_forward: i64,
        next_backward: i64,
        forward_extremities: impl IntoIterator<Item = EventId>,
        table: Arc<dyn StateKeyTable>,
    ) -> Result<RestoredLog, RestoreError> {
        Self::rebuild(
            entries,
            next_forward,
            next_backward,
            forward_extremities,
            None,
            None,
            table,
        )
    }

    /// Rebuild a log, loading each entry's state from stored trie nodes rather
    /// than refolding it.
    ///
    /// This is the path a server uses. Refolding is `O(room)` — the state of
    /// the head is derived by replaying every state event before it — whereas
    /// loading a persisted root is `O(log n)` in the size of the state. It also
    /// restores backfilled ranges, whose state came from `/state_ids` and which
    /// a refold cannot reproduce by construction.
    ///
    /// # Errors
    ///
    /// Returns [`RestoreError`] if the records are out of order or duplicated.
    pub fn restore_with_state(
        entries: impl IntoIterator<Item = RestoredEntry>,
        next_forward: i64,
        next_backward: i64,
        forward_extremities: impl IntoIterator<Item = EventId>,
        load_node: NodeLoader<'_>,
        table: Arc<dyn StateKeyTable>,
    ) -> Result<RestoredLog, RestoreError> {
        Self::rebuild(
            entries,
            next_forward,
            next_backward,
            forward_extremities,
            Some(load_node),
            None,
            table,
        )
    }

    /// [`Self::restore`] and [`Self::restore_with_state`] for a truncated
    /// room: the chain starts from `checkpoint` (#817). Without a loader
    /// the state is refolded, which a truncated room cannot do for its
    /// first retained entries; they are reported as unverified.
    ///
    /// # Errors
    ///
    /// As [`Self::restore`].
    pub fn restore_from_checkpoint(
        entries: impl IntoIterator<Item = RestoredEntry>,
        next_forward: i64,
        next_backward: i64,
        forward_extremities: impl IntoIterator<Item = EventId>,
        load_node: Option<NodeLoader<'_>>,
        checkpoint: ChainCheckpoint,
        table: Arc<dyn StateKeyTable>,
    ) -> Result<RestoredLog, RestoreError> {
        Self::rebuild(
            entries,
            next_forward,
            next_backward,
            forward_extremities,
            load_node,
            Some(checkpoint),
            table,
        )
    }

    /// Restore the complete ordered index and chain, hydrating only the last
    /// resident window and every forward extremity. Historical root addresses
    /// are preserved; `state_after_any` verifies older state on demand.
    ///
    /// # Errors
    /// Returns an error for unordered records, broken chains, missing tips,
    /// or selected roots that cannot be completely read and verified.
    pub fn restore_runtime(
        entries: impl IntoIterator<Item = RestoredEntry>,
        next_forward: i64,
        next_backward: i64,
        forward_extremities: impl IntoIterator<Item = EventId>,
        load_node: NodeLoader<'_>,
        table: Arc<dyn StateKeyTable>,
    ) -> Result<RuntimeRestoredLog, RestoreError> {
        Self::restore_stored_roots(
            entries,
            next_forward,
            next_backward,
            forward_extremities,
            load_node,
            false,
            table,
        )
        .map(|log| RuntimeRestoredLog { log })
    }

    /// Explicitly verify every persisted root and every chain attestation.
    /// Unlike runtime restore, an unreadable root at any age fails this check.
    ///
    /// # Errors
    /// Returns an error for invalid order, chain, tip, or any persisted root.
    pub fn restore_exhaustive(
        entries: impl IntoIterator<Item = RestoredEntry>,
        next_forward: i64,
        next_backward: i64,
        forward_extremities: impl IntoIterator<Item = EventId>,
        load_node: NodeLoader<'_>,
        table: Arc<dyn StateKeyTable>,
    ) -> Result<RestoredLog, RestoreError> {
        Self::restore_stored_roots(
            entries,
            next_forward,
            next_backward,
            forward_extremities,
            load_node,
            true,
            table,
        )
        .map(|log| RestoredLog {
            log,
            broken_chain: Vec::new(),
            unverified: Vec::new(),
        })
    }

    fn restore_stored_roots(
        entries: impl IntoIterator<Item = RestoredEntry>,
        next_forward: i64,
        next_backward: i64,
        forward_extremities: impl IntoIterator<Item = EventId>,
        load_node: NodeLoader<'_>,
        exhaustive: bool,
        table: Arc<dyn StateKeyTable>,
    ) -> Result<Self, RestoreError> {
        let entries = entries.into_iter();
        let mut restore = LogRestore::new(
            next_forward,
            next_backward,
            forward_extremities,
            entries.size_hint().0,
            table,
        );
        for restored in entries {
            restore.push(restored)?;
        }
        restore.finish(load_node, exhaustive)
    }

    fn rebuild(
        entries: impl IntoIterator<Item = RestoredEntry>,
        next_forward: i64,
        next_backward: i64,
        forward_extremities: impl IntoIterator<Item = EventId>,
        mut load_node: Option<NodeLoader<'_>>,
        checkpoint: Option<ChainCheckpoint>,
        table: Arc<dyn StateKeyTable>,
    ) -> Result<RestoredLog, RestoreError> {
        let mut log = Self {
            entries: BTreeMap::new(),
            positions: HashMap::new(),
            held_entries: 0,
            forward_extremities: forward_extremities.into_iter().collect(),
            table,
            sidelined: HashMap::new(),
            sidelined_state: HashMap::new(),
            historical_rejections: BTreeSet::new(),
            historical_rejection_policy_id: [0; 32],
            native_rejection_policy_id: [0; 32],
            current: None,
            next_forward,
            next_backward,
            head_chain: checkpoint.map_or_else(ChainHash::seed, |point| point.chain),
            checkpoint,
            resident: BTreeMap::new(),
            resident_window: DEFAULT_RESIDENT_WINDOW,
            reader: None,
            index_window: 0,
            trimmed_through: None,
        };
        let mut unverified = Vec::new();
        let mut broken_chain = Vec::new();
        let mut previous: Option<i64> = None;
        // A cache belongs to this immutable rebuild only. Never carry verified
        // nodes across stores or across independent reads after disk changes.
        let mut verified_nodes = VerifiedNodeCache::new(64 * 1024 * 1024);

        for restored in entries {
            let li = restored.li.get();
            if let Some(previous) = previous {
                if li == previous {
                    return Err(RestoreError::DuplicateIndex(li));
                }
                if li < previous {
                    return Err(RestoreError::OutOfOrder {
                        expected_after: previous,
                        found: li,
                    });
                }
            }
            previous = Some(li);
            if checkpoint.is_some_and(|point| li < point.floor && restored.chain.is_some()) {
                continue;
            }

            // Refold first. It is O(1) per entry given the parent's state,
            // which is already in hand from the previous iteration, whereas
            // rebuilding an entry's trie from stored nodes is O(state) — doing
            // that for every entry would make a reopen quadratic. The stored
            // trie is the fallback for the entries a refold cannot reproduce,
            // not the primary path.
            let parents: Vec<&StateSnapshot> = restored
                .prev_events
                .iter()
                .filter_map(|parent| log.state_after_event(parent))
                .collect();
            // No merge base here, and none is needed: a reopen that cannot
            // reproduce a fold falls through to the stored trie below, which
            // is the authority for exactly these entries. Computing an
            // ancestor mid-rebuild would also be asking a half-built log
            // about ancestry it does not yet hold.
            // A conflict means the fold cannot be reproduced; fall through
            // to the stored trie rather than refusing to open the room.
            let mut folded =
                restored_fold(&parents).unwrap_or_else(|| StateSnapshot::new(log.table().clone()));
            if let Some(state_key) = restored.state_key.clone() {
                folded = folded.apply(&state_key, restored.event_id.as_str());
            }

            let state_after = if *folded.root().as_bytes() == restored.expected_state_root {
                folded
            } else {
                // Backfilled ranges land here: their state came from
                // `/state_ids`, not from parents this log holds, so only the
                // stored trie can supply it.
                let stored = StateRoot::from_bytes(restored.expected_state_root);
                if let Some(state) = load_node.as_mut().and_then(|load| {
                    StateSnapshot::rehydrate_cached(
                        stored,
                        load,
                        &mut verified_nodes,
                        log.table().clone(),
                    )
                    .ok()
                }) {
                    state
                } else {
                    unverified.push(restored.li);
                    folded
                }
            };

            // Recompute the chain rather than trusting what was stored: a
            // stored value that agrees with itself proves nothing. Backfilled
            // entries are skipped because they carry no attestation from us.
            let chain = match restored.chain {
                Some(stored) => {
                    let recomputed = log.head_chain.extend(&restored.event_id);
                    if *recomputed.as_bytes() != stored {
                        broken_chain.push(restored.li);
                    }
                    log.head_chain = recomputed;
                    Some(recomputed)
                }
                None => None,
            };

            let entry = LogEntry {
                li: restored.li,
                event_id: restored.event_id,
                prev_events: restored.prev_events,
                depth: restored.depth,
                state_key: restored.state_key,
                chain,
                // The root of the state we actually have, which is not always
                // the root that was stored: an entry we could neither refold
                // nor rehydrate is reported in `unverified`, and giving it the
                // stored root anyway would leave the log advertising an address
                // its own snapshot does not hash to.
                state_root: state_after.root(),
            };
            // Bounded here too. A reopen that materialized every entry's state
            // would exhaust memory on exactly the rooms this bound exists for,
            // and would do it before the server finished starting.
            log.insert_restored(entry, state_after);
        }

        Ok(RestoredLog {
            log,
            broken_chain,
            unverified,
        })
    }
}

/// Fold a restored entry's parents: their state when they agree, `None`
/// when they do not -- the stored trie is then the authority, because only
/// the room version's resolver could have produced it.
fn restored_fold(parents: &[&StateSnapshot]) -> Option<StateSnapshot> {
    let (first, rest) = parents.split_first()?;
    rest.iter()
        .all(|other| other.root() == first.root())
        .then(|| (*first).clone())
}

/// A violation of the executable room-log invariants.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AppendError {
    DuplicateEvent(EventId),
    MissingPredecessor,
    UnknownPredecessor(EventId),
    TooManyPredecessors(usize),
    /// Backfill needs an existing room to walk backwards from.
    EmptyRoom,
    /// The room exhausted its 64-bit linear index space.
    IndexSpaceExhausted,
    /// Competing state events require the room-version-specific Matrix resolver.
    NeedsStateResolution {
        key: StateKey,
        candidates: Vec<EventId>,
    },
    /// The room version's resolver could not resolve the parents' states.
    ResolutionFailed(String),
    /// A named predecessor's state has been evicted from memory.
    ///
    /// Unreachable on the append path, which can only name recent entries or
    /// pinned extremities. It exists so that a future change which breaks that
    /// invariant fails loudly instead of silently appending onto empty state.
    StateNotResident {
        li: LinearIndex,
        event_id: EventId,
    },
}

/// Why a bounded divergent-ancestry window could not be produced.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ForkWindowError {
    EmptyTips,
    /// More tips than the reachability bitmap can track.
    TooManyTips(usize),
    UnknownTip(EventId),
    NoCommonAncestor,
    TooLarge {
        limit: usize,
        event_count: usize,
    },
}

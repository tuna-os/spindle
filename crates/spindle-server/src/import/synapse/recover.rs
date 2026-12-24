//! `spindle recover-synapse-rooms`: `plan` (#1306), and [`apply`] (#1310).
//!
//! `plan` records what it takes to bring back
//! the rooms the joined-only cutover left out.
//!
//! The full import keeps a room only while a local user is joined to it. This
//! module takes rooms every local user has left, from the same frozen source,
//! replays each into a disposable store of its own, and records what it found
//! in a bundle that `apply` is held to. It writes nothing else: no
//! target store is named on the command line, so none can be opened.
//!
//! **What is invented: nothing.** A room Synapse holds only outliers for (an
//! invite nobody accepted, an event fetched for an auth chain) has no
//! timeline to replay. Its events go into the bundle word for word, as
//! custody evidence, and it gets no log, no leave position and no invite.
//!
//! **What is printed: counts.** The bundle names rooms, users and events and
//! is private. [`Error`] is built only from fixed text, counts and
//! `PostgreSQL` error codes, because the messages of the errors underneath
//! it name IDs.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use spindle_core::MemStateKeyTable;
use spindle_core::keys::{Keyspace, keyspace_prefix, room_from_prefixed};
use spindle_store::{FjallStore, ReadView as _};

use super::ReadError;
use super::full::{self, RoomReport};
use super::postgres::Snapshot;
use super::replay_cache::hex_lower;
use super::resolve::RoomResolver;
use super::room::{
    CHUNK, Replayed, RoomFacts, RoomImport, RoomTarget, discover, source_system_identifier,
    version_refusal,
};
use super::signatures::KeyRing;
use crate::import::{SourceRoom, StateMap, apply_slots, plan_resolving, snapshot_from};
use crate::rooms::Rooms;

pub mod apply;

/// The version of the source manifest and of the bundle.
pub const FORMAT_VERSION: u32 = 1;

/// The keyspaces a replayed room may leave rows in. A row anywhere else
/// means the room path reached account, device or key data, and the room is
/// not planned as recoverable. An allow-list, so a keyspace added later is refused until somebody
/// decides that it belongs to a room.
///
/// `apply` writes only what a replay wrote, so this is its list too. It holds
/// no `PendingInvite` or `PendingKnock`: neither is ever recovered.
const ROOM_KEYSPACES: [Keyspace; 30] = [
    Keyspace::Log,
    Keyspace::EventIndex,
    Keyspace::StateNode,
    Keyspace::StateRoot,
    Keyspace::RoomMeta,
    Keyspace::Stream,
    Keyspace::StreamCheckpoint,
    Keyspace::RoomStream,
    Keyspace::RoomStateDelta,
    Keyspace::RoomClassTransition,
    Keyspace::Relation,
    Keyspace::Membership,
    Keyspace::MemberHistory,
    Keyspace::EventRoom,
    Keyspace::EventPosition,
    Keyspace::PositionMarker,
    Keyspace::StateKeyIntern,
    Keyspace::CurrentState,
    Keyspace::ChainCheckpoint,
    Keyspace::HistoricalRejection,
    Keyspace::ImportedAuthOnly,
    Keyspace::SynapsePosition,
    Keyspace::SynapseTopologicalPosition,
    Keyspace::SearchPosting,
    Keyspace::SearchVocab,
    Keyspace::SearchMarker,
    Keyspace::Sticky,
    Keyspace::Sidelined,
    Keyspace::PendingRedaction,
    Keyspace::Forgotten,
];

/// Why planning stopped. Safe to print: see the module's own notes.
#[derive(Debug)]
pub struct Error(String);

impl Error {
    fn new(text: impl Into<String>) -> Self {
        Self(text.into())
    }

    fn io(what: &str, error: &std::io::Error) -> Self {
        Self(format!("{what}: {}", error.kind()))
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

/// A database error without its message, which can quote a row.
fn postgres_error(error: &::postgres::Error) -> Error {
    Error(error.code().map_or_else(
        || "the source connection failed".to_owned(),
        |code| format!("the source refused a query (SQLSTATE {})", code.code()),
    ))
}

impl From<ReadError> for Error {
    fn from(error: ReadError) -> Self {
        match error {
            ReadError::Postgres(error) => postgres_error(&error),
            ReadError::Json(_) => Self::new("the source holds an event that is not valid JSON"),
            _ => Self::new("the source is not consistent"),
        }
    }
}

/// The source manifest: which restored database to read, and how to know it
/// is the frozen one.
///
/// A restore made from a physical backup keeps the system identifier of the
/// live database, so the identifier alone cannot tell the two apart. The
/// largest stream ordering can: the live one has moved on.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceManifest {
    pub format_version: u32,
    /// Synapse's `server_name`: whose users are local.
    pub server_name: String,
    /// The connection string. The password belongs in
    /// `SPINDLE_SYNAPSE_PASSWORD`, not here.
    pub postgres: String,
    /// `SELECT system_identifier FROM pg_control_system()`, as text.
    pub system_identifier: String,
    /// `SELECT max(stream_ordering) FROM events`.
    pub max_stream_ordering: i64,
}

/// Parse a source manifest.
///
/// # Errors
///
/// Returns [`Error`] naming the line that is wrong, never its contents.
pub fn parse_manifest(text: &str) -> Result<SourceManifest, Error> {
    let manifest: SourceManifest = serde_json::from_str(text).map_err(|error| {
        Error(format!(
            "the source manifest is not valid at line {} column {}",
            error.line(),
            error.column()
        ))
    })?;
    if manifest.format_version != FORMAT_VERSION {
        return Err(Error(format!(
            "the source manifest has format_version {}; this build reads {FORMAT_VERSION}",
            manifest.format_version
        )));
    }
    if manifest.server_name.is_empty() {
        return Err(Error::new("the source manifest names no server"));
    }
    Ok(manifest)
}

/// Parse the room selection: one room ID on each line, with blank lines and
/// `#` comments allowed. A room named twice is planned once.
///
/// # Errors
///
/// Returns [`Error`] naming the line that is wrong, never its contents.
pub fn parse_rooms(text: &str) -> Result<Vec<String>, Error> {
    let mut rooms = BTreeSet::new();
    for (index, line) in text.lines().map(str::trim).enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if !line.starts_with('!') || line.contains(char::is_whitespace) {
            return Err(Error(format!(
                "line {} of the room selection is not one room ID",
                index + 1
            )));
        }
        rooms.insert(line.to_owned());
    }
    if rooms.is_empty() {
        return Err(Error::new("the room selection names no room"));
    }
    Ok(rooms.into_iter().collect())
}

/// What a room is to the recovery. The names are the ones `migrator-cli
/// recovery-scope` uses.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Class {
    /// Every local user is out, and at least one left inside the timeline.
    Archived,
    /// Only outliers, with a local invite nobody answered.
    PendingInvite,
    /// Only outliers, and no invite.
    CustodyOnly,
    /// Something a person has to look at; `review_reason` says what.
    NeedsReview,
}

/// Where the plan was read from.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SourceIdentity {
    pub server_name: String,
    pub system_identifier: String,
    pub database: String,
    pub max_stream_ordering: i64,
}

/// A count of events and a digest over them.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct EventSet {
    pub count: u64,
    /// SHA-256 over each event ID and its stored JSON text, both length
    /// first, in stream order.
    pub sha256: String,
}

/// A room's events, by what Synapse decided about them.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct EventCounts {
    pub accepted: EventSet,
    pub outliers: EventSet,
    pub rejected: EventSet,
    /// Event rows with no JSON body. A digest marks them as absent.
    pub missing_bodies: u64,
}

/// An event Synapse refused, and its reason.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Rejection {
    pub event_id: String,
    pub reason: String,
}

/// One event kept word for word.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct CustodyEvent {
    pub event_id: String,
    pub stream_ordering: i64,
    pub outlier: bool,
    pub rejected: bool,
    /// The text of `event_json.json`, not reparsed. `None` if it is missing.
    pub json: Option<String>,
}

/// One `room_memberships` row.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct MembershipRow {
    pub event_id: String,
    pub membership: String,
    pub sender: String,
    pub forgotten: bool,
    /// `None` when `events` has no row for it.
    pub stream_ordering: Option<i64>,
    pub outlier: bool,
    pub rejected: bool,
}

impl MembershipRow {
    fn in_timeline(&self) -> bool {
        self.stream_ordering.is_some() && !self.outlier && !self.rejected
    }

    fn is_out(&self) -> bool {
        matches!(self.membership.as_str(), "leave" | "ban")
    }
}

/// One `local_current_membership` row.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct CurrentMembership {
    pub event_id: String,
    pub membership: String,
}

/// The state a departed user is entitled to: the room as their departure
/// left it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ArchiveHead {
    pub event_id: String,
    /// The position of the departure in the replayed log.
    pub position: i64,
    /// Synapse's state after the departure.
    pub state: StateDigest,
    /// The departure is the last entry of a log with several forward
    /// extremities, so the replay stored the room's merged head there and
    /// not `state`.
    pub merged_into_room_head: bool,
}

/// A room state, by size and digest.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct StateDigest {
    pub slots: u64,
    /// SHA-256 over each type, state key and event ID, length first, in order.
    pub sha256: String,
}

/// One local user's whole membership record in a room.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct LocalMember {
    pub user_id: String,
    pub current: Option<CurrentMembership>,
    /// Whether Synapse treats the room as forgotten: there is a row, and
    /// every row has the flag. One row without it, such as a membership
    /// stored after the user forgot the room, brings the room back.
    pub forgotten: bool,
    /// Every row, oldest first.
    pub history: Vec<MembershipRow>,
    /// Set only for a departure the replay placed in the timeline.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_head: Option<ArchiveHead>,
}

impl LocalMember {
    fn current_is(&self, membership: &str) -> bool {
        self.current
            .as_ref()
            .is_some_and(|current| current.membership == membership)
    }

    /// The event that put the user out, if the timeline holds it.
    ///
    /// That is the current membership when it is a departure in the timeline.
    /// Otherwise it is the last departure after the last join. An invite that
    /// came later, or the refusal of one, does not undo the departure, and as
    /// an outlier it has no position to be a departure itself. A later join
    /// does undo it: the user then saw more than that departure shows.
    fn departure(&self) -> Option<&str> {
        if self.current_is("join") {
            return None;
        }
        let current = self.current.as_ref().and_then(|current| {
            self.history
                .iter()
                .find(|row| row.event_id == current.event_id)
        });
        if let Some(row) = current.filter(|row| row.in_timeline() && row.is_out()) {
            return Some(&row.event_id);
        }
        let joined = self
            .history
            .iter()
            .rposition(|row| row.membership == "join" && !row.rejected)?;
        self.history[joined..]
            .iter()
            .rfind(|row| row.in_timeline() && row.is_out())
            .map(|row| row.event_id.as_str())
    }

    /// The events of this user that the bundle keeps word for word: those the
    /// timeline does not hold, and an invite or a knock still open, wherever
    /// it is. The replay is thrown away, so nothing else would hold them.
    fn custody(&self) -> impl Iterator<Item = &str> {
        let open = self
            .current
            .as_ref()
            .filter(|current| matches!(current.membership.as_str(), "invite" | "knock"))
            .map(|current| current.event_id.as_str());
        self.history
            .iter()
            .filter(|row| !row.in_timeline())
            .map(|row| row.event_id.as_str())
            .chain(open)
    }
}

/// What the replay of an archived room produced.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ReplayEvidence {
    /// The importer's own account of the room.
    pub report: RoomReport,
    pub forward_extremities: Vec<String>,
    /// Where the state the replay was compared with came from:
    /// `current_state_events` or `forward_extremities`.
    pub head_source: String,
    pub head_state: StateDigest,
    /// SHA-256 over the event IDs of the log, length first, in log order.
    pub log_order_sha256: String,
    /// Rows the replay left in its disposable store, by keyspace.
    pub store_rows: BTreeMap<String, u64>,
}

/// One room's plan.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct RoomPlan {
    pub room_id: String,
    /// `None` when Synapse recorded none.
    pub room_version: Option<String>,
    pub create_event: Option<String>,
    pub class: Class,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_reason: Option<String>,
    pub events: EventCounts,
    pub rejections: Vec<Rejection>,
    pub local_members: Vec<LocalMember>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replay: Option<ReplayEvidence>,
    /// Events kept word for word: all of them for a room with no timeline,
    /// and for any other room the local memberships outside the timeline and
    /// the open local invites and knocks.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custody: Vec<CustodyEvent>,
}

/// The private evidence `plan` writes.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Bundle {
    pub format_version: u32,
    pub spindle_version: String,
    pub source: SourceIdentity,
    pub rooms: Vec<RoomPlan>,
}

impl Bundle {
    /// How many rooms are of `class`.
    #[must_use]
    pub fn count(&self, class: Class) -> usize {
        self.rooms.iter().filter(|room| room.class == class).count()
    }
}

/// A SHA-256 over fields that cannot run into each other.
#[derive(Default)]
struct Fields(Sha256);

impl Fields {
    fn add(&mut self, field: &str) {
        self.0.update((field.len() as u64).to_le_bytes());
        self.0.update(field.as_bytes());
    }

    /// A field that is not there, which no present field can look like.
    fn absent(&mut self) {
        self.0.update(u64::MAX.to_le_bytes());
    }

    fn finish(self) -> String {
        hex_lower(&self.0.finalize())
    }
}

fn digest_state(state: &StateMap) -> StateDigest {
    let mut fields = Fields::default();
    for ((event_type, state_key), event_id) in state {
        fields.add(event_type);
        fields.add(state_key);
        fields.add(event_id);
    }
    StateDigest {
        slots: state.len() as u64,
        sha256: fields.finish(),
    }
}

/// A private directory that goes away with the value.
struct WorkDirectory {
    path: PathBuf,
    /// It is inside another one, whose own removal takes it along and
    /// reports a failure.
    nested: bool,
}

/// What to say about a work directory that could not be removed. Only the
/// generated name: the path starts with an argument, which can name a room.
fn left_behind(path: &Path, kind: std::io::ErrorKind) -> String {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    format!(
        "spindle: the temporary directory {name}, beside the output, holds private data \
         and could not be removed: {kind}; remove it"
    )
}

impl WorkDirectory {
    fn create(parent: &Path, nested: bool) -> Result<Self, Error> {
        let path = parent.join(format!(
            ".spindle-recovery-{}-{:032x}",
            std::process::id(),
            rand::random::<u128>()
        ));
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            builder.mode(0o700);
        }
        builder
            .create(&path)
            .map_err(|error| Error::io("cannot make the temporary directory", &error))?;
        Ok(Self { path, nested })
    }
}

impl Drop for WorkDirectory {
    fn drop(&mut self) {
        if let Err(error) = std::fs::remove_dir_all(&self.path)
            && !self.nested
        {
            eprintln!("{}", left_behind(&self.path, error.kind()));
        }
    }
}

/// Plan the recovery of `rooms` from a source snapshot.
///
/// `signing_key` is Synapse's signing key file; only its public half is used,
/// to check this server's own signatures. The replay works in a private
/// directory under `work_parent`, which is removed before this returns.
///
/// # Errors
///
/// Returns [`Error`] when the source is not the one the manifest names, a
/// selected room is not in it, or a read fails. A room that only cannot be
/// replayed is not an error: it is planned as [`Class::NeedsReview`].
pub fn plan(
    manifest: &SourceManifest,
    rooms: &[String],
    signing_key: Option<&str>,
    snapshot: &mut Snapshot<'_>,
    work_parent: &Path,
) -> Result<Bundle, Error> {
    let source = identify(manifest, snapshot)?;
    let keys = key_ring(manifest, signing_key, snapshot)?;
    let mut facts: BTreeMap<String, RoomFacts> =
        discover(snapshot, &manifest.server_name, Some(rooms))
            .map_err(import_error)?
            .into_iter()
            .map(|facts| (facts.room_id.clone(), facts))
            .collect();
    let work = WorkDirectory::create(work_parent, false)?;
    let mut planner = Planner {
        snapshot,
        server_name: &manifest.server_name,
        keys: &keys,
        work: &work.path,
        footprint: None,
    };
    let mut plans = Vec::with_capacity(rooms.len());
    for (index, room_id) in rooms.iter().enumerate() {
        plans.push(planner.room(room_id, facts.remove(room_id))?);
        eprintln!("recovery plan: {}/{} rooms", index + 1, rooms.len());
    }
    Ok(Bundle {
        format_version: FORMAT_VERSION,
        spindle_version: crate::VERSION.to_owned(),
        source,
        rooms: plans,
    })
}

/// Every server key the source holds, and the public half of `signing_key`.
fn key_ring(
    manifest: &SourceManifest,
    signing_key: Option<&str>,
    snapshot: &mut Snapshot<'_>,
) -> Result<KeyRing, Error> {
    let own = signing_key
        .map(|text| {
            crate::signing::ServerKey::parse_synapse(text)
                .map(|key| (key.key_id(), key.public_key_base64()))
                .map_err(|_| Error::new("the Synapse signing key cannot be read"))
        })
        .transpose()?;
    Ok(KeyRing::load(
        snapshot,
        own.as_ref()
            .map(|(id, key)| (manifest.server_name.as_str(), id.as_str(), key.as_str())),
    )?)
}

/// An importer error that ends the plan, without the IDs in its message.
fn import_error(error: full::Error) -> Error {
    match error {
        full::Error::Read(error) => error.into(),
        full::Error::Write(_) | full::Error::Checkpoint(_) => {
            Error::new("the importer could not process a room")
        }
    }
}

fn identify(
    manifest: &SourceManifest,
    snapshot: &mut Snapshot<'_>,
) -> Result<SourceIdentity, Error> {
    let system_identifier = source_system_identifier(snapshot)
        .map_err(|_| Error::new("the source does not give its system identifier"))?;
    if system_identifier != manifest.system_identifier {
        return Err(Error::new(
            "the database is not the one the source manifest names: \
             its system identifier is different",
        ));
    }
    let rows = snapshot.query(
        "SELECT current_database()::text, COALESCE(max(stream_ordering), 0) FROM events",
        &[],
    )?;
    let row = rows
        .first()
        .ok_or_else(|| Error::new("the source gave no answer"))?;
    let max_stream_ordering: i64 = row.get(1);
    if max_stream_ordering != manifest.max_stream_ordering {
        return Err(Error::new(
            "the database is not the frozen source the manifest names: \
             its largest stream ordering is different",
        ));
    }
    Ok(SourceIdentity {
        server_name: manifest.server_name.clone(),
        system_identifier,
        database: row.get(0),
        max_stream_ordering,
    })
}

/// The class of a room from its accepted events and local memberships, and
/// for [`Class::NeedsReview`] the reason.
fn classify(accepted: u64, local_joined: u64, members: &[LocalMember]) -> (Class, Option<String>) {
    let review = |reason: &str| (Class::NeedsReview, Some(reason.to_owned()));
    if local_joined > 0 || members.iter().any(|member| member.current_is("join")) {
        return review("a local user is still joined: the full import takes this room");
    }
    if accepted == 0 {
        return if members.iter().any(|member| member.current_is("invite")) {
            (Class::PendingInvite, None)
        } else {
            (Class::CustodyOnly, None)
        };
    }
    if members.iter().any(|member| member.departure().is_some()) {
        (Class::Archived, None)
    } else {
        review("the timeline holds no departure of a local user after their last join")
    }
}

struct Planner<'a, 'snapshot> {
    snapshot: &'a mut Snapshot<'snapshot>,
    server_name: &'a str,
    keys: &'a KeyRing,
    work: &'a Path,
    /// Filled by a replay when a caller put one here.
    footprint: Option<Footprint>,
}

/// What a replay left in its temporary store, which is what the same room
/// would leave in another.
#[derive(Default)]
struct Footprint {
    /// Every event the room stores, in the timeline or outside it.
    event_ids: Vec<String>,
    /// The events of the timeline, in log order.
    order: Vec<String>,
    /// Every user the room has a membership of.
    members: BTreeSet<String>,
    /// A local user would be in the room, invited to it or knocking on it.
    live_member: bool,
}

impl Footprint {
    fn read(
        store: &FjallStore,
        server_name: &str,
        order: Vec<String>,
    ) -> Result<Self, spindle_store::StoreError> {
        let mut found = Self {
            order,
            ..Self::default()
        };
        let prefix = keyspace_prefix(Keyspace::EventRoom);
        store.visit_prefix(&prefix, &mut |key, _| {
            found
                .event_ids
                .push(String::from_utf8_lossy(&key[prefix.len()..]).into_owned());
            Ok(())
        })?;
        store.visit_prefix(
            &keyspace_prefix(Keyspace::Membership),
            &mut |key, membership| {
                // The user is the first framed part, where a room key has its
                // room.
                let user = room_from_prefixed(key);
                found.members.extend(user.map(str::to_owned));
                let local = user
                    .and_then(|user| user.split_once(':'))
                    .is_none_or(|(_, server)| server == server_name);
                found.live_member |= local && !matches!(membership, b"leave" | b"ban");
                Ok(())
            },
        )?;
        Ok(found)
    }
}

/// One event row, without its body.
struct EventRow {
    event_id: String,
    stream_ordering: i64,
    outlier: bool,
    rejection: Option<String>,
}

impl EventRow {
    fn in_timeline(&self) -> bool {
        !self.outlier && self.rejection.is_none()
    }
}

/// Why an archived room was not replayed: a reason for the bundle, or an
/// error that ends the plan.
enum Stop {
    Review(String),
    Fatal(Error),
}

impl From<ReadError> for Stop {
    fn from(error: ReadError) -> Self {
        match error {
            // The connection or the transaction is gone: no later room can
            // be read either.
            ReadError::Postgres(_) => Self::Fatal(error.into()),
            other => Self::Review(other.to_string()),
        }
    }
}

impl From<full::Error> for Stop {
    fn from(error: full::Error) -> Self {
        match error {
            full::Error::Read(error) => error.into(),
            other => Self::Review(other.to_string()),
        }
    }
}

impl Planner<'_, '_> {
    fn room(&mut self, room_id: &str, facts: Option<RoomFacts>) -> Result<RoomPlan, Error> {
        let rows = self.event_rows(room_id)?;
        let mut members = self.members(room_id)?;
        if facts.is_none() && rows.is_empty() && members.is_empty() {
            return Err(Error::new("a selected room is not in the source"));
        }
        // Without a timeline every event is evidence, whatever the class.
        let keep: Option<BTreeSet<&str>> = rows
            .iter()
            .any(EventRow::in_timeline)
            .then(|| members.iter().flat_map(LocalMember::custody).collect());
        let (events, custody) = self.digest(&rows, |event_id| {
            keep.as_ref().is_none_or(|keep| keep.contains(event_id))
        })?;
        let local_joined = facts.as_ref().map_or(0, |facts| facts.local_joined);
        let (mut class, mut review_reason) =
            classify(events.accepted.count, local_joined, &members);
        let room_version = facts.and_then(|facts| facts.version);
        let (create_event, create_version) = self.create_event(room_id)?;
        let mut replay = None;
        if class == Class::Archived {
            let version = room_version.as_deref().unwrap_or("1");
            let done = if create_version.is_some_and(|created| created != version) {
                Err(Stop::Review(
                    "the create event names another room version than Synapse's room row"
                        .to_owned(),
                ))
            } else {
                self.replay(room_id, version, &mut members)
            };
            match done {
                Ok(evidence) => replay = Some(evidence),
                Err(Stop::Fatal(error)) => return Err(error),
                Err(Stop::Review(reason)) => {
                    class = Class::NeedsReview;
                    review_reason = Some(reason);
                    // Heads of a replay that failed part way are not evidence.
                    for member in &mut members {
                        member.archive_head = None;
                    }
                }
            }
        }
        Ok(RoomPlan {
            room_id: room_id.to_owned(),
            room_version,
            create_event,
            class,
            review_reason,
            events,
            rejections: rows
                .into_iter()
                .filter_map(|row| {
                    Some(Rejection {
                        reason: row.rejection?,
                        event_id: row.event_id,
                    })
                })
                .collect(),
            local_members: members,
            replay,
            custody,
        })
    }

    fn event_rows(&mut self, room_id: &str) -> Result<Vec<EventRow>, Error> {
        Ok(self
            .snapshot
            .query(
                "SELECT event_id, stream_ordering, outlier, rejection_reason FROM events \
                 WHERE room_id = $1 ORDER BY stream_ordering, event_id",
                &[&room_id],
            )?
            .into_iter()
            .map(|row| EventRow {
                event_id: row.get(0),
                stream_ordering: row.get(1),
                outlier: row.get(2),
                rejection: row.get(3),
            })
            .collect())
    }

    /// Count and digest a room's events from the stored text, a chunk at a
    /// time, and return the text of those `keep` picks.
    fn digest(
        &mut self,
        rows: &[EventRow],
        keep: impl Fn(&str) -> bool,
    ) -> Result<(EventCounts, Vec<CustodyEvent>), Error> {
        // Accepted, outliers, rejected.
        let mut sets: [(u64, Fields); 3] = Default::default();
        let mut missing_bodies = 0;
        let mut custody = Vec::new();
        for chunk in rows.chunks(CHUNK) {
            let ids: Vec<&str> = chunk.iter().map(|row| row.event_id.as_str()).collect();
            let mut bodies: BTreeMap<String, String> = self
                .snapshot
                .query(
                    "SELECT event_id, json FROM event_json WHERE event_id = ANY($1)",
                    &[&ids],
                )?
                .into_iter()
                .map(|row| (row.get(0), row.get(1)))
                .collect();
            for row in chunk {
                let json = bodies.remove(&row.event_id);
                let set = if row.rejection.is_some() {
                    2
                } else {
                    usize::from(row.outlier)
                };
                let (count, fields) = &mut sets[set];
                *count += 1;
                fields.add(&row.event_id);
                if let Some(json) = &json {
                    fields.add(json);
                } else {
                    fields.absent();
                    missing_bodies += 1;
                }
                if keep(&row.event_id) {
                    custody.push(CustodyEvent {
                        event_id: row.event_id.clone(),
                        stream_ordering: row.stream_ordering,
                        outlier: row.outlier,
                        rejected: row.rejection.is_some(),
                        json,
                    });
                }
            }
        }
        let [accepted, outliers, rejected] = sets.map(|(count, fields)| EventSet {
            count,
            sha256: fields.finish(),
        });
        Ok((
            EventCounts {
                accepted,
                outliers,
                rejected,
                missing_bodies,
            },
            custody,
        ))
    }

    /// The room's create event and the version it names. An accepted one
    /// first; an outlier is all that a room never joined has.
    fn create_event(&mut self, room_id: &str) -> Result<(Option<String>, Option<String>), Error> {
        let rows = self.snapshot.query(
            "SELECT event.event_id, body.json FROM events AS event \
             LEFT JOIN event_json AS body ON body.event_id = event.event_id \
             WHERE event.room_id = $1 AND event.type = 'm.room.create' \
               AND event.rejection_reason IS NULL \
             ORDER BY event.outlier, event.stream_ordering LIMIT 1",
            &[&room_id],
        )?;
        let Some(row) = rows.first() else {
            return Ok((None, None));
        };
        let version = row
            .get::<_, Option<String>>(1)
            .and_then(|json| serde_json::from_str::<Value>(&json).ok())
            .map(|body| {
                body["content"]["room_version"]
                    .as_str()
                    .unwrap_or("1")
                    .to_owned()
            });
        Ok((Some(row.get(0)), version))
    }

    /// Every local user's memberships, as Synapse holds them.
    fn members(&mut self, room_id: &str) -> Result<Vec<LocalMember>, Error> {
        let mut history: BTreeMap<String, Vec<MembershipRow>> = BTreeMap::new();
        for row in self.snapshot.query(
            "SELECT member.user_id, member.event_id, member.membership, member.sender, \
                    COALESCE(member.forgotten, 0)::bigint, event.stream_ordering, \
                    COALESCE(event.outlier, FALSE), event.rejection_reason IS NOT NULL \
             FROM room_memberships AS member \
             LEFT JOIN events AS event ON event.event_id = member.event_id \
             WHERE member.room_id = $1 \
               AND right(member.user_id, length($2) + 1) = ':' || $2 \
             ORDER BY member.user_id, event.stream_ordering NULLS FIRST, member.event_id",
            &[&room_id, &self.server_name],
        )? {
            history.entry(row.get(0)).or_default().push(MembershipRow {
                event_id: row.get(1),
                membership: row.get(2),
                sender: row.get(3),
                forgotten: row.get::<_, i64>(4) != 0,
                stream_ordering: row.get(5),
                outlier: row.get(6),
                rejected: row.get(7),
            });
        }
        let mut current: BTreeMap<String, CurrentMembership> = self
            .snapshot
            .query(
                "SELECT user_id, event_id, membership FROM local_current_membership \
                 WHERE room_id = $1 AND right(user_id, length($2) + 1) = ':' || $2",
                &[&room_id, &self.server_name],
            )?
            .into_iter()
            .map(|row| {
                (
                    row.get(0),
                    CurrentMembership {
                        event_id: row.get(1),
                        membership: row.get(2),
                    },
                )
            })
            .collect();
        for user_id in current.keys() {
            history.entry(user_id.clone()).or_default();
        }
        Ok(history
            .into_iter()
            .map(|(user_id, history)| {
                let current = current.remove(&user_id);
                let forgotten = !history.is_empty() && history.iter().all(|row| row.forgotten);
                LocalMember {
                    user_id,
                    current,
                    forgotten,
                    history,
                    archive_head: None,
                }
            })
            .collect())
    }

    /// Give a room with no current state the state its forward extremities
    /// resolve to, and say where the state came from.
    ///
    /// Synapse deletes a room's `current_state_events` when its last local
    /// user leaves. The state groups stay, so the state Synapse deleted can
    /// be read again; without it the replay has nothing to be compared with.
    fn restore_head(
        &mut self,
        source: &mut SourceRoom,
        version: &str,
    ) -> Result<&'static str, Stop> {
        if !source.current_state.is_empty() {
            return Ok("current_state_events");
        }
        let accepted: BTreeSet<&str> = source
            .events
            .iter()
            .filter(|event| !event.outlier && !event.rejected)
            .map(|event| event.event_id.as_str())
            .collect();
        let mut states = Vec::new();
        for event_id in &source.forward_extremities {
            if accepted.contains(event_id.as_str()) {
                states.push(self.snapshot.state_after_event(&source.room_id, event_id)?);
            }
        }
        source.current_state = match states.as_slice() {
            [] => {
                return Err(Stop::Review(
                    "the room has neither a current state nor a forward extremity".to_owned(),
                ));
            }
            [only] => only.clone(),
            several => {
                let table = MemStateKeyTable::shared();
                let sets: Vec<_> = several
                    .iter()
                    .map(|state| snapshot_from(state, &table))
                    .collect();
                let resolution = RoomResolver::load(self.snapshot, &source.room_id, version)
                    .and_then(|mut resolver| {
                        resolver.resolve(self.snapshot, &sets.iter().collect::<Vec<_>>())
                    })
                    .map_err(Stop::Review)?;
                let mut state = StateMap::new();
                apply_slots(&sets[0], &resolution.slots).for_each(|key, event_id| {
                    state.insert(
                        (
                            key.event_type().as_str().to_owned(),
                            key.state_key().to_owned(),
                        ),
                        event_id.to_owned(),
                    );
                });
                state
            }
        };
        Ok("forward_extremities")
    }

    /// A room as the replay takes it, and where its head came from.
    fn source_room(
        &mut self,
        room_id: &str,
        version: &str,
    ) -> Result<(SourceRoom, &'static str), Stop> {
        let mut source = self.snapshot.read_room(room_id)?;
        let head_source = self.restore_head(&mut source, version)?;
        Ok((source, head_source))
    }

    /// Replay an archived room into a store of its own, and find where each
    /// local departure stands in it.
    fn replay(
        &mut self,
        room_id: &str,
        version: &str,
        members: &mut [LocalMember],
    ) -> Result<ReplayEvidence, Stop> {
        if let Some(reason) = version_refusal(version) {
            return Err(Stop::Review(reason));
        }
        let (source, head_source) = self.source_room(room_id, version)?;

        // One store for each room, so that a room that fails part way leaves
        // nothing in the evidence of the next one.
        let disposable = WorkDirectory::create(self.work, true).map_err(Stop::Fatal)?;
        let store = Arc::new(
            FjallStore::open(&disposable.path)
                .map_err(|_| Stop::Fatal(Error::new("cannot open the temporary store")))?,
        );
        let rooms = Rooms::new(Arc::clone(&store), self.server_name);
        let replayed = RoomImport {
            snapshot: &mut *self.snapshot,
            target: RoomTarget {
                store: store.as_ref(),
                rooms: &rooms,
            },
            server_name: self.server_name,
            keys: Some(self.keys),
            spool_parent: self.work,
            cache_directory: None,
            dry_run: false,
            log_ids: false,
            batch: CHUNK,
            after_batch: &mut || Ok(()),
        }
        .run(&source, version, &mut |_| false, &|_| {})?;
        let report = match replayed {
            Replayed::Imported(report) => *report,
            Replayed::Excluded(reason) => return Err(Stop::Review(reason)),
            Replayed::Deferred => {
                return Err(Stop::Review("the replay was deferred".to_owned()));
            }
        };

        let order: Vec<String> = plan_resolving(&source)
            .map_err(|error| Stop::Review(error.to_string()))?
            .steps
            .iter()
            .map(|step| step.input.event_id.as_str().to_owned())
            .collect();
        let mut order_digest = Fields::default();
        for event_id in &order {
            order_digest.add(event_id);
        }
        let unreadable =
            |error: crate::rooms::RoomError| Stop::Review(format!("reading the replay: {error}"));
        for member in members.iter_mut() {
            let Some(event_id) = member.departure().map(str::to_owned) else {
                continue;
            };
            let (position, state) = rooms
                .imported_state_after(room_id, &event_id)
                .map_err(unreadable)?
                .ok_or_else(|| {
                    Stop::Review("a local departure is not in the replayed log".to_owned())
                })?;
            // The replay compares only the final state in full. A user who
            // left earlier is entitled to an earlier one.
            let entitled = self.snapshot.state_after_event(room_id, &event_id)?;
            let merged_into_room_head = state != entitled;
            if merged_into_room_head
                && !(order.last() == Some(&event_id) && state == source.current_state)
            {
                return Err(Stop::Review(
                    "the state at a local departure is not the state Synapse holds there"
                        .to_owned(),
                ));
            }
            member.archive_head = Some(ArchiveHead {
                event_id,
                position,
                state: digest_state(&entitled),
                merged_into_room_head,
            });
        }

        if self.footprint.is_some() {
            self.footprint = Some(
                Footprint::read(&store, self.server_name, order)
                    .map_err(|_| Stop::Fatal(Error::new("cannot read the temporary store")))?,
            );
        }
        Ok(ReplayEvidence {
            report,
            head_source: head_source.to_owned(),
            head_state: digest_state(&source.current_state),
            forward_extremities: source.forward_extremities,
            log_order_sha256: order_digest.finish(),
            store_rows: room_rows(store.as_ref())?,
        })
    }
}

/// Check the disposable store, and count its rows by keyspace.
fn room_rows(store: &FjallStore) -> Result<BTreeMap<String, u64>, Stop> {
    let unreadable = |_| Stop::Fatal(Error::new("cannot read the temporary store"));
    if !spindle_store::verify::verify_store(store)
        .map_err(unreadable)?
        .is_intact()
    {
        return Err(Stop::Review(
            "the replayed room does not pass the store check".to_owned(),
        ));
    }
    let stats = spindle_store::stats::store_stats(store).map_err(unreadable)?;
    if stats.unknown.rows > 0 {
        return Err(Stop::Review(
            "the replay wrote rows of no known keyspace".to_owned(),
        ));
    }
    let mut rows = BTreeMap::new();
    for (keyspace, one) in stats.by_size() {
        if !ROOM_KEYSPACES.contains(&keyspace) {
            return Err(Stop::Review(format!(
                "the replay wrote outside the room keyspaces: {keyspace:?}"
            )));
        }
        rows.insert(format!("{keyspace:?}"), one.rows);
    }
    Ok(rows)
}

/// Write the bundle, readable by its owner only.
///
/// The file appears under its name whole or not at all, and an existing file
/// is never replaced: it can be the only record of an earlier plan.
///
/// # Errors
///
/// Returns [`Error`] if the file exists or cannot be written.
pub fn write_bundle(path: &Path, bundle: &Bundle) -> Result<(), Error> {
    write_private(path, bundle, "the bundle", || refuse_existing(path))
}

/// Write `value` as JSON to a file for its owner only, whole or not at all.
/// `allowed` is asked before the write and again before the rename.
fn write_private(
    path: &Path,
    value: &impl Serialize,
    what: &str,
    allowed: impl Fn() -> Result<(), Error>,
) -> Result<(), Error> {
    use std::io::Write as _;
    let failed = |error: std::io::Error| Error::io(&format!("cannot write {what}"), &error);
    allowed()?;
    let bytes = serde_json::to_vec_pretty(value)
        .map_err(|_| Error(format!("{what} cannot be written as JSON")))?;
    let mut temporary = path.as_os_str().to_owned();
    temporary.push(format!(".{:032x}.tmp", rand::random::<u128>()));
    let temporary = PathBuf::from(temporary);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let written = options
        .open(&temporary)
        .and_then(|mut file| {
            file.write_all(&bytes)?;
            file.sync_all()
        })
        .map_err(failed)
        .and_then(|()| allowed())
        .and_then(|()| std::fs::rename(&temporary, path).map_err(failed));
    if written.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    written?;
    if let Ok(directory) = std::fs::File::open(parent_of(path)) {
        let _ = directory.sync_all();
    }
    Ok(())
}

/// Refuse an output path that is already taken. Asked before the plan too,
/// so a long replay is not thrown away at its end.
///
/// # Errors
///
/// Returns [`Error`] if something is at `path`.
pub fn refuse_existing(path: &Path) -> Result<(), Error> {
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(Error::io("cannot use the output path", &error)),
        Ok(_) => Err(Error::new(
            "the output path exists; a plan never replaces a file",
        )),
    }
}

/// The directory a path is in.
#[must_use]
pub fn parent_of(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member(membership: &str, outlier: bool, rejected: bool) -> LocalMember {
        LocalMember {
            user_id: "@a:example.org".to_owned(),
            current: Some(CurrentMembership {
                event_id: "$m".to_owned(),
                membership: membership.to_owned(),
            }),
            forgotten: false,
            history: vec![MembershipRow {
                event_id: "$m".to_owned(),
                membership: membership.to_owned(),
                sender: "@a:example.org".to_owned(),
                forgotten: false,
                stream_ordering: Some(1),
                outlier,
                rejected,
            }],
            archive_head: None,
        }
    }

    #[test]
    fn a_room_is_classed_by_its_timeline_and_its_local_memberships() {
        let class = |accepted, members: &[LocalMember]| classify(accepted, 0, members).0;
        assert_eq!(class(5, &[member("leave", false, false)]), Class::Archived);
        assert_eq!(class(5, &[member("ban", false, false)]), Class::Archived);
        assert_eq!(
            class(
                5,
                &[
                    member("invite", false, false),
                    member("leave", false, false)
                ]
            ),
            Class::Archived
        );
        assert_eq!(
            class(0, &[member("invite", true, false)]),
            Class::PendingInvite
        );
        // An invite refused without a join: an outlier, and not a departure.
        assert_eq!(
            class(0, &[member("leave", true, false)]),
            Class::CustodyOnly
        );
        assert_eq!(class(0, &[]), Class::CustodyOnly);
        for (accepted, members) in [
            (5, vec![]),
            (5, vec![member("join", false, false)]),
            (5, vec![member("invite", false, false)]),
            (5, vec![member("leave", true, false)]),
            (5, vec![member("leave", false, true)]),
        ] {
            let (class, reason) = classify(accepted, 0, &members);
            assert_eq!(class, Class::NeedsReview);
            assert!(reason.is_some());
        }
        assert_eq!(
            classify(5, 1, &[member("leave", false, false)]).0,
            Class::NeedsReview
        );
    }

    /// Alice's departure when her rows are `history`, oldest first, and the
    /// last one that was not rejected is current.
    fn departure(history: &[(&str, &str)]) -> Option<usize> {
        let mut user = member("leave", false, false);
        let row = user.history.remove(0);
        for (index, (membership, standing)) in history.iter().enumerate() {
            let row = MembershipRow {
                event_id: index.to_string(),
                membership: (*membership).to_owned(),
                outlier: *standing == "outlier",
                rejected: *standing == "rejected",
                ..row.clone()
            };
            if !row.rejected {
                user.current = Some(CurrentMembership {
                    event_id: row.event_id.clone(),
                    membership: row.membership.clone(),
                });
            }
            user.history.push(row);
        }
        user.departure().map(|event_id| event_id.parse().unwrap())
    }

    #[test]
    fn a_departure_is_the_last_one_the_timeline_holds_after_the_last_join() {
        let (join, leave) = (("join", ""), ("leave", ""));
        let (invited, refused) = (("invite", "outlier"), ("leave", "outlier"));
        assert_eq!(departure(&[join, leave]), Some(1));
        assert_eq!(departure(&[join, leave, invited]), Some(1));
        assert_eq!(departure(&[join, leave, invited, refused]), Some(1));
        assert_eq!(departure(&[join, ("ban", ""), invited]), Some(1));
        assert_eq!(departure(&[join, leave, join, leave, invited]), Some(3));
        // An invite, a knock and a refusal inside the timeline.
        assert_eq!(departure(&[join, leave, ("invite", "")]), Some(1));
        assert_eq!(departure(&[join, leave, ("knock", "")]), Some(1));
        assert_eq!(departure(&[join, leave, ("invite", ""), leave]), Some(3));
        // A refused event changes nothing.
        assert_eq!(
            departure(&[join, leave, ("leave", "rejected"), invited]),
            Some(1)
        );
        // Still in, or out by an event the timeline does not hold.
        assert_eq!(departure(&[join, leave, join]), None);
        assert_eq!(departure(&[join, leave, join, refused]), None);
        assert_eq!(departure(&[join, ("leave", "rejected"), refused]), None);
        // Never in.
        assert_eq!(departure(&[invited, refused]), None);
        assert_eq!(departure(&[leave, invited]), None);
    }

    #[test]
    fn a_directory_left_behind_is_named_without_the_path_to_it() {
        let text = left_behind(
            Path::new("/srv/!room:example.org/.spindle-recovery-7-ab"),
            std::io::ErrorKind::PermissionDenied,
        );
        assert!(text.contains(".spindle-recovery-7-ab"), "{text}");
        assert!(!text.contains("example.org"), "{text}");
        assert!(!text.contains("/srv"), "{text}");
    }

    #[test]
    fn a_digest_keeps_its_fields_apart() {
        let digest = |fields: &[&str]| {
            let mut all = Fields::default();
            for field in fields {
                all.add(field);
            }
            all.finish()
        };
        assert_ne!(digest(&["ab", "c"]), digest(&["a", "bc"]));
        assert_ne!(digest(&["a"]), digest(&["a", ""]));
    }
}

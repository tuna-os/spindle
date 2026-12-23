//! The full Synapse import (#240, #563): every retained room, every local
//! user, and the per-user data a client expects to find after a cutover.
//!
//! [`super::postgres`] reads one room and one user's recovery material; this
//! module walks the whole server. It runs in phases, in an order chosen so
//! that each phase finds what it depends on already written:
//!
//! | Phase | Writes |
//! |---|---|
//! | `signing_key` | the Synapse signing key, under its own key ID |
//! | `users` | accounts and their flags, profiles |
//! | `devices` | devices, device keys, one-time and fallback keys, pending to-device messages |
//! | `cross_signing` | every key first, then every signature, so a signature never waits for a key a later user brings |
//! | `backups` | server-side key backup versions and sessions |
//! | `account_data` | global and room account data, room tags, push rules |
//! | `pushers` | pushers |
//! | rooms | every retained room, one checkpoint per room |
//! | `receipts` | read receipts, after the events they point at |
//! | `directory` | aliases, the published-room list, blocked rooms |
//! | `media` | the local media store, with Synapse's media IDs |
//!
//! A shadow ban becomes a suspension.
//!
//! **Restart-safe.** A JSON checkpoint beside the store records each finished
//! phase and room, and it is written only after the store has been synced,
//! so it never claims more than the store holds. Every phase can also be
//! repeated: rows are put rather than added, a room resumes at the first
//! event its log does not hold, and pending to-device messages are cleared
//! before they are queued again. A run that stops anywhere can be started
//! again with the same command.
//!
//! **Nothing is dropped silently.** A room that cannot be imported, because
//! of its room version, its shape, or a state divergence, is listed in the
//! report under `excluded_rooms` with the reason. So is every row a domain
//! skipped, counted by reason, and every Synapse table the import does not
//! carry, under `not_migrated`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use spindle_store::{FjallStore, ReadView, Store};

use super::ReadError;
use super::postgres::Snapshot;
use super::replay_cache::ReplayCache;
use super::replay_cache_file;
use super::replay_spool::ReplaySpool;
use super::resolve::RoomResolver;
use super::signatures::{KeyRing, Verdict};
use crate::import::{
    Continuity, DISAGREED_REASON, ELSEWHERE_REASON, Excluded, GAP_REASON, HEAD_REASON,
    HEAD_RESOLVED_REASON, RESOLVED_REASON, Resolution, Settled, SourceRoom, SourceState, StateMap,
    SynapseSource, check_body, plan_resolving, redaction_target, replay_resolving,
};

/// How many planned events are read and written together.
const CHUNK: usize = 2_000;

/// Checkpoints before these rejection and continuity rules must replay again.
const REJECTION_POLICY_VERSION: u32 = 3;

/// How many events a room report samples for the body comparison.
const SAMPLES_PER_ROOM: usize = 5;

/// A source-current accepted outlier is outside the retained timeline. Seed
/// the explicit head immediately rather than replaying a known-divergent head
/// first. Historical derivation and all body/authentication checks still run.
fn current_head_needs_source(source: &SourceRoom) -> bool {
    let outliers: BTreeSet<&str> = source
        .events
        .iter()
        .filter(|event| event.outlier && !event.rejected)
        .map(|event| event.event_id.as_str())
        .collect();
    source
        .current_state
        .values()
        .any(|event| outliers.contains(event.as_str()))
}

/// What to import and where.
pub struct Options {
    pub server_name: String,
    /// The JSON checkpoint that makes a run restartable.
    pub checkpoint: PathBuf,
    /// Synapse's `media_store_path`, read-only. `None` skips media and says so.
    pub media_root: Option<PathBuf>,
    /// Import only these rooms. `None` means every retained room.
    pub only_rooms: Option<BTreeSet<String>>,
    /// Import only these users. `None` means every local user.
    pub only_users: Option<BTreeSet<String>>,
    /// Rooms the operator excludes, with the reason to report.
    pub exclude_rooms: BTreeMap<String, String>,
    /// Read, plan and compare everything, and write nothing.
    pub dry_run: bool,
    /// Supplementary imports never establish a fresh notification boundary.
    pub allow_nonempty: bool,
    /// A delta catch-up into a store that holds an earlier import (ADR 0009).
    /// It reuses the fence of the base import and never creates one.
    pub catch_up: bool,
    /// Synapse's signing key file contents, `ed25519 <version> <seed>`.
    pub signing_key: Option<String>,
    /// A known login password for a localpart (the E2EE rig's users).
    /// Every other account gets an unguessable one: production logins go
    /// through the delegated identity provider.
    pub password_for: PasswordFor,
}

/// A known login password for a localpart, if there is one.
pub type PasswordFor = Box<dyn Fn(&str) -> Option<String>>;

/// One receipt row: type, user, event, thread.
type ReceiptRow = (String, String, String, Option<String>);

/// One data domain's counts.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct Domain {
    /// Rows Synapse holds for this domain, within the import's scope.
    pub source: u64,
    /// Rows written to Spindle.
    pub imported: u64,
    /// Rows not written, counted by reason. A profile that is written in part
    /// counts as imported, and each part refused is counted here.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub skipped: BTreeMap<String, u64>,
}

impl Domain {
    fn skip(&mut self, reason: &str) {
        *self.skipped.entry(reason.to_owned()).or_default() += 1;
    }
}

/// One state slot the two servers disagree on.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SlotDivergence {
    pub event_type: String,
    pub state_key: String,
    pub spindle: Option<String>,
    pub synapse: Option<String>,
}

/// What happened to one imported room.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct RoomReport {
    /// Historical rejection policy used for this replay and persisted store.
    #[serde(default)]
    pub rejection_policy_version: u32,
    /// Rejected PDUs retained for auth, outside the accepted timeline.
    #[serde(default)]
    pub preserved_rejections: u64,
    /// State PDUs outside the accepted timeline retained for auth context.
    #[serde(default)]
    pub retained_auth_pdus: u64,
    pub version: String,
    /// Rows in Synapse's `events` table for the room.
    pub source_events: u64,
    /// Events in the planned (and, unless a dry run, written) log.
    pub imported_events: u64,
    /// Imported events indexed for cached Synapse pagination tokens.
    #[serde(default)]
    pub pagination_positions: u64,
    pub outliers: u64,
    pub rejected: u64,
    pub frayed: u64,
    pub orphaned: u64,
    pub redactions_applied: u64,
    /// Redaction events the source held for the room when it was imported.
    /// A catch-up compares this with the source to find a late redaction
    /// (ADR 0009). `None` is a checkpoint from before the record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_redactions: Option<BTreeSet<String>>,
    /// State at the start of retained history came from Synapse's state
    /// groups rather than from folding forward from `m.room.create`.
    pub seeded_from_source: bool,
    /// Events appended with the state Synapse resolved for them, because
    /// a parent was outside the retained history or the fork needed the
    /// Matrix state resolver. By reason, with a few examples.
    pub from_source: u64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub from_source_reasons: BTreeMap<String, u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub from_source_examples: Vec<String>,
    /// Forks (events whose parents' states differ, and the head over
    /// several forward extremities) the room version's resolver settled.
    #[serde(default)]
    pub resolved_forks: u64,
    /// Of those, the forks where the resolver gave Synapse's answer on
    /// every contested slot.
    #[serde(default)]
    pub resolver_agreed: u64,
    /// Forks where it did not, with the slots; Synapse's value was taken.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolver_disagreed: Vec<String>,
    /// Replay passes until the log's fold agreed with the derived state.
    #[serde(default)]
    pub replay_passes: u64,
    /// Every event's signatures, checked with the key valid when it was
    /// signed: counts by outcome.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub signatures: BTreeMap<String, u64>,
    /// A few events that verified only with an older key, or not at all.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signature_examples: Vec<String>,
    /// Events compared in full with Synapse's state, because Synapse's
    /// state groups do not show the state derived from the parents.
    #[serde(default)]
    pub full_checks: u64,
    /// User IDs ruma rejects that the resolver read through a stand-in.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub compat_user_ids: Vec<String>,
    pub state_slots: u64,
    /// Planned replay state against `current_state_events`. Empty to import.
    pub divergence: Vec<SlotDivergence>,
    pub body_bytes: u64,
    pub seconds: f64,
}

/// A room that was not imported, and why.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ExcludedRoom {
    pub version: String,
    pub source_events: u64,
    pub local_joined: u64,
    pub reason: String,
}

/// The phases that read mutable Synapse tables (ADR 0009). Synapse changes
/// their rows in place, so a diff by row identity misses changes. A catch-up
/// runs each of them again in full.
const MUTABLE_PHASES: [&str; 9] = [
    "users",
    "devices",
    "cross_signing",
    "backups",
    "account_data",
    "pushers",
    "receipts",
    "directory",
    "media",
];

/// True when a phase that depends on imported rooms ran while a catch-up
/// still defers some rooms (ADR 0009). Such a phase is not done.
/// A catch-up fails on a redaction that the source holds and the checkpoint
/// did not record for an imported room (ADR 0009). Applying it would
/// rewrite an imported event in silence.
fn late_redactions(
    room_id: &str,
    recorded: Option<&BTreeSet<String>>,
    source: &BTreeSet<String>,
) -> Result<(), Error> {
    let Some(recorded) = recorded else {
        return Err(Error::Checkpoint(format!(
            "{room_id}: the checkpoint did not record the redactions of the room, \
             so a catch-up cannot prove that none is late; run a full import"
        )));
    };
    if let Some(late) = source.difference(recorded).next() {
        return Err(Error::Checkpoint(format!(
            "{room_id}: late redaction {late} appeared after the room was imported; \
             a catch-up does not apply it"
        )));
    }
    Ok(())
}

/// A catch-up fails on an imported room whose source gained or lost events
/// since the checkpoint (ADR 0009). The run has no delta replay yet, and it
/// must not report a room as current when it skipped the new events.
fn changed_room(room_id: &str, recorded: u64, source: u64) -> Result<(), Error> {
    if recorded == source {
        return Ok(());
    }
    Err(Error::Checkpoint(format!(
        "{room_id}: the source holds {source} events and the checkpoint recorded \
         {recorded}; a catch-up cannot bring a changed room up to date yet"
    )))
}

fn phase_waits_for_deferred_rooms(name: &str, report: &Report) -> bool {
    matches!(name, "receipts" | "directory" | "media") && !report.needs_final.is_empty()
}

/// The import's own account of what it did. Also the checkpoint.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct Report {
    pub server_name: String,
    pub dry_run: bool,
    pub runs: u32,
    pub seconds: f64,
    pub phases_done: BTreeSet<String>,
    pub domains: BTreeMap<String, Domain>,
    pub rooms: BTreeMap<String, RoomReport>,
    pub excluded_rooms: BTreeMap<String, ExcludedRoom>,
    /// Rooms a catch-up left unwritten because their head needs seeding
    /// from source state. Only the final run, from the frozen source,
    /// seeds a head (ADR 0009). A later run imports them.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub needs_final: BTreeSet<String>,
    /// Rooms with no local joined member: not retained by design.
    pub rooms_without_local_members: u64,
    /// Synapse data the import does not carry, by table, with the reason.
    pub not_migrated: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validation: Option<Validation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notification_boundary: Option<super::notifications::Proof>,
    #[serde(default)]
    pub notification_boundary_mode: super::notifications::Mode,
}

impl Report {
    /// Record the head-seeding rule of ADR 0009. Returns true when the
    /// room must stay unwritten until the final run; otherwise the room
    /// leaves `needs_final`.
    fn defer_to_final(&mut self, room_id: &str, catch_up: bool, seeded_from_source: bool) -> bool {
        if catch_up && seeded_from_source {
            self.needs_final.insert(room_id.to_owned());
            true
        } else {
            self.needs_final.remove(room_id);
            false
        }
    }

    /// Forget that the mutable phases ran, so a catch-up imports them again.
    /// Each phase resets its own domain counters and writes idempotently,
    /// so an interrupted catch-up may repeat them.
    fn force_mutable_phases(&mut self) {
        for name in MUTABLE_PHASES {
            self.phases_done.remove(name);
        }
    }

    /// True when a phase still has to run: no earlier run finished it.
    fn phase_pending(&self, name: &str) -> bool {
        !self.phases_done.contains(name)
    }

    /// Record a phase as done, unless it depends on rooms that a catch-up
    /// still defers (ADR 0009). The final run must run that phase again.
    fn phase_finished(&mut self, name: &str) {
        if !phase_waits_for_deferred_rooms(name, self) {
            self.phases_done.insert(name.to_owned());
        }
    }

    fn prepare_mode(&mut self, dry_run: bool) {
        if self.dry_run != dry_run {
            // A dry run wrote nothing. Its completed phases and room plans
            // must not suppress real writes; a new dry run checks again too.
            self.phases_done.clear();
            self.domains.clear();
            self.rooms.clear();
            self.excluded_rooms.clear();
            self.needs_final.clear();
            self.validation = None;
            self.notification_boundary = None;
            self.notification_boundary_mode = super::notifications::Mode::DryRun;
        }
        self.dry_run = dry_run;
    }
}

/// The check of the written store against Synapse.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct Validation {
    pub rooms_checked: u64,
    /// Rooms whose persisted state does not match `current_state_events`.
    pub rooms_divergent: BTreeMap<String, Vec<SlotDivergence>>,
    /// Rooms whose persisted log does not hold the planned event count.
    pub rooms_short: BTreeMap<String, String>,
    pub events_sampled: u64,
    pub sample_mismatches: Vec<String>,
    /// A few of the sampled event IDs, for a reader to look up by hand.
    pub sample_event_ids: Vec<String>,
    /// Per domain: rows checked, and mismatches found.
    pub domains: BTreeMap<String, (u64, Vec<String>)>,
}

/// Why the import stopped.
#[derive(Debug)]
pub enum Error {
    Read(ReadError),
    Write(String),
    Checkpoint(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Read(error) => write!(formatter, "{error}"),
            Self::Write(error) => write!(formatter, "writing Spindle: {error}"),
            Self::Checkpoint(error) => write!(formatter, "checkpoint: {error}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<ReadError> for Error {
    fn from(error: ReadError) -> Self {
        Self::Read(error)
    }
}

impl From<::postgres::Error> for Error {
    fn from(error: ::postgres::Error) -> Self {
        Self::Read(ReadError::Postgres(error))
    }
}

impl From<serde_json::Error> for Error {
    fn from(error: serde_json::Error) -> Self {
        Self::Read(ReadError::Json(error))
    }
}

pub(super) fn write_error(error: impl std::fmt::Display) -> Error {
    Error::Write(error.to_string())
}

/// Load the checkpoint, or start a fresh report.
///
/// # Errors
///
/// Returns [`Error::Checkpoint`] if the file exists but cannot be read.
pub fn load_checkpoint(path: &Path) -> Result<Option<Report>, Error> {
    match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|error| Error::Checkpoint(format!("{}: {error}", path.display()))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(Error::Checkpoint(format!("{}: {error}", path.display()))),
    }
}

/// Write the checkpoint atomically: a temporary file, synced, then renamed.
///
/// # Errors
///
/// Returns [`Error::Checkpoint`] if the file cannot be written.
pub fn save_checkpoint(path: &Path, report: &Report) -> Result<(), Error> {
    let fail = |error: std::io::Error| Error::Checkpoint(format!("{}: {error}", path.display()));
    let temporary = path.with_extension("tmp");
    let bytes = serde_json::to_vec_pretty(report)?;
    {
        use std::io::Write as _;
        let mut file = std::fs::File::create(&temporary).map_err(fail)?;
        file.write_all(&bytes).map_err(fail)?;
        file.sync_all().map_err(fail)?;
    }
    std::fs::rename(&temporary, path).map_err(fail)?;
    if let Some(parent) = path.parent()
        && let Ok(directory) = std::fs::File::open(parent)
    {
        let _ = directory.sync_all();
    }
    Ok(())
}

/// Whether a run removes what the source dropped. The phases only write,
/// so a row deleted in Synapse would stay in the target. A dry run writes
/// nothing.
fn is_catching_up(options: &Options) -> bool {
    options.catch_up && !options.dry_run
}

/// Delete the devices of the given users that the source no longer holds.
fn prune_devices(
    options: &Options,
    accounts: &crate::accounts::Accounts<'_, FjallStore>,
    users: &BTreeSet<String>,
    known: &BTreeSet<(String, String)>,
) -> Result<(), Error> {
    if !is_catching_up(options) {
        return Ok(());
    }
    for user_id in users {
        let localpart = localpart(user_id);
        for device in accounts.devices_of(localpart).map_err(write_error)? {
            if !known.contains(&(user_id.clone(), device.device_id.clone())) {
                accounts
                    .delete_device(localpart, &device.device_id)
                    .map_err(write_error)?;
            }
        }
    }
    Ok(())
}

/// Remove the pushers of the given users that the source no longer holds.
fn prune_pushers(
    options: &Options,
    pushers: &crate::pushers::Pushers,
    users: &BTreeSet<String>,
    held: &BTreeSet<(String, String, String)>,
) -> Result<(), Error> {
    if !is_catching_up(options) {
        return Ok(());
    }
    for user_id in users {
        for pusher in pushers.list(user_id).map_err(write_error)? {
            let (Some(app_id), Some(pushkey)) =
                (pusher["app_id"].as_str(), pusher["pushkey"].as_str())
            else {
                continue;
            };
            if !held.contains(&(user_id.clone(), app_id.to_owned(), pushkey.to_owned())) {
                pushers
                    .remove(user_id, app_id, pushkey)
                    .map_err(write_error)?;
            }
        }
    }
    Ok(())
}

/// Delete the backed-up sessions that the source dropped from a version
/// it still lists. Synapse deletes sessions in place, and the phase only
/// writes, so a catch-up would keep keys that a fresh import does not hold.
fn prune_backup_sessions(
    backups: &crate::backups::Backups,
    versions: &[(String, u64)],
    wanted: &BTreeSet<(String, u64, String, String)>,
) -> Result<(), Error> {
    for (user_id, version) in versions {
        for (room_id, room) in backups.keys(user_id, *version).map_err(write_error)? {
            let Some(sessions) = room["sessions"].as_object() else {
                continue;
            };
            for session_id in sessions.keys() {
                let key = (
                    user_id.clone(),
                    *version,
                    room_id.clone(),
                    session_id.clone(),
                );
                if !wanted.contains(&key) {
                    backups
                        .delete_keys(user_id, *version, Some(&room_id), Some(session_id))
                        .map_err(write_error)?;
                }
            }
        }
    }
    Ok(())
}

/// Delete the local media that the source no longer offers: the user or
/// an admin deleted it, or an admin quarantined it. The phase only writes,
/// so without this the target keeps what a fresh import would not hold.
/// A local upload outside the scope of a scoped run is left alone. A record
/// the target quarantined or protected stops the run instead: held media is
/// evidence, and the rehearsal target must not lose it in silence.
fn prune_media(
    options: &Options,
    runtime: &tokio::runtime::Runtime,
    media: &crate::media::Media,
    users: &BTreeSet<String>,
    wanted: &BTreeSet<String>,
) -> Result<(), Error> {
    if !is_catching_up(options) {
        return Ok(());
    }
    for (media_id, record) in media.records().map_err(write_error)? {
        // A remote record has a `/` in its ID; it is a cache, not imported.
        if media_id.contains('/') || wanted.contains(&media_id) {
            continue;
        }
        if options.only_users.is_some()
            && is_local(&record.uploaded_by, &options.server_name)
            && !users.contains(&record.uploaded_by)
        {
            continue;
        }
        // Automatic removals must spare held media (`delete_unheld`); the
        // rehearsal target holds no such writes by design (ADR 0009), so one
        // the source dropped stops the run instead of being spared in
        // silence, which would hide the end-state gap.
        if record.held() {
            return Err(Error::Checkpoint(format!(
                "media {media_id}: quarantined or protected on the target \
                 but the source dropped it; a catch-up does not delete held media"
            )));
        }
        runtime
            .block_on(media.delete(&media_id))
            .map_err(write_error)?;
    }
    Ok(())
}

/// Drop the aliases of imported rooms that the source no longer holds for
/// that room. An alias the source moved to another room goes too: `create`
/// refuses a name that is taken, so the old record must go before the new
/// one is written.
fn prune_aliases(
    options: &Options,
    directory: &crate::directory::Directory,
    rooms: &BTreeSet<String>,
    wanted: &BTreeMap<String, String>,
) -> Result<(), Error> {
    if !is_catching_up(options) {
        return Ok(());
    }
    for room_id in rooms {
        for alias in directory.for_room(room_id).map_err(write_error)? {
            if wanted.get(&alias).is_some_and(|room| room == room_id) {
                continue;
            }
            if let Some(record) = directory.resolve(&alias).map_err(write_error)? {
                directory
                    .delete(&alias, &record.created_by)
                    .map_err(write_error)?;
            }
        }
    }
    Ok(())
}

/// Unpublish every room the source does not publish. This includes a room
/// the importer never wrote: the target of a catch-up is a rehearsal
/// target (ADR 0009), so its directory must match the source.
fn prune_published(
    options: &Options,
    directory: &crate::directory::Directory,
    published: &BTreeSet<String>,
) -> Result<(), Error> {
    if !is_catching_up(options) {
        return Ok(());
    }
    for room_id in directory.published().map_err(write_error)? {
        if !published.contains(&room_id) {
            directory.unpublish(&room_id).map_err(write_error)?;
        }
    }
    Ok(())
}

/// Write one alias. In a catch-up (`replace`) a record that differs from the
/// source, in room or creator, is replaced. That covers an alias that was
/// moved from a room the importer does not hold. Otherwise a record for the
/// same room stands and any other record refuses the alias.
fn place_alias(
    directory: &crate::directory::Directory,
    alias: &str,
    room_id: &str,
    creator: &str,
    replace: bool,
) -> Result<(), crate::directory::DirectoryError> {
    use crate::directory::DirectoryError;
    match directory.create(alias, room_id, creator) {
        Err(DirectoryError::Taken(_)) => {
            let Some(record) = directory.resolve(alias)? else {
                return Err(DirectoryError::Taken(alias.to_owned()));
            };
            let same_room = record.room_id == room_id;
            if replace && (!same_room || record.created_by != creator) {
                directory.delete(alias, &record.created_by)?;
                return directory.create(alias, room_id, creator);
            }
            if same_room {
                Ok(())
            } else {
                Err(DirectoryError::Taken(alias.to_owned()))
            }
        }
        other => other,
    }
}

/// The handles one run writes through.
struct Target {
    store: Arc<FjallStore>,
    rooms: crate::rooms::Rooms,
    account_data: crate::account_data::AccountData,
    devices: crate::devices::Devices,
    backups: crate::backups::Backups,
    profiles: crate::profiles::Profiles,
    pushers: crate::pushers::Pushers,
    directory: crate::directory::Directory,
    media: crate::media::Media,
}

/// Everything one run shares.
struct Run<'a, 'snapshot> {
    options: &'a Options,
    snapshot: &'a mut Snapshot<'snapshot>,
    target: &'a Target,
    report: Report,
    started: Instant,
    /// Local users in scope, by user ID.
    users: BTreeSet<String>,
    /// Rooms imported in this or an earlier run.
    imported_rooms: BTreeSet<String>,
    /// Every server key Synapse holds, for the signature check.
    keys: Option<KeyRing>,
}

/// Bodies and resolved state for one room, read from the Synapse snapshot.
///
/// Bodies come from the chunk already read, and any other body (an outlier
/// a seeded state names) is read on demand. Resolved states are cached for
/// the room, so the write reuses what the replay read.
struct SnapshotSource<'a, 'snapshot> {
    snapshot: &'a mut Snapshot<'snapshot>,
    room_id: &'a str,
    bodies: HashMap<String, Value>,
    states: &'a mut HashMap<String, StateMap>,
    /// The room version's resolver, for the replay.
    resolver: Option<&'a mut RoomResolver>,
    /// Temporary supplied state; kept on disk until the room is verified.
    spool: &'a mut ReplaySpool,
    /// Each event's state group, and each group's `prev_state_group`.
    groups: Option<&'a super::postgres::StateGroupGraph>,
    /// Results the passes of the replay share for this room.
    cache: &'a mut ReplayCache,
}

impl SourceState for SnapshotSource<'_, '_> {
    fn begin_replay_pass(&mut self) -> Result<(), String> {
        self.spool.begin_pass()
    }

    fn retain_settled(&mut self, event_id: &str, state: &Settled) -> Result<bool, String> {
        self.spool.save(event_id, state)?;
        Ok(false)
    }
    fn state_after(&mut self, event_id: &str) -> Result<StateMap, String> {
        if let Some(state) = self.states.get(event_id) {
            return Ok(state.clone());
        }
        let state = self
            .snapshot
            .state_after_event(self.room_id, event_id)
            .map_err(|error| error.to_string())?;
        // Not cached: a room with tens of thousands of members would hold
        // one full map per gap. The replay keeps what the write needs.
        Ok(state)
    }

    fn state_after_keys(
        &mut self,
        event_id: &str,
        keys: &[(String, String)],
    ) -> Result<StateMap, String> {
        if let Some(state) = self.states.get(event_id) {
            let mut state = state.clone();
            state.retain(|key, _| keys.contains(key));
            return Ok(state);
        }
        let (snapshot, room_id) = (&mut *self.snapshot, self.room_id);
        self.cache.keyed(event_id, keys, || {
            snapshot
                .state_after_event_keys(room_id, event_id, keys)
                .map_err(|error| error.to_string())
        })
    }

    fn state_known_equal(&mut self, event_id: &str, state: &spindle_core::StateSnapshot) -> bool {
        self.cache.source_matches(event_id, state)
    }

    fn note_source_state(&mut self, event_id: &str, state: &StateMap) {
        self.cache.remember_source(event_id, state);
    }

    fn resolve(
        &mut self,
        sets: &[&spindle_core::StateSnapshot],
    ) -> Option<Result<Resolution, String>> {
        let resolver = self.resolver.as_deref_mut()?;
        let snapshot = &mut *self.snapshot;
        self.cache
            .resolution(sets, || Some(resolver.resolve(snapshot, sets)))
    }

    fn replay_progress(&mut self, position: usize, total: usize) {
        if total > 10_000 {
            eprintln!("replay room={} events={position}/{total}", self.room_id);
        }
    }

    fn continuity(
        &mut self,
        event_id: &str,
        parents: &[spindle_core::EventId],
        is_state: bool,
    ) -> Continuity {
        let Some(graph) = self.groups else {
            return Continuity::Derived;
        };
        if graph.proves_derived(event_id, parents, is_state) {
            Continuity::Derived
        } else {
            // The database stores compression provenance, not semantic
            // before-state. Without a proof, compare the source state in full.
            Continuity::Unknown
        }
    }
}

impl SynapseSource for SnapshotSource<'_, '_> {
    fn body(&mut self, event_id: &str) -> Option<Value> {
        if let Some(body) = self.bodies.get(event_id) {
            return Some(body.clone());
        }
        self.snapshot
            .event_bodies_for(&[event_id.to_owned()])
            .ok()?
            .remove(event_id)
    }

    fn read_settled(&mut self, event_id: &str) -> Result<Option<Settled>, String> {
        self.spool.load(event_id)
    }
}

fn is_local(user_id: &str, server_name: &str) -> bool {
    user_id
        .strip_suffix(server_name)
        .is_some_and(|rest| rest.ends_with(':'))
}

fn localpart(user_id: &str) -> &str {
    user_id
        .strip_prefix('@')
        .and_then(|rest| rest.split_once(':'))
        .map_or(user_id, |(localpart, _)| localpart)
}

/// Run the import against an opened store.
///
/// # Errors
///
/// Returns [`Error`] when a read fails, a write fails, or the checkpoint
/// cannot be written. Rows that are only skipped are reported, not errors.
#[allow(clippy::too_many_lines)]
pub fn run(
    options: &Options,
    snapshot: &mut Snapshot<'_>,
    store: &Arc<FjallStore>,
    blobs: crate::blobs::Blobs,
    previous: Option<Report>,
) -> Result<Report, Error> {
    let resuming = previous.as_ref().is_some_and(|report| !report.dry_run);
    let mut report = previous.unwrap_or_default();
    if !report.server_name.is_empty() && report.server_name != options.server_name {
        return Err(Error::Checkpoint(
            "checkpoint belongs to another server name".to_owned(),
        ));
    }
    report.prepare_mode(options.dry_run);
    if options.catch_up {
        report.force_mutable_phases();
    }
    if !options.dry_run {
        if report.notification_boundary_mode == super::notifications::Mode::ManagedFresh
            && report.notification_boundary.is_none()
            && !options.allow_nonempty
        {
            return Err(Error::Checkpoint(
                "managed notification boundary proof missing".to_owned(),
            ));
        }
        report.notification_boundary = if options.catch_up {
            if options.allow_nonempty {
                return Err(Error::Checkpoint(
                    "a catch-up cannot also be a supplementary import".to_owned(),
                ));
            }
            Some(super::notifications::begin_catch_up(
                store,
                &notification_scope(options)?,
                report.notification_boundary.as_ref(),
            )?)
        } else {
            super::notifications::begin(
                store,
                &notification_scope(options)?,
                report.notification_boundary.as_ref(),
                resuming,
                options.allow_nonempty,
            )?
        };
        report.notification_boundary_mode = if report.notification_boundary.is_some() {
            super::notifications::Mode::ManagedFresh
        } else if options.allow_nonempty {
            super::notifications::Mode::UnmanagedSupplementary
        } else {
            super::notifications::Mode::UnmanagedLegacy
        };
        report.server_name.clone_from(&options.server_name);
        // Persist eligibility before any target service or import phase writes.
        save_checkpoint(&options.checkpoint, &report)?;
    }
    let target = Target {
        store: Arc::clone(store),
        rooms: crate::rooms::Rooms::new(Arc::clone(store), &options.server_name),
        account_data: crate::account_data::AccountData::new(Arc::clone(store)),
        devices: crate::devices::Devices::new(Arc::clone(store)),
        backups: crate::backups::Backups::new(Arc::clone(store)),
        profiles: crate::profiles::Profiles::new(Arc::clone(store)),
        pushers: crate::pushers::Pushers::new(Arc::clone(store)),
        directory: crate::directory::Directory::new(Arc::clone(store), &options.server_name),
        media: crate::media::Media::new(Arc::clone(store), blobs, &options.server_name),
    };
    report.server_name.clone_from(&options.server_name);
    if options.dry_run {
        report.notification_boundary_mode = super::notifications::Mode::DryRun;
    }
    report.runs += 1;
    report
        .rooms
        .retain(|_, room| room.rejection_policy_version == REJECTION_POLICY_VERSION);
    let earlier_seconds = report.seconds;
    let mut run = Run {
        options,
        snapshot,
        target: &target,
        imported_rooms: report.rooms.keys().cloned().collect(),
        report,
        started: Instant::now(),
        users: BTreeSet::new(),
        keys: None,
    };

    run.discover_users()?;
    let rooms = run.discover_rooms()?;
    run.record_not_migrated();

    run.phase("signing_key", Run::signing_key)?;
    run.phase("users", Run::import_users)?;
    run.phase("devices", Run::import_devices)?;
    run.phase("cross_signing", Run::import_cross_signing)?;
    run.phase("backups", Run::import_backups)?;
    run.phase("account_data", Run::import_account_data)?;
    run.phase("pushers", Run::import_pushers)?;

    let own = options
        .signing_key
        .as_deref()
        .and_then(|source| crate::signing::ServerKey::parse_synapse(source).ok())
        .map(|key| (key.key_id(), key.public_key_base64()));
    run.keys = Some(KeyRing::load(
        run.snapshot,
        own.as_ref()
            .map(|(id, key)| (options.server_name.as_str(), id.as_str(), key.as_str())),
    )?);

    let total = rooms.len();
    for (index, room_id) in rooms.iter().enumerate() {
        if run.report.rooms.contains_key(room_id) {
            run.check_late_redactions(room_id)?;
            if !run.options.dry_run && run.report.rooms[room_id].imported_events > 0 {
                let count =
                    run.index_positions(room_id, run.report.rooms[room_id].imported_events)?;
                if let Some(room) = run.report.rooms.get_mut(room_id) {
                    room.pagination_positions = count as u64;
                }
                run.target.rooms.release_imported_room(room_id);
                run.sync()?;
                save_checkpoint(&run.options.checkpoint, &run.report)?;
            }
            if !run.options.dry_run {
                // The room imported cleanly in an earlier run. A cache
                // file still beside the checkpoint — a stop between the
                // checkpoint write and the removal — helps nothing now
                // (ADR 0007).
                replay_cache_file::discard(
                    &replay_cache_file::directory(&run.options.checkpoint),
                    room_id,
                );
            }
            continue;
        }
        run.import_room(room_id, index + 1, total)?;
    }

    run.phase("receipts", Run::import_receipts)?;
    run.phase("directory", Run::import_directory)?;
    run.phase("media", Run::import_media)?;

    run.report.seconds = earlier_seconds + run.started.elapsed().as_secs_f64();
    if !options.dry_run {
        run.sync()?;
        if let Some(proof) = &run.report.notification_boundary {
            run.report.notification_boundary = Some(super::notifications::complete(
                store,
                proof,
                run.target.rooms.stream_position(),
            )?);
        }
    }
    save_checkpoint(&options.checkpoint, &run.report)?;
    Ok(run.report)
}

/// Write one source profile and count it. One oversized row must not stop the
/// import, so a refused part is skipped and the report names it.
fn import_profile(
    profiles: &crate::profiles::Profiles,
    domain: &mut Domain,
    user_id: &str,
    displayname: Option<String>,
    avatar_url: Option<String>,
    fields: serde_json::Map<String, Value>,
) -> Result<(), Error> {
    let named = displayname.is_some() || avatar_url.is_some();
    let mut stored = false;
    let mut refused = false;
    if profiles
        .set(user_id, Some(displayname), Some(avatar_url))
        .map_err(write_error)?
        .is_ok()
    {
        stored |= named;
    } else {
        refused = true;
        domain.skip("display name and avatar refused by the profile cap");
    }
    for (key, value) in fields {
        if profiles
            .set_field(user_id, &key, Some(value))
            .map_err(write_error)?
            .is_ok()
        {
            stored = true;
        } else {
            refused = true;
            domain.skip("extra field refused by the profile cap");
        }
    }
    // An empty source profile is imported as it is. A row that lost all it
    // had to the cap is not.
    if stored || !refused {
        domain.imported += 1;
    }
    Ok(())
}

impl Run<'_, '_> {
    fn domain(&mut self, name: &str) -> &mut Domain {
        self.report.domains.entry(name.to_owned()).or_default()
    }

    fn reset(&mut self, names: &[&str]) {
        for name in names {
            self.report.domains.remove(*name);
        }
    }

    fn progress(&self, what: &str) {
        // Resident memory, so an operator watching a large import can see
        // it approach the container's limit before the kernel does.
        let rss = std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|status| {
                status
                    .lines()
                    .find(|line| line.starts_with("VmRSS:"))
                    .map(|line| line.trim_start_matches("VmRSS:").trim().to_owned())
            })
            .unwrap_or_default();
        eprintln!(
            "progress: {what} elapsed={:.0}s rss={rss}",
            self.started.elapsed().as_secs_f64()
        );
    }

    fn sync(&self) -> Result<(), Error> {
        Store::sync(
            self.target.store.as_ref(),
            spindle_store::Durability::Strict,
        )
        .map_err(write_error)
    }

    /// Run one phase unless an earlier run finished it, then checkpoint.
    fn phase(&mut self, name: &str, work: fn(&mut Self) -> Result<(), Error>) -> Result<(), Error> {
        if !self.report.phase_pending(name) {
            eprintln!("phase {name}: done in an earlier run");
            return Ok(());
        }
        let started = Instant::now();
        work(self)?;
        if !self.options.dry_run {
            self.sync()?;
        }
        // Receipts, aliases, publication and media skip a room that is
        // not in the target. While a catch-up defers rooms, the phase has
        // not covered them, so the final run must run it again.
        self.report.phase_finished(name);
        save_checkpoint(&self.options.checkpoint, &self.report)?;
        eprintln!("phase {name}: {:.1}s", started.elapsed().as_secs_f64());
        Ok(())
    }

    fn user_in_scope(&self, user_id: &str) -> bool {
        self.users.contains(user_id)
    }

    fn room_in_target(&self, room_id: &str) -> bool {
        self.imported_rooms.contains(room_id)
    }

    // ----- discovery -------------------------------------------------------

    fn discover_users(&mut self) -> Result<(), Error> {
        let rows = self
            .snapshot
            .query("SELECT name FROM users ORDER BY name", &[])?;
        for row in rows {
            let user_id: String = row.get(0);
            if !is_local(&user_id, &self.options.server_name) {
                continue;
            }
            if let Some(only) = &self.options.only_users
                && !only.contains(&user_id)
            {
                continue;
            }
            self.users.insert(user_id);
        }
        Ok(())
    }

    /// The rooms to import, in order. Records every exclusion with its reason.
    fn discover_rooms(&mut self) -> Result<Vec<String>, Error> {
        let server_name = self.options.server_name.clone();
        let rows = self.snapshot.query(
            "SELECT room.room_id, COALESCE(room.room_version, '1'), \
                    (SELECT count(*) FROM events WHERE events.room_id = room.room_id), \
                    (SELECT count(*) FROM current_state_events AS state \
                       INNER JOIN room_memberships AS member ON member.event_id = state.event_id \
                      WHERE state.room_id = room.room_id AND state.type = 'm.room.member' \
                        AND right(state.state_key, length($1) + 1) = ':' || $1 \
                        AND member.membership = 'join') \
             FROM rooms AS room ORDER BY room.room_id",
            &[&server_name],
        )?;
        let mut rooms = Vec::new();
        let mut without_local = 0;
        for row in rows {
            let room_id: String = row.get(0);
            let version: String = row.get(1);
            let source_events = u64::try_from(row.get::<_, i64>(2)).unwrap_or(0);
            let local_joined = u64::try_from(row.get::<_, i64>(3)).unwrap_or(0);
            if local_joined == 0 {
                without_local += 1;
                continue;
            }
            if let Some(only) = &self.options.only_rooms
                && !only.contains(&room_id)
            {
                continue;
            }
            let reason = if let Some(reason) = self.options.exclude_rooms.get(&room_id) {
                Some(format!("excluded by the operator: {reason}"))
            } else if crate::surface::supports_room_version(&version) {
                None
            } else {
                Some(format!(
                    "room version {version} is not supported by this build (supported: {}); \
                     v1 is #456, v6 to v9 are #562",
                    crate::surface::ROOM_VERSIONS.join(", ")
                ))
            };
            if let Some(reason) = reason {
                self.report.excluded_rooms.insert(
                    room_id,
                    ExcludedRoom {
                        version,
                        source_events,
                        local_joined,
                        reason,
                    },
                );
                continue;
            }
            // A room excluded by an earlier run's plan or divergence check
            // stays excluded: the source is the same restore.
            if self.report.excluded_rooms.contains_key(&room_id) {
                continue;
            }
            rooms.push(room_id);
        }
        self.report.rooms_without_local_members = without_local;
        eprintln!(
            "discovered: users={} rooms={} excluded_rooms={} rooms_without_local_members={without_local}",
            self.users.len(),
            rooms.len(),
            self.report.excluded_rooms.len()
        );
        Ok(rooms)
    }

    /// Count what the import leaves behind, so the report can name it.
    fn record_not_migrated(&mut self) {
        let tables: [(&str, &str, &str); 14] = [
            (
                "access_tokens",
                "SELECT count(*) FROM access_tokens",
                "sessions belong to the delegated identity provider (MAS); clients sign in again or keep their MAS session",
            ),
            (
                "refresh_tokens",
                "SELECT count(*) FROM refresh_tokens",
                "as access_tokens",
            ),
            (
                "user_threepids",
                "SELECT count(*) FROM user_threepids",
                "third-party identifiers are held by MAS",
            ),
            (
                "user_external_ids",
                "SELECT count(*) FROM user_external_ids",
                "upstream identity links are held by MAS",
            ),
            (
                "user_filters",
                "SELECT count(*) FROM user_filters",
                "a client uploads its filter again after it signs in",
            ),
            (
                "event_reports",
                "SELECT count(*) FROM event_reports",
                "moderation reports are not carried; export them from the Synapse admin API before cutover",
            ),
            (
                "remote_media_cache",
                "SELECT count(*) FROM remote_media_cache",
                "a cache: Spindle fetches remote media from the origin server on demand",
            ),
            (
                "device_lists_remote_cache",
                "SELECT count(*) FROM device_lists_remote_cache",
                "a cache: remote device keys are fetched over federation on demand",
            ),
            (
                "e2e_cross_signing_keys (remote users)",
                "SELECT count(DISTINCT user_id) FROM e2e_cross_signing_keys",
                "a cache: remote cross-signing keys are fetched over federation; only keys a local user's signature needs are imported",
            ),
            (
                "server_keys_json",
                "SELECT count(*) FROM server_keys_json",
                "a cache of other servers' signing keys, fetched again on demand",
            ),
            (
                "user_ips",
                "SELECT count(*) FROM user_ips",
                "client IP history is not carried",
            ),
            (
                "presence_stream",
                "SELECT count(*) FROM presence_stream",
                "presence is ephemeral",
            ),
            (
                "event_push_actions",
                "SELECT count(*) FROM event_push_actions",
                "derived: notification counts are computed from push rules and receipts",
            ),
            (
                "user_directory",
                "SELECT count(*) FROM user_directory",
                "derived: Spindle searches users who share a room, or are in a public room, from memberships and profiles",
            ),
        ];
        for (table, sql, reason) in tables {
            let count = match self.snapshot.query(sql, &[]) {
                Ok(rows) => rows.first().map_or(0, |row| row.get::<_, i64>(0)),
                Err(error) => {
                    eprintln!("note: cannot count {table}: {error}");
                    -1
                }
            };
            self.report
                .not_migrated
                .insert(table.to_owned(), format!("{count} rows: {reason}"));
        }
    }

    // ----- phases ----------------------------------------------------------

    fn signing_key(&mut self) -> Result<(), Error> {
        let Some(source) = &self.options.signing_key else {
            self.domain("signing_key").skip("no key file given");
            return Ok(());
        };
        self.domain("signing_key").source = 1;
        if self.options.dry_run {
            return Ok(());
        }
        match crate::signing::ServerKey::install_synapse(self.target.store.as_ref(), source) {
            Ok(key) => {
                eprintln!("signing key installed: {}", key.key_id());
                self.domain("signing_key").imported = 1;
            }
            Err(crate::signing::SigningError::AlreadyExists) => {
                self.domain("signing_key").imported = 1;
            }
            Err(error) => return Err(write_error(error)),
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn import_users(&mut self) -> Result<(), Error> {
        self.reset(&[
            "users",
            "deactivated_users",
            "admins",
            "erased_users",
            "shadow_banned_users",
            "profiles",
        ]);
        let erased: BTreeSet<String> = self
            .snapshot
            .query("SELECT user_id FROM erased_users", &[])?
            .into_iter()
            .map(|row| row.get::<_, String>(0))
            .collect();
        let rows = self.snapshot.query(
            "SELECT name, COALESCE(is_guest, 0)::int, COALESCE(deactivated, 0)::int, COALESCE(admin, 0)::int, \
                    appservice_id, COALESCE(locked, FALSE), COALESCE(suspended, FALSE), \
                    COALESCE(shadow_banned, FALSE) \
             FROM users ORDER BY name",
            &[],
        )?;
        let accounts =
            crate::accounts::Accounts::new(self.target.store.as_ref(), &self.options.server_name);
        let mut imported = BTreeSet::new();
        // One unguessable password, hashed once and then forgotten, for every
        // account without a known password: sign-in goes through the
        // delegated identity provider, and nobody holds the password.
        let unguessable_hash = if self.options.dry_run {
            String::new()
        } else {
            crate::accounts::hash_password(&crate::accounts::unguessable_password())
                .map_err(write_error)?
        };
        for row in rows {
            let user_id: String = row.get(0);
            if !self.user_in_scope(&user_id) {
                continue;
            }
            let guest = row.get::<_, i32>(1) != 0;
            let deactivated = row.get::<_, i32>(2) != 0;
            let admin = row.get::<_, i32>(3) != 0;
            let appservice: Option<String> = row.get(4);
            let locked: bool = row.get(5);
            let synapse_suspended: bool = row.get(6);
            let shadow_banned: bool = row.get(7);
            // Spindle has no shadow ban. A suspended account can sign in and read,
            // and a write answers `M_USER_SUSPENDED`: the nearest, stricter state,
            // which the operator can lift.
            let suspended = synapse_suspended || shadow_banned;
            self.domain("users").source += 1;
            if guest {
                self.domain("users")
                    .skip("guest account: Spindle has no guest access");
                continue;
            }
            if deactivated {
                self.domain("deactivated_users").source += 1;
            }
            if admin {
                self.domain("admins").source += 1;
            }
            let is_erased = erased.contains(&user_id);
            if is_erased {
                self.domain("erased_users").source += 1;
            }
            if shadow_banned {
                self.domain("shadow_banned_users").source += 1;
            }
            if appservice.is_some() {
                *self
                    .domain("users")
                    .skipped
                    .entry("note: imported, appservice namespace (count only)".to_owned())
                    .or_default() += 1;
            }
            if self.options.dry_run {
                continue;
            }
            let localpart = localpart(&user_id).to_owned();
            let exists = accounts.account(&localpart).map_err(write_error)?.is_some();
            if !exists {
                let registered = match (self.options.password_for)(&localpart) {
                    Some(password) => accounts.register(&localpart, &password),
                    None => accounts.register_hashed(&localpart, &unguessable_hash),
                };
                match registered {
                    Ok(_) => {}
                    Err(crate::accounts::AccountError::InvalidUsername) => {
                        self.domain("users")
                            .skip("localpart not accepted by Spindle's grammar");
                        continue;
                    }
                    Err(error) => return Err(write_error(error)),
                }
            }
            accounts
                .set_deactivated(&localpart, deactivated)
                .map_err(write_error)?;
            accounts.set_admin(&localpart, admin).map_err(write_error)?;
            accounts
                .set_locked(&localpart, locked)
                .map_err(write_error)?;
            accounts
                .set_suspended(&localpart, suspended)
                .map_err(write_error)?;
            accounts
                .set_erased(&localpart, is_erased)
                .map_err(write_error)?;
            if is_erased {
                self.domain("erased_users").imported += 1;
            }
            if shadow_banned {
                self.domain("shadow_banned_users").imported += 1;
            }
            self.domain("users").imported += 1;
            if deactivated {
                self.domain("deactivated_users").imported += 1;
            }
            if admin {
                self.domain("admins").imported += 1;
            }
            imported.insert(user_id);
        }
        if !self.options.dry_run {
            // A user the grammar refused is out of scope for every later phase.
            self.users.retain(|user_id| imported.contains(user_id));
        }

        let rows = self.snapshot.query(
            "SELECT full_user_id, displayname, avatar_url, fields::text FROM profiles \
             WHERE full_user_id IS NOT NULL ORDER BY full_user_id",
            &[],
        )?;
        for row in rows {
            let user_id: String = row.get(0);
            if !self.user_in_scope(&user_id) {
                continue;
            }
            let displayname: Option<String> = row.get(1);
            let avatar_url: Option<String> = row.get(2);
            let fields: Option<String> = row.get(3);
            self.domain("profiles").source += 1;
            if self.options.dry_run {
                continue;
            }
            let fields = match fields.as_deref().map(serde_json::from_str) {
                Some(Ok(Value::Object(fields))) => fields,
                _ => serde_json::Map::new(),
            };
            let target = self.target;
            import_profile(
                &target.profiles,
                self.domain("profiles"),
                &user_id,
                displayname,
                avatar_url,
                fields,
            )?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn import_devices(&mut self) -> Result<(), Error> {
        self.reset(&[
            "devices",
            "device_keys",
            "one_time_keys",
            "fallback_keys",
            "to_device_pending",
        ]);
        let accounts =
            crate::accounts::Accounts::new(self.target.store.as_ref(), &self.options.server_name);
        let rows = self.snapshot.query(
            "SELECT user_id, device_id, display_name, COALESCE(hidden, FALSE) \
             FROM devices ORDER BY user_id, device_id",
            &[],
        )?;
        let mut known: BTreeSet<(String, String)> = BTreeSet::new();
        for row in rows {
            let user_id: String = row.get(0);
            if !self.user_in_scope(&user_id) {
                continue;
            }
            let device_id: String = row.get(1);
            let display_name: Option<String> = row.get(2);
            let hidden: bool = row.get(3);
            self.domain("devices").source += 1;
            if hidden {
                self.domain("devices")
                    .skip("hidden: Synapse's placeholder row for a cross-signing key");
                continue;
            }
            known.insert((user_id.clone(), device_id.clone()));
            if self.options.dry_run {
                continue;
            }
            accounts
                .put_device(localpart(&user_id), &device_id, display_name)
                .map_err(write_error)?;
            self.domain("devices").imported += 1;
        }
        prune_devices(self.options, &accounts, &self.users, &known)?;

        let rows = self.snapshot.query(
            "SELECT user_id, device_id, key_json FROM e2e_device_keys_json \
             ORDER BY user_id, device_id",
            &[],
        )?;
        for row in rows {
            let user_id: String = row.get(0);
            if !self.user_in_scope(&user_id) {
                continue;
            }
            let device_id: String = row.get(1);
            let keys: Value = serde_json::from_str(&row.get::<_, String>(2))?;
            self.domain("device_keys").source += 1;
            if !known.contains(&(user_id.clone(), device_id.clone())) {
                self.domain("device_keys")
                    .skip("no device row (the device was deleted)");
                continue;
            }
            if self.options.dry_run {
                continue;
            }
            self.target
                .devices
                .upload_device_keys(&user_id, &device_id, &keys)
                .map_err(write_error)?;
            self.domain("device_keys").imported += 1;
        }

        let rows = self.snapshot.query(
            "SELECT user_id, device_id, algorithm, key_id, key_json FROM e2e_one_time_keys_json \
             ORDER BY user_id, device_id, algorithm, key_id",
            &[],
        )?;
        let mut one_time: BTreeMap<(String, String), Map<String, Value>> = BTreeMap::new();
        for row in rows {
            let user_id: String = row.get(0);
            if !self.user_in_scope(&user_id) {
                continue;
            }
            let device_id: String = row.get(1);
            let algorithm: String = row.get(2);
            let key_id: String = row.get(3);
            let key: Value = serde_json::from_str(&row.get::<_, String>(4))?;
            self.domain("one_time_keys").source += 1;
            if !known.contains(&(user_id.clone(), device_id.clone())) {
                self.domain("one_time_keys").skip("no device row");
                continue;
            }
            one_time
                .entry((user_id, device_id))
                .or_default()
                .insert(format!("{algorithm}:{key_id}"), key);
        }
        for ((user_id, device_id), keys) in &one_time {
            if !self.options.dry_run {
                self.target
                    .devices
                    .upload_one_time_keys(user_id, device_id, keys)
                    .map_err(write_error)?;
            }
            self.domain("one_time_keys").imported += keys.len() as u64;
        }

        let rows = self.snapshot.query(
            "SELECT user_id, device_id, algorithm, key_id, key_json, used \
             FROM e2e_fallback_keys_json ORDER BY user_id, device_id, algorithm",
            &[],
        )?;
        for row in rows {
            let user_id: String = row.get(0);
            if !self.user_in_scope(&user_id) {
                continue;
            }
            let device_id: String = row.get(1);
            let algorithm: String = row.get(2);
            let key_id: String = row.get(3);
            let key: Value = serde_json::from_str(&row.get::<_, String>(4))?;
            let used: bool = row.get(5);
            self.domain("fallback_keys").source += 1;
            if !known.contains(&(user_id.clone(), device_id.clone())) {
                self.domain("fallback_keys").skip("no device row");
                continue;
            }
            if self.options.dry_run {
                continue;
            }
            self.target
                .devices
                .restore_fallback_key(
                    &user_id,
                    &device_id,
                    &format!("{algorithm}:{key_id}"),
                    &key,
                    used,
                )
                .map_err(write_error)?;
            self.domain("fallback_keys").imported += 1;
        }

        // Undelivered to-device messages: Megolm keys a device has not
        // fetched yet. Cleared first, so a repeated phase does not queue
        // a message twice.
        if !self.options.dry_run {
            for (user_id, device_id) in &known {
                let prefix = spindle_core::keys::device_scoped(
                    spindle_core::keys::Keyspace::ToDevice,
                    user_id,
                    device_id,
                    &[],
                );
                for (key, _) in ReadView::scan_prefix(self.target.store.as_ref(), &prefix)
                    .map_err(write_error)?
                {
                    Store::delete(self.target.store.as_ref(), &key).map_err(write_error)?;
                }
            }
        }
        let rows = self.snapshot.query(
            "SELECT user_id, device_id, message_json FROM device_inbox ORDER BY stream_id",
            &[],
        )?;
        for row in rows {
            let user_id: String = row.get(0);
            if !self.user_in_scope(&user_id) {
                continue;
            }
            let device_id: String = row.get(1);
            self.domain("to_device_pending").source += 1;
            if !known.contains(&(user_id.clone(), device_id.clone())) {
                self.domain("to_device_pending").skip("no device row");
                continue;
            }
            let mut message: Value = serde_json::from_str(&row.get::<_, String>(2))?;
            // Synapse keeps its own tracing id beside the event; a client
            // reads type, sender and content.
            if let Some(object) = message.as_object_mut() {
                object.retain(|key, _| matches!(key.as_str(), "type" | "sender" | "content"));
            }
            if self.options.dry_run {
                continue;
            }
            let stream_write = self.target.rooms.reserve_stream_id();
            let seq = stream_write.id();
            self.target
                .devices
                .queue_to_device(&user_id, &device_id, seq, &message)
                .map_err(write_error)?;
            self.domain("to_device_pending").imported += 1;
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn import_cross_signing(&mut self) -> Result<(), Error> {
        self.reset(&[
            "cross_signing_keys",
            "cross_signing_signatures",
            "remote_cross_signing_keys",
        ]);
        let server_name = self.options.server_name.clone();
        let rows = self.snapshot.query(
            "SELECT user_id, key_id, target_user_id, target_device_id, signature \
             FROM e2e_cross_signing_signatures \
             WHERE right(user_id, length($1) + 1) = ':' || $1 \
                OR right(target_user_id, length($1) + 1) = ':' || $1 \
             ORDER BY target_user_id, target_device_id, user_id, key_id",
            &[&server_name],
        )?;
        let mut signatures = Vec::new();
        let mut remote_targets = BTreeSet::new();
        for row in rows {
            let signer: String = row.get(0);
            let target_user: String = row.get(2);
            if !self.user_in_scope(&signer) && !self.user_in_scope(&target_user) {
                continue;
            }
            if !is_local(&target_user, &server_name) {
                remote_targets.insert(target_user.clone());
            }
            signatures.push((
                signer,
                row.get::<_, String>(1),
                target_user,
                row.get::<_, String>(3),
                row.get::<_, String>(4),
            ));
        }

        // Every key before any signature: a signature by one user on
        // another's key needs the target key in place, and the per-user
        // order of a rehearsal run dropped those (#557).
        let rows = self.snapshot.query(
            "SELECT DISTINCT ON (user_id, keytype) user_id, keytype, keydata \
             FROM e2e_cross_signing_keys \
             WHERE right(user_id, length($1) + 1) = ':' || $1 OR user_id = ANY($2) \
             ORDER BY user_id, keytype, stream_id DESC",
            &[
                &server_name,
                &remote_targets.iter().cloned().collect::<Vec<_>>(),
            ],
        )?;
        for row in rows {
            let user_id: String = row.get(0);
            let key_type: String = row.get(1);
            let key: Value = serde_json::from_str(&row.get::<_, String>(2))?;
            let domain = if is_local(&user_id, &server_name) {
                if !self.user_in_scope(&user_id) {
                    continue;
                }
                "cross_signing_keys"
            } else {
                // A remote user's own signing keys only; their
                // user-signing key is private to them.
                if key_type == "user_signing" {
                    continue;
                }
                "remote_cross_signing_keys"
            };
            self.domain(domain).source += 1;
            if self.options.dry_run {
                continue;
            }
            self.target
                .devices
                .upload_cross_signing(&user_id, &key_type, &key)
                .map_err(write_error)?;
            self.domain(domain).imported += 1;
        }

        for (signer, key_id, target_user, target_device, signature) in signatures {
            self.domain("cross_signing_signatures").source += 1;
            if self.options.dry_run {
                continue;
            }
            let signed = json!({ "signatures": { &signer: { key_id: signature } } });
            if self
                .target
                .devices
                .add_signatures(&signer, &target_user, &target_device, &signed)
                .map_err(write_error)?
            {
                self.domain("cross_signing_signatures").imported += 1;
            } else {
                self.domain("cross_signing_signatures").skip(
                    "the signed key is not in Synapse either (a deleted device or replaced key)",
                );
            }
        }
        Ok(())
    }

    fn import_backups(&mut self) -> Result<(), Error> {
        self.reset(&["key_backup_versions", "key_backup_sessions"]);
        let rows = self.snapshot.query(
            "SELECT user_id, room_id, session_id, version, first_message_index, \
                    forwarded_count, is_verified, session_data \
             FROM e2e_room_keys ORDER BY user_id, version, room_id, session_id",
            &[],
        )?;
        let mut wanted: BTreeSet<(String, u64, String, String)> = BTreeSet::new();
        for row in rows {
            let user_id: String = row.get(0);
            if !self.user_in_scope(&user_id) {
                continue;
            }
            self.domain("key_backup_sessions").source += 1;
            if self.options.dry_run {
                continue;
            }
            wanted.insert((
                user_id.clone(),
                row.get::<_, i64>(3).try_into().unwrap_or(0),
                row.get::<_, String>(1),
                row.get::<_, String>(2),
            ));
            let data = json!({
                "first_message_index": row.get::<_, i32>(4),
                "forwarded_count": row.get::<_, i32>(5),
                "is_verified": row.get::<_, bool>(6),
                "session_data": serde_json::from_str::<Value>(&row.get::<_, String>(7))?,
            });
            let _ = self
                .target
                .backups
                .put_key(
                    &user_id,
                    row.get::<_, i64>(3).try_into().unwrap_or(0),
                    &row.get::<_, String>(1),
                    &row.get::<_, String>(2),
                    &data,
                )
                .map_err(write_error)?;
            self.domain("key_backup_sessions").imported += 1;
        }
        // Prune before the version rows are written: a delete bumps the
        // etag, and the version row then restores the etag of the source.
        if is_catching_up(self.options) {
            let rows = self.snapshot.query(
                "SELECT user_id, version FROM e2e_room_keys_versions ORDER BY user_id, version",
                &[],
            )?;
            let versions: Vec<(String, u64)> = rows
                .iter()
                .map(|row| {
                    (
                        row.get::<_, String>(0),
                        row.get::<_, i64>(1).try_into().unwrap_or(0),
                    )
                })
                .filter(|(user_id, _)| self.user_in_scope(user_id))
                .collect();
            prune_backup_sessions(&self.target.backups, &versions, &wanted)?;
        }
        let rows = self.snapshot.query(
            "SELECT user_id, version, algorithm, auth_data, deleted::int, etag \
             FROM e2e_room_keys_versions ORDER BY user_id, version",
            &[],
        )?;
        for row in rows {
            let user_id: String = row.get(0);
            if !self.user_in_scope(&user_id) {
                continue;
            }
            self.domain("key_backup_versions").source += 1;
            if self.options.dry_run {
                continue;
            }
            self.target
                .backups
                .restore_version(
                    &user_id,
                    row.get::<_, i64>(1).try_into().unwrap_or(0),
                    &row.get::<_, String>(2),
                    &serde_json::from_str::<Value>(&row.get::<_, String>(3))?,
                    row.get::<_, Option<i64>>(5)
                        .unwrap_or(0)
                        .try_into()
                        .unwrap_or(0),
                    row.get::<_, i32>(4) != 0,
                )
                .map_err(write_error)?;
            self.domain("key_backup_versions").imported += 1;
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn import_account_data(&mut self) -> Result<(), Error> {
        self.reset(&[
            "account_data_global",
            "account_data_room",
            "room_tags",
            "push_rules",
        ]);
        let rows = self.snapshot.query(
            "SELECT user_id, ''::text, account_data_type, content FROM account_data \
             UNION ALL \
             SELECT user_id, room_id, account_data_type, content FROM room_account_data \
             ORDER BY 1, 2, 3",
            &[],
        )?;
        for row in rows {
            let user_id: String = row.get(0);
            if !self.user_in_scope(&user_id) {
                continue;
            }
            let room_id: String = row.get(1);
            let domain = if room_id.is_empty() {
                "account_data_global"
            } else {
                "account_data_room"
            };
            self.domain(domain).source += 1;
            let event_type: String = row.get(2);
            let content: Value = serde_json::from_str(&row.get::<_, String>(3))?;
            if self.options.dry_run {
                continue;
            }
            self.target
                .account_data
                .put(&user_id, &room_id, &event_type, &content, 0)
                .map_err(write_error)?;
            self.domain(domain).imported += 1;
        }

        // Synapse keeps tags in their own table and assembles `m.tag` on read.
        let rows = self.snapshot.query(
            "SELECT user_id, room_id, tag, content FROM room_tags ORDER BY 1, 2, 3",
            &[],
        )?;
        let mut tags: BTreeMap<(String, String), Map<String, Value>> = BTreeMap::new();
        for row in rows {
            let user_id: String = row.get(0);
            if !self.user_in_scope(&user_id) {
                continue;
            }
            self.domain("room_tags").source += 1;
            let content: Value =
                serde_json::from_str(&row.get::<_, String>(3)).unwrap_or_else(|_| json!({}));
            tags.entry((user_id, row.get(1)))
                .or_default()
                .insert(row.get(2), content);
        }
        for ((user_id, room_id), tags) in tags {
            let count = tags.len() as u64;
            if !self.options.dry_run {
                self.target
                    .account_data
                    .put(&user_id, &room_id, "m.tag", &json!({ "tags": tags }), 0)
                    .map_err(write_error)?;
            }
            self.domain("room_tags").imported += count;
        }

        self.import_push_rules()
    }

    /// Rebuild each user's ruleset the way Synapse would serve it.
    fn import_push_rules(&mut self) -> Result<(), Error> {
        let rows = self.snapshot.query(
            "SELECT user_name, rule_id, priority_class, priority, conditions, actions \
             FROM push_rules ORDER BY user_name, priority_class DESC, priority DESC",
            &[],
        )?;
        let mut rules: BTreeMap<String, Vec<(String, i16, String, String)>> = BTreeMap::new();
        for row in rows {
            let user_id: String = row.get(0);
            if !self.user_in_scope(&user_id) {
                continue;
            }
            rules.entry(user_id).or_default().push((
                row.get(1),
                row.get(2),
                row.get(4),
                row.get(5),
            ));
        }
        let rows = self.snapshot.query(
            "SELECT user_name, rule_id, enabled FROM push_rules_enable ORDER BY 1, 2",
            &[],
        )?;
        let mut enabled: BTreeMap<String, Vec<(String, bool)>> = BTreeMap::new();
        for row in rows {
            let user_id: String = row.get(0);
            if !self.user_in_scope(&user_id) {
                continue;
            }
            enabled
                .entry(user_id)
                .or_default()
                .push((row.get(1), row.get::<_, Option<i16>>(2).unwrap_or(1) != 0));
        }
        let users: BTreeSet<String> = rules.keys().chain(enabled.keys()).cloned().collect();
        for user_id in users {
            let (ruleset, outcome) = synapse_ruleset(
                &user_id,
                rules.get(&user_id).map_or(&[][..], Vec::as_slice),
                enabled.get(&user_id).map_or(&[][..], Vec::as_slice),
            );
            let domain = self.domain("push_rules");
            domain.source += outcome.source;
            domain.imported += outcome.imported;
            for (reason, count) in outcome.skipped {
                *domain.skipped.entry(reason).or_default() += count;
            }
            if !self.options.dry_run {
                self.target
                    .account_data
                    .put(&user_id, "", crate::push_rules::TYPE, &ruleset, 0)
                    .map_err(write_error)?;
            }
        }
        Ok(())
    }

    fn import_pushers(&mut self) -> Result<(), Error> {
        self.reset(&["pushers"]);
        let mut held: BTreeSet<(String, String, String)> = BTreeSet::new();
        let rows = self.snapshot.query(
            "SELECT user_name, app_id, pushkey, kind, app_display_name, device_display_name, \
                    profile_tag, lang, data, COALESCE(enabled, TRUE), device_id \
             FROM pushers ORDER BY user_name, app_id, pushkey",
            &[],
        )?;
        for row in rows {
            let user_id: String = row.get(0);
            if !self.user_in_scope(&user_id) {
                continue;
            }
            self.domain("pushers").source += 1;
            let app_id: String = row.get(1);
            let pushkey: String = row.get(2);
            let enabled: bool = row.get(9);
            let device_id: Option<String> = row.get(10);
            let data: Value = row
                .get::<_, Option<String>>(8)
                .and_then(|data| serde_json::from_str(&data).ok())
                .unwrap_or_else(|| json!({}));
            let pusher = json!({
                "pushkey": pushkey,
                "kind": row.get::<_, String>(3),
                "app_id": app_id,
                "app_display_name": row.get::<_, String>(4),
                "device_display_name": row.get::<_, String>(5),
                "profile_tag": row.get::<_, String>(6),
                "lang": row.get::<_, Option<String>>(7),
                "data": data,
                "enabled": enabled,
                "org.matrix.msc3881.enabled": enabled,
                "device_id": device_id,
                "org.matrix.msc3881.device_id": device_id,
            });
            if self.options.dry_run {
                continue;
            }
            self.target
                .pushers
                .set(&user_id, &app_id, &pushkey, &pusher)
                .map_err(write_error)?;
            self.domain("pushers").imported += 1;
            held.insert((user_id, app_id, pushkey));
        }
        prune_pushers(self.options, &self.target.pushers, &self.users, &held)?;
        Ok(())
    }

    // ----- rooms -----------------------------------------------------------

    fn exclude(
        &mut self,
        room_id: &str,
        source: &SourceRoom,
        version: &str,
        reason: String,
    ) -> Result<(), Error> {
        eprintln!("room {room_id}: excluded: {reason}");
        let local_joined = source
            .current_state
            .keys()
            .filter(|(event_type, state_key)| {
                event_type == "m.room.member" && is_local(state_key, &self.options.server_name)
            })
            .count() as u64;
        self.report.excluded_rooms.insert(
            room_id.to_owned(),
            ExcludedRoom {
                version: version.to_owned(),
                source_events: source.events.len() as u64,
                local_joined,
                reason,
            },
        );
        save_checkpoint(&self.options.checkpoint, &self.report)
    }

    fn index_positions(&mut self, room_id: &str, expected: u64) -> Result<usize, Error> {
        let rows = self.snapshot.query(
            "SELECT stream_ordering, depth, event_id FROM events WHERE room_id = $1",
            &[&room_id],
        )?;
        let positions: Vec<(i64, i64, String)> = rows
            .iter()
            .map(|row| (row.get(0), row.get(1), row.get(2)))
            .collect();
        let count = self
            .target
            .rooms
            .record_synapse_positions(
                room_id,
                positions
                    .iter()
                    .map(|(stream, depth, id)| (*stream, *depth, id.as_str())),
            )
            .map_err(write_error)?;
        if count as u64 != expected {
            return Err(write_error(format!(
                "{room_id}: indexed {count} pagination positions for {expected} imported events"
            )));
        }
        Ok(count)
    }

    /// The system identifier of the source database, for the replay
    /// cache's stamp (ADR 0007). Text form, so the stamp holds the value
    /// as `pg_control_system()` reports it, with no width question. The
    /// caller treats every failure as "no stamp": a run that cannot name
    /// its source replays with an empty cache rather than stopping.
    fn source_system_identifier(&mut self) -> Result<String, String> {
        let rows = self
            .snapshot
            .query(
                "SELECT system_identifier::text FROM pg_control_system()",
                &[],
            )
            .map_err(|error| error.to_string())?;
        rows.first()
            .map(|row| row.get::<_, String>(0))
            .ok_or_else(|| "pg_control_system() returned no row".to_owned())
    }

    /// Ids of the redaction events the source holds for a room: accepted
    /// events only, as the replay reads them.
    fn source_redactions(&mut self, room_id: &str) -> Result<BTreeSet<String>, Error> {
        Ok(self
            .snapshot
            .query(
                "SELECT event.event_id FROM redactions \
                 INNER JOIN events AS event ON event.event_id = redactions.event_id \
                 WHERE event.room_id = $1 AND NOT event.outlier \
                   AND event.rejection_reason IS NULL",
                &[&room_id],
            )?
            .into_iter()
            .map(|row| row.get(0))
            .collect())
    }

    /// In a catch-up, fail before the run writes more for an imported room
    /// that has a late redaction.
    fn check_late_redactions(&mut self, room_id: &str) -> Result<(), Error> {
        if !self.options.catch_up || self.options.dry_run {
            return Ok(());
        }
        let rows = self.snapshot.query(
            "SELECT count(*) FROM events WHERE room_id = $1",
            &[&room_id],
        )?;
        let count: i64 = rows.first().map_or(0, |row| row.get(0));
        changed_room(
            room_id,
            self.report.rooms[room_id].source_events,
            u64::try_from(count).unwrap_or(0),
        )?;
        let source = self.source_redactions(room_id)?;
        late_redactions(
            room_id,
            self.report.rooms[room_id].source_redactions.as_ref(),
            &source,
        )
    }

    #[allow(clippy::too_many_lines)]
    fn import_room(&mut self, room_id: &str, position: usize, total: usize) -> Result<(), Error> {
        let started = Instant::now();
        let version: String = self
            .snapshot
            .query(
                "SELECT COALESCE(room_version, '1') FROM rooms WHERE room_id = $1",
                &[&room_id],
            )?
            .first()
            .map_or_else(|| "1".to_owned(), |row| row.get(0));
        let source = self.snapshot.read_room(room_id)?;
        let mut room_report = RoomReport {
            rejection_policy_version: REJECTION_POLICY_VERSION,
            version: version.clone(),
            source_events: source.events.len() as u64,
            state_slots: source.current_state.len() as u64,
            source_redactions: Some(self.source_redactions(room_id)?),
            ..RoomReport::default()
        };

        // Replay before touching the destination. Supplied snapshots go to a
        // private disposable store; retaining every historical version of a
        // 50,000-member state in RAM exhausted the real migration's reserve.
        let spool_parent = self
            .options
            .checkpoint
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let mut spool = ReplaySpool::new(spool_parent).map_err(write_error)?;
        let mut auth_engine = match RoomResolver::load(self.snapshot, room_id, &version) {
            Ok(resolver) => resolver,
            Err(error) => {
                return self.exclude(
                    room_id,
                    &source,
                    &version,
                    format!("no resolver for the room: {error}"),
                );
            }
        };
        let groups = self.snapshot.state_group_graph(room_id)?;
        let mut states = HashMap::new();
        // Shared by every pass and the retry at the head: neither the
        // resolver's answers nor Synapse's state depend on the marks.
        // The cache starts from the file an earlier run of this room
        // left, when the stamp says this run reads the same snapshot
        // (ADR 0007). A run that cannot stamp its source — the database
        // cannot name itself — starts empty, as every run did before.
        let cache_directory = replay_cache_file::directory(&self.options.checkpoint);
        let stamp = match self.source_system_identifier() {
            Ok(identifier) => Some(replay_cache_file::Stamp::of(
                &identifier,
                &self.options.server_name,
                &version,
                &source,
            )),
            Err(error) => {
                eprintln!("replay cache: room={room_id} the source has no stamp: {error}");
                None
            }
        };
        let mut cache = stamp.as_ref().map_or_else(ReplayCache::default, |stamp| {
            replay_cache_file::load(&cache_directory, stamp)
        });
        let source_head = current_head_needs_source(&source);
        if source_head {
            eprintln!("replay: room={room_id} source_head=accepted_current_outlier");
        }
        let mut resolved = {
            let mut lookup = SnapshotSource {
                snapshot: &mut *self.snapshot,
                room_id,
                bodies: HashMap::new(),
                states: &mut states,
                resolver: Some(&mut auth_engine),
                spool: &mut spool,
                groups: Some(&groups),
                cache: &mut cache,
            };
            replay_resolving(&source, &mut lookup, source_head)
        };
        // Synapse's current state resolves every forward extremity; a log's
        // is its last entry's. When they differ, the last entry takes
        // Synapse's current state, and the replay is checked again.
        if !source_head
            && let Ok(first) = &resolved
            && !first.outcome.clean()
        {
            let mut lookup = SnapshotSource {
                snapshot: &mut *self.snapshot,
                room_id,
                bodies: HashMap::new(),
                states: &mut states,
                resolver: Some(&mut auth_engine),
                spool: &mut spool,
                groups: Some(&groups),
                cache: &mut cache,
            };
            resolved = replay_resolving(&source, &mut lookup, true);
        }
        eprintln!(
            "replay: room={room_id} reused_from_earlier_passes={}",
            cache.hits
        );
        // The replay of the room is done; keep what it learned for a
        // later run of this room (ADR 0007). A failed write costs that
        // run its head start and nothing else, so it is logged, never
        // raised.
        if let Some(stamp) = &stamp
            && let Err(error) = replay_cache_file::save(&cache_directory, stamp, &cache)
        {
            eprintln!("replay cache: room={room_id} not kept: {error}");
        }
        room_report.compat_user_ids = auth_engine.stand_ins.iter().cloned().collect();
        drop(auth_engine);
        let resolved = match resolved {
            Ok(resolved) => resolved,
            Err(error) => {
                return self.exclude(
                    room_id,
                    &source,
                    &version,
                    format!("cannot be replayed: {error}"),
                );
            }
        };
        room_report.replay_passes = resolved.passes as u64;
        room_report.full_checks = resolved.full_checks as u64;
        room_report.resolved_forks = resolved.forks.len() as u64;
        for fork in &resolved.forks {
            if fork.disagreements.is_empty() {
                room_report.resolver_agreed += 1;
            } else {
                room_report.resolver_disagreed.push(format!(
                    "{}: {}",
                    fork.event_id,
                    fork.disagreements
                        .iter()
                        .map(|slot| format!(
                            "({}, {:?}) resolver={} synapse={}",
                            slot.key.event_type().as_str(),
                            slot.key.state_key(),
                            slot.spindle.as_deref().unwrap_or("-"),
                            slot.synapse.as_deref().unwrap_or("-")
                        ))
                        .collect::<Vec<_>>()
                        .join("; ")
                ));
            }
        }
        debug_assert!(resolved.settled.is_empty());
        let outcome = resolved.outcome;
        for excluded in &outcome.excluded {
            match excluded {
                Excluded::Outlier(_) => room_report.outliers += 1,
                Excluded::Rejected(_) => room_report.rejected += 1,
                Excluded::Frayed { .. } => room_report.frayed += 1,
                Excluded::Orphaned { .. } => room_report.orphaned += 1,
            }
        }
        room_report.from_source = resolved.from_source.len() as u64;
        for (event_id, reason) in &resolved.from_source {
            let kind = if reason == GAP_REASON {
                "parent outside retained history: Synapse's state".to_owned()
            } else if reason == RESOLVED_REASON {
                "resolver: the log's fold differs".to_owned()
            } else if reason == HEAD_RESOLVED_REASON {
                "head: resolver over the forward extremities".to_owned()
            } else if reason == DISAGREED_REASON {
                "resolver disagrees with Synapse: Synapse's slots".to_owned()
            } else if reason == ELSEWHERE_REASON {
                "source state differs from the derivation: Synapse's state".to_owned()
            } else if reason == HEAD_REASON {
                "head: Synapse's current state".to_owned()
            } else {
                reason
                    .split([' ', '{', '('])
                    .next()
                    .unwrap_or(reason)
                    .to_owned()
            };
            *room_report.from_source_reasons.entry(kind).or_default() += 1;
            if room_report.from_source_examples.len() < 5 {
                room_report
                    .from_source_examples
                    .push(format!("{event_id}: {reason}"));
            }
        }
        room_report.seeded_from_source = outcome.seeded_from_source;
        room_report.imported_events = outcome.imported as u64;
        room_report.divergence = outcome
            .divergence
            .iter()
            .map(|slot| SlotDivergence {
                event_type: slot.key.event_type().as_str().to_owned(),
                state_key: slot.key.state_key().to_owned(),
                spindle: slot.spindle.clone(),
                synapse: slot.synapse.clone(),
            })
            .collect();
        drop(outcome);
        // A source that still moves gives a different head on each read,
        // so a catch-up writes nothing for a room that needs seeding.
        if self.report.defer_to_final(
            room_id,
            self.options.catch_up,
            room_report.seeded_from_source,
        ) {
            eprintln!("room {room_id}: needs the final run: its head needs seeding");
            return save_checkpoint(&self.options.checkpoint, &self.report);
        }
        if !room_report.divergence.is_empty() {
            let slots = room_report.divergence.len();
            let reason = format!(
                "{slots} state slots diverge from Synapse's current state: {}",
                room_report
                    .divergence
                    .iter()
                    .take(5)
                    .map(|slot| format!(
                        "({}, {:?}) spindle={} synapse={}",
                        slot.event_type,
                        slot.state_key,
                        slot.spindle.as_deref().unwrap_or("-"),
                        slot.synapse.as_deref().unwrap_or("-")
                    ))
                    .collect::<Vec<_>>()
                    .join("; ")
            );
            return self.exclude(room_id, &source, &version, reason);
        }

        let plan = plan_resolving(&source).map_err(|error| Error::Write(error.to_string()))?;
        let rules = ruma::RoomVersionId::try_from(version.as_str())
            .ok()
            .and_then(|version| spindle_core::rules_of(&version));
        // Every event's body is read and checked, and its signatures are
        // verified, in a dry run too; only the writes are skipped.
        {
            let events: HashMap<&str, &crate::import::SourceEvent> = source
                .events
                .iter()
                .map(|event| (event.event_id.as_str(), event))
                .collect();
            let mut redactions = Vec::new();
            let mut written = 0_usize;
            for (index, chunk) in plan.steps.chunks(CHUNK).enumerate() {
                let mut wanted: Vec<String> = chunk
                    .iter()
                    .map(|step| step.input.event_id.as_str().to_owned())
                    .collect();
                let seeding = index == 0 && chunk.first().is_some_and(|step| step.seed);
                if seeding && let Some(state) = &source.state_after_root {
                    wanted.extend(state.values().cloned());
                }
                let bodies = self.snapshot.event_bodies_for(&wanted)?;
                for step in chunk {
                    let event_id = step.input.event_id.as_str();
                    let body = bodies.get(event_id).ok_or_else(|| {
                        Error::Write(format!("{room_id}: no JSON body for {event_id}"))
                    })?;
                    let event = events
                        .get(event_id)
                        .ok_or_else(|| Error::Write(format!("{room_id}: no row for {event_id}")))?;
                    check_body(event, body).map_err(write_error)?;
                    if let Some(target) = redaction_target(body) {
                        redactions.push((target.to_owned(), event_id.to_owned()));
                    }
                    let verdict = match (&self.keys, &rules) {
                        (Some(keys), Some(rules)) => keys.verify(body, rules),
                        _ => Verdict::Unverifiable("no keys or no rules".to_owned()),
                    };
                    let label = match &verdict {
                        Verdict::Verified => "verified",
                        Verdict::Historical => "verified with an older key under a reused key ID",
                        Verdict::RedactedCopy => "signatures verify, received redacted",
                        Verdict::Unverifiable(_) => "unverifiable",
                    };
                    *room_report.signatures.entry(label.to_owned()).or_default() += 1;
                    if matches!(verdict, Verdict::Unverifiable(_) | Verdict::Historical)
                        && room_report.signature_examples.len() < 10
                    {
                        let why = match &verdict {
                            Verdict::Unverifiable(why) => why.clone(),
                            _ => "older key".to_owned(),
                        };
                        room_report.signature_examples.push(format!(
                            "{event_id} ({}): {why}",
                            body["sender"].as_str().unwrap_or("?")
                        ));
                    }
                }
                room_report.body_bytes += bodies
                    .values()
                    .map(|body| body.to_string().len() as u64)
                    .sum::<u64>();
                if self.options.dry_run {
                    continue;
                }
                let mut chunk_source = SnapshotSource {
                    snapshot: &mut *self.snapshot,
                    room_id,
                    bodies,
                    states: &mut states,
                    resolver: None,
                    spool: &mut spool,
                    groups: None,
                    cache: &mut cache,
                };
                let (appended, _) = self
                    .target
                    .rooms
                    .persist_synapse_steps(
                        room_id,
                        chunk,
                        source.state_after_root.as_ref(),
                        &mut chunk_source,
                    )
                    .map_err(write_error)?;
                written += appended;
                if plan.steps.len() > CHUNK * 5 && (index + 1) % 25 == 0 {
                    self.progress(&format!(
                        "room {position}/{total} {room_id} events={}/{} bytes={}",
                        (index + 1) * CHUNK,
                        plan.steps.len(),
                        room_report.body_bytes
                    ));
                }
            }
            let accepted: BTreeSet<&str> = plan
                .steps
                .iter()
                .map(|step| step.input.event_id.as_str())
                .collect();
            let required_auth: BTreeSet<String> = self
                .snapshot
                .auth_edges(room_id)?
                .into_iter()
                .map(|(_, id)| id)
                .collect();
            let auth_ids: Vec<String> = source
                .events
                .iter()
                .filter(|event| {
                    (event.state_key.is_some() || required_auth.contains(&event.event_id))
                        && !accepted.contains(event.event_id.as_str())
                })
                .map(|event| event.event_id.clone())
                .collect();
            for ids in auth_ids.chunks(CHUNK) {
                let bodies = self.snapshot.event_bodies_for(ids)?;
                if bodies.len() != ids.len() {
                    return Err(Error::Write(format!(
                        "{room_id}: source auth PDU bodies are missing"
                    )));
                }
                if !self.options.dry_run {
                    room_report.retained_auth_pdus +=
                        self.target
                            .rooms
                            .persist_imported_auth_pdus(room_id, &bodies)
                            .map_err(write_error)? as u64;
                }
            }
            if self.options.dry_run {
                room_report.redactions_applied = redactions.len() as u64;
            } else {
                let rejected: Vec<String> = source
                    .events
                    .iter()
                    .filter(|event| event.rejected)
                    .map(|event| event.event_id.clone())
                    .collect();
                for ids in rejected.chunks(CHUNK) {
                    let bodies = self.snapshot.event_bodies_for(ids)?;
                    room_report.preserved_rejections +=
                        self.target
                            .rooms
                            .preserve_imported_rejections(room_id, ids, &bodies)
                            .map_err(write_error)? as u64;
                }
                room_report.redactions_applied = self
                    .target
                    .rooms
                    .finish_synapse_room(room_id, &redactions)
                    .map_err(write_error)? as u64;
                room_report.pagination_positions =
                    self.index_positions(room_id, room_report.imported_events)? as u64;
                self.target.rooms.release_imported_room(room_id);
                self.sync()?;
            }
            if !self.options.dry_run && written < plan.steps.len() {
                eprintln!(
                    "room {room_id}: resumed; {} events were already present",
                    plan.steps.len() - written
                );
            }
        }
        room_report.seconds = started.elapsed().as_secs_f64();
        eprintln!(
            "room {position}/{total} {room_id} v{version}: events={} outliers={} rejected={} \
             from_synapse_state={} redactions={} seeded={} bytes={} {:.1}s",
            room_report.imported_events,
            room_report.outliers,
            room_report.rejected,
            room_report.from_source,
            room_report.redactions_applied,
            room_report.seeded_from_source,
            room_report.body_bytes,
            room_report.seconds
        );
        self.report.rooms.insert(room_id.to_owned(), room_report);
        self.imported_rooms.insert(room_id.to_owned());
        save_checkpoint(&self.options.checkpoint, &self.report)?;
        // The room imported cleanly and the checkpoint says so, so its
        // cache file has no later run to help (ADR 0007). A dry run
        // keeps the file: it imported nothing, and the real run that
        // follows is the later run the file was kept for.
        if !self.options.dry_run {
            replay_cache_file::discard(&cache_directory, room_id);
        }
        let events: u64 = self
            .report
            .rooms
            .values()
            .map(|room| room.imported_events)
            .sum();
        let bytes: u64 = self.report.rooms.values().map(|room| room.body_bytes).sum();
        self.progress(&format!(
            "rooms={}/{total} events={events} bytes={bytes}",
            self.report.rooms.len()
        ));
        Ok(())
    }

    // ----- after the rooms ---------------------------------------------------

    fn import_receipts(&mut self) -> Result<(), Error> {
        self.reset(&["receipts"]);
        let rows = self.snapshot.query(
            "SELECT room_id, receipt_type, user_id, event_id, thread_id \
             FROM receipts_linearized ORDER BY room_id, user_id, receipt_type",
            &[],
        )?;
        let mut by_room: BTreeMap<String, Vec<ReceiptRow>> = BTreeMap::new();
        for row in rows {
            let room_id: String = row.get(0);
            let user_id: String = row.get(2);
            if is_local(&user_id, &self.options.server_name) && !self.user_in_scope(&user_id) {
                continue;
            }
            if self
                .options
                .only_rooms
                .as_ref()
                .is_some_and(|only| !only.contains(&room_id))
            {
                continue;
            }
            by_room
                .entry(room_id)
                .or_default()
                .push((row.get(1), user_id, row.get(3), row.get(4)));
        }
        for (room_id, receipts) in by_room {
            let in_target = self.room_in_target(&room_id);
            for (receipt_type, user_id, event_id, thread_id) in receipts {
                self.domain("receipts").source += 1;
                if !in_target {
                    self.domain("receipts").skip("room not imported");
                    continue;
                }
                if self.options.dry_run {
                    continue;
                }
                match self.target.rooms.set_receipt(
                    &room_id,
                    &user_id,
                    &receipt_type,
                    &event_id,
                    thread_id.as_deref(),
                ) {
                    Ok(()) => self.domain("receipts").imported += 1,
                    Err(crate::rooms::RoomError::Forbidden(_)) => self
                        .domain("receipts")
                        .skip("the user is no longer joined to the room"),
                    Err(crate::rooms::RoomError::MissingBody(_)) => self
                        .domain("receipts")
                        .skip("the event it points at was not imported (outlier or outside retained history)"),
                    Err(error) => return Err(write_error(error)),
                }
            }
            self.target.rooms.release_imported_room(&room_id);
        }
        Ok(())
    }

    fn import_directory(&mut self) -> Result<(), Error> {
        self.reset(&["room_aliases", "published_rooms", "blocked_rooms"]);
        let mut wanted: BTreeMap<String, String> = BTreeMap::new();
        let mut aliases: Vec<(String, String, String)> = Vec::new();
        let mut source_published: BTreeSet<String> = BTreeSet::new();
        let rows = self.snapshot.query(
            "SELECT room_alias, room_id, COALESCE(creator, '') FROM room_aliases ORDER BY 1",
            &[],
        )?;
        for row in rows {
            let alias: String = row.get(0);
            let room_id: String = row.get(1);
            let creator: String = row.get(2);
            self.domain("room_aliases").source += 1;
            if !self.room_in_target(&room_id) {
                self.domain("room_aliases")
                    .skip("its room was not imported");
                continue;
            }
            wanted.insert(alias.clone(), room_id.clone());
            aliases.push((alias, room_id, creator));
        }
        if self.options.dry_run {
            aliases.clear();
        }
        // Before the writes: a moved alias must not still be taken.
        prune_aliases(
            self.options,
            &self.target.directory,
            &self.imported_rooms,
            &wanted,
        )?;
        let replace = self.options.catch_up;
        for (alias, room_id, creator) in aliases {
            match place_alias(&self.target.directory, &alias, &room_id, &creator, replace) {
                Ok(()) => self.domain("room_aliases").imported += 1,
                Err(error) => {
                    eprintln!("alias {alias}: {error}");
                    self.domain("room_aliases").skip("refused by the directory");
                }
            }
        }

        let rows = self
            .snapshot
            .query("SELECT room_id FROM rooms WHERE is_public ORDER BY 1", &[])?;
        for row in rows {
            let room_id: String = row.get(0);
            self.domain("published_rooms").source += 1;
            source_published.insert(room_id.clone());
            if !self.room_in_target(&room_id) {
                self.domain("published_rooms").skip("room not imported");
                continue;
            }
            if self.options.dry_run {
                continue;
            }
            self.target
                .directory
                .publish(&room_id, "synapse-import")
                .map_err(write_error)?;
            self.domain("published_rooms").imported += 1;
        }

        prune_published(self.options, &self.target.directory, &source_published)?;

        let rows = self
            .snapshot
            .query("SELECT room_id, user_id FROM blocked_rooms ORDER BY 1", &[])?;
        for row in rows {
            let room_id: String = row.get(0);
            let actor: String = row.get(1);
            self.domain("blocked_rooms").source += 1;
            if self.options.dry_run {
                continue;
            }
            Store::put(
                self.target.store.as_ref(),
                &spindle_core::keys::room_block(&room_id),
                json!({ "actor": actor, "source": "synapse-import" })
                    .to_string()
                    .as_bytes(),
            )
            .map_err(write_error)?;
            self.domain("blocked_rooms").imported += 1;
        }
        Ok(())
    }

    /// Skip a media file the phase cannot verify, or fail when catching up.
    /// The source still offers the ID, so a catch-up that skipped it could
    /// neither keep the target copy (a fresh run holds nothing) nor drop it
    /// (the file may be unreadable only here). It stops instead (ADR 0009).
    fn skip_unverified_media(&mut self, media_id: &str, reason: &str) -> Result<(), Error> {
        if is_catching_up(self.options) {
            return Err(Error::Checkpoint(format!(
                "media {media_id}: {reason}; a catch-up stops rather than guess"
            )));
        }
        self.domain("media").skip(reason);
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn import_media(&mut self) -> Result<(), Error> {
        self.reset(&["media", "media_bytes", "thumbnails", "remote_media"]);
        let remote = self
            .snapshot
            .query("SELECT count(*) FROM remote_media_cache", &[])?
            .first()
            .map_or(0, |row| row.get::<_, i64>(0));
        let domain = self.domain("remote_media");
        domain.source = u64::try_from(remote).unwrap_or(0);
        domain.skipped.insert(
            "a cache: fetched again from the origin server on demand".to_owned(),
            domain.source,
        );

        let rows = self.snapshot.query(
            "SELECT media_id, COALESCE(media_type, 'application/octet-stream'), media_length, \
                    upload_name, COALESCE(user_id, ''), quarantined_by, url_cache, sha256 \
             FROM local_media_repository ORDER BY created_ts, media_id",
            &[],
        )?;
        let Some(root) = self.options.media_root.clone() else {
            let domain = self.domain("media");
            domain.source = rows.len() as u64;
            domain
                .skipped
                .insert("no media store given".to_owned(), rows.len() as u64);
            return Ok(());
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .map_err(write_error)?;
        let mut images = BTreeSet::new();
        let mut wanted = BTreeSet::new();
        let total = rows.len();
        for (index, row) in rows.into_iter().enumerate() {
            let media_id: String = row.get(0);
            let content_type: String = row.get(1);
            let length: Option<i32> = row.get(2);
            let upload_name: Option<String> = row.get(3);
            let user_id: String = row.get(4);
            let quarantined: Option<String> = row.get(5);
            let url_cache: Option<String> = row.get(6);
            let sha256: Option<String> = row.get(7);
            self.domain("media").source += 1;
            if is_local(&user_id, &self.options.server_name)
                && self.options.only_users.is_some()
                && !self.user_in_scope(&user_id)
            {
                continue;
            }
            if url_cache.is_some() {
                self.domain("media").skip("URL-preview cache entry");
                continue;
            }
            if quarantined.is_some() {
                self.domain("media").skip("quarantined by an administrator");
                continue;
            }
            if media_id.len() < 5 || media_id.contains(['/', '.']) {
                self.domain("media").skip("media ID not usable as a path");
                continue;
            }
            // `wanted` is what the database offers, not what the files
            // verified: a file the run cannot read must never make its ID
            // prunable, or a wrong media store would delete the target copy.
            wanted.insert(media_id.clone());
            let path = root
                .join("local_content")
                .join(&media_id[0..2])
                .join(&media_id[2..4])
                .join(&media_id[4..]);
            let bytes = match std::fs::read(&path) {
                Ok(bytes) => bytes,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    self.skip_unverified_media(&media_id, "file missing from the media store")?;
                    continue;
                }
                Err(error) => {
                    return Err(Error::Write(format!("reading {}: {error}", path.display())));
                }
            };
            if length.is_some_and(|length| usize::try_from(length).ok() != Some(bytes.len())) {
                self.skip_unverified_media(&media_id, "file length differs from Synapse's record")?;
                continue;
            }
            if let Some(expected) = &sha256 {
                use sha2::Digest as _;
                let actual = hex_lower(&sha2::Sha256::digest(&bytes));
                if !expected.eq_ignore_ascii_case(&actual) {
                    self.skip_unverified_media(
                        &media_id,
                        "file SHA-256 differs from Synapse's record",
                    )?;
                    continue;
                }
            }
            if content_type.starts_with("image/") {
                images.insert(media_id.clone());
            }
            if self.options.dry_run {
                self.domain("media_bytes").source += bytes.len() as u64;
                continue;
            }
            runtime
                .block_on(self.target.media.put_imported(
                    &media_id,
                    &bytes,
                    &content_type,
                    upload_name.as_deref(),
                    &user_id,
                ))
                .map_err(write_error)?;
            self.domain("media").imported += 1;
            let domain = self.domain("media_bytes");
            domain.source += bytes.len() as u64;
            domain.imported += bytes.len() as u64;
            if (index + 1) % 500 == 0 {
                self.progress(&format!("media {}/{total}", index + 1));
            }
        }

        prune_media(
            self.options,
            &runtime,
            &self.target.media,
            &self.users,
            &wanted,
        )?;

        // Thumbnails are derived. Spindle makes its own on first request and
        // caches them; generating the sizes Synapse had now means the first
        // client to scroll the history does not wait for them.
        let rows = self.snapshot.query(
            "SELECT media_id, thumbnail_width, thumbnail_height, thumbnail_method \
             FROM local_media_repository_thumbnails ORDER BY 1, 2, 3",
            &[],
        )?;
        for row in rows {
            let media_id: String = row.get(0);
            self.domain("thumbnails").source += 1;
            if !images.contains(&media_id) {
                self.domain("thumbnails")
                    .skip("its original was not imported or is not an image");
                continue;
            }
            if self.options.dry_run {
                continue;
            }
            let width = u32::try_from(row.get::<_, i32>(1)).unwrap_or(0);
            let height = u32::try_from(row.get::<_, i32>(2)).unwrap_or(0);
            let crop = row.get::<_, Option<String>>(3).as_deref() == Some("crop");
            match runtime.block_on(self.target.media.thumbnail(&media_id, width, height, crop)) {
                Ok(_) => self.domain("thumbnails").imported += 1,
                Err(crate::media::MediaError::Unsupported(_)) => self.domain("thumbnails").skip(
                    "Spindle does not thumbnail this type (served on request as the original)",
                ),
                Err(crate::media::MediaError::Unreadable(_)) => self
                    .domain("thumbnails")
                    .skip("the original does not decode as an image"),
                Err(error) => return Err(write_error(error)),
            }
        }
        Ok(())
    }
}

/// One domain's check: rows looked at, and what did not match.
#[derive(Default)]
struct Check {
    rows: u64,
    mismatches: Vec<String>,
}

impl Check {
    fn expect(&mut self, ok: bool, what: impl FnOnce() -> String) {
        self.rows += 1;
        if !ok && self.mismatches.len() < 50 {
            self.mismatches.push(what());
        }
    }
}

/// Strip what legitimately differs between Synapse's stored JSON and what
/// Spindle serves: the ID Spindle adds and the per-server `unsigned` block.
fn comparable(mut event: Value) -> Value {
    if let Some(object) = event.as_object_mut() {
        object.remove("event_id");
        object.remove("unsigned");
    }
    event
}

/// Check the written store against Synapse, domain by domain.
///
/// Read-only on both sides. Rooms are compared in full (state, event
/// count) and by sample (event bodies); the per-user domains are small
/// enough to compare every row.
///
/// # Errors
///
/// Returns [`Error`] if a read fails on either side.
#[allow(clippy::too_many_lines)]
pub fn validate(
    options: &Options,
    snapshot: &mut Snapshot<'_>,
    store: &Arc<FjallStore>,
    blobs: crate::blobs::Blobs,
    report: &mut Report,
) -> Result<(), Error> {
    let started = Instant::now();
    if let Some(proof) = &report.notification_boundary {
        if options.allow_nonempty
            || proof.scope_sha256 != notification_scope(options)?
            || report.notification_boundary_mode != super::notifications::Mode::ManagedFresh
        {
            return Err(Error::Checkpoint(
                "notification boundary mode or scope differs".to_owned(),
            ));
        }
        super::notifications::validate(store, proof)?;
    } else if report.notification_boundary_mode == super::notifications::Mode::ManagedFresh {
        return Err(Error::Checkpoint(
            "managed notification boundary proof missing".to_owned(),
        ));
    }
    let rooms = crate::rooms::Rooms::new(Arc::clone(store), &options.server_name);
    let mut validation = Validation::default();
    let mut historical_rejections = Check::default();
    let mut auth_context = Check::default();

    let room_ids: Vec<String> = report.rooms.keys().cloned().collect();
    for room_id in &room_ids {
        // Serving uses lazy historical roots; validation must independently
        // verify every persisted root/chain before reporting a passing room.
        spindle_store::RoomStore::new(store.as_ref(), room_id)
            .load_exhaustive()
            .map_err(write_error)?
            .ok_or_else(|| Error::Checkpoint("validated room has no native metadata".to_owned()))?;
        validation.rooms_checked += 1;
        let target: BTreeMap<(String, String), String> = rooms
            .state(room_id)
            .map_err(write_error)?
            .into_iter()
            .map(|event| {
                (
                    (
                        event["type"].as_str().unwrap_or_default().to_owned(),
                        event["state_key"].as_str().unwrap_or_default().to_owned(),
                    ),
                    event["event_id"].as_str().unwrap_or_default().to_owned(),
                )
            })
            .collect();
        let mut source = BTreeMap::new();
        for row in snapshot.query(
            "SELECT type, state_key, event_id FROM current_state_events WHERE room_id = $1",
            &[room_id],
        )? {
            source.insert(
                (row.get::<_, String>(0), row.get::<_, String>(1)),
                row.get::<_, String>(2),
            );
        }
        let keys: BTreeSet<&(String, String)> = target.keys().chain(source.keys()).collect();
        let divergence: Vec<SlotDivergence> = keys
            .into_iter()
            .filter(|key| target.get(*key) != source.get(*key))
            .map(|key| SlotDivergence {
                event_type: key.0.clone(),
                state_key: key.1.clone(),
                spindle: target.get(key).cloned(),
                synapse: source.get(key).cloned(),
            })
            .collect();
        if !divergence.is_empty() {
            validation
                .rooms_divergent
                .insert(room_id.clone(), divergence);
        }

        let held = ReadView::scan_prefix(
            store.as_ref(),
            &spindle_core::keys::room_prefix(spindle_core::keys::Keyspace::Log, room_id),
        )
        .map_err(write_error)?
        .len() as u64;
        let planned = report.rooms[room_id].imported_events;
        if held != planned {
            validation.rooms_short.insert(
                room_id.clone(),
                format!("log holds {held}, plan had {planned}"),
            );
        }

        let rejected: Vec<String> = snapshot.query(
            "SELECT e.event_id FROM events e JOIN rejections r USING (event_id) WHERE e.room_id = $1 ORDER BY e.event_id",
            &[room_id],
        )?.into_iter().map(|row| row.get(0)).collect();
        let markers = ReadView::scan_prefix(
            store.as_ref(),
            &spindle_core::keys::room_prefix(
                spindle_core::keys::Keyspace::HistoricalRejection,
                room_id,
            ),
        )
        .map_err(write_error)?;
        historical_rejections.expect(markers.len() == rejected.len(), || {
            format!(
                "{room_id}: stored rejection count {} differs from source {}",
                markers.len(),
                rejected.len()
            )
        });
        historical_rejections.expect(
            report.rooms[room_id].preserved_rejections == rejected.len() as u64,
            || format!("{room_id}: checkpoint rejection count differs from source"),
        );
        for ids in rejected.chunks(CHUNK) {
            let bodies = snapshot.event_bodies_for(ids)?;
            for id in ids {
                let marker = ReadView::get(
                    store.as_ref(),
                    &spindle_core::keys::historical_rejection(room_id, id),
                )
                .map_err(write_error)?;
                historical_rejections.expect(marker.as_deref() == Some(&[1]), || {
                    format!("{room_id} {id}: missing rejection marker")
                });
                let held = rooms.pdu(room_id, id).ok();
                historical_rejections.expect(
                    held.as_ref()
                        .is_some_and(|body| Some(body) == bodies.get(id)),
                    || format!("{room_id} {id}: rejected PDU differs from source"),
                );
                historical_rejections.expect(rooms.event(room_id, id).is_err(), || {
                    format!("{room_id} {id}: rejected PDU is exposed to clients")
                });
            }
        }

        for row in snapshot.query(
            "SELECT DISTINCT a.auth_id FROM event_auth a JOIN event_json j ON j.event_id = a.auth_id WHERE a.room_id = $1",
            &[room_id],
        )? {
            let id: String = row.get(0);
            auth_context.expect(rooms.pdu(room_id, &id).is_ok(), || {
                format!("{room_id} {id}: retained source auth PDU is missing")
            });
        }
        let auth_markers = ReadView::scan_prefix(
            store.as_ref(),
            &spindle_core::keys::room_prefix(
                spindle_core::keys::Keyspace::ImportedAuthOnly,
                room_id,
            ),
        )
        .map_err(write_error)?;
        auth_context.expect(auth_markers.iter().all(|(_, value)| value == &[1]), || {
            format!("{room_id}: corrupt auth marker")
        });
        auth_context.expect(
            auth_markers.len() as u64 == report.rooms[room_id].retained_auth_pdus,
            || format!("{room_id}: stored auth marker count differs from checkpoint"),
        );

        let excluded_here = report.rooms[room_id].frayed + report.rooms[room_id].orphaned;
        for row in snapshot.query(
            "SELECT event.event_id, body.json, \
                    EXISTS (SELECT 1 FROM redactions WHERE redactions.redacts = event.event_id) \
             FROM events AS event INNER JOIN event_json AS body USING (event_id) \
             WHERE event.room_id = $1 AND NOT event.outlier AND event.rejection_reason IS NULL \
             ORDER BY md5(event.event_id || 'spindle-563') LIMIT $2",
            &[room_id, &i64::try_from(SAMPLES_PER_ROOM).unwrap_or(5)],
        )? {
            let event_id: String = row.get(0);
            let body: Value = serde_json::from_str(&row.get::<_, String>(1))?;
            let redacted: bool = row.get(2);
            validation.events_sampled += 1;
            if validation.sample_event_ids.len() < 40 {
                validation.sample_event_ids.push(event_id.clone());
            }
            match rooms.event(room_id, &event_id) {
                Ok(served) => {
                    let served_redacted = served["unsigned"]["redacted_because"].is_object();
                    if redacted {
                        // A redaction Synapse holds may itself have been
                        // rejected or soft-failed; only a served redaction
                        // without a Synapse one is wrong.
                        if !served_redacted {
                            validation.sample_mismatches.push(format!(
                                "{room_id} {event_id}: Synapse holds a redaction, Spindle serves the original \
                                 (the redaction may be outside retained history)"
                            ));
                        }
                    } else if served_redacted || comparable(served) != comparable(body) {
                        validation
                            .sample_mismatches
                            .push(format!("{room_id} {event_id}: body differs"));
                    }
                }
                Err(error) => {
                    if excluded_here == 0 {
                        validation
                            .sample_mismatches
                            .push(format!("{room_id} {event_id}: not served: {error}"));
                    }
                }
            }
        }
        rooms.release_imported_room(room_id);
    }
    eprintln!(
        "validate: rooms={} divergent={} short={} sampled={} mismatches={} {:.0}s",
        validation.rooms_checked,
        validation.rooms_divergent.len(),
        validation.rooms_short.len(),
        validation.events_sampled,
        validation.sample_mismatches.len(),
        started.elapsed().as_secs_f64()
    );

    validation.domains.insert(
        "auth_context".to_owned(),
        (auth_context.rows, auth_context.mismatches),
    );
    validation.domains.insert(
        "historical_rejections".to_owned(),
        (historical_rejections.rows, historical_rejections.mismatches),
    );

    let server_name = options.server_name.as_str();
    let in_scope = |user_id: &str| {
        is_local(user_id, server_name)
            && options
                .only_users
                .as_ref()
                .is_none_or(|only| only.contains(user_id))
    };
    let accounts = crate::accounts::Accounts::new(store.as_ref(), server_name);
    let profiles = crate::profiles::Profiles::new(Arc::clone(store));
    let devices = crate::devices::Devices::new(Arc::clone(store));
    let account_data = crate::account_data::AccountData::new(Arc::clone(store));
    let backups = crate::backups::Backups::new(Arc::clone(store));
    let pushers = crate::pushers::Pushers::new(Arc::clone(store));
    let directory = crate::directory::Directory::new(Arc::clone(store), server_name);
    let media = crate::media::Media::new(Arc::clone(store), blobs, server_name);

    let mut users = Check::default();
    for row in snapshot.query(
        "SELECT name, COALESCE(deactivated, 0)::int, COALESCE(admin, 0)::int, \
                EXISTS (SELECT 1 FROM erased_users WHERE erased_users.user_id = users.name) \
         FROM users WHERE COALESCE(is_guest, 0) = 0 ORDER BY name",
        &[],
    )? {
        let user_id: String = row.get(0);
        if !in_scope(&user_id) {
            continue;
        }
        let account = accounts.account(localpart(&user_id)).map_err(write_error)?;
        let deactivated = row.get::<_, i32>(1) != 0;
        let admin = row.get::<_, i32>(2) != 0;
        let erased: bool = row.get(3);
        users.expect(
            account.as_ref().is_some_and(|account| {
                account.deactivated == deactivated
                    && account.admin == admin
                    && account.erased == erased
            }),
            || format!("{user_id}: account missing or flags differ"),
        );
    }

    let mut profile_check = Check::default();
    for row in snapshot.query(
        "SELECT full_user_id, displayname, avatar_url FROM profiles WHERE full_user_id IS NOT NULL",
        &[],
    )? {
        let user_id: String = row.get(0);
        if !in_scope(&user_id) {
            continue;
        }
        let profile = profiles.get(&user_id).map_err(write_error)?;
        profile_check.expect(
            profile.displayname == row.get::<_, Option<String>>(1)
                && profile.avatar_url == row.get::<_, Option<String>>(2),
            || format!("{user_id}: profile differs"),
        );
    }

    let mut device_check = Check::default();
    for row in snapshot.query(
        "SELECT user_id, device_id FROM devices WHERE NOT COALESCE(hidden, FALSE)",
        &[],
    )? {
        let user_id: String = row.get(0);
        if !in_scope(&user_id) {
            continue;
        }
        let device_id: String = row.get(1);
        device_check.expect(
            accounts
                .device(localpart(&user_id), &device_id)
                .map_err(write_error)?
                .is_some(),
            || format!("{user_id} {device_id}: device missing"),
        );
    }

    let mut key_check = Check::default();
    for row in snapshot.query(
        "SELECT keys.user_id, keys.device_id, keys.key_json FROM e2e_device_keys_json AS keys \
         INNER JOIN devices USING (user_id, device_id)",
        &[],
    )? {
        let user_id: String = row.get(0);
        if !in_scope(&user_id) {
            continue;
        }
        let device_id: String = row.get(1);
        let source: Value = serde_json::from_str(&row.get::<_, String>(2))?;
        let held = devices
            .device_keys(&user_id, &device_id)
            .map_err(write_error)?;
        key_check.expect(
            held.is_some_and(|held| held["keys"] == source["keys"]),
            || format!("{user_id} {device_id}: device keys differ"),
        );
    }

    let mut cross_check = Check::default();
    for row in snapshot.query(
        "SELECT DISTINCT ON (user_id, keytype) user_id, keytype, keydata \
         FROM e2e_cross_signing_keys WHERE right(user_id, length($1) + 1) = ':' || $1 \
         ORDER BY user_id, keytype, stream_id DESC",
        &[&server_name],
    )? {
        let user_id: String = row.get(0);
        if !in_scope(&user_id) {
            continue;
        }
        let key_type: String = row.get(1);
        let source: Value = serde_json::from_str(&row.get::<_, String>(2))?;
        let held = devices
            .cross_signing_key(&user_id, &key_type)
            .map_err(write_error)?;
        cross_check.expect(
            held.is_some_and(|held| held["keys"] == source["keys"]),
            || format!("{user_id} {key_type}: cross-signing key differs"),
        );
    }
    let mut signature_check = Check::default();
    // Synapse can hold more than one row for one (signer, key, target): a
    // client that signed the same key again. Any of them held is a match.
    let mut signatures: BTreeMap<(String, String, String, String), Vec<String>> = BTreeMap::new();
    for row in snapshot.query(
        "SELECT user_id, key_id, target_user_id, target_device_id, signature \
         FROM e2e_cross_signing_signatures \
         WHERE right(user_id, length($1) + 1) = ':' || $1",
        &[&server_name],
    )? {
        let signer: String = row.get(0);
        if !in_scope(&signer) {
            continue;
        }
        signatures
            .entry((signer, row.get(1), row.get(2), row.get(3)))
            .or_default()
            .push(row.get(4));
    }
    for ((signer, key_id, target_user, target), values) in signatures {
        let mut held = devices
            .device_keys(&target_user, &target)
            .map_err(write_error)?;
        if held.is_none() {
            for key_type in ["master", "self_signing", "user_signing"] {
                if let Some(key) = devices
                    .cross_signing_key(&target_user, key_type)
                    .map_err(write_error)?
                    && key["keys"].as_object().is_some_and(|keys| {
                        keys.keys().any(|id| id.ends_with(&format!(":{target}")))
                    })
                {
                    held = Some(key);
                }
            }
        }
        // A signature on a key Synapse no longer holds is skipped by the
        // import and reported there; it is not a mismatch here.
        if let Some(held) = held {
            let value = held["signatures"][&signer][&key_id]
                .as_str()
                .unwrap_or_default();
            signature_check.expect(values.iter().any(|candidate| candidate == value), || {
                format!("{signer} on {target_user} {target}: signature missing")
            });
        }
    }

    let mut account_check = Check::default();
    for row in snapshot.query(
        "SELECT user_id, ''::text, account_data_type, content FROM account_data \
         UNION ALL SELECT user_id, room_id, account_data_type, content FROM room_account_data",
        &[],
    )? {
        let user_id: String = row.get(0);
        if !in_scope(&user_id) {
            continue;
        }
        let room_id: String = row.get(1);
        let event_type: String = row.get(2);
        let source: Value = serde_json::from_str(&row.get::<_, String>(3))?;
        let held = account_data
            .get(&user_id, &room_id, &event_type)
            .map_err(write_error)?;
        account_check.expect(held.as_ref() == Some(&source), || {
            format!("{user_id} {room_id} {event_type}: account data differs")
        });
    }

    let mut backup_check = Check::default();
    for row in snapshot.query(
        "SELECT user_id, version, count(*) FROM e2e_room_keys GROUP BY 1, 2",
        &[],
    )? {
        let user_id: String = row.get(0);
        if !in_scope(&user_id) {
            continue;
        }
        let version = u64::try_from(row.get::<_, i64>(1)).unwrap_or(0);
        let expected = u64::try_from(row.get::<_, i64>(2)).unwrap_or(0);
        let held: u64 = backups
            .keys(&user_id, version)
            .map_err(write_error)?
            .values()
            .map(|room| room["sessions"].as_object().map_or(0, |s| s.len() as u64))
            .sum();
        backup_check.expect(held == expected, || {
            format!("{user_id} backup v{version}: {held} sessions, Synapse {expected}")
        });
    }

    let mut push_check = Check::default();
    for row in snapshot.query("SELECT user_name, rule_id FROM push_rules", &[])? {
        let user_id: String = row.get(0);
        if !in_scope(&user_id) {
            continue;
        }
        let rule_id: String = row.get(1);
        let Some((kind, id)) = split_rule_id(&rule_id) else {
            continue;
        };
        let ruleset = account_data
            .get(&user_id, "", crate::push_rules::TYPE)
            .map_err(write_error)?
            .unwrap_or(Value::Null);
        push_check.expect(
            crate::push_rules::position(&ruleset, kind, id).is_some(),
            || format!("{user_id} {rule_id}: push rule missing"),
        );
    }

    let mut pusher_check = Check::default();
    for row in snapshot.query("SELECT user_name, app_id, pushkey FROM pushers", &[])? {
        let user_id: String = row.get(0);
        if !in_scope(&user_id) {
            continue;
        }
        pusher_check.expect(
            pushers
                .holds(&user_id, &row.get::<_, String>(1), &row.get::<_, String>(2))
                .map_err(write_error)?,
            || format!("{user_id}: pusher missing"),
        );
    }

    let mut receipt_check = Check::default();
    for row in snapshot.query(
        "SELECT room_id, user_id, receipt_type, event_id FROM receipts_linearized \
         WHERE thread_id IS NULL",
        &[],
    )? {
        let room_id: String = row.get(0);
        let user_id: String = row.get(1);
        if !report.rooms.contains_key(&room_id)
            || (is_local(&user_id, server_name) && !in_scope(&user_id))
        {
            continue;
        }
        let receipt_type: String = row.get(2);
        let event_id: String = row.get(3);
        let joined = rooms.is_joined(&user_id, &room_id).map_err(write_error)?;
        if !joined {
            // Skipped by the import, counted there.
            continue;
        }
        let held = rooms
            .receipt(&room_id, &user_id, &receipt_type)
            .map_err(write_error)?;
        // A receipt on an event outside the imported history is skipped
        // by the import; a held receipt must point at the same event.
        if let Some(held) = held {
            receipt_check.expect(held.event_id == event_id, || {
                format!("{room_id} {user_id} {receipt_type}: receipt differs")
            });
        }
    }

    let mut directory_check = Check::default();
    for row in snapshot.query("SELECT room_alias, room_id FROM room_aliases", &[])? {
        let alias: String = row.get(0);
        let room_id: String = row.get(1);
        if !report.rooms.contains_key(&room_id) {
            continue;
        }
        directory_check.expect(
            directory
                .resolve(&alias)
                .map_err(write_error)?
                .is_some_and(|record| record.room_id == room_id),
            || format!("{alias}: does not resolve to {room_id}"),
        );
    }
    for row in snapshot.query("SELECT room_id FROM rooms WHERE is_public", &[])? {
        let room_id: String = row.get(0);
        if !report.rooms.contains_key(&room_id) {
            continue;
        }
        directory_check.expect(
            directory.is_published(&room_id).map_err(write_error)?,
            || format!("{room_id}: not published"),
        );
    }

    let mut media_check = Check::default();
    if let Some(root) = &options.media_root {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .map_err(write_error)?;
        for row in snapshot.query(
            "SELECT media_id FROM local_media_repository \
             WHERE url_cache IS NULL AND quarantined_by IS NULL",
            &[],
        )? {
            let media_id: String = row.get(0);
            if media_id.len() < 5 || media_id.contains(['/', '.']) {
                continue;
            }
            let path = root
                .join("local_content")
                .join(&media_id[0..2])
                .join(&media_id[2..4])
                .join(&media_id[4..]);
            let Ok(original) = std::fs::read(&path) else {
                // Missing from Synapse's store: skipped by the import.
                continue;
            };
            let served = runtime.block_on(media.bytes(&media_id));
            media_check.expect(served.is_ok_and(|(_, bytes)| bytes == original), || {
                format!("{media_id}: bytes differ or missing")
            });
        }
    }

    for (name, check) in [
        ("users", users),
        ("profiles", profile_check),
        ("devices", device_check),
        ("device_keys", key_check),
        ("cross_signing_keys", cross_check),
        ("cross_signing_signatures", signature_check),
        ("account_data", account_check),
        ("key_backup_sessions", backup_check),
        ("push_rules", push_check),
        ("pushers", pusher_check),
        ("receipts", receipt_check),
        ("directory", directory_check),
        ("media", media_check),
    ] {
        eprintln!(
            "validate {name}: rows={} mismatches={}",
            check.rows,
            check.mismatches.len()
        );
        validation
            .domains
            .insert(name.to_owned(), (check.rows, check.mismatches));
    }
    report.validation = Some(validation);
    save_checkpoint(&options.checkpoint, report)
}

fn notification_scope(options: &Options) -> Result<String, Error> {
    use sha2::Digest as _;
    let scope = serde_json::to_vec(&(
        &options.server_name,
        &options.only_rooms,
        &options.only_users,
        &options.exclude_rooms,
        false, // preserve_local_history is not supported by this joined-only candidate.
        REJECTION_POLICY_VERSION,
    ))?;
    Ok(hex_lower(&sha2::Sha256::digest(&scope)))
}

fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// What converting one user's push rules did.
#[derive(Debug, Default)]
pub struct RulesOutcome {
    pub source: u64,
    pub imported: u64,
    pub skipped: BTreeMap<String, u64>,
}

/// Synapse's push rules for one user as a Spindle ruleset.
///
/// Synapse stores a user's own rules in `push_rules` (rule IDs prefixed
/// `global/<kind>/`, kind given by `priority_class`, a higher `priority`
/// first) and every enable switch, for the server's rules too, in
/// `push_rules_enable`. A server rule whose actions the user changed is a
/// `push_rules` row with `priority_class` -1. Spindle stores the whole
/// ruleset as one account-data entry, starting from its own defaults.
#[must_use]
pub fn synapse_ruleset(
    user_id: &str,
    rules: &[(String, i16, String, String)],
    enabled: &[(String, bool)],
) -> (Value, RulesOutcome) {
    let mut ruleset = crate::push_rules::defaults(user_id);
    let mut outcome = RulesOutcome::default();
    let skip = |outcome: &mut RulesOutcome, reason: &str| {
        *outcome.skipped.entry(reason.to_owned()).or_default() += 1;
    };
    // Kinds keep the order Synapse evaluates them in; within a kind the
    // rows arrive highest priority first, and each is appended in turn.
    let mut user_rules: BTreeMap<&str, Vec<Value>> = BTreeMap::new();
    for (rule_id, class, conditions, actions) in rules {
        outcome.source += 1;
        let Some((kind, id)) = split_rule_id(rule_id) else {
            skip(&mut outcome, "rule ID without a global/<kind>/ prefix");
            continue;
        };
        let Ok(actions) = serde_json::from_str::<Value>(actions) else {
            skip(&mut outcome, "actions are not JSON");
            continue;
        };
        if *class < 0 || crate::push_rules::is_server_default(id) {
            // A server rule with the user's actions.
            if let Some(index) = crate::push_rules::position(&ruleset, kind, id) {
                ruleset[kind][index]["actions"] = actions;
                outcome.imported += 1;
            } else {
                skip(&mut outcome, "server rule Spindle does not define");
            }
            continue;
        }
        let conditions: Value = serde_json::from_str(conditions).unwrap_or_else(|_| json!([]));
        let mut rule = json!({
            "rule_id": id,
            "default": false,
            "enabled": true,
            "actions": actions,
        });
        match kind {
            "content" => {
                let pattern = conditions
                    .as_array()
                    .into_iter()
                    .flatten()
                    .find_map(|condition| condition["pattern"].as_str());
                let Some(pattern) = pattern else {
                    skip(&mut outcome, "content rule without a pattern");
                    continue;
                };
                rule["pattern"] = json!(pattern);
            }
            "room" | "sender" => {}
            _ => rule["conditions"] = conditions,
        }
        user_rules.entry(kind).or_default().push(rule);
        outcome.imported += 1;
    }
    for (kind, rules) in user_rules {
        if let Some(existing) = ruleset[kind].as_array_mut() {
            // Synapse puts a user's rules before the server's in every kind,
            // except that `.m.rule.master` stays first among the overrides.
            let keep_first = usize::from(
                kind == "override"
                    && existing
                        .first()
                        .is_some_and(|rule| rule["rule_id"] == ".m.rule.master"),
            );
            let tail = existing.split_off(keep_first);
            existing.extend(rules);
            existing.extend(tail);
        }
    }
    for (rule_id, on) in enabled {
        let Some((kind, id)) = split_rule_id(rule_id) else {
            continue;
        };
        if let Some(index) = crate::push_rules::position(&ruleset, kind, id) {
            ruleset[kind][index]["enabled"] = Value::Bool(*on);
        } else if crate::push_rules::is_server_default(id) {
            skip(
                &mut outcome,
                "enable switch for a server rule Spindle does not define",
            );
        }
    }
    (ruleset, outcome)
}

fn split_rule_id(rule_id: &str) -> Option<(&'static str, &str)> {
    let rest = rule_id.strip_prefix("global/")?;
    let (kind, id) = rest.split_once('/')?;
    let kind = crate::push_rules::KINDS
        .iter()
        .find(|known| **known == kind)?;
    Some((kind, id))
}

#[cfg(test)]
mod tests {
    /// A checkpoint from before `needs_final` loads, and a dry run drops
    /// the list with the rest of the plan it cleared.
    #[test]
    fn needs_final_defaults_empty_and_clears_on_mode_change() {
        // An empty list is not serialized, so this is an older checkpoint.
        let old = serde_json::to_string(&super::Report::default()).unwrap();
        assert!(!old.contains("needs_final"));
        let mut report: super::Report = serde_json::from_str(&old).unwrap();
        assert!(report.needs_final.is_empty());
        report.needs_final.insert("!a:x".to_owned());
        report.prepare_mode(true);
        assert!(report.needs_final.is_empty());
    }

    /// A catch-up defers a room that needs head seeding, and a later
    /// non-catch-up run clears it. A room that needs no seeding is never
    /// deferred.
    #[test]
    fn room_dependent_phases_are_not_done_while_rooms_are_deferred() {
        let mut report = Report::default();
        assert!(!phase_waits_for_deferred_rooms("receipts", &report));
        report.defer_to_final("!a:x", true, true);
        for name in ["receipts", "directory", "media"] {
            assert!(phase_waits_for_deferred_rooms(name, &report));
        }
        assert!(!phase_waits_for_deferred_rooms("users", &report));
        // The final run imports the room, so the phases may complete.
        report.defer_to_final("!a:x", false, true);
        assert!(!phase_waits_for_deferred_rooms("receipts", &report));
    }

    #[test]
    fn a_late_redaction_fails_the_catch_up() {
        let set = |ids: &[&str]| {
            ids.iter()
                .map(|id| (*id).to_owned())
                .collect::<BTreeSet<_>>()
        };
        let recorded = set(&["$r1"]);
        assert!(late_redactions("!a:x", Some(&recorded), &set(&["$r1"])).is_ok());
        assert!(late_redactions("!a:x", Some(&recorded), &set(&[])).is_ok());
        let error = late_redactions("!a:x", Some(&recorded), &set(&["$r1", "$r2"]))
            .unwrap_err()
            .to_string();
        assert!(error.contains("$r2") && error.contains("!a:x"), "{error}");
        // A checkpoint with no record cannot prove anything.
        assert!(late_redactions("!a:x", None, &set(&[])).is_err());
    }

    #[test]
    fn a_changed_room_fails_the_catch_up() {
        assert!(changed_room("!a:x", 5, 5).is_ok());
        let error = changed_room("!a:x", 5, 7).unwrap_err().to_string();
        assert!(error.contains("!a:x") && error.contains('7'), "{error}");
        assert!(changed_room("!a:x", 5, 4).is_err());
    }

    #[test]
    fn a_catch_up_forgets_the_mutable_phases_only() {
        let mut report = Report::default();
        for name in MUTABLE_PHASES.into_iter().chain(["signing_key"]) {
            report.phases_done.insert(name.to_owned());
        }
        report.force_mutable_phases();
        assert_eq!(
            report.phases_done.into_iter().collect::<Vec<_>>(),
            ["signing_key"]
        );
    }

    /// Run the phases in order through the gating that `Run::phase` uses,
    /// with a fake worker that records what it ran. The worker fails on
    /// phase number `stop_at`, as an interruption does. The checkpoint
    /// round-trips through JSON after each phase, as on disk.
    fn drive(
        report: &mut Report,
        phases: &[&str],
        stop_at: Option<usize>,
        executed: &mut Vec<String>,
    ) -> Result<(), ()> {
        for (index, name) in phases.iter().enumerate() {
            if !report.phase_pending(name) {
                continue;
            }
            if stop_at == Some(index) {
                return Err(());
            }
            executed.push((*name).to_owned());
            report.phase_finished(name);
            *report = serde_json::from_str(&serde_json::to_string(&*report).unwrap()).unwrap();
        }
        Ok(())
    }

    /// An interrupted catch-up resumes to the same end state as an
    /// uninterrupted one (ADR 0009). The resume runs every mutable phase
    /// again, including one that finished before the interruption.
    #[test]
    fn an_interrupted_catch_up_resumes_to_the_same_phases() {
        let phases: Vec<&str> = ["signing_key"].into_iter().chain(MUTABLE_PHASES).collect();
        let mut earlier = Report::default();
        drive(&mut earlier, &phases, None, &mut Vec::new()).unwrap();
        assert_eq!(earlier.phases_done.len(), phases.len());

        // The catch-up run forgets the mutable phases, then runs.
        let mut straight = earlier.clone();
        straight.force_mutable_phases();
        let mut straight_ran = Vec::new();
        drive(&mut straight, &phases, None, &mut straight_ran).unwrap();
        assert_eq!(straight_ran, MUTABLE_PHASES);

        // The same catch-up stops after four mutable phases, then resumes.
        let mut interrupted = earlier.clone();
        interrupted.force_mutable_phases();
        let mut first = Vec::new();
        drive(&mut interrupted, &phases, Some(5), &mut first).unwrap_err();
        assert_eq!(first, MUTABLE_PHASES[..4]);
        let mut resumed = interrupted;
        resumed.force_mutable_phases();
        let mut second = Vec::new();
        drive(&mut resumed, &phases, None, &mut second).unwrap();
        assert_eq!(
            second, MUTABLE_PHASES,
            "the resume repeats every mutable phase"
        );
        assert_eq!(resumed.phases_done, straight.phases_done);
        assert_eq!(resumed.phases_done.len(), phases.len());
    }

    /// Without a catch-up, a resume skips a phase that finished.
    #[test]
    fn a_plain_resume_skips_finished_phases() {
        let phases: Vec<&str> = ["signing_key"].into_iter().chain(MUTABLE_PHASES).collect();
        let mut report = Report::default();
        drive(&mut report, &phases, Some(3), &mut Vec::new()).unwrap_err();
        let mut ran = Vec::new();
        drive(&mut report, &phases, None, &mut ran).unwrap();
        assert_eq!(ran, phases[3..]);
    }

    /// A phase that skips deferred rooms is not recorded, so the final run
    /// repeats it.
    #[test]
    fn deferred_rooms_keep_their_phases_pending() {
        let phases: Vec<&str> = ["signing_key"].into_iter().chain(MUTABLE_PHASES).collect();
        let mut report = Report::default();
        report.needs_final.insert("!a:x".to_owned());
        drive(&mut report, &phases, None, &mut Vec::new()).unwrap();
        for name in ["receipts", "directory", "media"] {
            assert!(report.phase_pending(name), "{name}");
        }
        assert!(!report.phase_pending("users"));
    }

    #[test]
    fn catch_up_defers_seeded_rooms_until_the_final_run() {
        let mut report = super::Report::default();
        assert!(report.defer_to_final("!a:x", true, true));
        assert!(report.needs_final.contains("!a:x"));
        assert!(!report.defer_to_final("!b:x", true, false));
        assert!(!report.needs_final.contains("!b:x"));
        assert!(!report.defer_to_final("!a:x", false, true));
        assert!(report.needs_final.is_empty());
    }

    /// `import_users` against a real `PostgreSQL`, with only the tables it
    /// reads (as session-local temporary tables, so nothing persists).
    /// Skipped without `SPINDLE_SYNAPSE_TEST_POSTGRES`, a connection string.
    #[test]
    fn a_shadow_banned_account_is_imported_suspended_and_counted() {
        let Ok(config) = std::env::var("SPINDLE_SYNAPSE_TEST_POSTGRES") else {
            eprintln!("skipped: set SPINDLE_SYNAPSE_TEST_POSTGRES");
            return;
        };
        let mut client = postgres::Client::connect(&config, postgres::NoTls)
            .expect("the test PostgreSQL database connects");
        client
            .batch_execute(
                "CREATE TEMP TABLE users (name text, is_guest smallint, deactivated smallint, \
                     admin smallint, appservice_id text, locked boolean, suspended boolean, \
                     shadow_banned boolean); \
                 CREATE TEMP TABLE erased_users (user_id text); \
                 CREATE TEMP TABLE profiles (full_user_id text, displayname text, \
                     avatar_url text, fields jsonb); \
                 INSERT INTO users VALUES \
                     ('@banned:fixture.example', 0, 0, 0, NULL, FALSE, FALSE, TRUE), \
                     ('@plain:fixture.example', 0, 0, 0, NULL, FALSE, FALSE, FALSE), \
                     ('@old:fixture.example', 0, 0, 0, NULL, FALSE, TRUE, NULL);",
            )
            .unwrap();
        let mut reader = super::super::postgres::Reader::from_client(client);
        let mut snapshot = reader.snapshot().unwrap();

        let directory = tempfile::tempdir().unwrap();
        let store = Arc::new(FjallStore::open(directory.path()).unwrap());
        let options = Options {
            server_name: "fixture.example".to_owned(),
            checkpoint: directory.path().join("checkpoint.json"),
            media_root: None,
            only_rooms: None,
            only_users: None,
            exclude_rooms: BTreeMap::new(),
            dry_run: false,
            allow_nonempty: false,
            catch_up: false,
            signing_key: None,
            password_for: Box::new(|_| None),
        };
        let target = Target {
            store: Arc::clone(&store),
            rooms: crate::rooms::Rooms::new(Arc::clone(&store), &options.server_name),
            account_data: crate::account_data::AccountData::new(Arc::clone(&store)),
            devices: crate::devices::Devices::new(Arc::clone(&store)),
            backups: crate::backups::Backups::new(Arc::clone(&store)),
            profiles: crate::profiles::Profiles::new(Arc::clone(&store)),
            pushers: crate::pushers::Pushers::new(Arc::clone(&store)),
            directory: crate::directory::Directory::new(Arc::clone(&store), &options.server_name),
            media: crate::media::Media::new(
                Arc::clone(&store),
                crate::blobs::Blobs::Local {
                    root: directory.path().join("media"),
                },
                &options.server_name,
            ),
        };
        let mut run = Run {
            options: &options,
            snapshot: &mut snapshot,
            target: &target,
            report: Report::default(),
            started: Instant::now(),
            users: [
                "@banned:fixture.example",
                "@plain:fixture.example",
                "@old:fixture.example",
            ]
            .map(str::to_owned)
            .into(),
            imported_rooms: BTreeSet::new(),
            keys: None,
        };
        run.import_users().unwrap();

        let accounts = crate::accounts::Accounts::new(store.as_ref(), "fixture.example");
        let suspended = |localpart: &str| accounts.account(localpart).unwrap().unwrap().suspended;
        assert!(suspended("banned"), "a shadow ban became a suspension");
        assert!(suspended("old"), "Synapse's own suspension is kept");
        assert!(!suspended("plain"), "an ordinary account stays active");
        let domain = &run.report.domains["shadow_banned_users"];
        assert_eq!((domain.source, domain.imported), (1, 1));
        assert_eq!(run.report.domains["users"].imported, 3);
    }

    // ----- end-state equivalence (ADR 0009) --------------------------------

    const FIXTURE_SERVER: &str = "fixture.example";

    /// The Synapse tables the fixture phases read, as session-local
    /// temporary tables, so nothing persists. Receipts need a room that holds events, so their test makes one.
    const FIXTURE_SCHEMA: &str = "\
        CREATE TEMP TABLE users (name text, is_guest smallint, deactivated smallint, \
            admin smallint, appservice_id text, locked boolean, suspended boolean, \
            shadow_banned boolean); \
        CREATE TEMP TABLE erased_users (user_id text); \
        CREATE TEMP TABLE profiles (full_user_id text, displayname text, avatar_url text, \
            fields jsonb); \
        CREATE TEMP TABLE devices (user_id text, device_id text, display_name text, \
            hidden boolean); \
        CREATE TEMP TABLE e2e_device_keys_json (user_id text, device_id text, key_json text); \
        CREATE TEMP TABLE e2e_one_time_keys_json (user_id text, device_id text, \
            algorithm text, key_id text, key_json text); \
        CREATE TEMP TABLE e2e_fallback_keys_json (user_id text, device_id text, \
            algorithm text, key_id text, key_json text, used boolean); \
        CREATE TEMP TABLE device_inbox (user_id text, device_id text, message_json text, \
            stream_id bigint); \
        CREATE TEMP TABLE account_data (user_id text, account_data_type text, content text); \
        CREATE TEMP TABLE room_account_data (user_id text, room_id text, \
            account_data_type text, content text); \
        CREATE TEMP TABLE room_tags (user_id text, room_id text, tag text, content text); \
        CREATE TEMP TABLE push_rules (user_name text, rule_id text, priority_class smallint, \
            priority integer, conditions text, actions text); \
        CREATE TEMP TABLE push_rules_enable (user_name text, rule_id text, enabled smallint); \
        CREATE TEMP TABLE pushers (user_name text, app_id text, pushkey text, kind text, \
            app_display_name text, device_display_name text, profile_tag text, lang text, \
            data text, enabled boolean, device_id text); \
        CREATE TEMP TABLE room_aliases (room_alias text, room_id text, creator text); \
        CREATE TEMP TABLE rooms (room_id text, is_public boolean); \
        CREATE TEMP TABLE blocked_rooms (room_id text, user_id text); \
        CREATE TEMP TABLE e2e_cross_signing_keys (user_id text, keytype text, keydata text, \
            stream_id bigint); \
        CREATE TEMP TABLE e2e_cross_signing_signatures (user_id text, key_id text, \
            target_user_id text, target_device_id text, signature text); \
        CREATE TEMP TABLE e2e_room_keys (user_id text, room_id text, session_id text, \
            version bigint, first_message_index integer, forwarded_count integer, \
            is_verified boolean, session_data text); \
        CREATE TEMP TABLE e2e_room_keys_versions (user_id text, version bigint, algorithm text, \
            auth_data text, deleted smallint, etag bigint); \
        CREATE TEMP TABLE receipts_linearized (room_id text, receipt_type text, \
            user_id text, event_id text, thread_id text); \
        CREATE TEMP TABLE remote_media_cache (media_id text); \
        CREATE TEMP TABLE local_media_repository (media_id text, media_type text, \
            media_length integer, upload_name text, user_id text, quarantined_by text, \
            url_cache text, sha256 text, created_ts bigint); \
        CREATE TEMP TABLE local_media_repository_thumbnails (media_id text, \
            thumbnail_width integer, thumbnail_height integer, thumbnail_method text);";

    const FIXTURE_ROOMS: [&str; 2] = ["!one:fixture.example", "!two:fixture.example"];

    fn fixture_options(directory: &Path, catch_up: bool) -> Options {
        Options {
            server_name: FIXTURE_SERVER.to_owned(),
            checkpoint: directory.join("checkpoint.json"),
            media_root: Some(directory.join("source_media")),
            only_rooms: None,
            only_users: None,
            exclude_rooms: BTreeMap::new(),
            dry_run: false,
            allow_nonempty: catch_up,
            catch_up,
            signing_key: None,
            password_for: Box::new(|_| None),
        }
    }

    fn fixture_target(store: &Arc<FjallStore>, directory: &Path) -> Target {
        Target {
            store: Arc::clone(store),
            rooms: crate::rooms::Rooms::new(Arc::clone(store), FIXTURE_SERVER),
            account_data: crate::account_data::AccountData::new(Arc::clone(store)),
            devices: crate::devices::Devices::new(Arc::clone(store)),
            backups: crate::backups::Backups::new(Arc::clone(store)),
            profiles: crate::profiles::Profiles::new(Arc::clone(store)),
            pushers: crate::pushers::Pushers::new(Arc::clone(store)),
            directory: crate::directory::Directory::new(Arc::clone(store), FIXTURE_SERVER),
            media: crate::media::Media::new(
                Arc::clone(store),
                crate::blobs::Blobs::Local {
                    root: directory.join("media"),
                },
                FIXTURE_SERVER,
            ),
        }
    }

    /// Load `rows` into a fresh source session and run one phase against
    /// `store`, as a first run or as a catch-up. `None` when the fixture
    /// database is not configured.
    fn run_fixture_phase(
        store: &Arc<FjallStore>,
        directory: &Path,
        rows: &str,
        catch_up: bool,
        phase: &str,
    ) -> Option<()> {
        let result = try_fixture_phase(store, directory, rows, catch_up, phase)?;
        result.unwrap();
        Some(())
    }

    /// As [`run_fixture_phase`], but the caller sees the phase result, so a
    /// test can assert that a catch-up fails instead of writing.
    fn try_fixture_phase(
        store: &Arc<FjallStore>,
        directory: &Path,
        rows: &str,
        catch_up: bool,
        phase: &str,
    ) -> Option<Result<(), super::Error>> {
        try_fixture_phase_in(
            store,
            directory,
            rows,
            catch_up,
            phase,
            FIXTURE_ROOMS.map(str::to_owned).into(),
        )
    }

    /// As [`try_fixture_phase`], for rooms the test made in `store` and so
    /// cannot name in advance.
    fn try_fixture_phase_in(
        store: &Arc<FjallStore>,
        directory: &Path,
        rows: &str,
        catch_up: bool,
        phase: &str,
        imported_rooms: BTreeSet<String>,
    ) -> Option<Result<(), super::Error>> {
        let config = std::env::var("SPINDLE_SYNAPSE_TEST_POSTGRES").ok()?;
        let mut client = postgres::Client::connect(&config, postgres::NoTls)
            .expect("the test PostgreSQL database connects");
        client
            .batch_execute(&format!("{FIXTURE_SCHEMA} {rows}"))
            .unwrap();
        let mut reader = super::super::postgres::Reader::from_client(client);
        let mut snapshot = reader.snapshot().unwrap();
        let options = fixture_options(directory, catch_up);
        let target = fixture_target(store, directory);
        let mut run = Run {
            options: &options,
            snapshot: &mut snapshot,
            target: &target,
            report: Report::default(),
            started: Instant::now(),
            users: ["@alice:fixture.example", "@bob:fixture.example"]
                .map(str::to_owned)
                .into(),
            imported_rooms,
            keys: None,
        };
        Some(match phase {
            "users" => run.import_users(),
            "devices" => run.import_devices(),
            "cross_signing" => run.import_cross_signing(),
            "backups" => run.import_backups(),
            "account_data" => run.import_account_data(),
            "pushers" => run.import_pushers(),
            "directory" => run.import_directory(),
            "media" => run.import_media(),
            "receipts" => run.import_receipts(),
            other => panic!("no fixture for phase {other}"),
        })
    }

    /// Store A takes `initial` and then a catch-up on `last`. Store B takes
    /// `last` once. Returns both, or `None` without a fixture database.
    fn catch_up_and_fresh(
        initial: &str,
        last: &str,
        phase: &str,
    ) -> Option<(
        tempfile::TempDir,
        Arc<FjallStore>,
        tempfile::TempDir,
        Arc<FjallStore>,
    )> {
        let dir_a = tempfile::tempdir().unwrap();
        let a = Arc::new(FjallStore::open(dir_a.path()).unwrap());
        run_fixture_phase(&a, dir_a.path(), initial, false, phase)?;
        run_fixture_phase(&a, dir_a.path(), last, true, phase)?;
        let dir_b = tempfile::tempdir().unwrap();
        let b = Arc::new(FjallStore::open(dir_b.path()).unwrap());
        run_fixture_phase(&b, dir_b.path(), last, false, phase)?;
        Some((dir_a, a, dir_b, b))
    }

    /// A room in `store` where alice has sent two messages. Returns the
    /// room and the two event ids, which differ between stores.
    fn room_with_two_events(store: &Arc<FjallStore>) -> (String, [String; 2]) {
        let document = ruma::signatures::Ed25519KeyPair::generate();
        let key = ruma::signatures::Ed25519KeyPair::from_der(&document, "0".to_owned()).unwrap();
        let rooms = crate::rooms::Rooms::new(Arc::clone(store), FIXTURE_SERVER);
        let alice = "@alice:fixture.example";
        let room = rooms
            .create(
                alice,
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
        let send = |body: &str| {
            rooms
                .send(
                    &room,
                    alice,
                    &key,
                    "m.room.message",
                    &serde_json::json!({"msgtype": "m.text", "body": body}),
                )
                .unwrap()
        };
        let events = [send("one"), send("two")];
        (room, events)
    }

    fn receipt_rows(room: &str, receipt_type: &str, event: &str) -> String {
        format!(
            "INSERT INTO receipts_linearized VALUES \
             ('{room}', '{receipt_type}', '@alice:fixture.example', '{event}', NULL);"
        )
    }

    /// The receipts of alice as `(type, index of the event it names)`, so
    /// two stores with different event ids compare.
    fn receipt_state(store: &Arc<FjallStore>, room: &str, events: &[String; 2]) -> Vec<String> {
        let rooms = crate::rooms::Rooms::new(Arc::clone(store), FIXTURE_SERVER);
        ["m.read", "m.read.private"]
            .into_iter()
            .map(|kind| {
                let at = rooms
                    .receipt(room, "@alice:fixture.example", kind)
                    .unwrap()
                    .and_then(|receipt| events.iter().position(|id| *id == receipt.event_id));
                format!("{kind}: {at:?}")
            })
            .collect()
    }

    #[test]
    fn a_catch_up_of_receipts_matches_a_fresh_import() {
        let rooms_of = |room: &str| BTreeSet::from([room.to_owned()]);
        let dir_a = tempfile::tempdir().unwrap();
        let a = Arc::new(FjallStore::open(dir_a.path()).unwrap());
        let (room_a, events_a) = room_with_two_events(&a);
        // The first run saw both receipts on the first event. The source
        // then moved the public one to the second event, in place.
        let initial = format!(
            "{} {}",
            receipt_rows(&room_a, "m.read", &events_a[0]),
            receipt_rows(&room_a, "m.read.private", &events_a[0])
        );
        let last = format!(
            "{} {}",
            receipt_rows(&room_a, "m.read", &events_a[1]),
            receipt_rows(&room_a, "m.read.private", &events_a[0])
        );
        let first = try_fixture_phase_in(
            &a,
            dir_a.path(),
            &initial,
            false,
            "receipts",
            rooms_of(&room_a),
        );
        if first.is_none() {
            eprintln!("skipped: set SPINDLE_SYNAPSE_TEST_POSTGRES");
            return;
        }
        first.unwrap().unwrap();
        try_fixture_phase_in(&a, dir_a.path(), &last, true, "receipts", rooms_of(&room_a))
            .unwrap()
            .unwrap();

        let dir_b = tempfile::tempdir().unwrap();
        let b = Arc::new(FjallStore::open(dir_b.path()).unwrap());
        let (room_b, events_b) = room_with_two_events(&b);
        let fresh = format!(
            "{} {}",
            receipt_rows(&room_b, "m.read", &events_b[1]),
            receipt_rows(&room_b, "m.read.private", &events_b[0])
        );
        try_fixture_phase_in(
            &b,
            dir_b.path(),
            &fresh,
            false,
            "receipts",
            rooms_of(&room_b),
        )
        .unwrap()
        .unwrap();

        let state_a = receipt_state(&a, &room_a, &events_a);
        assert_eq!(state_a, receipt_state(&b, &room_b, &events_b));
        assert_eq!(state_a, ["m.read: Some(1)", "m.read.private: Some(0)"]);
    }

    fn accounts_state(store: &FjallStore) -> Vec<String> {
        let accounts = crate::accounts::Accounts::new(store, FIXTURE_SERVER);
        ["alice", "bob"]
            .into_iter()
            .map(|localpart| {
                let account = accounts.account(localpart).unwrap().unwrap();
                format!(
                    "{localpart}: deactivated={} admin={} locked={} suspended={}",
                    account.deactivated, account.admin, account.locked, account.suspended
                )
            })
            .collect()
    }

    /// A profile row counts as imported when some of it was stored, or when
    /// it had nothing to store. The refused parts are counted by reason.
    #[test]
    fn a_profile_row_the_cap_refuses_in_full_is_not_counted_as_imported() {
        const NAMES: &str = "display name and avatar refused by the profile cap";
        const FIELD: &str = "extra field refused by the profile cap";
        let big = || "x".repeat(crate::profiles::MAX_PROFILE_BYTES);
        let small = || "small".to_owned();
        // Display name, extra field, rows imported, reasons skipped.
        let cases = [
            (Some(big()), None, 0, vec![NAMES]),
            (Some(big()), Some(big()), 0, vec![NAMES, FIELD]),
            (None, Some(big()), 0, vec![FIELD]),
            (Some(big()), Some(small()), 1, vec![NAMES]),
            (Some(small()), Some(big()), 1, vec![FIELD]),
            (Some(small()), Some(small()), 1, vec![]),
            (None, None, 1, vec![]),
        ];
        for (case, (name, field, imported, reasons)) in cases.into_iter().enumerate() {
            let directory = tempfile::tempdir().unwrap();
            let store = Arc::new(FjallStore::open(directory.path()).unwrap());
            let profiles = crate::profiles::Profiles::new(store);
            let mut domain = Domain::default();
            let fields = field
                .iter()
                .map(|value| ("org.example.field".to_owned(), value.clone().into()))
                .collect();
            import_profile(
                &profiles,
                &mut domain,
                "@alice:fixture.example",
                name.clone(),
                None,
                fields,
            )
            .unwrap();
            assert_eq!(domain.imported, imported, "case {case}");
            let expected: BTreeMap<String, u64> = reasons
                .iter()
                .map(|reason| ((*reason).to_owned(), 1))
                .collect();
            assert_eq!(domain.skipped, expected, "case {case}");
            let stored = profiles.get("@alice:fixture.example").unwrap();
            assert_eq!(
                stored.displayname,
                name.filter(|_| !reasons.contains(&NAMES)),
                "case {case}"
            );
            assert_eq!(
                stored.extra.contains_key("org.example.field"),
                field.is_some() && !reasons.contains(&FIELD),
                "case {case}"
            );
        }
    }

    #[test]
    fn a_catch_up_of_users_matches_a_fresh_import() {
        let initial = "INSERT INTO users VALUES \
                ('@alice:fixture.example', 0, 0, 0, NULL, FALSE, FALSE, FALSE), \
                ('@bob:fixture.example', 0, 0, 1, NULL, FALSE, FALSE, FALSE); \
             INSERT INTO profiles VALUES \
                ('@alice:fixture.example', 'Alice', NULL, '{}'), \
                ('@bob:fixture.example', 'Bob', NULL, '{}');";
        let last = "INSERT INTO users VALUES \
                ('@alice:fixture.example', 0, 0, 0, NULL, FALSE, FALSE, FALSE), \
                ('@bob:fixture.example', 0, 1, 0, NULL, FALSE, FALSE, FALSE); \
             INSERT INTO profiles VALUES \
                ('@alice:fixture.example', 'Alice Liddell', NULL, '{}'), \
                ('@bob:fixture.example', 'Bob', NULL, '{}');";
        let Some((_a_dir, a, _b_dir, b)) = catch_up_and_fresh(initial, last, "users") else {
            eprintln!("skipped: set SPINDLE_SYNAPSE_TEST_POSTGRES");
            return;
        };
        assert_eq!(accounts_state(&a), accounts_state(&b));
        let profile = |store: &Arc<FjallStore>, user: &str| {
            let profile = crate::profiles::Profiles::new(Arc::clone(store))
                .get(user)
                .unwrap();
            (profile.displayname, profile.avatar_url)
        };
        for user in ["@alice:fixture.example", "@bob:fixture.example"] {
            assert_eq!(profile(&a, user), profile(&b, user), "{user}");
        }
        assert_eq!(
            profile(&a, "@alice:fixture.example").0.as_deref(),
            Some("Alice Liddell")
        );
    }

    #[test]
    fn a_catch_up_of_devices_matches_a_fresh_import() {
        let initial = "INSERT INTO devices VALUES \
                ('@alice:fixture.example', 'ONE', 'Phone', FALSE), \
                ('@alice:fixture.example', 'TWO', 'Laptop', FALSE), \
                ('@bob:fixture.example', 'THREE', NULL, FALSE);";
        let last = "INSERT INTO devices VALUES \
                ('@alice:fixture.example', 'ONE', 'Old phone', FALSE), \
                ('@bob:fixture.example', 'THREE', NULL, FALSE);";
        let Some((_a_dir, a, _b_dir, b)) = catch_up_and_fresh(initial, last, "devices") else {
            eprintln!("skipped: set SPINDLE_SYNAPSE_TEST_POSTGRES");
            return;
        };
        let devices = |store: &Arc<FjallStore>| {
            let accounts = crate::accounts::Accounts::new(store.as_ref(), FIXTURE_SERVER);
            ["alice", "bob"]
                .map(|localpart| {
                    accounts
                        .devices_of(localpart)
                        .unwrap()
                        .into_iter()
                        .map(|device| (device.device_id, device.display_name))
                        .collect::<Vec<_>>()
                })
                .to_vec()
        };
        assert_eq!(devices(&a), devices(&b));
    }

    #[test]
    fn a_catch_up_of_cross_signing_matches_a_fresh_import() {
        let initial = "INSERT INTO e2e_cross_signing_keys VALUES \
                ('@alice:fixture.example', 'master', \
                 '{\"keys\":{\"ed25519:ALICE1\":\"QUJDRA\"},\"user_id\":\"@alice:fixture.example\"}', 11), \
                ('@alice:fixture.example', 'self_signing', \
                 '{\"keys\":{\"ed25519:ALICESELF\":\"U0VMRg\"},\"user_id\":\"@alice:fixture.example\"}', 12), \
                ('@bob:fixture.example', 'master', \
                 '{\"keys\":{\"ed25519:BOB1\":\"QkJC\"},\"user_id\":\"@bob:fixture.example\"}', 13); \
             INSERT INTO e2e_cross_signing_signatures VALUES \
                ('@alice:fixture.example', 'ed25519:ALICE1', '@alice:fixture.example', \
                 'ed25519:ALICESELF', 'c2lnLXNlbGY'), \
                ('@alice:fixture.example', 'ed25519:ALICESELF', '@bob:fixture.example', \
                 'ed25519:BOB1', 'c2lnLW9sZA');";
        // Alice replaces her master key, so the old row goes away with the
        // self-signature it made. She signs Bob's key again with new bytes.
        let last = "INSERT INTO e2e_cross_signing_keys VALUES \
                ('@alice:fixture.example', 'master', \
                 '{\"keys\":{\"ed25519:ALICE2\":\"RUZGQg\"},\"user_id\":\"@alice:fixture.example\"}', 21), \
                ('@alice:fixture.example', 'self_signing', \
                 '{\"keys\":{\"ed25519:ALICESELF\":\"U0VMRg\"},\"user_id\":\"@alice:fixture.example\"}', 12), \
                ('@bob:fixture.example', 'master', \
                 '{\"keys\":{\"ed25519:BOB1\":\"QkJC\"},\"user_id\":\"@bob:fixture.example\"}', 13); \
             INSERT INTO e2e_cross_signing_signatures VALUES \
                ('@alice:fixture.example', 'ed25519:ALICESELF', '@bob:fixture.example', \
                 'ed25519:BOB1', 'c2lnLW5ldw');";
        let Some((_a_dir, a, _b_dir, b)) = catch_up_and_fresh(initial, last, "cross_signing")
        else {
            eprintln!("skipped: set SPINDLE_SYNAPSE_TEST_POSTGRES");
            return;
        };
        let state = |store: &Arc<FjallStore>| {
            let devices = crate::devices::Devices::new(Arc::clone(store));
            [
                ("@alice:fixture.example", "master"),
                ("@alice:fixture.example", "self_signing"),
                ("@bob:fixture.example", "master"),
            ]
            .map(|(user, key_type)| devices.cross_signing_key(user, key_type).unwrap())
            .to_vec()
        };
        assert_eq!(state(&a), state(&b));
        let alice_master = state(&a)[0].clone().unwrap();
        let keys = alice_master["keys"].as_object().unwrap();
        assert!(keys.contains_key("ed25519:ALICE2"));
        assert!(!keys.contains_key("ed25519:ALICE1"));
        assert!(state(&a)[1].clone().unwrap()["signatures"].is_null());
        assert_eq!(
            state(&a)[2].clone().unwrap()["signatures"],
            json!({"@alice:fixture.example": {"ed25519:ALICESELF": "c2lnLW5ldw"}})
        );
    }

    #[test]
    fn a_catch_up_of_backups_matches_a_fresh_import() {
        let initial = "INSERT INTO e2e_room_keys_versions VALUES \
                ('@alice:fixture.example', 1, 'm.megolm_backup.v1', '{\"public_key\":\"pk1\"}', 0, 7), \
                ('@bob:fixture.example', 1, 'm.megolm_backup.v1', '{\"public_key\":\"pkB\"}', 0, 3); \
             INSERT INTO e2e_room_keys VALUES \
                ('@alice:fixture.example', '!one:fixture.example', 'S1', 1, 5, 1, FALSE, \
                 '{\"ciphertext\":\"aaa\"}'), \
                ('@alice:fixture.example', '!one:fixture.example', 'S2', 1, 0, 0, TRUE, \
                 '{\"ciphertext\":\"bbb\"}'), \
                ('@bob:fixture.example', '!two:fixture.example', 'T1', 1, 4, 2, FALSE, \
                 '{\"ciphertext\":\"ccc\"}');";
        // S1 improves in place, S3 joins version 1, version 2 opens, and
        // version 1 carries rotated auth data. The replacement rule takes
        // the better S1; the version rows overwrite as a whole.
        let last = "INSERT INTO e2e_room_keys_versions VALUES \
                ('@alice:fixture.example', 1, 'm.megolm_backup.v1', \
                 '{\"public_key\":\"pk1-rotated\"}', 0, 42), \
                ('@alice:fixture.example', 2, 'm.megolm_backup.v1', '{\"public_key\":\"pk2\"}', 0, 1), \
                ('@bob:fixture.example', 1, 'm.megolm_backup.v1', '{\"public_key\":\"pkB\"}', 0, 3); \
             INSERT INTO e2e_room_keys VALUES \
                ('@alice:fixture.example', '!one:fixture.example', 'S1', 1, 2, 1, FALSE, \
                 '{\"ciphertext\":\"aaa-better\"}'), \
                ('@alice:fixture.example', '!one:fixture.example', 'S2', 1, 0, 0, TRUE, \
                 '{\"ciphertext\":\"bbb\"}'), \
                ('@alice:fixture.example', '!two:fixture.example', 'S3', 1, 9, 0, FALSE, \
                 '{\"ciphertext\":\"ddd\"}'), \
                ('@alice:fixture.example', '!one:fixture.example', 'N1', 2, 0, 0, TRUE, \
                 '{\"ciphertext\":\"eee\"}'), \
                ('@bob:fixture.example', '!two:fixture.example', 'T1', 1, 4, 2, FALSE, \
                 '{\"ciphertext\":\"ccc\"}');";
        let Some((_a_dir, a, _b_dir, b)) = catch_up_and_fresh(initial, last, "backups") else {
            eprintln!("skipped: set SPINDLE_SYNAPSE_TEST_POSTGRES");
            return;
        };
        let state = |store: &Arc<FjallStore>| {
            let backups = crate::backups::Backups::new(Arc::clone(store));
            let versions = ["@alice:fixture.example", "@bob:fixture.example"]
                .map(|user| {
                    [1u64, 2]
                        .map(|version| {
                            backups
                                .version(user, version)
                                .unwrap()
                                .map(|info| (info.algorithm, info.auth_data, info.etag, info.count))
                        })
                        .to_vec()
                })
                .to_vec();
            let keys = [
                ("@alice:fixture.example", 1u64),
                ("@alice:fixture.example", 2),
                ("@bob:fixture.example", 1),
            ]
            .map(|(user, version)| backups.keys(user, version).unwrap())
            .to_vec();
            (versions, keys)
        };
        assert_eq!(state(&a), state(&b));
        let backups = crate::backups::Backups::new(Arc::clone(&a));
        let v1 = backups
            .version("@alice:fixture.example", 1)
            .unwrap()
            .unwrap();
        assert_eq!(v1.count, 3);
        assert_eq!(v1.etag, 42);
        let latest = backups
            .latest_version("@alice:fixture.example")
            .unwrap()
            .unwrap();
        assert_eq!(latest.version, 2);
        let v1_keys = backups.keys("@alice:fixture.example", 1).unwrap();
        assert_eq!(
            v1_keys["!one:fixture.example"]["sessions"]["S1"]["session_data"],
            json!({"ciphertext": "aaa-better"})
        );
    }

    #[test]
    fn pruning_backup_sessions_keeps_only_the_sessions_the_source_holds() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(FjallStore::open(dir.path()).unwrap());
        let backups = crate::backups::Backups::new(Arc::clone(&store));
        let user = "@alice:fixture.example";
        let data = json!({"first_message_index": 0, "forwarded_count": 0, "is_verified": true});
        for session in ["S1", "S2"] {
            backups.put_key(user, 1, "!one:x", session, &data).unwrap();
        }
        let wanted = BTreeSet::from([(user.to_owned(), 1, "!one:x".to_owned(), "S1".to_owned())]);
        prune_backup_sessions(&backups, &[(user.to_owned(), 1)], &wanted).unwrap();
        let held = backups.keys(user, 1).unwrap();
        assert!(held["!one:x"]["sessions"].get("S1").is_some());
        assert!(held["!one:x"]["sessions"].get("S2").is_none());
    }

    #[test]
    fn a_catch_up_of_backups_drops_sessions_the_source_deleted() {
        let initial = "INSERT INTO e2e_room_keys_versions VALUES \
                ('@alice:fixture.example', 1, 'm.megolm_backup.v1', '{\"public_key\":\"pk1\"}', 0, 7), \
                ('@alice:fixture.example', 2, 'm.megolm_backup.v1', '{\"public_key\":\"pk2\"}', 0, 2); \
             INSERT INTO e2e_room_keys VALUES \
                ('@alice:fixture.example', '!one:fixture.example', 'S1', 1, 5, 1, FALSE, \
                 '{\"ciphertext\":\"aaa\"}'), \
                ('@alice:fixture.example', '!one:fixture.example', 'S2', 1, 0, 0, TRUE, \
                 '{\"ciphertext\":\"bbb\"}'), \
                ('@alice:fixture.example', '!one:fixture.example', 'N1', 2, 0, 0, TRUE, \
                 '{\"ciphertext\":\"eee\"}');";
        // The source deleted S2 from version 1 and every key of version 2,
        // which stays listed as deleted.
        let last = "INSERT INTO e2e_room_keys_versions VALUES \
                ('@alice:fixture.example', 1, 'm.megolm_backup.v1', '{\"public_key\":\"pk1\"}', 0, 9), \
                ('@alice:fixture.example', 2, 'm.megolm_backup.v1', '{\"public_key\":\"pk2\"}', 1, 3); \
             INSERT INTO e2e_room_keys VALUES \
                ('@alice:fixture.example', '!one:fixture.example', 'S1', 1, 5, 1, FALSE, \
                 '{\"ciphertext\":\"aaa\"}');";
        let Some((_a_dir, a, _b_dir, b)) = catch_up_and_fresh(initial, last, "backups") else {
            eprintln!("skipped: set SPINDLE_SYNAPSE_TEST_POSTGRES");
            return;
        };
        let state = |store: &Arc<FjallStore>| {
            let backups = crate::backups::Backups::new(Arc::clone(store));
            let user = "@alice:fixture.example";
            (
                [1u64, 2].map(|version| {
                    backups
                        .version(user, version)
                        .unwrap()
                        .map(|info| (info.etag, info.count))
                }),
                [1u64, 2].map(|version| backups.keys(user, version).unwrap()),
            )
        };
        assert_eq!(state(&a), state(&b));
        let backups = crate::backups::Backups::new(Arc::clone(&a));
        let kept = backups.keys("@alice:fixture.example", 1).unwrap();
        assert!(kept["!one:fixture.example"]["sessions"].get("S2").is_none());
        assert!(
            backups
                .keys("@alice:fixture.example", 2)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn a_catch_up_of_account_data_matches_a_fresh_import() {
        let initial = "INSERT INTO account_data VALUES \
                ('@alice:fixture.example', 'org.example.theme', '{\"mode\":\"light\"}'); \
             INSERT INTO room_account_data VALUES \
                ('@alice:fixture.example', '!one:fixture.example', 'org.example.pin', '{\"n\":1}'); \
             INSERT INTO push_rules VALUES \
                ('@alice:fixture.example', 'global/room/!one:fixture.example', 3, 1, '[]', \
                 '[\"dont_notify\"]');";
        let last = "INSERT INTO account_data VALUES \
                ('@alice:fixture.example', 'org.example.theme', '{\"mode\":\"dark\"}'); \
             INSERT INTO room_account_data VALUES \
                ('@alice:fixture.example', '!one:fixture.example', 'org.example.pin', '{\"n\":1}'); \
             INSERT INTO push_rules VALUES \
                ('@alice:fixture.example', 'global/room/!one:fixture.example', 3, 1, '[]', \
                 '[\"notify\"]');";
        let Some((_a_dir, a, _b_dir, b)) = catch_up_and_fresh(initial, last, "account_data") else {
            eprintln!("skipped: set SPINDLE_SYNAPSE_TEST_POSTGRES");
            return;
        };
        let state = |store: &Arc<FjallStore>| {
            let data = crate::account_data::AccountData::new(Arc::clone(store));
            let user = "@alice:fixture.example";
            (
                data.get(user, "", "org.example.theme").unwrap(),
                data.get(user, "!one:fixture.example", "org.example.pin")
                    .unwrap(),
                data.get(user, "", crate::push_rules::TYPE).unwrap(),
            )
        };
        assert_eq!(state(&a), state(&b));
        assert_eq!(state(&a).0, Some(json!({"mode": "dark"})));
    }

    #[test]
    fn a_catch_up_of_pushers_matches_a_fresh_import() {
        let row = |pushkey: &str, name: &str| {
            format!(
                "('@alice:fixture.example', 'app', '{pushkey}', 'http', 'App', '{name}', '', \
                 'en', '{{}}', TRUE, NULL)"
            )
        };
        let initial = format!(
            "INSERT INTO pushers VALUES {}, {};",
            row("keep", "Phone"),
            row("gone", "Tablet")
        );
        let last = format!("INSERT INTO pushers VALUES {};", row("keep", "New phone"));
        let Some((_a_dir, a, _b_dir, b)) = catch_up_and_fresh(initial.as_str(), &last, "pushers")
        else {
            eprintln!("skipped: set SPINDLE_SYNAPSE_TEST_POSTGRES");
            return;
        };
        let state = |store: &Arc<FjallStore>| {
            crate::pushers::Pushers::new(Arc::clone(store))
                .list("@alice:fixture.example")
                .unwrap()
        };
        assert_eq!(state(&a), state(&b));
        assert_eq!(state(&a).len(), 1);
    }

    #[test]
    fn a_catch_up_of_the_directory_matches_a_fresh_import() {
        let initial = "INSERT INTO room_aliases VALUES \
                ('#a:fixture.example', '!one:fixture.example', '@alice:fixture.example'), \
                ('#b:fixture.example', '!one:fixture.example', '@alice:fixture.example'), \
                ('#c:fixture.example', '!two:fixture.example', '@bob:fixture.example'); \
             INSERT INTO rooms VALUES ('!one:fixture.example', TRUE), \
                ('!two:fixture.example', TRUE);";
        let last = "INSERT INTO room_aliases VALUES \
                ('#a:fixture.example', '!one:fixture.example', '@alice:fixture.example'), \
                ('#c:fixture.example', '!one:fixture.example', '@bob:fixture.example'); \
             INSERT INTO rooms VALUES ('!one:fixture.example', TRUE), \
                ('!two:fixture.example', FALSE);";
        let Some((_a_dir, a, _b_dir, b)) = catch_up_and_fresh(initial, last, "directory") else {
            eprintln!("skipped: set SPINDLE_SYNAPSE_TEST_POSTGRES");
            return;
        };
        let state = |store: &Arc<FjallStore>| {
            let directory = crate::directory::Directory::new(Arc::clone(store), FIXTURE_SERVER);
            (
                FIXTURE_ROOMS.map(|room| directory.for_room(room).unwrap()),
                directory.published().unwrap(),
            )
        };
        assert_eq!(state(&a), state(&b));
    }

    /// Without `PostgreSQL`: the removal step of a catch-up, the part the
    /// phases did not do before. The catch-up test lives inside each prune
    /// function, so a first run and a dry run remove nothing and a catch-up
    /// removes what the source dropped. The calls from `import_devices`,
    /// `import_pushers` and `import_directory` need a source snapshot, so
    /// only the gated equivalence tests reach them.
    #[test]
    fn a_catch_up_of_media_matches_a_fresh_import() {
        let initial = "INSERT INTO local_media_repository VALUES \
                ('aaaaa1', 'text/plain', 3, 'a.txt', '@alice:fixture.example', NULL, NULL, NULL, 1), \
                ('bbbbb2', 'text/plain', 3, 'b.txt', '@alice:fixture.example', NULL, NULL, NULL, 2), \
                ('ccccc3', 'text/plain', 3, 'c.txt', '@bob:fixture.example', NULL, NULL, NULL, 3);";
        // bbbbb2 is quarantined, ccccc3 is deleted, ddddd4 is uploaded.
        let last = "INSERT INTO local_media_repository VALUES \
                ('aaaaa1', 'text/plain', 3, 'a.txt', '@alice:fixture.example', NULL, NULL, NULL, 1), \
                ('bbbbb2', 'text/plain', 3, 'b.txt', '@alice:fixture.example', '@admin:fixture.example', NULL, NULL, 2), \
                ('ddddd4', 'text/plain', 3, 'd.txt', '@bob:fixture.example', NULL, NULL, NULL, 4);";
        let write_sources = |directory: &Path, ids: &[&str]| {
            for id in ids {
                let path = directory
                    .join("source_media/local_content")
                    .join(&id[0..2])
                    .join(&id[2..4]);
                std::fs::create_dir_all(&path).unwrap();
                std::fs::write(path.join(&id[4..]), &id.as_bytes()[0..3]).unwrap();
            }
        };
        let dir_a = tempfile::tempdir().unwrap();
        let a = Arc::new(FjallStore::open(dir_a.path()).unwrap());
        write_sources(dir_a.path(), &["aaaaa1", "bbbbb2", "ccccc3", "ddddd4"]);
        if run_fixture_phase(&a, dir_a.path(), initial, false, "media").is_none() {
            eprintln!("skipped: set SPINDLE_SYNAPSE_TEST_POSTGRES");
            return;
        }
        run_fixture_phase(&a, dir_a.path(), last, true, "media").unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let b = Arc::new(FjallStore::open(dir_b.path()).unwrap());
        write_sources(dir_b.path(), &["aaaaa1", "bbbbb2", "ccccc3", "ddddd4"]);
        run_fixture_phase(&b, dir_b.path(), last, false, "media").unwrap();
        let state = |store: &Arc<FjallStore>, directory: &Path| {
            let media = crate::media::Media::new(
                Arc::clone(store),
                crate::blobs::Blobs::Local {
                    root: directory.join("media"),
                },
                FIXTURE_SERVER,
            );
            media
                .records()
                .unwrap()
                .into_iter()
                .map(|(id, record)| {
                    (
                        id,
                        record.hash,
                        record.content_type,
                        record.filename,
                        record.size,
                        record.uploaded_by,
                    )
                })
                .collect::<Vec<_>>()
        };
        let ids: Vec<String> = state(&a, dir_a.path())
            .into_iter()
            .map(|row| row.0)
            .collect();
        assert_eq!(ids, ["aaaaa1", "ddddd4"]);
        assert_eq!(state(&a, dir_a.path()), state(&b, dir_b.path()));
    }

    /// A catch-up whose source row outlives its file stops instead of
    /// deleting the target copy: the database still offers the ID, so the run
    /// can neither keep it (a fresh run holds nothing) nor drop it (the file
    /// may be missing only here). Needs `PostgreSQL`; skips without it.
    #[test]
    fn a_catch_up_with_a_missing_media_file_fails_and_keeps_the_target_copy() {
        let rows = "INSERT INTO local_media_repository VALUES \
                ('aaaaa1', 'text/plain', 3, 'a.txt', '@alice:fixture.example', NULL, NULL, NULL, 1);";
        let directory = tempfile::tempdir().unwrap();
        let store = Arc::new(FjallStore::open(directory.path()).unwrap());
        let path = directory.path().join("source_media/local_content/aa/aa");
        std::fs::create_dir_all(&path).unwrap();
        std::fs::write(path.join("a1"), b"aaa").unwrap();
        if run_fixture_phase(&store, directory.path(), rows, false, "media").is_none() {
            eprintln!("skipped: set SPINDLE_SYNAPSE_TEST_POSTGRES");
            return;
        }
        std::fs::remove_file(path.join("a1")).unwrap();
        let error = try_fixture_phase(&store, directory.path(), rows, true, "media")
            .unwrap()
            .unwrap_err()
            .to_string();
        assert!(error.contains("aaaaa1"), "{error}");
        let media = crate::media::Media::new(
            Arc::clone(&store),
            crate::blobs::Blobs::Local {
                root: directory.path().join("media"),
            },
            FIXTURE_SERVER,
        );
        assert!(
            media.record("aaaaa1").unwrap().is_some(),
            "the target copy stands when the catch-up cannot verify the source file"
        );
    }

    #[test]
    fn a_catch_up_removes_what_the_source_dropped() {
        let directory = tempfile::tempdir().unwrap();
        let store = Arc::new(FjallStore::open(directory.path()).unwrap());
        let target = fixture_target(&store, directory.path());
        let user = "@alice:fixture.example";
        let users: BTreeSet<String> = [user.to_owned()].into();
        let first_run = fixture_options(directory.path(), false);
        let catch_up = fixture_options(directory.path(), true);
        let mut dry_catch_up = fixture_options(directory.path(), true);
        dry_catch_up.dry_run = true;

        let accounts = crate::accounts::Accounts::new(store.as_ref(), FIXTURE_SERVER);
        accounts.register_hashed("alice", "x").unwrap();
        accounts.put_device("alice", "KEEP", None).unwrap();
        accounts.put_device("alice", "GONE", None).unwrap();
        let known: BTreeSet<(String, String)> = [(user.to_owned(), "KEEP".to_owned())].into();
        let device_ids = || -> Vec<String> {
            let mut ids: Vec<String> = accounts
                .devices_of("alice")
                .unwrap()
                .into_iter()
                .map(|device| device.device_id)
                .collect();
            ids.sort();
            ids
        };
        for options in [&first_run, &dry_catch_up] {
            prune_devices(options, &accounts, &users, &known).unwrap();
            assert_eq!(device_ids(), ["GONE", "KEEP"]);
        }
        prune_devices(&catch_up, &accounts, &users, &known).unwrap();
        assert_eq!(device_ids(), ["KEEP"]);

        for pushkey in ["keep", "gone"] {
            target
                .pushers
                .set(
                    user,
                    "app",
                    pushkey,
                    &json!({"app_id": "app", "pushkey": pushkey}),
                )
                .unwrap();
        }
        let held: BTreeSet<(String, String, String)> =
            [(user.to_owned(), "app".to_owned(), "keep".to_owned())].into();
        for options in [&first_run, &dry_catch_up] {
            prune_pushers(options, &target.pushers, &users, &held).unwrap();
            assert!(target.pushers.holds(user, "app", "gone").unwrap());
        }
        prune_pushers(&catch_up, &target.pushers, &users, &held).unwrap();
        assert!(target.pushers.holds(user, "app", "keep").unwrap());
        assert!(!target.pushers.holds(user, "app", "gone").unwrap());

        let room = FIXTURE_ROOMS[0];
        let rooms: BTreeSet<String> = [room.to_owned()].into();
        let wanted: BTreeMap<String, String> =
            [("#keep:fixture.example".to_owned(), room.to_owned())].into();
        for alias in ["#keep:fixture.example", "#gone:fixture.example"] {
            target.directory.create(alias, room, user).unwrap();
        }
        target.directory.publish(room, "synapse-import").unwrap();
        for options in [&first_run, &dry_catch_up] {
            prune_aliases(options, &target.directory, &rooms, &wanted).unwrap();
            prune_published(options, &target.directory, &BTreeSet::new()).unwrap();
            assert_eq!(target.directory.for_room(room).unwrap().len(), 2);
            assert!(target.directory.is_published(room).unwrap());
        }
        prune_aliases(&catch_up, &target.directory, &rooms, &wanted).unwrap();
        prune_published(&catch_up, &target.directory, &BTreeSet::new()).unwrap();
        assert_eq!(
            target.directory.for_room(room).unwrap(),
            ["#keep:fixture.example"]
        );
        assert!(!target.directory.is_published(room).unwrap());
    }

    /// Without `PostgreSQL`: media that the source deleted or quarantined
    /// after an earlier run goes from the target in a catch-up. A first run
    /// and a dry run leave it alone.
    #[test]
    fn a_catch_up_removes_media_the_source_dropped() {
        let directory = tempfile::tempdir().unwrap();
        let store = Arc::new(FjallStore::open(directory.path()).unwrap());
        let target = fixture_target(&store, directory.path());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        for id in ["keep01", "gone02", "other03"] {
            let uploader = if id == "other03" {
                "@carol:fixture.example"
            } else {
                "@alice:fixture.example"
            };
            runtime
                .block_on(target.media.put_imported(
                    id,
                    id.as_bytes(),
                    "text/plain",
                    None,
                    uploader,
                ))
                .unwrap();
        }
        let users: BTreeSet<String> = ["@alice:fixture.example".to_owned()].into();
        let wanted: BTreeSet<String> = ["keep01".to_owned()].into();
        let ids = || -> Vec<String> {
            let mut ids: Vec<String> = target
                .media
                .records()
                .unwrap()
                .into_iter()
                .map(|(id, _)| id)
                .collect();
            ids.sort();
            ids
        };
        let first_run = fixture_options(directory.path(), false);
        let mut dry_catch_up = fixture_options(directory.path(), true);
        dry_catch_up.dry_run = true;
        for options in [&first_run, &dry_catch_up] {
            prune_media(options, &runtime, &target.media, &users, &wanted).unwrap();
            assert_eq!(ids(), ["gone02", "keep01", "other03"]);
        }
        // Carol is outside the scope of this run, so her upload stays.
        let mut catch_up = fixture_options(directory.path(), true);
        catch_up.only_users = Some(users.clone());
        prune_media(&catch_up, &runtime, &target.media, &users, &wanted).unwrap();
        assert_eq!(ids(), ["keep01", "other03"]);
    }

    /// Without `PostgreSQL`: a catch-up does not delete media the target
    /// quarantined or protected. Held media is evidence, so the run stops
    /// instead of destroying it in silence.
    #[test]
    fn a_catch_up_refuses_to_delete_held_media() {
        let directory = tempfile::tempdir().unwrap();
        let store = Arc::new(FjallStore::open(directory.path()).unwrap());
        let target = fixture_target(&store, directory.path());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        for id in ["held01", "kept02"] {
            runtime
                .block_on(target.media.put_imported(
                    id,
                    id.as_bytes(),
                    "text/plain",
                    None,
                    "@alice:fixture.example",
                ))
                .unwrap();
        }
        target
            .media
            .set_quarantine("held01", Some("@admin:fixture.example"))
            .unwrap();
        target
            .media
            .set_protected("kept02", Some("@admin:fixture.example"))
            .unwrap();
        let users: BTreeSet<String> = ["@alice:fixture.example".to_owned()].into();
        let catch_up = fixture_options(directory.path(), true);
        let error = prune_media(&catch_up, &runtime, &target.media, &users, &BTreeSet::new())
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("held01") || error.contains("kept02"),
            "{error}"
        );
        for id in ["held01", "kept02"] {
            assert!(
                target.media.record(id).unwrap().is_some(),
                "{id} stands: a catch-up never deletes held media"
            );
        }
    }

    /// Without `PostgreSQL`: the source moved an alias from one imported
    /// room to another. `create` refuses a taken name, so the catch-up must
    /// drop the old record first; a first run keeps refusing it.
    #[test]
    fn a_catch_up_moves_an_alias_to_the_room_the_source_names() {
        let directory = tempfile::tempdir().unwrap();
        let store = Arc::new(FjallStore::open(directory.path()).unwrap());
        let target = fixture_target(&store, directory.path());
        let (one, two) = (FIXTURE_ROOMS[0], FIXTURE_ROOMS[1]);
        let alias = "#c:fixture.example";
        let creator = "@bob:fixture.example";
        let rooms: BTreeSet<String> = [one.to_owned(), two.to_owned()].into();
        let wanted: BTreeMap<String, String> = [(alias.to_owned(), one.to_owned())].into();

        place_alias(&target.directory, alias, two, creator, false).unwrap();
        assert!(place_alias(&target.directory, alias, one, creator, false).is_err());
        assert_eq!(target.directory.for_room(two).unwrap(), [alias]);

        let catch_up = fixture_options(directory.path(), true);
        prune_aliases(&catch_up, &target.directory, &rooms, &wanted).unwrap();
        assert!(
            target.directory.for_room(two).unwrap().is_empty(),
            "the prune drops an alias the source moved to another room"
        );
        place_alias(&target.directory, alias, one, creator, true).unwrap();
        assert_eq!(target.directory.for_room(one).unwrap(), [alias]);
        assert!(target.directory.for_room(two).unwrap().is_empty());

        // An alias on a room the importer does not hold is replaced as well.
        place_alias(&target.directory, alias, two, "@eve:fixture.example", true).unwrap();
        assert_eq!(target.directory.for_room(two).unwrap(), [alias]);
        assert_eq!(
            target.directory.resolve(alias).unwrap().unwrap().created_by,
            "@eve:fixture.example"
        );
    }

    #[test]
    fn legacy_report_is_explicitly_unmanaged_and_not_a_completed_fence() {
        let mut value = serde_json::to_value(super::Report::default()).unwrap();
        let object = value.as_object_mut().unwrap();
        object.remove("notification_boundary_mode");
        object.remove("notification_boundary");
        let report: super::Report = serde_json::from_value(value).unwrap();
        assert_eq!(
            report.notification_boundary_mode,
            super::super::notifications::Mode::UnmanagedLegacy
        );
        assert!(report.notification_boundary.is_none());
    }

    #[test]
    fn notification_scope_binds_server_room_user_and_exclusion_policy() {
        let mut options = super::Options {
            server_name: "fixture.example".to_owned(),
            checkpoint: std::path::PathBuf::from("unused-fixture-checkpoint"),
            media_root: None,
            only_rooms: None,
            only_users: None,
            exclude_rooms: std::collections::BTreeMap::new(),
            dry_run: false,
            allow_nonempty: false,
            catch_up: false,
            signing_key: None,
            password_for: Box::new(|_| None),
        };
        let original = super::notification_scope(&options).unwrap();
        options.only_rooms = Some(["!one:fixture.example".to_owned()].into());
        assert_ne!(super::notification_scope(&options).unwrap(), original);
        options.only_rooms = None;
        options.only_users = Some(["@one:fixture.example".to_owned()].into());
        assert_ne!(super::notification_scope(&options).unwrap(), original);
        options.only_users = None;
        options
            .exclude_rooms
            .insert("!one:fixture.example".to_owned(), "operator".to_owned());
        assert_ne!(super::notification_scope(&options).unwrap(), original);
        options.exclude_rooms.clear();
        options.server_name = "other.example".to_owned();
        assert_ne!(super::notification_scope(&options).unwrap(), original);
    }

    use super::*;

    #[test]
    fn a_users_rules_land_before_the_defaults_with_their_switches() {
        let rules = vec![
            (
                "global/room/!a:example.org".to_owned(),
                3,
                "[]".to_owned(),
                r#"["dont_notify"]"#.to_owned(),
            ),
            (
                "global/content/hello".to_owned(),
                4,
                r#"[{"kind":"event_match","key":"content.body","pattern":"hello"}]"#.to_owned(),
                r#"["notify"]"#.to_owned(),
            ),
            (
                "global/override/.m.rule.suppress_notices".to_owned(),
                -1,
                "[]".to_owned(),
                r#"["notify"]"#.to_owned(),
            ),
            (
                "global/override/mine".to_owned(),
                5,
                r#"[{"kind":"event_match","key":"type","pattern":"m.call.invite"}]"#.to_owned(),
                r#"["notify"]"#.to_owned(),
            ),
        ];
        let enabled = vec![
            ("global/override/.m.rule.master".to_owned(), true),
            ("global/override/mine".to_owned(), true),
            ("global/room/!a:example.org".to_owned(), false),
            ("global/override/.m.rule.not_in_spindle".to_owned(), false),
        ];
        let (ruleset, outcome) = synapse_ruleset("@u:example.org", &rules, &enabled);
        assert_eq!(outcome.source, 4);
        assert_eq!(outcome.imported, 4);
        assert_eq!(ruleset["override"][0]["rule_id"], ".m.rule.master");
        assert_eq!(ruleset["override"][1]["rule_id"], "mine");
        assert_eq!(
            ruleset["override"][1]["conditions"][0]["pattern"],
            "m.call.invite"
        );
        assert_eq!(ruleset["room"][0]["rule_id"], "!a:example.org");
        assert_eq!(ruleset["room"][0]["enabled"], false);
        assert_eq!(ruleset["content"][0]["pattern"], "hello");
        let master = crate::push_rules::position(&ruleset, "override", ".m.rule.master")
            .expect("the master rule is a default");
        assert_eq!(ruleset["override"][master]["enabled"], true);
        let notices = crate::push_rules::position(&ruleset, "override", ".m.rule.suppress_notices")
            .expect("a default");
        assert_eq!(ruleset["override"][notices]["actions"], json!(["notify"]));
        assert_eq!(outcome.skipped.values().sum::<u64>(), 1);
    }

    #[test]
    fn local_means_the_whole_server_name_after_the_colon() {
        assert!(is_local("@a:reilly.asia", "reilly.asia"));
        assert!(!is_local("@a:notreilly.asia", "reilly.asia"));
        assert!(!is_local("@a:reilly.asia.evil", "reilly.asia"));
        assert_eq!(localpart("@a:reilly.asia"), "a");
    }

    #[test]
    fn only_an_accepted_current_outlier_requests_the_source_head_upfront() {
        let mut source = SourceRoom {
            room_id: "!source-head:example.org".to_owned(),
            events: vec![crate::import::SourceEvent {
                event_id: "$membership".to_owned(),
                event_type: "m.room.member".to_owned(),
                state_key: Some("@remote:example.org".to_owned()),
                prev_events: Vec::new(),
                depth: 1,
                stream_ordering: 1,
                outlier: false,
                rejected: false,
            }],
            current_state: StateMap::from([(
                ("m.room.member".to_owned(), "@remote:example.org".to_owned()),
                "$membership".to_owned(),
            )]),
            state_after_root: None,
            forward_extremities: Vec::new(),
        };
        assert!(!current_head_needs_source(&source));
        source.events[0].outlier = true;
        assert!(current_head_needs_source(&source));
        source.events[0].rejected = true;
        assert!(!current_head_needs_source(&source));
        source.events[0].rejected = false;
        source.current_state.clear();
        assert!(!current_head_needs_source(&source));
        source.current_state.insert(
            ("m.room.member".to_owned(), "@remote:example.org".to_owned()),
            "$unknown".to_owned(),
        );
        assert!(!current_head_needs_source(&source));
    }

    #[test]
    fn switching_from_a_dry_run_cannot_skip_real_writes() {
        let mut report = Report {
            dry_run: true,
            ..Report::default()
        };
        report.phases_done.insert("users".to_owned());
        report
            .rooms
            .insert("!r:example.org".to_owned(), RoomReport::default());
        report.validation = Some(Validation::default());
        report.prepare_mode(false);
        assert!(!report.dry_run);
        assert!(report.phases_done.is_empty());
        assert!(report.rooms.is_empty());
        assert!(report.validation.is_none());
    }

    #[test]
    fn a_checkpoint_in_the_same_mode_keeps_completed_phases() {
        let mut report = Report {
            dry_run: true,
            ..Report::default()
        };
        report.phases_done.insert("users".to_owned());
        report.prepare_mode(true);
        assert!(report.phases_done.contains("users"));
    }

    #[test]
    fn a_checkpoint_round_trips_and_replaces_atomically() {
        let directory = tempfile::tempdir().expect("a temporary directory");
        let path = directory.path().join("checkpoint.json");
        assert!(load_checkpoint(&path).expect("absent is fine").is_none());
        let mut report = Report::default();
        report.phases_done.insert("users".to_owned());
        report
            .rooms
            .insert("!r:x".to_owned(), RoomReport::default());
        save_checkpoint(&path, &report).expect("saved");
        report.phases_done.insert("devices".to_owned());
        save_checkpoint(&path, &report).expect("replaced");
        let loaded = load_checkpoint(&path).expect("read").expect("present");
        assert_eq!(loaded.phases_done.len(), 2);
        assert!(loaded.rooms.contains_key("!r:x"));
        assert!(!path.with_extension("tmp").exists());
    }
}

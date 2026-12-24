//! `spindle recover-synapse-rooms apply` (#1310): install the archived rooms
//! of a bundle that the target does not have.
//!
//! **Where the history comes from.** The bundle has digests and not the
//! history, so the restored source is read again. Each room is planned a
//! second time by the code that made the bundle, and has to give the same
//! evidence. Only then is it written, by the same importer, so the target
//! allocates its own positions and no row is copied from a temporary store.
//!
//! **Two passes.** The first reads the source and the target and decides
//! about every room. A source or a bundle that does not match ends the run
//! there, before a row is written. The second pass writes one room at a time.
//!
//! **The journal is in the store** ([`Row`]). The row goes in before the first
//! event of the room and is completed after the last check, so a run that was
//! cut short knows its own unfinished room from a room somebody else made.
//! The report file says what happened, and decides nothing.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use spindle_core::keys::{self, Keyspace, keyspace_prefix, room_prefix};
use spindle_store::{Durability, FjallStore, ReadView, Store, StoreError};

use super::{
    ArchiveHead, Bundle, Class, Error, FORMAT_VERSION, Footprint, Planner, RoomPlan,
    SourceIdentity, SourceManifest, Stop, WorkDirectory, digest_state, discover, identify,
    import_error, key_ring,
};
use crate::accounts::Accounts;
use crate::import::synapse::full;
use crate::import::synapse::postgres::Snapshot;
use crate::import::synapse::replay_cache::hex_lower;
use crate::import::synapse::room::{CHUNK, Replayed, RoomImport, RoomTarget};
use crate::rooms::Rooms;
use crate::rooms::recovered::Row;

/// What a report says it is, so that `--checkpoint` never replaces a file
/// that is something else, such as the bundle.
const REPORT_KIND: &str = "spindle-synapse-room-recovery";

/// Keyspaces with one user's record of a room. A row in one of them for a room
/// without a log is newer than the source, and says something the recovery
/// would overwrite.
const MEMBER_KEYSPACES: [Keyspace; 5] = [
    Keyspace::Membership,
    Keyspace::MemberHistory,
    Keyspace::PendingInvite,
    Keyspace::PendingKnock,
    Keyspace::Forgotten,
];

/// Keyspaces with a room's own rows, apart from the log and the metadata.
/// Without those two, a row here is a decision about the room (a block, a
/// purge) or the remains of one, and a person has to look at it.
const OWN_KEYSPACES: [Keyspace; 29] = [
    Keyspace::EventIndex,
    Keyspace::StateRoot,
    Keyspace::RoomStream,
    Keyspace::RoomStateDelta,
    Keyspace::RoomClassTransition,
    Keyspace::Relation,
    Keyspace::EventPosition,
    Keyspace::PositionMarker,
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
    Keyspace::PurgeWatermark,
    Keyspace::RoomBlock,
    Keyspace::PartialStateRoom,
    Keyspace::PartialStateResynced,
    Keyspace::OwedEvent,
    Keyspace::FederationGap,
    Keyspace::FederationGapEvent,
    Keyspace::FederationGapPosition,
    Keyspace::FederationGapSpan,
];

/// The part of [`OWN_KEYSPACES`] that a server derives from a log it holds.
/// A row here says that a server ran, and not that anybody did something.
const DERIVED_KEYSPACES: [Keyspace; 7] = [
    Keyspace::EventPosition,
    Keyspace::PositionMarker,
    Keyspace::CurrentState,
    Keyspace::ChainCheckpoint,
    Keyspace::SearchPosting,
    Keyspace::SearchVocab,
    Keyspace::SearchMarker,
];

/// What became of one room of the bundle.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// It passed every check and is not written yet. A report with this in it
    /// is from a run that did not end.
    Pending,
    /// This run completed it.
    Installed,
    /// An earlier run completed it. Nothing was read or changed.
    AlreadyApplied,
    /// The target has the room. Unchanged.
    NeedsCoalescing,
    /// The target or the room refuses the recovery; the reason says why.
    /// Unchanged.
    Conflict,
    /// The bundle does not class it as archived.
    NotArchived,
}

/// One room in the report.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct RoomOutcome {
    pub outcome: Outcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The room was begun by an earlier run.
    pub resumed: bool,
    /// Events in the room's timeline.
    pub events: u64,
    /// Local users of the room with no account here. None is created.
    pub missing_users: Vec<String>,
    /// Local users of the room whose account here is deactivated. None is
    /// reactivated.
    pub deactivated_users: Vec<String>,
}

/// The private report `apply` writes to its checkpoint file.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Report {
    pub kind: String,
    pub format_version: u32,
    pub spindle_version: String,
    /// The source as this run saw it.
    pub source: SourceIdentity,
    pub rooms: BTreeMap<String, RoomOutcome>,
}

impl Report {
    /// How many rooms had `outcome`.
    #[must_use]
    pub fn count(&self, outcome: Outcome) -> usize {
        self.rooms
            .values()
            .filter(|room| room.outcome == outcome)
            .count()
    }

    /// How many users the lists that `which` picks name, each once.
    #[must_use]
    pub fn users(&self, which: impl Fn(&RoomOutcome) -> &[String]) -> usize {
        self.rooms
            .values()
            .flat_map(which)
            .collect::<BTreeSet<_>>()
            .len()
    }
}

/// Where a run is. An observer that returns an error stops the run there, as
/// a crash at that point would.
pub enum Stage<'a> {
    /// Every room is decided and nothing is written.
    Checked(&'a Report),
    /// A batch of events of one room is written.
    Batch,
    /// One room is complete.
    Completed(&'a Report),
}

/// What a run is made of. The store must be open in this process only, which
/// `FjallStore` itself ensures.
pub struct Apply<'a, 'snapshot> {
    pub bundle: &'a Bundle,
    /// Names the restored source, which can be another restore than the one
    /// that was planned.
    pub manifest: &'a SourceManifest,
    /// The `server.name` of the target.
    pub server_name: &'a str,
    pub signing_key: Option<&'a str>,
    pub snapshot: &'a mut Snapshot<'snapshot>,
    pub store: &'a Arc<FjallStore>,
    /// Where the private temporary directory goes.
    pub work_parent: &'a Path,
    /// Events written together; `None` for the importer's own number.
    pub batch: Option<usize>,
}

/// Parse a bundle.
///
/// # Errors
///
/// Returns [`Error`] naming the place that is wrong, never its contents.
pub fn parse_bundle(text: &str) -> Result<Bundle, Error> {
    let bundle: Bundle = serde_json::from_str(text).map_err(|error| {
        Error(format!(
            "the bundle is not valid at line {} column {}",
            error.line(),
            error.column()
        ))
    })?;
    if bundle.format_version != FORMAT_VERSION {
        return Err(Error(format!(
            "the bundle has format_version {}; this build reads {FORMAT_VERSION}",
            bundle.format_version
        )));
    }
    let rooms: BTreeSet<&str> = bundle
        .rooms
        .iter()
        .map(|room| room.room_id.as_str())
        .collect();
    if rooms.len() != bundle.rooms.len() {
        return Err(Error::new("the bundle names a room twice"));
    }
    Ok(bundle)
}

/// Refuse a report path that holds anything but an earlier report.
///
/// # Errors
///
/// Returns [`Error`] if it does, or cannot be read.
pub fn check_report_path(path: &Path) -> Result<(), Error> {
    let bytes = match std::fs::read(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(Error::io("cannot use the checkpoint path", &error)),
        Ok(bytes) => bytes,
    };
    match serde_json::from_slice::<Report>(&bytes) {
        Ok(report) if report.kind == REPORT_KIND => Ok(()),
        _ => Err(Error::new(
            "the checkpoint path holds a file that is not a report of this command",
        )),
    }
}

/// Write the report, readable by its owner only, over an earlier one.
///
/// # Errors
///
/// Returns [`Error`] if the file cannot be written.
pub fn write_report(path: &Path, report: &Report) -> Result<(), Error> {
    super::write_private(path, report, "the report", || check_report_path(path))
}

/// The parts of a plan that the source decides. The importer's own counters
/// are left out: they can change with the version of Spindle, and the room
/// they count does not.
fn evidence(plan: &RoomPlan) -> Result<String, Error> {
    let replay = plan.replay.as_ref().map(|replay| {
        (
            &replay.forward_extremities,
            &replay.head_source,
            &replay.head_state,
            &replay.log_order_sha256,
            replay.report.imported_events,
        )
    });
    let bytes = serde_json::to_vec(&(
        (&plan.room_id, &plan.room_version, &plan.create_event),
        (plan.class, &plan.events, &plan.rejections),
        (&plan.local_members, &plan.custody),
        replay,
    ))
    .map_err(|_| Error::new("the evidence of a room cannot be digested"))?;
    Ok(hex_lower(&Sha256::digest(&bytes)))
}

fn unreadable(_: StoreError) -> Error {
    Error::new("cannot read the target store")
}

fn unwritable(_: StoreError) -> Error {
    Error::new("cannot write the target store")
}

/// A room error names events and rooms, so only the fact is kept.
fn room_unreadable(_: crate::rooms::RoomError) -> Error {
    Error::new("cannot read a room of the target store")
}

fn mismatch() -> Error {
    Error::new(
        "a room in the source is not the room the bundle describes; \
         nothing was written in this run",
    )
}

fn any_row(store: &FjallStore, keyspace: Keyspace, room_id: &str) -> Result<bool, Error> {
    // The first row answers, so a large room is not read.
    let prefix = room_prefix(keyspace, room_id);
    let mut end = prefix.clone();
    end.extend_from_slice(&[0xff; 9]);
    if store.get(&prefix).map_err(unreadable)?.is_some() {
        return Ok(true);
    }
    Ok(store
        .last_before(&prefix, &end)
        .map_err(unreadable)?
        .is_some())
}

/// Why the target refuses a room no recovery has begun.
fn occupied(
    store: &FjallStore,
    room_id: &str,
    recorded: &BTreeSet<String>,
) -> Result<Option<(Outcome, &'static str)>, Error> {
    for keyspace in [Keyspace::Log, Keyspace::RoomMeta] {
        if any_row(store, keyspace, room_id)? {
            return Ok(Some((
                Outcome::NeedsCoalescing,
                "the target already has the room",
            )));
        }
    }
    if recorded.contains(room_id) {
        return Ok(Some((
            Outcome::Conflict,
            "the target has an invite, a knock, a membership or a forgotten mark for the room",
        )));
    }
    for keyspace in OWN_KEYSPACES {
        if any_row(store, keyspace, room_id)? {
            return Ok(Some((
                Outcome::Conflict,
                "the target has other rows of the room, such as a block or a purge",
            )));
        }
    }
    Ok(None)
}

/// The rooms of `wanted` that a row of `keyspaces` names, for any user: a user
/// the source does not know can have an invite here.
fn recorded_rooms(
    store: &FjallStore,
    keyspaces: &[Keyspace],
    wanted: &BTreeSet<&str>,
) -> Result<BTreeSet<String>, Error> {
    let mut found = BTreeSet::new();
    for keyspace in keyspaces {
        store
            .visit_prefix(&keyspace_prefix(*keyspace), &mut |key, _| {
                if let Some(room_id) = keys::room_of_any_user(key)
                    && wanted.contains(room_id)
                {
                    found.insert(room_id.to_owned());
                }
                Ok(())
            })
            .map_err(unreadable)?;
    }
    Ok(found)
}

/// Whether an unfinished room holds anything its recovery did not put there.
///
/// A server that ran in between can have let somebody use the room, and an
/// administrator block, purge or delete it. `held` is the log as it is now;
/// `footprint` and `plan` say what the finished room has.
fn changed(
    store: &FjallStore,
    plan: &RoomPlan,
    row: &Row,
    footprint: &Footprint,
    held: &[String],
) -> Result<bool, Error> {
    // An event moves the row in its own batch, so a row that moved beside an
    // empty log is a log that somebody removed.
    if !footprint.order.starts_with(held) || (held.is_empty() && row.through > row.after) {
        return Ok(true);
    }
    let room_id = plan.room_id.as_str();
    let replayed = plan.replay.as_ref().map(|replay| &replay.store_rows);
    for keyspace in OWN_KEYSPACES {
        let ours = DERIVED_KEYSPACES.contains(&keyspace)
            || replayed.is_some_and(|rows| rows.contains_key(&format!("{keyspace:?}")));
        if !ours && any_row(store, keyspace, room_id)? {
            return Ok(true);
        }
    }
    let mut foreign = false;
    for keyspace in MEMBER_KEYSPACES {
        store
            .visit_prefix(&keyspace_prefix(keyspace), &mut |key, _| {
                if keys::room_of_any_user(key) == Some(room_id) {
                    // The user is the first framed part, where a room key has
                    // its room.
                    let user = keys::room_from_prefixed(key).unwrap_or_default();
                    foreign |= !match keyspace {
                        Keyspace::Membership | Keyspace::MemberHistory => {
                            footprint.members.contains(user)
                        }
                        Keyspace::Forgotten => plan
                            .local_members
                            .iter()
                            .any(|member| member.forgotten && member.user_id == user),
                        _ => false,
                    };
                }
                Ok(())
            })
            .map_err(unreadable)?;
    }
    Ok(foreign)
}

/// A room the first pass cleared for writing.
struct Cleared<'a> {
    plan: &'a RoomPlan,
    row: Option<Row>,
    evidence: String,
}

impl Apply<'_, '_> {
    /// Check every room, then install the ones that pass.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] when the source, the bundle and the target do not
    /// belong together, a read or a write fails, or `observe` stops the run. A
    /// room that only cannot be installed is not an error: it is in the report.
    pub fn run(
        self,
        observe: &mut dyn FnMut(Stage<'_>) -> Result<(), Error>,
    ) -> Result<Report, Error> {
        let bundle = self.bundle;
        let source = identify(self.manifest, self.snapshot)?;
        // Not the system identifier: each restore of a dump has its own. The
        // digests of the rooms, below, are what recognises the source.
        if bundle.source.server_name != source.server_name
            || bundle.source.max_stream_ordering != source.max_stream_ordering
        {
            return Err(Error::new(
                "the bundle was planned from another source than the manifest names",
            ));
        }
        if self.server_name != source.server_name {
            return Err(Error::new(
                "the target has another server name than the source",
            ));
        }

        let keys = key_ring(self.manifest, self.signing_key, self.snapshot)?;
        let work = WorkDirectory::create(self.work_parent, false)?;
        let mut run = Run {
            planner: Planner {
                snapshot: self.snapshot,
                server_name: self.server_name,
                keys: &keys,
                work: &work.path,
                footprint: None,
            },
            store: self.store,
            rooms: None,
            batch: self.batch.unwrap_or(CHUNK).max(1),
        };

        let wanted: BTreeSet<&str> = bundle
            .rooms
            .iter()
            .map(|room| room.room_id.as_str())
            .collect();
        let recorded = recorded_rooms(self.store, &MEMBER_KEYSPACES, &wanted)?;
        let mut report = Report {
            kind: REPORT_KIND.to_owned(),
            format_version: FORMAT_VERSION,
            spindle_version: crate::VERSION.to_owned(),
            source,
            rooms: BTreeMap::new(),
        };
        let mut cleared = Vec::new();
        for (index, plan) in bundle.rooms.iter().enumerate() {
            let row = Row::read(self.store.as_ref(), &plan.room_id).map_err(unreadable)?;
            let evidence = evidence(plan)?;
            let refusal = run.check(plan, row.as_ref(), &evidence, &recorded)?;
            let mut outcome = run.describe(plan)?;
            outcome.resumed = row.as_ref().is_some_and(|row| !row.complete);
            if let Some((what, reason)) = refusal {
                outcome.outcome = what;
                outcome.reason = reason.map(str::to_owned);
            } else {
                cleared.push(Cleared {
                    plan,
                    row,
                    evidence,
                });
            }
            report.rooms.insert(plan.room_id.clone(), outcome);
            eprintln!("recovery check: {}/{} rooms", index + 1, bundle.rooms.len());
        }
        observe(Stage::Checked(&report))?;

        let total = cleared.len();
        for (index, room) in cleared.into_iter().enumerate() {
            let room_id = room.plan.room_id.clone();
            run.install(room, observe)?;
            if let Some(entry) = report.rooms.get_mut(&room_id) {
                entry.outcome = Outcome::Installed;
            }
            eprintln!("recovery apply: {}/{total} rooms", index + 1);
            observe(Stage::Completed(&report))?;
        }
        Ok(report)
    }
}

type Refusal = (Outcome, Option<&'static str>);

struct Run<'a, 'snapshot> {
    planner: Planner<'a, 'snapshot>,
    store: &'a Arc<FjallStore>,
    /// Opened at the first room that needs it. Opening can complete an index
    /// of an old store, and a run that installs nothing changes nothing.
    rooms: Option<Rooms>,
    batch: usize,
}

impl Run<'_, '_> {
    fn rooms(&mut self) -> Result<&Rooms, Error> {
        if self.rooms.is_none() {
            let rooms = Rooms::try_with_metrics(
                Arc::clone(self.store),
                self.planner.server_name,
                Arc::default(),
            )
            .map_err(unreadable)?;
            self.rooms = Some(rooms);
        }
        self.rooms
            .as_ref()
            .ok_or_else(|| Error::new("cannot open the target rooms"))
    }

    /// Decide about one room, writing nothing: `None` to install it.
    fn check(
        &mut self,
        plan: &RoomPlan,
        row: Option<&Row>,
        evidence: &str,
        recorded: &BTreeSet<String>,
    ) -> Result<Option<Refusal>, Error> {
        let conflict = |reason| Ok(Some((Outcome::Conflict, Some(reason))));
        if let Some(row) = row {
            if row.evidence_sha256 != evidence {
                return conflict("an earlier recovery of the room used other evidence");
            }
            if row.complete {
                return Ok(Some((Outcome::AlreadyApplied, None)));
            }
        }
        // Counts and digests of every room, also of one that is not replayed:
        // together they are what shows that this is the planned source.
        let rows = self.planner.event_rows(&plan.room_id)?;
        if self.planner.digest(&rows, |_| false)?.0 != plan.events {
            return Err(mismatch());
        }
        if plan.class != Class::Archived {
            return Ok(Some((Outcome::NotArchived, None)));
        }
        if row.is_none()
            && let Some((outcome, reason)) = occupied(self.store, &plan.room_id, recorded)?
        {
            return Ok(Some((outcome, Some(reason))));
        }

        let facts = discover(
            self.planner.snapshot,
            self.planner.server_name,
            Some(std::slice::from_ref(&plan.room_id)),
        )
        .map_err(import_error)?
        .pop();
        self.planner.footprint = Some(Footprint::default());
        let again = self.planner.room(&plan.room_id, facts)?;
        let footprint = self.planner.footprint.take().unwrap_or_default();
        if self::evidence(&again)? != evidence {
            return Err(mismatch());
        }
        if footprint.live_member {
            // The timeline holds an open invite, or a join that only an event
            // outside the timeline ended. Written, it would be live.
            return conflict(
                "a local user would be joined, invited or knocking after the recovery",
            );
        }
        for event_id in &footprint.event_ids {
            let owner = self
                .store
                .get(&keys::event_room(event_id))
                .map_err(unreadable)?;
            if owner.is_some_and(|owner| row.is_none() || owner != plan.room_id.as_bytes()) {
                return conflict("the target holds an event of the room under another room");
            }
        }
        if let Some(row) = row {
            let rooms = self.rooms()?;
            let held = rooms
                .imported_log_order(&plan.room_id)
                .map_err(room_unreadable)?;
            rooms.release_imported_room(&plan.room_id);
            if changed(self.store, &again, row, &footprint, &held)? {
                return conflict("the room changed after its recovery was interrupted");
            }
        }
        Ok(None)
    }

    /// The room's entry in the report, with the accounts it would need.
    fn describe(&self, plan: &RoomPlan) -> Result<RoomOutcome, Error> {
        let accounts = Accounts::new(self.store.as_ref(), self.planner.server_name);
        let (mut missing_users, mut deactivated_users) = (Vec::new(), Vec::new());
        for member in &plan.local_members {
            let localpart = member
                .user_id
                .strip_prefix('@')
                .and_then(|rest| rest.split(':').next())
                .unwrap_or_default();
            match accounts
                .account(localpart)
                .map_err(|_| Error::new("cannot read an account of the target store"))?
            {
                None => missing_users.push(member.user_id.clone()),
                Some(account) if account.deactivated => {
                    deactivated_users.push(member.user_id.clone());
                }
                Some(_) => {}
            }
        }
        Ok(RoomOutcome {
            outcome: Outcome::Pending,
            reason: None,
            resumed: false,
            events: plan
                .replay
                .as_ref()
                .map_or(0, |replay| replay.report.imported_events),
            missing_users,
            deactivated_users,
        })
    }

    /// Write one room that passed [`Self::check`], and prove it.
    fn install(
        &mut self,
        room: Cleared<'_>,
        observe: &mut dyn FnMut(Stage<'_>) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let room_id = room.plan.room_id.as_str();
        let rooms = self.rooms()?;
        let after = rooms.stream_position();
        let row = room.row.unwrap_or(Row {
            evidence_sha256: room.evidence,
            after,
            through: after,
            complete: false,
        });
        rooms.begin_recovery(room_id, row).map_err(unwritable)?;

        let version = room.plan.room_version.as_deref().unwrap_or("1");
        let stopped = |stop| match stop {
            Stop::Fatal(error) => error,
            Stop::Review(_) => mismatch(),
        };
        let (source, _) = self
            .planner
            .source_room(room_id, version)
            .map_err(stopped)?;
        let batch = self.batch;
        self.rooms()?;
        let Some(rooms) = &self.rooms else {
            return Err(Error::new("cannot open the target rooms"));
        };
        let mut halted = None;
        let replayed = RoomImport {
            snapshot: &mut *self.planner.snapshot,
            target: RoomTarget {
                store: self.store.as_ref(),
                rooms,
            },
            server_name: self.planner.server_name,
            keys: Some(self.planner.keys),
            spool_parent: self.planner.work,
            cache_directory: None,
            dry_run: false,
            log_ids: false,
            batch,
            after_batch: &mut || {
                observe(Stage::Batch).map_err(|error| {
                    halted = Some(error);
                    full::Error::Write(String::new())
                })
            },
        }
        .run(&source, version, &mut |_| false, &|_| {});
        if let Some(error) = halted {
            return Err(error);
        }
        if !matches!(replayed.map_err(import_error)?, Replayed::Imported(_)) {
            return Err(Error::new("a room that passed its checks was not imported"));
        }

        for member in &room.plan.local_members {
            if let Some(head) = &member.archive_head {
                prove(rooms, room.plan, head)?;
            }
            if member.forgotten {
                rooms
                    .forget(&member.user_id, room_id)
                    .map_err(|_| Error::new("cannot write a forgotten mark"))?;
            }
        }
        rooms.release_imported_room(room_id);
        RoomTarget {
            store: self.store.as_ref(),
            rooms,
        }
        .sync()
        .map_err(import_error)?;
        // As the events moved it.
        let row = Row::read(self.store.as_ref(), room_id)
            .map_err(unreadable)?
            .ok_or_else(|| Error::new("the journal of a room is gone"))?;
        let record = Row {
            complete: true,
            ..row
        }
        .record(room_id)
        .map_err(unwritable)?;
        Store::commit(self.store.as_ref(), &[record], Durability::Strict).map_err(unwritable)
    }
}

/// Read a departure back from the target: where the bundle has it, and
/// with the state the bundle has for it.
fn prove(rooms: &Rooms, plan: &RoomPlan, head: &ArchiveHead) -> Result<(), Error> {
    let found = rooms
        .imported_state_after(&plan.room_id, &head.event_id)
        .map_err(room_unreadable)?;
    let expected = match &plan.replay {
        Some(replay) if head.merged_into_room_head => &replay.head_state,
        _ => &head.state,
    };
    if found.is_some_and(|(position, state)| {
        position == head.position && digest_state(&state) == *expected
    }) {
        Ok(())
    } else {
        Err(Error::new(
            "a room in the target does not have the archive heads of the bundle; \
             it stays marked as unfinished",
        ))
    }
}

//! One room from Synapse into a store: replay, check, write.
//!
//! The full import and the departed-room recovery both take a room through
//! [`RoomImport`]. It is given a [`RoomTarget`], which reaches the rooms and
//! nothing else, so neither caller can write an account, a device or a key
//! from here.

use std::collections::{BTreeSet, HashMap};
use std::path::Path;

use serde_json::Value;
use spindle_store::{FjallStore, Store};

use super::full::{Error, REJECTION_POLICY_VERSION, RoomReport, SlotDivergence, write_error};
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
use crate::rooms::Rooms;

/// How many planned events are read and written together.
pub(super) const CHUNK: usize = 2_000;

/// The only handles a room is written through.
#[derive(Clone, Copy)]
pub(super) struct RoomTarget<'a> {
    pub store: &'a FjallStore,
    pub rooms: &'a Rooms,
}

impl RoomTarget<'_> {
    pub fn sync(&self) -> Result<(), Error> {
        Store::sync(self.store, spindle_store::Durability::Strict).map_err(write_error)
    }
}

/// What the source says about one room before anything is replayed.
pub(super) struct RoomFacts {
    pub room_id: String,
    /// `None` when Synapse recorded no version, which means version 1.
    pub version: Option<String>,
    pub source_events: u64,
    /// Local users the current state has joined.
    pub local_joined: u64,
}

/// The rooms the source holds, in order: all of them, or the named ones.
pub(super) fn discover(
    snapshot: &mut Snapshot<'_>,
    server_name: &str,
    only: Option<&[String]>,
) -> Result<Vec<RoomFacts>, Error> {
    let rows = snapshot.query(
        "SELECT room.room_id, room.room_version, \
                (SELECT count(*) FROM events WHERE events.room_id = room.room_id), \
                (SELECT count(*) FROM current_state_events AS state \
                   INNER JOIN room_memberships AS member ON member.event_id = state.event_id \
                  WHERE state.room_id = room.room_id AND state.type = 'm.room.member' \
                    AND right(state.state_key, length($1) + 1) = ':' || $1 \
                    AND member.membership = 'join') \
         FROM rooms AS room \
         WHERE $2::text[] IS NULL OR room.room_id = ANY($2) ORDER BY room.room_id",
        &[&server_name, &only],
    )?;
    Ok(rows
        .into_iter()
        .map(|row| RoomFacts {
            room_id: row.get(0),
            version: row.get(1),
            source_events: u64::try_from(row.get::<_, i64>(2)).unwrap_or(0),
            local_joined: u64::try_from(row.get::<_, i64>(3)).unwrap_or(0),
        })
        .collect())
}

/// Why this build cannot hold a room of `version`, if it cannot.
pub(super) fn version_refusal(version: &str) -> Option<String> {
    (!crate::surface::supports_room_version(version)).then(|| {
        format!(
            "room version {version} is not supported by this build (supported: {}); \
             v1 is #456, v6 to v9 are #562",
            crate::surface::ROOM_VERSIONS.join(", ")
        )
    })
}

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
    /// Whether the replay may print the room's and its events' IDs.
    log_ids: bool,
}

impl SourceState for SnapshotSource<'_, '_> {
    fn may_log_ids(&self) -> bool {
        self.log_ids
    }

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
        if self.log_ids && total > 10_000 {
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

/// Index a written room's events for cached Synapse pagination tokens.
pub(super) fn index_positions(
    snapshot: &mut Snapshot<'_>,
    rooms: &Rooms,
    room_id: &str,
    expected: u64,
) -> Result<usize, Error> {
    let rows = snapshot.query(
        "SELECT stream_ordering, depth, event_id FROM events WHERE room_id = $1",
        &[&room_id],
    )?;
    let positions: Vec<(i64, i64, String)> = rows
        .iter()
        .map(|row| (row.get(0), row.get(1), row.get(2)))
        .collect();
    let count = rooms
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
pub(super) fn source_system_identifier(snapshot: &mut Snapshot<'_>) -> Result<String, String> {
    let rows = snapshot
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
pub(super) fn source_redactions(
    snapshot: &mut Snapshot<'_>,
    room_id: &str,
) -> Result<BTreeSet<String>, Error> {
    Ok(snapshot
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

/// What became of one room.
pub(super) enum Replayed {
    /// Not written, and why.
    Excluded(String),
    /// The caller's `defer` asked for the room to wait. Nothing is written.
    Deferred,
    /// Checked and, unless a dry run, written.
    Imported(Box<RoomReport>),
}

/// The replay, the checks and the write of one room.
pub(super) struct RoomImport<'a, 'snapshot> {
    pub snapshot: &'a mut Snapshot<'snapshot>,
    pub target: RoomTarget<'a>,
    pub server_name: &'a str,
    /// Every server key Synapse holds, for the signature check.
    pub keys: Option<&'a KeyRing>,
    /// Where the disposable replay spool goes.
    pub spool_parent: &'a Path,
    /// Where replay caches are kept for a later run. `None` keeps none.
    pub cache_directory: Option<&'a Path>,
    pub dry_run: bool,
    /// Whether progress lines, which name rooms and events, may be printed.
    pub log_ids: bool,
    /// How many events are written together, [`CHUNK`] outside a test.
    pub batch: usize,
    /// Called after each written batch. An error stops the room there, and a
    /// later run of the same room continues from it.
    pub after_batch: &'a mut dyn FnMut() -> Result<(), Error>,
}

impl RoomImport<'_, '_> {
    fn log(&self, line: impl FnOnce() -> String) {
        if self.log_ids {
            eprintln!("{}", line());
        }
    }

    /// Replay `source`, compare it with its current state, check every body
    /// and signature, and write it to the target.
    ///
    /// `defer` sees the replay before anything is written, and may put the
    /// room off. The report's `seconds` are left to the caller.
    #[allow(clippy::too_many_lines)]
    pub fn run(
        &mut self,
        source: &SourceRoom,
        version: &str,
        defer: &mut dyn FnMut(&RoomReport) -> bool,
        progress: &dyn Fn(&str),
    ) -> Result<Replayed, Error> {
        let room_id = source.room_id.as_str();
        let mut room_report = RoomReport {
            rejection_policy_version: REJECTION_POLICY_VERSION,
            version: version.to_owned(),
            source_events: source.events.len() as u64,
            state_slots: source.current_state.len() as u64,
            source_redactions: Some(source_redactions(self.snapshot, room_id)?),
            ..RoomReport::default()
        };

        // Replay before touching the destination. Supplied snapshots go to a
        // private disposable store; retaining every historical version of a
        // 50,000-member state in RAM exhausted the real migration's reserve.
        let mut spool = ReplaySpool::new(self.spool_parent).map_err(write_error)?;
        let mut auth_engine = match RoomResolver::load(self.snapshot, room_id, version) {
            Ok(resolver) => resolver,
            Err(error) => {
                return Ok(Replayed::Excluded(format!(
                    "no resolver for the room: {error}"
                )));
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
        let stamp = match self.cache_directory {
            None => None,
            Some(directory) => match source_system_identifier(self.snapshot) {
                Ok(identifier) => Some((
                    directory,
                    replay_cache_file::Stamp::of(&identifier, self.server_name, version, source),
                )),
                Err(error) => {
                    self.log(|| {
                        format!("replay cache: room={room_id} the source has no stamp: {error}")
                    });
                    None
                }
            },
        };
        let mut cache = stamp
            .as_ref()
            .map_or_else(ReplayCache::default, |(directory, stamp)| {
                replay_cache_file::load(directory, stamp)
            });
        let source_head = current_head_needs_source(source);
        if source_head {
            self.log(|| format!("replay: room={room_id} source_head=accepted_current_outlier"));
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
                log_ids: self.log_ids,
            };
            replay_resolving(source, &mut lookup, source_head)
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
                log_ids: self.log_ids,
            };
            resolved = replay_resolving(source, &mut lookup, true);
        }
        self.log(|| {
            format!(
                "replay: room={room_id} reused_from_earlier_passes={}",
                cache.hits
            )
        });
        // The replay of the room is done; keep what it learned for a
        // later run of this room (ADR 0007). A failed write costs that
        // run its head start and nothing else, so it is logged, never
        // raised.
        if let Some((directory, stamp)) = &stamp
            && let Err(error) = replay_cache_file::save(directory, stamp, &cache)
        {
            self.log(|| format!("replay cache: room={room_id} not kept: {error}"));
        }
        room_report.compat_user_ids = auth_engine.stand_ins.iter().cloned().collect();
        drop(auth_engine);
        let resolved = match resolved {
            Ok(resolved) => resolved,
            Err(error) => {
                return Ok(Replayed::Excluded(format!("cannot be replayed: {error}")));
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
        if defer(&room_report) {
            return Ok(Replayed::Deferred);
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
            return Ok(Replayed::Excluded(reason));
        }

        let plan = plan_resolving(source).map_err(|error| Error::Write(error.to_string()))?;
        let rules = ruma::RoomVersionId::try_from(version)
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
            for (index, chunk) in plan.steps.chunks(self.batch).enumerate() {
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
                    let verdict = match (self.keys, &rules) {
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
                if self.dry_run {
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
                    log_ids: self.log_ids,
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
                (self.after_batch)()?;
                if plan.steps.len() > CHUNK * 5 && (index + 1) % 25 == 0 {
                    progress(&format!(
                        "{room_id} events={}/{} bytes={}",
                        (index + 1) * self.batch,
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
                if !self.dry_run {
                    room_report.retained_auth_pdus +=
                        self.target
                            .rooms
                            .persist_imported_auth_pdus(room_id, &bodies)
                            .map_err(write_error)? as u64;
                }
            }
            if self.dry_run {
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
                room_report.pagination_positions = index_positions(
                    self.snapshot,
                    self.target.rooms,
                    room_id,
                    room_report.imported_events,
                )? as u64;
                self.target.rooms.release_imported_room(room_id);
                self.target.sync()?;
            }
            if !self.dry_run && written < plan.steps.len() {
                self.log(|| {
                    format!(
                        "room {room_id}: resumed; {} events were already present",
                        plan.steps.len() - written
                    )
                });
            }
        }
        Ok(Replayed::Imported(Box::new(room_report)))
    }
}

#[cfg(test)]
mod tests {
    use super::{StateMap, current_head_needs_source};
    use crate::import::SourceRoom;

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
}

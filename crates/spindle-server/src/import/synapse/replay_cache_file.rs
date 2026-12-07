//! The replay cache of one room, kept in a file across import runs
//! (ADR 0007).
//!
//! A run that replays a room learns resolver answers, keyed state reads
//! and prints of source state. A migration replays the same rooms in
//! more than one run, and the file lets a later run start from what an
//! earlier run learned instead of from nothing.
//!
//! Trust comes from the stamp, not from the file. The stamp names the
//! source snapshot the cache was learned from: the database that held
//! it, the server, the room and its version, the room's rejected
//! events, and the room's size. A later run builds the same stamp from
//! its own snapshot and uses the file only when every field is equal.
//! Any doubt — a field differs, the file does not parse, a print in it
//! is not a print — discards the whole file, and the room replays with
//! the empty cache a run has today. A cache file never fails an import.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::replay_cache::{PersistedCache, ReplayCache, hex_lower};
use crate::import::SourceRoom;

/// The version of the cache file's form. It is a field of the stamp, so
/// a file written in an older form never matches a stamp built today.
pub const FORMAT_VERSION: u32 = 1;

/// What a cache file claims about the source snapshot its cache was
/// learned from. A later run builds the same stamp from its own
/// snapshot; the file is used only when the two are equal in every
/// field.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct Stamp {
    /// The system identifier of the source database, from
    /// `pg_control_system()`, in the text form `PostgreSQL` prints.
    pub system_identifier: String,
    /// The server name of the source.
    pub server_name: String,
    /// The room the cache belongs to.
    pub room_id: String,
    /// The room's version in the source.
    pub room_version: String,
    /// A print of the set of events Synapse rejected in the room, as
    /// hex. The resolver reads that set from the source, and no print
    /// inside the cache covers it, so the stamp must (ADR 0007).
    pub rejected_print: String,
    /// How many events the room holds in the snapshot.
    pub event_count: u64,
    /// The largest `stream_ordering` among the room's events.
    pub max_stream_ordering: i64,
    /// The version of the cache format the file was written in.
    pub format_version: u32,
}

impl Stamp {
    /// The stamp of `source`, a room read from one snapshot of the
    /// database that `system_identifier` names.
    pub fn of(
        system_identifier: &str,
        server_name: &str,
        room_version: &str,
        source: &SourceRoom,
    ) -> Self {
        Self {
            system_identifier: system_identifier.to_owned(),
            server_name: server_name.to_owned(),
            room_id: source.room_id.clone(),
            room_version: room_version.to_owned(),
            rejected_print: hex_lower(&rejected_print(source)),
            event_count: source.events.len() as u64,
            max_stream_ordering: source
                .events
                .iter()
                .map(|event| event.stream_ordering)
                .max()
                .unwrap_or(0),
            format_version: FORMAT_VERSION,
        }
    }
}

/// A print of the set of events Synapse rejected in the room. The set
/// is what is printed, so the order the events were read in does not
/// matter; each ID goes in length first, as the cache's own prints do.
fn rejected_print(source: &SourceRoom) -> [u8; 32] {
    let mut rejected: Vec<&str> = source
        .events
        .iter()
        .filter(|event| event.rejected)
        .map(|event| event.event_id.as_str())
        .collect();
    rejected.sort_unstable();
    let mut hasher = Sha256::new();
    for event_id in &rejected {
        hasher.update((event_id.len() as u64).to_le_bytes());
        hasher.update(event_id.as_bytes());
    }
    hasher.update((rejected.len() as u64).to_le_bytes());
    hasher.finalize().into()
}

/// The directory that holds the cache files of one import: beside the
/// checkpoint file and named after it, so two imports that keep
/// different checkpoints never share a cache.
pub fn directory(checkpoint: &Path) -> PathBuf {
    let mut path = checkpoint.as_os_str().to_owned();
    path.push(".replay-cache");
    PathBuf::from(path)
}

/// The file of one room inside `directory`. A room ID is not a file
/// name, so characters outside a safe set fold to `_`. The stamp inside
/// the file names the room in full, so a folded name can at worst cost
/// a room its cache; it can never lend one room's cache to another.
fn file_for(directory: &Path, room_id: &str) -> PathBuf {
    let mut name = String::with_capacity(room_id.len() + ".json".len());
    for character in room_id.chars() {
        if character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_') {
            name.push(character);
        } else {
            name.push('_');
        }
    }
    name.push_str(".json");
    directory.join(name)
}

/// One cache file: the stamp it claims, and the cache it carries.
#[derive(Deserialize, Serialize)]
struct CacheFile {
    stamp: Stamp,
    cache: PersistedCache,
}

/// The cache the file in `directory` holds for the room of `stamp`,
/// when the file's stamp equals `stamp`. Every other case — no file, a
/// file that does not parse, a stamp that differs in any field — is
/// the empty cache a run starts with today. This never fails.
pub fn load(directory: &Path, stamp: &Stamp) -> ReplayCache {
    let path = file_for(directory, &stamp.room_id);
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return ReplayCache::default();
        }
        Err(error) => {
            eprintln!("replay cache {}: not read: {error}", path.display());
            return ReplayCache::default();
        }
    };
    match serde_json::from_slice::<CacheFile>(&bytes) {
        Ok(file) if file.stamp == *stamp => {
            if let Some(cache) = ReplayCache::from_persisted(file.cache) {
                cache
            } else {
                eprintln!(
                    "replay cache {}: a print in the file is not a print; discarded",
                    path.display()
                );
                ReplayCache::default()
            }
        }
        Ok(_) => {
            eprintln!(
                "replay cache {}: the stamp is not this snapshot's; discarded",
                path.display()
            );
            ReplayCache::default()
        }
        Err(error) => {
            eprintln!(
                "replay cache {}: does not parse: {error}; discarded",
                path.display()
            );
            ReplayCache::default()
        }
    }
}

/// Write `cache` to the file of the room of `stamp`, in the JSON form
/// of the checkpoint, atomically: a temporary file, synced, then
/// renamed over any earlier file, as the checkpoint is written.
///
/// # Errors
///
/// Returns the I/O or serialization error that stopped the write. A
/// failed write costs a later run its head start and nothing else, so
/// the caller logs the error and goes on.
pub fn save(directory: &Path, stamp: &Stamp, cache: &ReplayCache) -> std::io::Result<()> {
    std::fs::create_dir_all(directory)?;
    let path = file_for(directory, &stamp.room_id);
    let file = CacheFile {
        stamp: stamp.clone(),
        cache: cache.persisted(),
    };
    let bytes = serde_json::to_vec_pretty(&file)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
    let temporary = path.with_extension("tmp");
    {
        use std::io::Write as _;
        let mut handle = std::fs::File::create(&temporary)?;
        handle.write_all(&bytes)?;
        handle.sync_all()?;
    }
    std::fs::rename(&temporary, &path)?;
    if let Ok(directory_handle) = std::fs::File::open(directory) {
        let _ = directory_handle.sync_all();
    }
    Ok(())
}

/// Remove the file of a room that imported cleanly (ADR 0007). Best
/// effort, and silent when there is no file: a file that stays behind
/// is met by the next run, found to belong to a room that is done, and
/// removed then.
pub fn discard(directory: &Path, room_id: &str) {
    let path = file_for(directory, room_id);
    match std::fs::remove_file(&path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            eprintln!("replay cache {}: not removed: {error}", path.display());
        }
    }
}

#[cfg(test)]
mod tests {
    use spindle_core::{MemStateKeyTable, StateKey, StateSnapshot};

    use super::*;
    use crate::import::{Resolution, SourceEvent, StateMap};

    const ROOM: &str = "!room:example.org";

    fn event(id: &str, stream_ordering: i64, rejected: bool) -> SourceEvent {
        SourceEvent {
            event_id: id.to_owned(),
            event_type: "m.room.message".to_owned(),
            state_key: None,
            prev_events: Vec::new(),
            depth: 0,
            stream_ordering,
            outlier: false,
            rejected,
        }
    }

    fn room(events: Vec<SourceEvent>) -> SourceRoom {
        SourceRoom {
            room_id: ROOM.to_owned(),
            events,
            current_state: StateMap::new(),
            state_after_root: None,
            forward_extremities: Vec::new(),
        }
    }

    fn base_room() -> SourceRoom {
        room(vec![
            event("$a", 1, false),
            event("$b", 2, true),
            event("$c", 3, false),
        ])
    }

    fn stamp_of(source: &SourceRoom) -> Stamp {
        Stamp::of("7381234567890123456", "example.org", "10", source)
    }

    fn snapshot(entries: &[(&str, &str, &str)]) -> StateSnapshot {
        let mut state = StateSnapshot::new(MemStateKeyTable::shared());
        for (kind, key, value) in entries {
            state = state.apply(
                &StateKey::new((*kind).to_owned(), (*key).to_owned()),
                (*value).to_owned(),
            );
        }
        state
    }

    fn resolution(contested: usize) -> Resolution {
        Resolution {
            contested: (0..contested)
                .map(|n| StateKey::new("m.room.member".to_owned(), format!("@u{n}:x")))
                .collect(),
            slots: Vec::new(),
        }
    }

    /// What one run's passes ask the source, counted. The closures hand
    /// the counts to the cache's own methods, as the importer's source
    /// does, so a run that the cache serves in full asks nothing.
    #[derive(Default)]
    struct Source {
        resolutions: u64,
        reads: u64,
    }

    /// One phase of a room's replay: the same lookups in the same order
    /// every run, with the answers recorded as text so two runs can be
    /// compared whole.
    fn phase(cache: &mut ReplayCache, source: &mut Source, sets: &[&StateSnapshot]) -> Vec<String> {
        let mut answers = Vec::new();
        let answer = cache
            .resolution(sets, || {
                source.resolutions += 1;
                Some(Ok(resolution(2)))
            })
            .expect("a resolver")
            .expect("an answer");
        answers.push(format!("contested={}", answer.contested.len()));
        let slots = vec![("m.room.topic".to_owned(), String::new())];
        let state = cache
            .keyed("$e", &slots, || {
                source.reads += 1;
                let mut state = StateMap::new();
                state.insert(("m.room.topic".to_owned(), String::new()), "$a".to_owned());
                Ok(state)
            })
            .expect("a read");
        answers.push(format!("topic={}", state[&slots[0]]));
        cache.remember_source("$e", &state);
        answers
    }

    #[test]
    fn the_stamp_describes_the_snapshot() {
        let stamp = stamp_of(&base_room());
        assert_eq!(stamp.system_identifier, "7381234567890123456");
        assert_eq!(stamp.server_name, "example.org");
        assert_eq!(stamp.room_id, ROOM);
        assert_eq!(stamp.room_version, "10");
        assert_eq!(stamp.event_count, 3);
        assert_eq!(stamp.max_stream_ordering, 3);
        assert_eq!(stamp.format_version, FORMAT_VERSION);
        // The order the events were read in is not part of the stamp:
        // the rejected set is a set.
        let mut shuffled = base_room();
        shuffled.events.reverse();
        assert_eq!(stamp_of(&shuffled), stamp);
    }

    #[test]
    fn every_field_of_the_stamp_guards_the_file() {
        let base = stamp_of(&base_room());
        let mut changed = base_room();
        changed.events[0].rejected = true;
        assert_ne!(stamp_of(&changed), base, "the rejected set changed");
        let mut changed = base_room();
        changed.events.push(event("$d", 4, false));
        assert_ne!(stamp_of(&changed), base, "an event was added");
        let mut changed = base_room();
        changed.events[2].stream_ordering = 9;
        assert_ne!(stamp_of(&changed), base, "the room grew");
        assert_ne!(
            Stamp::of("9999999999999999999", "example.org", "10", &base_room()),
            base,
            "another database"
        );
        assert_ne!(
            Stamp::of("7381234567890123456", "other.org", "10", &base_room()),
            base,
            "another server"
        );
        assert_ne!(
            Stamp::of("7381234567890123456", "example.org", "11", &base_room()),
            base,
            "another room version"
        );
    }

    #[test]
    fn a_saved_cache_loads_for_the_same_stamp_and_serves_the_run() {
        let directory = tempfile::tempdir().expect("directory");
        let stamp = stamp_of(&base_room());
        let one = snapshot(&[("m.room.topic", "", "$a")]);
        let two = snapshot(&[("m.room.topic", "", "$b")]);
        let mut cache = ReplayCache::default();
        let mut source = Source::default();
        let _ = phase(&mut cache, &mut source, &[&one, &two]);
        save(directory.path(), &stamp, &cache).expect("saved");

        let mut restored = load(directory.path(), &stamp);
        let mut source = Source::default();
        let answers = phase(&mut restored, &mut source, &[&one, &two]);
        assert_eq!(answers, ["contested=2", "topic=$a"]);
        assert_eq!(source.resolutions, 0, "the file answered the resolver");
        assert_eq!(source.reads, 0, "the file answered the state read");
    }

    #[test]
    fn a_mismatched_stamp_discards_the_file_and_the_run_reads_again() {
        let directory = tempfile::tempdir().expect("directory");
        let stamp = stamp_of(&base_room());
        let one = snapshot(&[("m.room.topic", "", "$a")]);
        let two = snapshot(&[("m.room.topic", "", "$b")]);
        let mut cache = ReplayCache::default();
        let mut source = Source::default();
        let _ = phase(&mut cache, &mut source, &[&one, &two]);
        save(directory.path(), &stamp, &cache).expect("saved");

        // The source moved on: an event Synapse accepted is now rejected.
        let mut moved = base_room();
        moved.events[0].rejected = true;
        let mut restored = load(directory.path(), &stamp_of(&moved));
        let mut source = Source::default();
        let answers = phase(&mut restored, &mut source, &[&one, &two]);
        assert_eq!(answers, ["contested=2", "topic=$a"], "the import is right");
        assert_eq!(source.resolutions, 1, "nothing was trusted");
        assert_eq!(source.reads, 1);
    }

    #[test]
    fn a_corrupt_file_never_fails_the_run() {
        let directory = tempfile::tempdir().expect("directory");
        let stamp = stamp_of(&base_room());
        let path = file_for(directory.path(), ROOM);
        for bytes in [
            b"not json at all".as_slice(),
            b"{\"stamp\":".as_slice(),
            b"{}".as_slice(),
        ] {
            std::fs::create_dir_all(directory.path()).expect("directory");
            std::fs::write(&path, bytes).expect("written");
            let mut restored = load(directory.path(), &stamp);
            let one = snapshot(&[("m.room.topic", "", "$a")]);
            let two = snapshot(&[("m.room.topic", "", "$b")]);
            let mut source = Source::default();
            let answers = phase(&mut restored, &mut source, &[&one, &two]);
            assert_eq!(answers, ["contested=2", "topic=$a"]);
            assert_eq!(source.resolutions, 1, "the run read for itself");
        }
        // A file from a later form of the cache: its stamp cannot match.
        let mut cache = ReplayCache::default();
        let mut source = Source::default();
        let one = snapshot(&[("m.room.topic", "", "$a")]);
        let two = snapshot(&[("m.room.topic", "", "$b")]);
        let _ = phase(&mut cache, &mut source, &[&one, &two]);
        let mut future = stamp.clone();
        future.format_version += 1;
        save(directory.path(), &future, &cache).expect("saved");
        let mut restored = load(directory.path(), &stamp);
        let mut source = Source::default();
        let _ = phase(&mut restored, &mut source, &[&one, &two]);
        assert_eq!(source.resolutions, 1, "the future file was not trusted");
    }

    #[test]
    fn discard_removes_the_file_of_a_room_that_imported() {
        let directory = tempfile::tempdir().expect("directory");
        let stamp = stamp_of(&base_room());
        save(directory.path(), &stamp, &ReplayCache::default()).expect("saved");
        let path = file_for(directory.path(), ROOM);
        assert!(path.exists());
        discard(directory.path(), ROOM);
        assert!(!path.exists(), "a clean import leaves no file");
        // And again, for the run that finds nothing to remove.
        discard(directory.path(), ROOM);
    }

    #[test]
    fn a_resumed_run_reaches_the_same_answers_as_an_uninterrupted_one() {
        let directory = tempfile::tempdir().expect("directory");
        let stamp = stamp_of(&base_room());
        let one = snapshot(&[("m.room.topic", "", "$a")]);
        let two = snapshot(&[("m.room.topic", "", "$b")]);
        let three = snapshot(&[("m.room.name", "", "$n")]);

        // Uninterrupted: one cache serves both phases.
        let mut whole = ReplayCache::default();
        let mut whole_source = Source::default();
        let mut expected = phase(&mut whole, &mut whole_source, &[&one, &two]);
        expected.extend(phase(&mut whole, &mut whole_source, &[&one, &three]));

        // Interrupted after the first phase: the cache is persisted, the
        // run ends, and a later run loads the file and goes on.
        let mut first = ReplayCache::default();
        let mut first_source = Source::default();
        let mut answers = phase(&mut first, &mut first_source, &[&one, &two]);
        save(directory.path(), &stamp, &first).expect("saved");
        drop(first);
        let mut resumed = load(directory.path(), &stamp);
        let mut resumed_source = Source::default();
        answers.extend(phase(&mut resumed, &mut resumed_source, &[&one, &three]));

        assert_eq!(answers, expected, "the same end state");
        // The resumed run asked the source only for what the first run
        // had not learned: the second phase's new sets. Its reads were
        // the file's.
        assert_eq!(resumed_source.resolutions, 1);
        assert_eq!(resumed_source.reads, 0);
        assert_eq!(
            first_source.resolutions + resumed_source.resolutions,
            whole_source.resolutions,
            "no question was asked twice"
        );

        // And a run with no file at all reaches the same answers: the
        // cache, kept or not, never changes what a run learns.
        let mut cold = ReplayCache::default();
        let mut cold_source = Source::default();
        let mut cold_answers = phase(&mut cold, &mut cold_source, &[&one, &two]);
        cold_answers.extend(phase(&mut cold, &mut cold_source, &[&one, &three]));
        assert_eq!(cold_answers, expected);
    }
}

//! Server-side key backup — encrypted room keys the server cannot read.
//!
//! The backup exists so a user who loses every device can still decrypt
//! their history: each megolm session key is encrypted to a recovery key the
//! server never sees, and stored here. The server's two jobs are custody and
//! the *replacement rule* — a stored key may only be overwritten by a
//! strictly better copy — so that a confused or malicious client with write
//! access cannot quietly degrade a backup into one that unlocks less.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError};

use serde_json::{Map, Value, json};
use spindle_core::keys;
use spindle_store::{FjallStore, ReadView, Store, StoreError};

use crate::blocking::unmetered_section;

/// One user's backup versions and their contents.
pub struct Backups {
    store: Arc<FjallStore>,
    /// Held only to find a user's entry, never across a read or a write.
    known: Mutex<HashMap<String, Arc<Mutex<Known>>>>,
}

/// What this process has worked out about one user's backup.
///
/// Derived, never stored: it is read from the rows the first time a client
/// asks after a start, and then follows the writes this process makes. What
/// keeps it from drifting from the rows is that
///
/// - every write to a user's backup holds that user's lock, from the read
///   that decides the write to the update of what is known;
/// - a write takes the fact it changes out first and puts it back only when
///   all of it has landed, so a failure leaves nothing known and the next
///   question reads the rows again;
/// - nothing is persisted, so a crash cannot leave a wrong answer behind.
///
/// This works because the server has one [`Backups`], and the store admits
/// one process.
#[derive(Default)]
struct Known {
    /// The latest live version.
    ///
    /// Only its number: the row is still read, by its key. A scan for it
    /// returns one row but is not cheap, because every stored key rewrites
    /// that row to bump the change token, and a scan steps over each
    /// rewrite the engine has not compacted away yet.
    latest: Option<u64>,
    /// A version, and how many keys it holds. For the version asked about
    /// last, so that a user has one entry however many versions they made.
    count: Option<(u64, u64)>,
}

impl Known {
    /// Take a version's count out, if it is the one known.
    fn take_count(&mut self, version: u64) -> Option<u64> {
        self.count
            .take_if(|(counted, _)| *counted == version)
            .map(|(_, count)| count)
    }

    fn put_count(&mut self, version: u64, count: Option<u64>) {
        if let Some(count) = count {
            self.count = Some((version, count));
        }
    }
}

/// A backup version's stored metadata.
#[derive(Debug)]
pub struct VersionInfo {
    pub version: u64,
    pub algorithm: String,
    pub auth_data: Value,
    pub etag: u64,
    pub count: u64,
}

impl Backups {
    #[must_use]
    pub fn new(store: Arc<FjallStore>) -> Self {
        Self {
            store,
            known: Mutex::default(),
        }
    }

    /// Create a new backup version and return its number.
    ///
    /// Versions count up and are never reused — a tombstoned version's
    /// number keeps meaning "gone" forever (see the keyspace comment).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the scan or write fails.
    pub fn create_version(
        &self,
        user_id: &str,
        algorithm: &str,
        auth_data: &Value,
    ) -> Result<u64, StoreError> {
        let entry = self.entry(user_id);
        let mut known = lock(&entry);
        let version = self.highest_version(user_id)?.map_or(1, |v| v + 1);
        known.latest = None;
        Store::put(
            self.store.as_ref(),
            &keys::key_backup_version(user_id, version),
            record(algorithm, auth_data, 0, false)
                .to_string()
                .as_bytes(),
        )?;
        known.latest = Some(version);
        Ok(version)
    }

    /// Restore a version under its original number and change token.
    ///
    /// Migration writes session rows first and this metadata last, so a
    /// partially copied version is never advertised as complete. Repeating
    /// the operation is idempotent and deliberately overwrites only this
    /// user's named version.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the version metadata cannot be written.
    pub fn restore_version(
        &self,
        user_id: &str,
        version: u64,
        algorithm: &str,
        auth_data: &Value,
        etag: u64,
        deleted: bool,
    ) -> Result<(), StoreError> {
        let entry = self.entry(user_id);
        let mut known = lock(&entry);
        known.latest = None;
        Store::put(
            self.store.as_ref(),
            &keys::key_backup_version(user_id, version),
            record(algorithm, auth_data, etag, deleted)
                .to_string()
                .as_bytes(),
        )
    }

    /// The latest live (non-deleted) version, if any.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the scan fails.
    pub fn latest_version(&self, user_id: &str) -> Result<Option<VersionInfo>, StoreError> {
        let Some((version, stored)) = self.latest_live(user_id)? else {
            return Ok(None);
        };
        Ok(Some(self.info(user_id, version, &stored)?))
    }

    /// The number of the latest live version, without counting its keys.
    ///
    /// Every write asks this before it touches a key, and only needs the
    /// number: [`Self::latest_version`] reads the whole backup to report a
    /// count that the check would throw away.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the scan fails.
    pub fn latest_version_number(&self, user_id: &str) -> Result<Option<u64>, StoreError> {
        Ok(self.latest_live(user_id)?.map(|(version, _)| version))
    }

    fn latest_live(&self, user_id: &str) -> Result<Option<(u64, Value)>, StoreError> {
        let entry = self.entry(user_id);
        let mut known = lock(&entry);
        if let Some(version) = known.latest
            && let Some(stored) = self.live(user_id, version)?
        {
            return Ok(Some((version, stored)));
        }
        let prefix = keys::user_prefix(keys::Keyspace::KeyBackup, user_id);
        let mut latest = None;
        for (key, bytes) in ReadView::scan_prefix(self.store.as_ref(), &prefix)? {
            let Some(version) = version_of(&key, &prefix) else {
                continue;
            };
            let Ok(stored) = serde_json::from_slice::<Value>(&bytes) else {
                continue;
            };
            if stored["deleted"] == Value::Bool(true) {
                continue;
            }
            latest = Some((version, stored));
        }
        known.latest = latest.as_ref().map(|(version, _)| *version);
        Ok(latest)
    }

    /// A specific version, live or not. Deleted versions return `None`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the read fails.
    pub fn version(&self, user_id: &str, version: u64) -> Result<Option<VersionInfo>, StoreError> {
        let Some(stored) = self.live(user_id, version)? else {
            return Ok(None);
        };
        Ok(Some(self.info(user_id, version, &stored)?))
    }

    /// Whether a version exists and is not deleted, without counting its keys.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the read fails.
    pub fn is_live(&self, user_id: &str, version: u64) -> Result<bool, StoreError> {
        Ok(self.live(user_id, version)?.is_some())
    }

    /// The metadata row of a live version.
    fn live(&self, user_id: &str, version: u64) -> Result<Option<Value>, StoreError> {
        let Some(bytes) = ReadView::get(
            self.store.as_ref(),
            &keys::key_backup_version(user_id, version),
        )?
        else {
            return Ok(None);
        };
        let Ok(stored) = serde_json::from_slice::<Value>(&bytes) else {
            return Ok(None);
        };
        if stored["deleted"] == Value::Bool(true) {
            return Ok(None);
        }
        Ok(Some(stored))
    }

    /// Replace a version's auth data (same algorithm, re-encrypted secret).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the read or write fails.
    pub fn update_version(
        &self,
        user_id: &str,
        version: u64,
        algorithm: &str,
        auth_data: &Value,
    ) -> Result<bool, StoreError> {
        // Held for the change token, which a concurrent key write bumps.
        let entry = self.entry(user_id);
        let _held = lock(&entry);
        let Some(stored) = self.live(user_id, version)? else {
            return Ok(false);
        };
        Store::put(
            self.store.as_ref(),
            &keys::key_backup_version(user_id, version),
            record(algorithm, auth_data, etag_of(&stored), false)
                .to_string()
                .as_bytes(),
        )?;
        Ok(true)
    }

    /// Tombstone a version and delete its keys.
    ///
    /// The keys go now rather than lazily: they are ciphertext to us, but
    /// they are the user's history to whoever holds the recovery key, and
    /// "deleted" must not mean "still readable with the right request".
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if a read, write, or delete fails.
    pub fn delete_version(&self, user_id: &str, version: u64) -> Result<bool, StoreError> {
        let entry = self.entry(user_id);
        let mut known = lock(&entry);
        let Some(stored) = self.live(user_id, version)? else {
            return Ok(false);
        };
        known.latest = None;
        known.take_count(version);
        Store::put(
            self.store.as_ref(),
            &keys::key_backup_version(user_id, version),
            record(
                algorithm_of(&stored),
                &stored["auth_data"],
                etag_of(&stored),
                true,
            )
            .to_string()
            .as_bytes(),
        )?;
        let prefix = data_prefix(user_id, version);
        for (key, _) in ReadView::scan_prefix(self.store.as_ref(), &prefix)? {
            Store::delete(self.store.as_ref(), &key)?;
        }
        Ok(true)
    }

    /// Store one session's backup data, subject to the replacement rule.
    ///
    /// Returns whether the write happened. A key is replaced only by a
    /// strictly better one: verified beats unverified, then a lower
    /// `first_message_index` (unlocks more), then a lower `forwarded_count`
    /// (closer to the original). Equal-or-worse uploads are dropped
    /// silently — the spec's shape, and the property the tests mutate.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the read or write fails.
    pub fn put_key(
        &self,
        user_id: &str,
        version: u64,
        room_id: &str,
        session_id: &str,
        data: &Value,
    ) -> Result<bool, StoreError> {
        let key = keys::key_backup_data(user_id, version, room_id, session_id);
        let entry = self.entry(user_id);
        let mut known = lock(&entry);
        let existing = ReadView::get(self.store.as_ref(), &key)?;
        let added = u64::from(existing.is_none());
        if let Some(existing) = existing {
            let Ok(existing) = serde_json::from_slice::<Value>(&existing) else {
                return Ok(false);
            };
            if !better(data, &existing) {
                return Ok(false);
            }
        }
        let count = known.take_count(version);
        Store::put(self.store.as_ref(), &key, data.to_string().as_bytes())?;
        self.bump_etag(user_id, version)?;
        known.put_count(version, count.map(|count| count + added));
        Ok(true)
    }

    /// Everything in a version, as `{room_id: {sessions: {session_id: data}}}`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the scan fails.
    ///
    /// # Panics
    ///
    /// Cannot in practice: the room entry is created with a `sessions`
    /// object two lines above the access.
    pub fn keys(&self, user_id: &str, version: u64) -> Result<Map<String, Value>, StoreError> {
        let prefix = data_prefix(user_id, version);
        let mut rooms: Map<String, Value> = Map::new();
        for (key, bytes) in ReadView::scan_prefix(self.store.as_ref(), &prefix)? {
            let Some((room_id, session_id)) = split_data_key(&key, &prefix) else {
                continue;
            };
            let Ok(data) = serde_json::from_slice::<Value>(&bytes) else {
                continue;
            };
            rooms
                .entry(room_id)
                .or_insert_with(|| json!({ "sessions": {} }))["sessions"]
                .as_object_mut()
                .expect("sessions is always an object")
                .insert(session_id, data);
        }
        Ok(rooms)
    }

    /// One backed-up session.
    ///
    /// A point read: a client that restores as it scrolls asks for sessions
    /// one at a time, and each must not cost the whole backup.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the read fails.
    pub fn session(
        &self,
        user_id: &str,
        version: u64,
        room_id: &str,
        session_id: &str,
    ) -> Result<Option<Value>, StoreError> {
        let key = keys::key_backup_data(user_id, version, room_id, session_id);
        Ok(ReadView::get(self.store.as_ref(), &key)?
            .and_then(|bytes| serde_json::from_slice(&bytes).ok()))
    }

    /// One room's sessions, as `{session_id: data}`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the scan fails.
    pub fn room_sessions(
        &self,
        user_id: &str,
        version: u64,
        room_id: &str,
    ) -> Result<Map<String, Value>, StoreError> {
        let prefix = data_prefix(user_id, version);
        let mut sessions = Map::new();
        let rows = ReadView::scan_prefix(
            self.store.as_ref(),
            &scope_prefix(&prefix, Some(room_id), None),
        )?;
        for (key, bytes) in rows {
            let Some((_, session_id)) = split_data_key(&key, &prefix) else {
                continue;
            };
            let Ok(data) = serde_json::from_slice::<Value>(&bytes) else {
                continue;
            };
            sessions.insert(session_id, data);
        }
        Ok(sessions)
    }

    /// Delete backed-up keys: everything, one room, or one session.
    ///
    /// Deletion is not subject to the replacement rule — the rule guards
    /// against *degrading* a key, and the owner erasing their own backup is
    /// not a degradation but a decision. Returns how many rows went.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the scan or a delete fails.
    pub fn delete_keys(
        &self,
        user_id: &str,
        version: u64,
        room_id: Option<&str>,
        session_id: Option<&str>,
    ) -> Result<u64, StoreError> {
        let prefix = scope_prefix(&data_prefix(user_id, version), room_id, session_id);
        let entry = self.entry(user_id);
        let mut known = lock(&entry);
        let count = known.take_count(version);
        let mut deleted = 0;
        for (key, _) in ReadView::scan_prefix(self.store.as_ref(), &prefix)? {
            Store::delete(self.store.as_ref(), &key)?;
            deleted += 1;
        }
        if deleted > 0 {
            self.bump_etag(user_id, version)?;
        }
        known.put_count(version, count.map(|count| count.saturating_sub(deleted)));
        Ok(deleted)
    }

    fn highest_version(&self, user_id: &str) -> Result<Option<u64>, StoreError> {
        let prefix = keys::user_prefix(keys::Keyspace::KeyBackup, user_id);
        Ok(ReadView::scan_prefix(self.store.as_ref(), &prefix)?
            .iter()
            .filter_map(|(key, _)| version_of(key, &prefix))
            .max())
    }

    fn info(&self, user_id: &str, version: u64, stored: &Value) -> Result<VersionInfo, StoreError> {
        Ok(VersionInfo {
            version,
            algorithm: algorithm_of(stored).to_owned(),
            auth_data: stored["auth_data"].clone(),
            etag: etag_of(stored),
            count: self.count(user_id, version)?,
        })
    }

    /// The number of keys in a version.
    ///
    /// The count exists so clients can tell whether a backup is worth
    /// restoring, so it must be the number of rows and nothing else. See
    /// [`Known`] for what holds the remembered one to that.
    fn count(&self, user_id: &str, version: u64) -> Result<u64, StoreError> {
        let entry = self.entry(user_id);
        let mut known = lock(&entry);
        if let Some((counted, count)) = known.count
            && counted == version
        {
            return Ok(count);
        }
        // Visited, not collected: the rows are the user's whole backup, and
        // only their number is wanted. For a large one that is still long
        // enough to tell the runtime about.
        let mut count = 0;
        unmetered_section(|| {
            self.store
                .visit_prefix(&data_prefix(user_id, version), &mut |_, _| {
                    count += 1;
                    Ok(())
                })
        })?;
        known.put_count(version, Some(count));
        Ok(count)
    }

    /// What is known of this user, behind the lock that every write to their
    /// backup holds.
    fn entry(&self, user_id: &str) -> Arc<Mutex<Known>> {
        let mut users = self.known.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = users.get(user_id) {
            return Arc::clone(entry);
        }
        Arc::clone(users.entry(user_id.to_owned()).or_default())
    }

    fn bump_etag(&self, user_id: &str, version: u64) -> Result<(), StoreError> {
        let key = keys::key_backup_version(user_id, version);
        let Some(bytes) = ReadView::get(self.store.as_ref(), &key)? else {
            return Ok(());
        };
        let Ok(mut stored) = serde_json::from_slice::<Value>(&bytes) else {
            return Ok(());
        };
        let etag = etag_of(&stored) + 1;
        stored["etag"] = Value::from(etag);
        Store::put(self.store.as_ref(), &key, stored.to_string().as_bytes())
    }
}

/// Hold a user's lock.
///
/// It can be held for as long as it takes to count or delete a whole backup,
/// and the handlers run on the runtime's own threads. So a caller that finds
/// it taken tells the runtime before it waits, and the requests that this
/// thread would have served next go on elsewhere.
///
/// A poisoned lock is entered: a writer that panicked had already taken out
/// what it was about to change, so what is left is right.
fn lock(entry: &Mutex<Known>) -> MutexGuard<'_, Known> {
    match entry.try_lock() {
        Ok(held) => held,
        Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
        Err(TryLockError::WouldBlock) => {
            unmetered_section(|| entry.lock().unwrap_or_else(PoisonError::into_inner))
        }
    }
}

/// Is `candidate` strictly better backup data than `existing`?
///
/// The order of the three comparisons is the spec's: verification first,
/// then how far back the key reaches, then how many hands it passed through.
fn better(candidate: &Value, existing: &Value) -> bool {
    let verified = |v: &Value| v["is_verified"].as_bool().unwrap_or(false);
    if verified(candidate) != verified(existing) {
        return verified(candidate);
    }
    let index = |v: &Value| v["first_message_index"].as_u64().unwrap_or(u64::MAX);
    if index(candidate) != index(existing) {
        return index(candidate) < index(existing);
    }
    let forwarded = |v: &Value| v["forwarded_count"].as_u64().unwrap_or(u64::MAX);
    forwarded(candidate) < forwarded(existing)
}

fn record(algorithm: &str, auth_data: &Value, etag: u64, deleted: bool) -> Value {
    json!({
        "algorithm": algorithm,
        "auth_data": auth_data,
        "etag": etag,
        "deleted": deleted,
    })
}

fn algorithm_of(stored: &Value) -> &str {
    stored["algorithm"].as_str().unwrap_or_default()
}

fn etag_of(stored: &Value) -> u64 {
    stored["etag"].as_u64().unwrap_or(0)
}

fn data_prefix(user_id: &str, version: u64) -> Vec<u8> {
    let mut prefix = keys::user_prefix(keys::Keyspace::KeyBackupData, user_id);
    prefix.extend_from_slice(&version.to_be_bytes());
    prefix
}

/// Narrow a version's [`data_prefix`] to one room, or to one session in it.
///
/// The parts are framed as [`keys::key_backup_data`] frames them, so
/// `!a` does not also match `!ab`.
fn scope_prefix(version: &[u8], room_id: Option<&str>, session_id: Option<&str>) -> Vec<u8> {
    let mut prefix = version.to_vec();
    for part in room_id.into_iter().chain(room_id.and(session_id)) {
        let bytes = part.as_bytes();
        let len = u16::try_from(bytes.len()).unwrap_or(u16::MAX);
        prefix.extend_from_slice(&len.to_be_bytes());
        prefix.extend_from_slice(&bytes[..usize::from(len)]);
    }
    prefix
}

fn version_of(key: &[u8], prefix: &[u8]) -> Option<u64> {
    key.strip_prefix(prefix)?
        .try_into()
        .map(u64::from_be_bytes)
        .ok()
}

fn split_data_key(key: &[u8], prefix: &[u8]) -> Option<(String, String)> {
    let mut rest = key.strip_prefix(prefix)?;
    let mut parts = Vec::new();
    for _ in 0..2 {
        let len = usize::from(u16::from_be_bytes(rest.get(..2)?.try_into().ok()?));
        parts.push(String::from_utf8(rest.get(2..2 + len)?.to_vec()).ok()?);
        rest = rest.get(2 + len..)?;
    }
    Some((parts.remove(0), parts.remove(0)))
}

#[cfg(test)]
mod custody_tests {
    use std::sync::Arc;

    use serde_json::json;
    use spindle_store::{FjallStore, ReadView};

    use super::Backups;

    /// Deletion removes the rows, not merely the version's listing.
    ///
    /// The HTTP surface cannot distinguish this — every read of a dead
    /// version 404s whether the ciphertext lingers or not — but the
    /// promise is about data at rest, so the check reads the store.
    #[test]
    fn deleting_a_version_removes_its_rows_from_the_store() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = Arc::new(FjallStore::open(dir.path()).unwrap());
        let backups = Backups::new(Arc::clone(&store));

        let version = backups.create_version("@a:x", "alg", &json!({})).unwrap();
        backups
            .put_key(
                "@a:x",
                version,
                "!r:x",
                "s1",
                &json!({ "session_data": "ct" }),
            )
            .unwrap();
        let prefix = super::data_prefix("@a:x", version);
        assert_eq!(
            ReadView::scan_prefix(store.as_ref(), &prefix)
                .unwrap()
                .len(),
            1
        );

        backups.delete_version("@a:x", version).unwrap();
        assert!(
            ReadView::scan_prefix(store.as_ref(), &prefix)
                .unwrap()
                .is_empty(),
            "deleted must not mean 'still on disk under a hidden version'"
        );
    }
}

#[cfg(test)]
mod known_tests {
    use std::sync::Arc;
    use std::time::Duration;

    use serde_json::json;
    use spindle_store::{Fault, FjallStore, ReadView};
    use tempfile::TempDir;

    use super::{Backups, data_prefix};

    const USER: &str = "@a:x";

    fn open(dir: &TempDir) -> (Arc<FjallStore>, Backups) {
        let store = Arc::new(FjallStore::open(dir.path()).unwrap());
        let backups = Backups::new(Arc::clone(&store));
        (store, backups)
    }

    /// The reported count, after a check that it is the number of rows.
    fn count(store: &FjallStore, backups: &Backups, version: u64) -> u64 {
        let reported = backups.version(USER, version).unwrap().unwrap().count;
        let rows = store.scan_prefix(&data_prefix(USER, version)).unwrap();
        assert_eq!(reported, rows.len() as u64, "the count drifted");
        reported
    }

    #[test]
    fn the_count_is_the_number_of_rows_after_every_kind_of_write() {
        let dir = TempDir::new().unwrap();
        let (store, backups) = open(&dir);
        let one = backups.create_version(USER, "alg", &json!({})).unwrap();
        let key = |index: u64| json!({ "first_message_index": index });
        assert_eq!(count(&store, &backups, one), 0);
        for (room, session) in [("!r:x", "s1"), ("!r:x", "s2"), ("!q:x", "s1")] {
            assert!(backups.put_key(USER, one, room, session, &key(5)).unwrap());
            count(&store, &backups, one);
        }
        // A better copy replaces a row and a worse one is refused: neither
        // is another key.
        assert!(backups.put_key(USER, one, "!r:x", "s1", &key(1)).unwrap());
        assert_eq!(count(&store, &backups, one), 3);
        assert!(!backups.put_key(USER, one, "!r:x", "s1", &key(9)).unwrap());
        assert_eq!(count(&store, &backups, one), 3);

        let delete = |room, session| backups.delete_keys(USER, one, room, session).unwrap();
        assert_eq!(delete(Some("!r:x"), Some("absent")), 0);
        assert_eq!(count(&store, &backups, one), 3);
        assert_eq!(delete(Some("!r:x"), Some("s1")), 1);
        assert_eq!(count(&store, &backups, one), 2);

        // A second version has its own count, and writes to one do not move
        // the other's.
        let two = backups.create_version(USER, "alg", &json!({})).unwrap();
        assert_eq!(count(&store, &backups, two), 0);
        backups.put_key(USER, one, "!r:x", "s3", &key(5)).unwrap();
        backups.put_key(USER, two, "!r:x", "s1", &key(5)).unwrap();
        assert_eq!(count(&store, &backups, two), 1);
        assert_eq!(count(&store, &backups, one), 3);

        assert_eq!(delete(Some("!r:x"), None), 2);
        assert_eq!(count(&store, &backups, one), 1);
        assert_eq!(delete(None, None), 1);
        assert_eq!(count(&store, &backups, one), 0);
        backups.delete_version(USER, one).unwrap();
        assert_eq!(count(&store, &backups, two), 1);

        // Nothing is remembered across a restart.
        drop((store, backups));
        let (store, backups) = open(&dir);
        assert_eq!(count(&store, &backups, two), 1);
    }

    /// The known version is the latest live one through every change to the
    /// versions, and knowing it reads no more than its own row.
    #[test]
    fn the_latest_version_follows_creation_deletion_and_restore() {
        let dir = TempDir::new().unwrap();
        let (store, backups) = open(&dir);
        let latest = || backups.latest_version_number(USER).unwrap();
        assert_eq!(latest(), None);
        let one = backups.create_version(USER, "alg", &json!({})).unwrap();
        assert_eq!(latest(), Some(one));
        let two = backups.create_version(USER, "alg", &json!({})).unwrap();
        assert_eq!(latest(), Some(two));

        // Each stored key rewrites the version row. A scan would step over
        // every rewrite, which no count of returned rows shows, so what is
        // held here is that there is no scan at all.
        for session in 0..50 {
            backups
                .put_key(USER, two, "!r:x", &format!("s{session}"), &json!({}))
                .unwrap();
        }
        let before = store.scanned();
        assert_eq!(latest(), Some(two));
        assert_eq!(store.scanned() - before, 0);
        // The row itself is read each time, so the change token is current.
        let info = backups.latest_version(USER).unwrap().unwrap();
        assert_eq!((info.version, info.etag, info.count), (two, 50, 50));

        // Deleting an older version leaves the latest; deleting the latest
        // uncovers the one below it, and numbers are still not reused.
        let three = backups.create_version(USER, "alg", &json!({})).unwrap();
        backups.delete_version(USER, one).unwrap();
        assert_eq!(latest(), Some(three));
        backups.delete_version(USER, three).unwrap();
        assert_eq!(latest(), Some(two));
        backups.delete_version(USER, two).unwrap();
        assert_eq!(latest(), None);
        assert_eq!(
            backups.create_version(USER, "alg", &json!({})).unwrap(),
            three + 1
        );
        backups
            .restore_version(USER, 9, "alg", &json!({}), 3, false)
            .unwrap();
        assert_eq!(latest(), Some(9));
    }

    /// A write that lands its row and then fails, as on a disk that fills
    /// between the two, must not leave the count from before it.
    #[test]
    fn a_write_that_fails_part_way_does_not_leave_a_stale_count() {
        let dir = TempDir::new().unwrap();
        let (store, backups) = open(&dir);
        let version = backups.create_version(USER, "alg", &json!({})).unwrap();
        for session in ["s1", "s2", "s3"] {
            backups
                .put_key(USER, version, "!r:x", session, &json!({}))
                .unwrap();
        }
        assert_eq!(count(&store, &backups, version), 3);
        store.inject_fault(Fault::AfterWrites(1));
        backups
            .put_key(USER, version, "!r:x", "s4", &json!({}))
            .unwrap_err();
        assert_eq!(count(&store, &backups, version), 4);
    }

    /// The lock is held for the length of a large backup, and holds up its
    /// own user and nobody else.
    #[test]
    fn one_users_long_write_does_not_hold_up_another_user() {
        let dir = TempDir::new().unwrap();
        let (_store, backups) = open(&dir);
        let entry = backups.entry(USER);
        let held = super::lock(&entry);
        let (done, wait) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                // Enough users that some would share any small set of locks.
                for user in 0..64 {
                    let user = format!("@other{user}:x");
                    backups.create_version(&user, "alg", &json!({})).unwrap();
                }
                done.send(()).unwrap();
            });
            let waited = wait.recv_timeout(Duration::from_secs(20));
            drop(held);
            waited.expect("the other users do not wait");
        });
    }

    /// While one request of a user holds the lock, more of them than the
    /// runtime has threads wait for it, and the rest of the server goes on.
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn waiting_for_a_users_lock_leaves_the_runtime_its_thread() {
        let dir = TempDir::new().unwrap();
        let (_store, backups) = open(&dir);
        let backups = Arc::new(backups);
        let (taken, is_taken) = std::sync::mpsc::channel();
        let (release, released) = std::sync::mpsc::channel();
        let entry = backups.entry(USER);
        let holder = std::thread::spawn(move || {
            let _held = super::lock(&entry);
            taken.send(()).unwrap();
            // Given up in the end, so that a failure is one and not a hang.
            released.recv_timeout(Duration::from_secs(20)).is_ok()
        });
        is_taken.recv().unwrap();
        let waiting: Vec<_> = (0..3)
            .map(|_| {
                let backups = Arc::clone(&backups);
                tokio::spawn(async move { backups.latest_version_number(USER).unwrap() })
            })
            .collect();
        // This runs on a thread of its own: the task below is the one that
        // needs the runtime's.
        tokio::time::sleep(Duration::from_millis(200)).await;
        // Fails only when the holder has given up.
        let _ = tokio::spawn(async move { release.send(()) }).await.unwrap();
        for waiter in waiting {
            assert_eq!(waiter.await.unwrap(), None);
        }
        assert!(holder.join().unwrap(), "no other task ran during the wait");
    }

    #[test]
    fn concurrent_writers_do_not_make_the_count_drift() {
        let dir = TempDir::new().unwrap();
        let (store, backups) = open(&dir);
        let version = backups.create_version(USER, "alg", &json!({})).unwrap();
        assert_eq!(count(&store, &backups, version), 0);
        std::thread::scope(|scope| {
            for writer in 0..4_u64 {
                let backups = &backups;
                scope.spawn(move || {
                    // All four write the same sessions, each time a better
                    // copy, and one also deletes: every read-then-write in
                    // here can interleave with another's.
                    for round in 0..100_u64 {
                        let session = format!("s{}", round % 7);
                        let key = json!({ "first_message_index": 1000 - round });
                        backups
                            .put_key(USER, version, "!r:x", &session, &key)
                            .unwrap();
                        if writer == 0 && round % 5 == 0 {
                            backups
                                .delete_keys(USER, version, Some("!r:x"), Some(&session))
                                .unwrap();
                        }
                        backups.version(USER, version).unwrap().unwrap();
                    }
                });
            }
        });
        count(&store, &backups, version);
    }
}

#[cfg(test)]
mod replacement_rule_tests {
    use super::better;
    use serde_json::json;

    #[test]
    fn verification_outranks_everything() {
        // A verified key with a worse index still wins…
        assert!(better(
            &json!({ "is_verified": true, "first_message_index": 9 }),
            &json!({ "is_verified": false, "first_message_index": 0 }),
        ));
        // …and an unverified one with a better index still loses.
        assert!(!better(
            &json!({ "is_verified": false, "first_message_index": 0 }),
            &json!({ "is_verified": true, "first_message_index": 9 }),
        ));
    }

    #[test]
    fn ties_fall_through_index_then_forwarding() {
        assert!(better(
            &json!({ "first_message_index": 1, "forwarded_count": 5 }),
            &json!({ "first_message_index": 2, "forwarded_count": 0 }),
        ));
        assert!(better(
            &json!({ "first_message_index": 1, "forwarded_count": 0 }),
            &json!({ "first_message_index": 1, "forwarded_count": 5 }),
        ));
        // A perfect tie is not better; the write is refused.
        assert!(!better(
            &json!({ "first_message_index": 1, "forwarded_count": 0 }),
            &json!({ "first_message_index": 1, "forwarded_count": 0 }),
        ));
    }
}

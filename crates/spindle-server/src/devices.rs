//! Device keys, one-time keys, and to-device messages — E2EE's transport.
//!
//! The server's role in end-to-end encryption is deliberately dumb: it holds
//! key material it cannot use and ferries ciphertext it cannot read. Every
//! subtlety here is about *delivery* semantics, not cryptography — the one
//! place the server could break E2EE is by losing or double-delivering the
//! messages that carry session setup.

use std::collections::HashMap;
use std::sync::{Arc, Weak};

use serde_json::{Map, Value, json};
use spindle_core::keys::{self, Keyspace};
use spindle_store::{FjallStore, ReadView, Store, StoreError};

/// Key material and message queues, per device.
pub struct Devices {
    store: Arc<FjallStore>,
    /// Held from reading a local user's device-list head to queueing the
    /// update that extends it. Two changes racing would otherwise both name
    /// the same `prev_id`, or reach a peer's queue in the opposite order to
    /// their ids, and the peer would see a gap that is not one and refetch.
    chain: std::sync::Mutex<()>,
    /// Held while one one-time key is picked and deleted. Not across the
    /// sync, so claims do not wait for each other's disk.
    taking: std::sync::Mutex<()>,
    /// One turn per remote user whose device-list update is being applied,
    /// held across the refetch a gap triggers. Updates that arrive while a
    /// refetch is in flight wait for it and then find themselves covered by
    /// the snapshot it stored, so concurrent gaps cost one refetch, not one
    /// each. Weak, so a user nobody is updating holds no entry.
    turns: std::sync::Mutex<HashMap<String, Weak<tokio::sync::Mutex<()>>>>,
    /// Remote users with a device-list fetch waiting to start, and the
    /// newest update each has to account for.
    refetches: std::sync::Mutex<HashMap<String, u64>>,
    /// Users whose delegated provider has approved replacing their
    /// cross-signing keys (MSC4312), and when that approval lapses. Held in
    /// memory on purpose: a restart closes every window, which is the safe
    /// way for an approval to fail.
    reset_approvals: std::sync::Mutex<HashMap<String, std::time::Instant>>,
    /// The newest rows of [`Keyspace::DeviceListChange`], in stream order.
    /// Every write of one goes through [`Self::mark_device_list_changed`].
    recent_changes: std::sync::Mutex<crate::device_changes::RecentChanges>,
    /// The most to-device rows each device's queue can hold now, by the
    /// queue's key prefix: what [`Self::queue_to_device_capped`] found when
    /// it last read the queue, and one for each message it has written
    /// since. Rows a sync drops are not taken off, so the number is never
    /// too low for want of hearing of one; at the cap the queue is read
    /// again and the number is made exact.
    to_device_held: std::sync::Mutex<HashMap<Vec<u8>, usize>>,
    /// Per queue, by the same prefix, a position up to which a sync has
    /// deleted every row: what was acknowledged, and leaves a marker that a
    /// read from the start of the queue steps over each time. See
    /// [`Self::take_pending_until`] for why it cannot hide a message.
    to_device_cleared: std::sync::Mutex<HashMap<Vec<u8>, u64>>,
}

/// Queues [`Devices::to_device_held`] keeps a number for. Past it all are
/// forgotten, and each costs one read of its queue to know again.
const MAX_TO_DEVICE_HELD: usize = 16_384;

/// Queues [`Devices::to_device_cleared`] keeps a position for. Past it all
/// are forgotten, and the next sync of each reads its queue from the start.
const MAX_TO_DEVICE_CLEARED: usize = 16_384;

/// The most device-list fetches that wait at once, over all remote users:
/// each is a task and an update's content, and peers choose how many.
const MAX_WAITING_REFETCHES: usize = 4_096;

/// How long an approval to replace cross-signing keys stays open, as
/// Synapse's `allow_cross_signing_reset` window does.
pub const CROSS_SIGNING_RESET_WINDOW: std::time::Duration = std::time::Duration::from_secs(600);

impl Devices {
    #[must_use]
    pub fn new(store: Arc<FjallStore>) -> Self {
        Self {
            store,
            chain: std::sync::Mutex::new(()),
            taking: std::sync::Mutex::new(()),
            turns: std::sync::Mutex::new(HashMap::new()),
            refetches: std::sync::Mutex::new(HashMap::new()),
            reset_approvals: std::sync::Mutex::new(HashMap::new()),
            recent_changes: std::sync::Mutex::default(),
            to_device_held: std::sync::Mutex::new(HashMap::new()),
            to_device_cleared: std::sync::Mutex::new(HashMap::new()),
        }
    }

    /// Record that the provider approved a cross-signing reset for
    /// `user_id`, for [`CROSS_SIGNING_RESET_WINDOW`].
    pub fn approve_cross_signing_reset(&self, user_id: &str) {
        let mut approvals = self
            .reset_approvals
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = std::time::Instant::now();
        approvals.retain(|_, until| *until > now);
        approvals.insert(user_id.to_owned(), now + CROSS_SIGNING_RESET_WINDOW);
    }

    /// Spend an approval: `true` once per approval, and only inside its window.
    pub fn take_cross_signing_reset(&self, user_id: &str) -> bool {
        let mut approvals = self
            .reset_approvals
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        approvals
            .remove(user_id)
            .is_some_and(|until| until > std::time::Instant::now())
    }

    /// Store a device's identity keys, replacing what was there.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the write fails.
    pub fn upload_device_keys(
        &self,
        user_id: &str,
        device_id: &str,
        device_keys: &Value,
    ) -> Result<(), StoreError> {
        Store::put(
            self.store.as_ref(),
            &keys::device_scoped(Keyspace::DeviceKeys, user_id, device_id, &[]),
            device_keys.to_string().as_bytes(),
        )
    }

    /// A device's identity keys, if it has uploaded any.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the read fails.
    pub fn device_keys(&self, user_id: &str, device_id: &str) -> Result<Option<Value>, StoreError> {
        let Some(bytes) = ReadView::get(
            self.store.as_ref(),
            &keys::device_scoped(Keyspace::DeviceKeys, user_id, device_id, &[]),
        )?
        else {
            return Ok(None);
        };
        Ok(serde_json::from_slice(&bytes).ok())
    }

    /// Every device of a user that has uploaded keys, as `{device_id: keys}`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the scan fails.
    pub fn all_device_keys(&self, user_id: &str) -> Result<Map<String, Value>, StoreError> {
        let prefix = keys::user_prefix(Keyspace::DeviceKeys, user_id);
        let mut out = Map::new();
        for (key, bytes) in ReadView::scan_prefix(self.store.as_ref(), &prefix)? {
            let Some(device_id) = device_suffix(&key, &prefix) else {
                continue;
            };
            if let Ok(value) = serde_json::from_slice(&bytes) {
                out.insert(device_id, value);
            }
        }
        Ok(out)
    }

    /// Add one-time keys, returning how many of each algorithm remain.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if a write fails.
    pub fn upload_one_time_keys(
        &self,
        user_id: &str,
        device_id: &str,
        one_time_keys: &Map<String, Value>,
    ) -> Result<Map<String, Value>, StoreError> {
        for (key_id, key) in one_time_keys {
            Store::put(
                self.store.as_ref(),
                &keys::device_scoped(Keyspace::OneTimeKeys, user_id, device_id, key_id.as_bytes()),
                key.to_string().as_bytes(),
            )?;
        }
        self.one_time_key_counts(user_id, device_id)
    }

    /// How many one-time keys one device holds, across every algorithm.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the scan fails.
    pub fn one_time_key_total(&self, user_id: &str, device_id: &str) -> Result<usize, StoreError> {
        let prefix = keys::device_scoped(Keyspace::OneTimeKeys, user_id, device_id, &[]);
        Ok(ReadView::scan_prefix(self.store.as_ref(), &prefix)?.len())
    }

    /// How many one-time keys remain, by algorithm.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the scan fails.
    pub fn one_time_key_counts(
        &self,
        user_id: &str,
        device_id: &str,
    ) -> Result<Map<String, Value>, StoreError> {
        let prefix = keys::device_scoped(Keyspace::OneTimeKeys, user_id, device_id, &[]);
        let mut counts: Map<String, Value> = Map::new();
        for (key, _) in ReadView::scan_prefix(self.store.as_ref(), &prefix)? {
            let Some(key_id) = String::from_utf8(key[prefix.len()..].to_vec()).ok() else {
                continue;
            };
            // `signed_curve25519:AAAAHQ` counts under `signed_curve25519`.
            let algorithm = key_id.split(':').next().unwrap_or(&key_id).to_owned();
            let count = counts.get(&algorithm).and_then(Value::as_u64).unwrap_or(0);
            counts.insert(algorithm, Value::from(count + 1));
        }
        Ok(counts)
    }

    /// Take one one-time key of `algorithm`, deleting it.
    ///
    /// The delete is the point: a one-time key used twice is the compromise
    /// Olm's forward secrecy exists to prevent, so a second claim gets a
    /// different key or none. The delete is not on disk yet: only
    /// [`Self::claim_keys`], which sees to that, may hand the key out.
    fn take_one_time_key(
        &self,
        user_id: &str,
        device_id: &str,
        algorithm: &str,
    ) -> Result<Option<(String, Value)>, StoreError> {
        let prefix = keys::device_scoped(
            Keyspace::OneTimeKeys,
            user_id,
            device_id,
            format!("{algorithm}:").as_bytes(),
        );
        let _taking = self
            .taking
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some((key, bytes)) = ReadView::scan_prefix(self.store.as_ref(), &prefix)?
            .into_iter()
            .next()
        else {
            return Ok(None);
        };
        Store::delete(self.store.as_ref(), &key)?;
        let device_prefix = keys::device_scoped(Keyspace::OneTimeKeys, user_id, device_id, &[]);
        let key_id = String::from_utf8(key[device_prefix.len()..].to_vec()).unwrap_or_default();
        Ok(Some((
            key_id,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )))
    }

    /// Store a device's fallback keys, one per algorithm, replacing any old.
    ///
    /// A re-upload resets the `used` flag: the client rotated the key, and
    /// the fresh one has been handed to nobody.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if a write fails.
    pub fn upload_fallback_keys(
        &self,
        user_id: &str,
        device_id: &str,
        fallback_keys: &Map<String, Value>,
    ) -> Result<(), StoreError> {
        for (key_id, key) in fallback_keys {
            let algorithm = key_id.split(':').next().unwrap_or(key_id);
            Store::put(
                self.store.as_ref(),
                &keys::device_scoped(
                    Keyspace::FallbackKeys,
                    user_id,
                    device_id,
                    algorithm.as_bytes(),
                ),
                json!({ "key_id": key_id, "key": key, "used": false })
                    .to_string()
                    .as_bytes(),
            )?;
        }
        Ok(())
    }

    /// Store one fallback key with its `used` flag as another server held it.
    ///
    /// [`Self::upload_fallback_keys`] always clears the flag, which is right
    /// for a client's upload. An import copies a key the old server may
    /// already have handed out, and a used key reported as unused would stop
    /// the device from rotating it.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the write fails.
    pub fn restore_fallback_key(
        &self,
        user_id: &str,
        device_id: &str,
        key_id: &str,
        key: &Value,
        used: bool,
    ) -> Result<(), StoreError> {
        let algorithm = key_id.split(':').next().unwrap_or(key_id);
        Store::put(
            self.store.as_ref(),
            &keys::device_scoped(
                Keyspace::FallbackKeys,
                user_id,
                device_id,
                algorithm.as_bytes(),
            ),
            json!({ "key_id": key_id, "key": key, "used": used })
                .to_string()
                .as_bytes(),
        )
    }

    /// The algorithms whose fallback key has not yet been handed out.
    ///
    /// `/sync` reports this so a device knows when to rotate: a used
    /// fallback key still works, but every session built on it after the
    /// first shares its compromise.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the scan fails.
    pub fn unused_fallback_algorithms(
        &self,
        user_id: &str,
        device_id: &str,
    ) -> Result<Vec<String>, StoreError> {
        let prefix = keys::device_scoped(Keyspace::FallbackKeys, user_id, device_id, &[]);
        let mut algorithms = Vec::new();
        for (key, bytes) in ReadView::scan_prefix(self.store.as_ref(), &prefix)? {
            let Ok(record) = serde_json::from_slice::<Value>(&bytes) else {
                continue;
            };
            if record["used"] == Value::Bool(false)
                && let Ok(algorithm) = String::from_utf8(key[prefix.len()..].to_vec())
            {
                algorithms.push(algorithm);
            }
        }
        Ok(algorithms)
    }

    /// Claim one key for each `(user_id, device_id, algorithm)` of `wanted`,
    /// answered in that order: a one-time key if any remains, else the
    /// fallback, else `None`.
    ///
    /// The two tiers have opposite lifetimes and that is the design. A
    /// one-time key is deleted as it is handed out; the fallback is *kept*
    /// and only marked used, because it exists for exactly the moment the
    /// deletable keys have run out — deleting it would turn "low on keys"
    /// into "unreachable for new sessions".
    ///
    /// The deletes share one disk sync, which runs before any key leaves
    /// here. The first encrypted message in a room claims a key for every
    /// device in it, and one sync each made that wait thousands of them.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if a scan, a write or the sync fails. No key
    /// is then handed out, and those already taken are spent.
    pub fn claim_keys<'a>(
        &self,
        wanted: impl IntoIterator<Item = (&'a str, &'a str, &'a str)>,
    ) -> Result<Vec<Option<(String, Value)>>, StoreError> {
        let mut deleted = false;
        let mut claimed = Vec::new();
        for (user_id, device_id, algorithm) in wanted {
            let one_time = self.take_one_time_key(user_id, device_id, algorithm)?;
            deleted |= one_time.is_some();
            claimed.push(match one_time {
                Some(key) => Some(key),
                None => self.use_fallback_key(user_id, device_id, algorithm)?,
            });
        }
        if deleted {
            // Before a key is handed out: a claim that a crash undoes would
            // serve the same one-time key to a second sender (#810).
            Store::sync(self.store.as_ref(), spindle_store::Durability::Group)?;
        }
        Ok(claimed)
    }

    /// The device's fallback key of `algorithm`, marked used.
    fn use_fallback_key(
        &self,
        user_id: &str,
        device_id: &str,
        algorithm: &str,
    ) -> Result<Option<(String, Value)>, StoreError> {
        let key = keys::device_scoped(
            Keyspace::FallbackKeys,
            user_id,
            device_id,
            algorithm.as_bytes(),
        );
        let Some(bytes) = ReadView::get(self.store.as_ref(), &key)? else {
            return Ok(None);
        };
        let Ok(mut record) = serde_json::from_slice::<Value>(&bytes) else {
            return Ok(None);
        };
        record["used"] = Value::Bool(true);
        Store::put(self.store.as_ref(), &key, record.to_string().as_bytes())?;
        let key_id = record["key_id"].as_str().unwrap_or_default().to_owned();
        Ok(Some((key_id, record["key"].clone())))
    }

    /// Store one of a user's cross-signing keys (master, self, user).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the write fails.
    pub fn upload_cross_signing(
        &self,
        user_id: &str,
        key_type: &str,
        key: &Value,
    ) -> Result<(), StoreError> {
        Store::put(
            self.store.as_ref(),
            &keys::cross_signing(user_id, key_type),
            key.to_string().as_bytes(),
        )
    }

    /// One of a user's cross-signing keys, if uploaded.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the read fails.
    pub fn cross_signing_key(
        &self,
        user_id: &str,
        key_type: &str,
    ) -> Result<Option<Value>, StoreError> {
        let Some(bytes) =
            ReadView::get(self.store.as_ref(), &keys::cross_signing(user_id, key_type))?
        else {
            return Ok(None);
        };
        Ok(serde_json::from_slice(&bytes).ok())
    }

    /// Merge an uploaded signature into a stored key.
    ///
    /// `target` names either one of `user_id`'s devices or one of their
    /// cross-signing keys (by the key ID its `keys` map carries). Only the
    /// `signatures` object is touched: the signed key material itself is
    /// what the uploader attested to, and letting a signature upload alter
    /// it would let anyone "sign" a key into being a different key.
    ///
    /// Only `signer`'s own signatures are taken: a signature filed under
    /// somebody else's name is one they did not make, and storing it would
    /// replace the one they did. On another user's keys the master key is
    /// the only thing to sign, which is what a user-signing key is for.
    ///
    /// Returns `false` if no such key exists to sign.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if a read or write fails.
    pub fn add_signatures(
        &self,
        signer: &str,
        user_id: &str,
        target: &str,
        upload: &Value,
    ) -> Result<bool, StoreError> {
        let own = signer == user_id;
        // A device first: device IDs are the common case (self-verifying
        // one's own devices with the self-signing key).
        let device_key = keys::device_scoped(Keyspace::DeviceKeys, user_id, target, &[]);
        if own
            && let Some(bytes) = ReadView::get(self.store.as_ref(), &device_key)?
            && let Ok(stored) = serde_json::from_slice::<Value>(&bytes)
        {
            let merged = merge_signatures(stored, signer, upload);
            Store::put(
                self.store.as_ref(),
                &device_key,
                merged.to_string().as_bytes(),
            )?;
            return Ok(true);
        }
        // Then the cross-signing keys, matched by the key ID inside them —
        // that is how the spec addresses them (e.g. signing another user's
        // master key with one's user-signing key).
        let signable: &[&str] = if own {
            &["master", "self_signing", "user_signing"]
        } else {
            &["master"]
        };
        for key_type in signable {
            let Some(stored) = self.cross_signing_key(user_id, key_type)? else {
                continue;
            };
            let holds_target = stored["keys"].as_object().is_some_and(|map| {
                map.keys()
                    .any(|id| id == target || id.ends_with(&format!(":{target}")))
            });
            if holds_target {
                let merged = merge_signatures(stored, signer, upload);
                Store::put(
                    self.store.as_ref(),
                    &keys::cross_signing(user_id, key_type),
                    merged.to_string().as_bytes(),
                )?;
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Forget a deleted device's E2E material: identity keys, one-time
    /// keys and fallback keys. Without this, `/keys/query` keeps
    /// advertising the dead device and peers keep encrypting to a key
    /// nobody will ever hold again.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if a scan or delete fails.
    pub fn remove_device_material(&self, user_id: &str, device_id: &str) -> Result<(), StoreError> {
        Store::delete(
            self.store.as_ref(),
            &keys::device_scoped(Keyspace::DeviceKeys, user_id, device_id, &[]),
        )?;
        for keyspace in [Keyspace::OneTimeKeys, Keyspace::FallbackKeys] {
            let prefix = keys::device_scoped(keyspace, user_id, device_id, &[]);
            for (key, _) in ReadView::scan_prefix(self.store.as_ref(), &prefix)? {
                Store::delete(self.store.as_ref(), &key)?;
            }
        }
        Ok(())
    }

    /// Record that `user_id`'s device list changed at stream position `seq`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the write fails.
    pub fn mark_device_list_changed(&self, user_id: &str, seq: u64) -> Result<(), StoreError> {
        // Held across the row and the copy, as the load holds it across
        // its scan: a mark and a load then cannot interleave into a copy
        // that misses a row the scan was too early for and the mark too
        // late to add.
        let mut recent = self.recent_changes();
        // Writers reserve their positions before they write, so two marks
        // for one user can finish out of order. The row only ever moves
        // forward: an older mark landing last would otherwise move it
        // back, the copy would keep the newer position, and after a
        // restart the change would be one no sync is told of.
        if self
            .read_u64(&keys::device_list_change(user_id))?
            .is_some_and(|held| held >= seq)
        {
            return Ok(());
        }
        Store::put(
            self.store.as_ref(),
            &keys::device_list_change(user_id),
            &seq.to_be_bytes(),
        )?;
        // After the row, which a load that runs in between then finds. The
        // caller still holds `seq` back from the stream position, so no
        // sync asks about it before this returns.
        recent.note(user_id, seq);
        Ok(())
    }

    fn recent_changes(&self) -> std::sync::MutexGuard<'_, crate::device_changes::RecentChanges> {
        self.recent_changes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The `stream_id` of the newest device-list update for local `user_id`,
    /// `0` before the first: what `GET /user/devices` serves, and what the
    /// next update names as its `prev_id`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the read fails.
    pub fn device_list_stream_id(&self, user_id: &str) -> Result<u64, StoreError> {
        Ok(self
            .read_u64(&keys::device_list_outbound(user_id))?
            .unwrap_or(0))
    }

    /// Extend local `user_id`'s device-list chain by one link and hand the
    /// new `stream_id` and the previous head (`None` before the first) to
    /// `publish`, which runs while the chain is held so that what it queues
    /// leaves in chain order.
    ///
    /// The id is at least `at_least`, the change's sync position, as well as
    /// past the previous head: before the chain existed this server sent and
    /// served sync positions as stream ids, and a peer still holding one of
    /// those must not see the chain restart below it.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the head cannot be read or written; nothing
    /// is published then.
    pub fn extend_device_list_chain<T>(
        &self,
        user_id: &str,
        at_least: u64,
        publish: impl FnOnce(u64, Option<u64>) -> T,
    ) -> Result<T, StoreError> {
        let _held = self
            .chain
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = keys::device_list_outbound(user_id);
        let prev = self.read_u64(&key)?;
        let stream_id = at_least.max(prev.map_or(1, |prev| prev.saturating_add(1)));
        Store::put(self.store.as_ref(), &key, &stream_id.to_be_bytes())?;
        Ok(publish(stream_id, prev))
    }

    /// The newest device-list `stream_id` accounted for remote `user_id`,
    /// or `None` if this server has never tracked their list.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the read fails.
    pub fn remote_device_list_stream_id(&self, user_id: &str) -> Result<Option<u64>, StoreError> {
        self.read_u64(&keys::device_list_inbound(user_id))
    }

    /// Record that remote `user_id`'s device list is accounted for up to
    /// `stream_id`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the write fails.
    pub fn set_remote_device_list_stream_id(
        &self,
        user_id: &str,
        stream_id: u64,
    ) -> Result<(), StoreError> {
        Store::put(
            self.store.as_ref(),
            &keys::device_list_inbound(user_id),
            &stream_id.to_be_bytes(),
        )
    }

    /// Wait for, and take, the turn to apply device-list updates about
    /// remote `user_id`; it is released when the guard drops.
    pub async fn device_list_turn(&self, user_id: &str) -> tokio::sync::OwnedMutexGuard<()> {
        self.turn_of(user_id).lock_owned().await
    }

    /// The turn, if nobody holds it. A fetch of the user's list holds it
    /// for as long as their server takes to answer, so a caller that has
    /// something of its own to give back must not wait for it.
    pub fn try_device_list_turn(&self, user_id: &str) -> Option<tokio::sync::OwnedMutexGuard<()>> {
        self.turn_of(user_id).try_lock_owned().ok()
    }

    fn turn_of(&self, user_id: &str) -> Arc<tokio::sync::Mutex<()>> {
        {
            let mut turns = self
                .turns
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            turns.retain(|_, turn| turn.strong_count() > 0);
            if let Some(turn) = turns.get(user_id).and_then(Weak::upgrade) {
                turn
            } else {
                let turn = Arc::new(tokio::sync::Mutex::new(()));
                turns.insert(user_id.to_owned(), Arc::downgrade(&turn));
                turn
            }
        }
    }

    /// Ask for a fetch of `user_id`'s device list that accounts for updates
    /// up to `floor`. `true` if the caller is to start it; `false` if one is
    /// already waiting, which will account for this update too, or if so
    /// many are that this one is let go. The user's position does not move
    /// then, so their next update asks again.
    pub fn queue_device_list_refetch(&self, user_id: &str, floor: u64) -> bool {
        let mut waiting = self
            .refetches
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(asked) = waiting.get_mut(user_id) {
            *asked = floor.max(*asked);
            return false;
        }
        if waiting.len() >= MAX_WAITING_REFETCHES {
            return false;
        }
        waiting.insert(user_id.to_owned(), floor);
        true
    }

    /// The fetch for `user_id` starts now: what it has to account for. An
    /// update that arrives after this asks for a fetch of its own.
    pub fn start_device_list_refetch(&self, user_id: &str) -> u64 {
        self.refetches
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(user_id)
            .unwrap_or(0)
    }

    fn read_u64(&self, key: &[u8]) -> Result<Option<u64>, StoreError> {
        Ok(ReadView::get(self.store.as_ref(), key)?
            .and_then(|bytes| <[u8; 8]>::try_from(bytes.get(..8)?).ok())
            .map(u64::from_be_bytes))
    }

    /// Every user whose device list changed in `(since, until]`.
    ///
    /// One watermark for each key-holding user, not a change log: the
    /// caller only needs names, and a name that changed twice is still
    /// one name. Callers narrow this to users the asker shares a room with —
    /// that is an access decision, and it belongs beside the room data.
    ///
    /// Answered from memory for a reader who is keeping up
    /// ([`crate::device_changes`]), and by a scan of every row for one who
    /// has been away for longer than that reaches back.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the scan fails.
    pub fn device_lists_changed(
        &self,
        since: u64,
        until: Option<u64>,
    ) -> Result<Vec<String>, StoreError> {
        {
            // Held across the first read, so that the syncs waiting for it
            // do not each make their own.
            let mut recent = self.recent_changes();
            if !recent.is_loaded() {
                recent.load(self.device_list_changes()?);
            }
            // Exclusive below, inclusive above — the same convention as sync
            // tokens, so a change lands in exactly one (from, to] window.
            if let Some(changed) = recent.between(since, until) {
                return Ok(changed);
            }
        }
        Ok(self
            .device_list_changes()?
            .into_iter()
            .filter(|(_, seq)| *seq > since && until.is_none_or(|until| *seq <= until))
            .map(|(user_id, _)| user_id)
            .collect())
    }

    /// Every user whose device list ever changed, and when it last did.
    fn device_list_changes(&self) -> Result<Vec<(String, u64)>, StoreError> {
        Ok(
            ReadView::scan_prefix(self.store.as_ref(), &keys::device_list_change_prefix())?
                .into_iter()
                .filter_map(|(key, bytes)| {
                    let seq = bytes
                        .as_slice()
                        .try_into()
                        .map(u64::from_be_bytes)
                        .unwrap_or(0);
                    Some((keys::device_list_change_user(&key)?, seq))
                })
                .collect(),
        )
    }

    /// Queue a to-device message under `seq`.
    ///
    /// The sequence number is the caller's, drawn from the same global stream
    /// counter `/sync` tokens position against — that identity is the whole
    /// deletion protocol (see [`Self::take_pending`]).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the write fails.
    pub fn queue_to_device(
        &self,
        user_id: &str,
        device_id: &str,
        seq: u64,
        message: &Value,
    ) -> Result<(), StoreError> {
        Store::put(
            self.store.as_ref(),
            &keys::device_scoped(Keyspace::ToDevice, user_id, device_id, &seq.to_be_bytes()),
            message.to_string().as_bytes(),
        )
    }

    /// Queue one message for a device, holding at most `cap` for it. At
    /// the cap the oldest message of the writer holding the most rows
    /// goes, so a writer that floods the queue loses its own messages
    /// first. A writer is a remote server, or a local account. A queue is
    /// drained only by its device syncing, and the writers are other
    /// servers and other accounts, so an unbounded queue is storage a
    /// stranger controls.
    /// The keys under one device are in sequence order, so the oldest are
    /// the first in the scan.
    ///
    /// The queue is read only when it may be at the cap, or when this
    /// process has not written to it before. A device that is away collects
    /// a message from every session key shared with it, and reading the
    /// whole queue for each made the hundredth cost a hundred.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the scan, a delete or the write fails.
    pub fn queue_to_device_capped(
        &self,
        user_id: &str,
        device_id: &str,
        seq: u64,
        message: &Value,
        cap: usize,
        local_server: &str,
    ) -> Result<(), StoreError> {
        let prefix = keys::device_scoped(Keyspace::ToDevice, user_id, device_id, &[]);
        if self.to_device_has_room(&prefix, cap) {
            return self.queue_to_device(user_id, device_id, seq, message);
        }
        let mut held: Vec<(Vec<u8>, String)> = Vec::new();
        ReadView::visit_prefix(self.store.as_ref(), &prefix, &mut |key, bytes| {
            held.push((
                key.to_vec(),
                to_device_sender(bytes).map_or_else(String::new, |sender| {
                    to_device_writer(&sender, local_server)
                }),
            ));
            Ok(())
        })?;
        let incoming = message["sender"]
            .as_str()
            .map_or_else(String::new, |sender| to_device_writer(sender, local_server));
        // One slot is needed for the new message; a queue already at the
        // cap gives up one row for it.
        while held.len() >= cap.max(1) {
            let mut counts: HashMap<&str, usize> = HashMap::new();
            for (_, writer) in &held {
                *counts.entry(writer.as_str()).or_default() += 1;
            }
            // The incoming message counts for its writer, so a writer
            // that would hold the most after this write pays for it.
            *counts.entry(incoming.as_str()).or_default() += 1;
            let Some(heaviest) = counts
                .iter()
                .max_by(|a, b| a.1.cmp(b.1).then_with(|| b.0.cmp(a.0)))
                .map(|(writer, _)| (*writer).to_owned())
            else {
                break;
            };
            // Oldest row of that writer; with none held, the oldest row.
            let at = held
                .iter()
                .position(|(_, writer)| *writer == heaviest)
                .unwrap_or(0);
            let (key, _) = held.remove(at);
            Store::delete(self.store.as_ref(), &key)?;
        }
        self.queue_to_device(user_id, device_id, seq, message)?;
        let mut known = self
            .to_device_held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if known.len() >= MAX_TO_DEVICE_HELD && !known.contains_key(&prefix) {
            known.clear();
        }
        known.insert(prefix, held.len() + 1);
        Ok(())
    }

    /// Whether the queue under `prefix` surely has a slot below `cap`, and
    /// if so counts the message about to take it.
    ///
    /// Two writers that both read a queue for the first time can each miss
    /// the other's row, so a number can be low by the writers that raced.
    /// The queue then goes over by as many until the number reaches the cap,
    /// when the read that follows takes it back below.
    fn to_device_has_room(&self, prefix: &[u8], cap: usize) -> bool {
        self.to_device_held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_mut(prefix)
            .filter(|held| **held < cap)
            .map(|held| *held += 1)
            .is_some()
    }

    /// Every queued to-device message whose sequence lies in
    /// `(since, until]`, with its owner, device, and raw store key — the
    /// appservice push's read (MSC2409).
    ///
    /// A whole-keyspace scan, deliberately: the push cannot know which
    /// users have mail, and the keyspace holds only undelivered
    /// messages, so the scan is bounded by the live backlog — the same
    /// argument the federation outbox drain already makes for its own
    /// empty-case scan.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the scan fails.
    pub fn pending_to_device_in(
        &self,
        since: u64,
        until: u64,
    ) -> Result<Vec<PendingToDevice>, StoreError> {
        let prefix = [keys::KEY_SCHEMA_VERSION, Keyspace::ToDevice as u8];
        let mut out = Vec::new();
        for (key, bytes) in ReadView::scan_prefix(self.store.as_ref(), &prefix)? {
            let Some((user_id, device_id, seq)) = parse_to_device_key(&key) else {
                continue;
            };
            if seq <= since || seq > until {
                continue;
            }
            if let Ok(message) = serde_json::from_slice::<Value>(&bytes) {
                out.push(PendingToDevice {
                    user_id,
                    device_id,
                    key,
                    message,
                });
            }
        }
        Ok(out)
    }

    /// Delete one queued to-device row by its exact key — the appservice
    /// push's acknowledgement, doing for a transaction ID what a sync
    /// token does for a syncing client.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the delete fails.
    pub fn delete_queued(&self, key: &[u8]) -> Result<(), StoreError> {
        Store::delete(self.store.as_ref(), key)
    }

    /// Everything pending for a device, deleting what `since` acknowledges.
    ///
    /// A client presenting `since` has durably received every batch up to
    /// that position — that is what a sync token means — so every message
    /// with `seq <= since` was in a batch the client has, and is dropped.
    /// Everything newer is returned and *kept*: it is deleted only when a
    /// later request proves receipt. Crash between response and next request,
    /// and the messages are delivered again — at-least-once, which for
    /// session-establishment ciphertext is the correct side to err on.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the scan or a delete fails.
    pub fn take_pending(
        &self,
        user_id: &str,
        device_id: &str,
        since: Option<u64>,
    ) -> Result<Vec<Value>, StoreError> {
        self.take_pending_until(user_id, device_id, since, u64::MAX, None)
            .map(|(events, _)| events)
    }

    /// Read only messages covered by this response's published position.
    /// A limited response returns a cursor that acknowledges only its rows.
    ///
    /// The read starts after the lower of `since` and what an earlier sync
    /// of this device already cleared, not at the start of the queue. A
    /// message cannot be missed for it: every row below the start is at or
    /// below `since`, and such a row is never returned, only deleted. That
    /// holds for a client that comes back with an older `since`, which lowers
    /// the start with it, and for one with none, which reads everything. What
    /// the remembered position decides is only whether there is anything left
    /// to delete, and it is taken from positions this server has published:
    /// a position is published once every row at or below it is written, so
    /// none arrives there later.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the scan or an acknowledged-row delete fails.
    pub fn take_pending_until(
        &self,
        user_id: &str,
        device_id: &str,
        since: Option<u64>,
        until: u64,
        limit: Option<usize>,
    ) -> Result<(Vec<Value>, u64), StoreError> {
        let prefix = keys::device_scoped(Keyspace::ToDevice, user_id, device_id, &[]);
        let mut pending = Vec::new();
        let mut cursor = until;
        let mut last_returned = since.unwrap_or(0);
        for (key, bytes) in self.to_device_rows(&prefix, since, until)? {
            let seq = key[prefix.len()..]
                .try_into()
                .map(u64::from_be_bytes)
                .unwrap_or(0);
            if let Some(since) = since
                && seq <= since
            {
                Store::delete(self.store.as_ref(), &key)?;
                continue;
            }
            if seq > until {
                break;
            }
            if let Ok(message) = serde_json::from_slice::<Value>(&bytes) {
                if limit.is_some_and(|limit| pending.len() >= limit) {
                    cursor = last_returned;
                    break;
                }
                pending.push(message);
                last_returned = seq;
            }
        }
        if let Some(since) = since
            && until != u64::MAX
        {
            self.to_device_cleared_to(prefix, since.min(until));
        }
        Ok((pending, cursor))
    }

    /// The rows a sync from `since` has to delete or return, in order.
    fn to_device_rows(
        &self,
        prefix: &[u8],
        since: Option<u64>,
        until: u64,
    ) -> Result<Vec<spindle_store::Record>, StoreError> {
        // No bound is a device being removed: its whole queue goes.
        if until == u64::MAX {
            return ReadView::scan_prefix(self.store.as_ref(), prefix);
        }
        let cleared = since.and_then(|since| {
            self.to_device_cleared
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(prefix)
                .map(|cleared| since.min(*cleared))
        });
        let after = |position: u64| {
            let mut key = prefix.to_vec();
            key.extend_from_slice(&position.saturating_add(1).to_be_bytes());
            key
        };
        ReadView::scan_until(
            self.store.as_ref(),
            prefix,
            &cleared.map_or_else(|| prefix.to_vec(), after),
            &after(until.max(since.unwrap_or(0))),
        )
    }

    /// Remember that no row of the queue under `prefix` is left at or below
    /// `position`.
    fn to_device_cleared_to(&self, prefix: Vec<u8>, position: u64) {
        let mut cleared = self
            .to_device_cleared
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if cleared.len() >= MAX_TO_DEVICE_CLEARED && !cleared.contains_key(&prefix) {
            cleared.clear();
        }
        let known = cleared.entry(prefix).or_insert(position);
        *known = position.max(*known);
    }
}

/// `stored` with the signatures `signer` made in `upload` merged in, and
/// nothing else changed.
fn merge_signatures(mut stored: Value, signer: &str, upload: &Value) -> Value {
    let Some(sigs) = upload["signatures"][signer].as_object() else {
        return stored;
    };
    if !stored["signatures"].is_object() {
        stored["signatures"] = Value::Object(Map::new());
    }
    let existing = stored["signatures"]
        .as_object_mut()
        .expect("just made an object");
    let slot = existing
        .entry(signer.to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    if let Some(slot) = slot.as_object_mut() {
        for (key_id, signature) in sigs {
            slot.insert(key_id.clone(), signature.clone());
        }
    }
    stored
}

/// One queued to-device message as [`Devices::pending_to_device_in`]
/// hands it over: whose it is, which device, the raw key that deletes
/// it, and the stored message.
pub struct PendingToDevice {
    pub user_id: String,
    pub device_id: String,
    pub key: Vec<u8>,
    pub message: Value,
}

/// The `(user_id, device_id, seq)` a [`keys::device_scoped`] `ToDevice`
/// key encodes, walking the same length-prefixed layout that built it.
fn parse_to_device_key(key: &[u8]) -> Option<(String, String, u64)> {
    let rest = key.get(2..)?;
    let user_len = usize::from(u16::from_be_bytes(rest.get(..2)?.try_into().ok()?));
    let user_id = String::from_utf8(rest.get(2..2 + user_len)?.to_vec()).ok()?;
    let rest = rest.get(2 + user_len..)?;
    let device_len = usize::from(u16::from_be_bytes(rest.get(..2)?.try_into().ok()?));
    let device_id = String::from_utf8(rest.get(2..2 + device_len)?.to_vec()).ok()?;
    let seq = u64::from_be_bytes(rest.get(2 + device_len..)?.try_into().ok()?);
    Some((user_id, device_id, seq))
}

/// The device ID a [`keys::device_scoped`] key names, given its user prefix.
fn device_suffix(key: &[u8], user_prefix: &[u8]) -> Option<String> {
    let rest = key.strip_prefix(user_prefix)?;
    let len = usize::from(u16::from_be_bytes(rest.get(..2)?.try_into().ok()?));
    String::from_utf8(rest.get(2..2 + len)?.to_vec()).ok()
}

/// The `sender` of a stored to-device row, without building the rest: the
/// ciphertext is nearly all of it, and a queue is read for its senders.
/// `None` for a row with no sender, or that does not parse.
fn to_device_sender(row: &[u8]) -> Option<String> {
    #[derive(serde::Deserialize)]
    struct Row<'a> {
        #[serde(borrow, default)]
        sender: Option<std::borrow::Cow<'a, str>>,
    }
    serde_json::from_slice::<Row<'_>>(row)
        .ok()?
        .sender
        .map(std::borrow::Cow::into_owned)
}

/// Who a to-device row counts against at the cap: the sender's server for
/// a remote sender, the account itself for a local one.
fn to_device_writer(sender: &str, local_server: &str) -> String {
    match sender.split_once(':') {
        Some((_, server)) if server != local_server => server.to_owned(),
        _ => sender.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn devices() -> (tempfile::TempDir, Devices) {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(FjallStore::open(dir.path()).unwrap());
        (dir, Devices::new(store))
    }

    /// Two marks for one user finishing out of order leave the newer
    /// position in the row and the copy alike, so a restart does not
    /// lose the change.
    #[test]
    fn a_device_list_change_never_moves_backwards() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(FjallStore::open(dir.path()).unwrap());
        let devices = Devices::new(Arc::clone(&store));
        devices
            .mark_device_list_changed("@a:example.org", 9)
            .unwrap();
        devices
            .mark_device_list_changed("@a:example.org", 7)
            .unwrap();
        assert_eq!(
            devices.device_lists_changed(8, None).unwrap(),
            ["@a:example.org"]
        );
        // A fresh process over the same store: the row is the record.
        let restarted = Devices::new(store);
        assert_eq!(
            restarted.device_lists_changed(8, None).unwrap(),
            ["@a:example.org"]
        );
        assert!(restarted.device_lists_changed(9, None).unwrap().is_empty());
    }

    #[test]
    fn waiting_device_list_fetches_are_capped() {
        let (_dir, devices) = devices();
        for n in 0..MAX_WAITING_REFETCHES {
            assert!(devices.queue_device_list_refetch(&format!("@u{n}:far.example"), 1));
        }
        assert!(!devices.queue_device_list_refetch("@late:far.example", 1));
        // One that waits already takes a newer update, full or not, and its
        // start makes room.
        assert!(!devices.queue_device_list_refetch("@u0:far.example", 7));
        assert_eq!(devices.start_device_list_refetch("@u0:far.example"), 7);
        assert!(devices.queue_device_list_refetch("@late:far.example", 1));
    }

    #[test]
    fn to_device_queue_is_capped_per_device() {
        let (_dir, devices) = devices();
        // Five messages for one device, a cap of three: the two oldest go,
        // and another device's queue is untouched.
        for seq in 1..=5u64 {
            devices
                .queue_to_device_capped(
                    "@alice:example.org",
                    "PHONE",
                    seq,
                    &json!({ "seq": seq }),
                    3,
                    "example.org",
                )
                .unwrap();
        }
        devices
            .queue_to_device_capped(
                "@alice:example.org",
                "LAPTOP",
                1,
                &json!({ "seq": 1 }),
                3,
                "example.org",
            )
            .unwrap();
        let kept: Vec<u64> = devices
            .pending_to_device_in(0, u64::MAX)
            .unwrap()
            .into_iter()
            .filter(|row| row.device_id == "PHONE")
            .map(|row| row.message["seq"].as_u64().unwrap())
            .collect();
        assert_eq!(kept, vec![3, 4, 5]);
    }

    #[test]
    fn a_message_for_a_long_queue_does_not_read_the_queue() {
        let (_dir, devices) = devices();
        let queue = |seq: u64| {
            devices
                .queue_to_device_capped(
                    "@alice:example.org",
                    "PHONE",
                    seq,
                    &json!({ "seq": seq, "sender": "@bob:example.org" }),
                    100,
                    "example.org",
                )
                .unwrap();
        };
        let rows = || devices.store.scanned();
        for seq in 1..=60 {
            queue(seq);
        }
        let before = rows();
        for seq in 61..=80 {
            queue(seq);
        }
        assert_eq!(rows() - before, 0, "rows read to queue 20 messages");

        // The device syncs and drops its queue. The cap still counts what is
        // there: 100 more all stay, and the next takes the oldest of them.
        devices
            .take_pending("@alice:example.org", "PHONE", Some(80))
            .unwrap();
        let held = || -> Vec<u64> {
            devices
                .pending_to_device_in(0, u64::MAX)
                .unwrap()
                .into_iter()
                .map(|row| row.message["seq"].as_u64().unwrap())
                .collect()
        };
        for seq in 81..=180 {
            queue(seq);
        }
        assert_eq!(held(), (81..=180).collect::<Vec<_>>());
        queue(181);
        assert_eq!(held(), (82..=181).collect::<Vec<_>>());
    }

    const ALICE: &str = "@alice:example.org";

    fn mail(devices: &Devices, seq: u64) {
        devices
            .queue_to_device(ALICE, "PHONE", seq, &json!({ "seq": seq }))
            .unwrap();
    }

    fn sync(devices: &Devices, since: Option<u64>, until: u64) -> Vec<u64> {
        devices
            .take_pending_until(ALICE, "PHONE", since, until, None)
            .unwrap()
            .0
            .iter()
            .map(|message| message["seq"].as_u64().unwrap())
            .collect()
    }

    /// Each acknowledged message leaves a marker, and a sync must not step
    /// over all of them again.
    #[test]
    fn a_sync_does_not_start_behind_what_was_acknowledged() {
        let (_dir, devices) = devices();
        let prefix = keys::device_scoped(Keyspace::ToDevice, ALICE, "PHONE", &[]);
        for seq in 1..=500 {
            mail(&devices, seq);
            assert_eq!(sync(&devices, Some(seq - 1), seq), [seq]);
        }
        assert!(sync(&devices, Some(500), 500).is_empty());
        let cleared = devices
            .to_device_cleared
            .lock()
            .unwrap()
            .get(&prefix)
            .copied()
            .unwrap_or(0);
        // What the next sync steps over, of the 500 that are gone.
        assert_eq!((1..=500).filter(|seq| *seq > cleared).count(), 0);
    }

    #[test]
    fn a_client_that_goes_back_gets_what_it_did_not_acknowledge() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(FjallStore::open(dir.path()).unwrap());
        let devices = Devices::new(Arc::clone(&store));
        for seq in [3, 5, 8, 9] {
            mail(&devices, seq);
        }
        assert_eq!(sync(&devices, Some(0), 9), [3, 5, 8, 9]);
        assert_eq!(sync(&devices, Some(5), 9), [8, 9]);
        // The answer was lost: the same token, an older one, and none.
        assert_eq!(sync(&devices, Some(5), 9), [8, 9]);
        assert_eq!(sync(&devices, Some(2), 9), [8, 9]);
        assert_eq!(sync(&devices, None, 9), [8, 9]);
        // And from a new process, which remembers nothing.
        let devices = Devices::new(store);
        mail(&devices, 12);
        assert_eq!(sync(&devices, Some(2), 11), [8, 9], "12 is not published");
        assert_eq!(sync(&devices, Some(8), 12), [9, 12]);
    }

    /// A token from ahead of the stream, and the removal of a device that
    /// names the last position there is, clear the queue and do not hide
    /// what is queued next.
    #[test]
    fn a_token_from_ahead_does_not_hide_the_next_message() {
        let (_dir, devices) = devices();
        mail(&devices, 4);
        assert!(sync(&devices, Some(900), 5).is_empty());
        mail(&devices, 6);
        assert_eq!(sync(&devices, Some(5), 6), [6]);
        assert!(sync(&devices, Some(900), 6).is_empty(), "deleted unread");
        mail(&devices, 7);
        devices
            .take_pending(ALICE, "PHONE", Some(u64::MAX))
            .unwrap();
        mail(&devices, 8);
        assert_eq!(sync(&devices, None, 8), [8]);
        assert!(sync(&devices, Some(8), 8).is_empty());
        assert!(sync(&devices, None, 8).is_empty(), "8 was acknowledged");
    }

    /// Many steps in a mixed order, against a plain model of the contract:
    /// a sync returns what is above `since` and published, and deletes what
    /// is not above `since`.
    #[test]
    fn a_sync_agrees_with_a_plain_read_after_any_order_of_steps() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(FjallStore::open(dir.path()).unwrap());
        let mut devices = Devices::new(Arc::clone(&store));
        let mut random = 3_u64;
        let mut below = |bound: u64| {
            random = random
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (random >> 33) % bound
        };
        let mut next = 0_u64;
        let mut reserved: Vec<u64> = Vec::new();
        let mut held = std::collections::BTreeSet::new();
        for step in 0..4_000 {
            match below(6) {
                0 | 1 => {
                    next += 1;
                    reserved.push(next);
                }
                2 if !reserved.is_empty() => {
                    let at = usize::try_from(below(reserved.len() as u64)).unwrap();
                    let seq = reserved.swap_remove(at);
                    mail(&devices, seq);
                    held.insert(seq);
                }
                3 if below(20) == 0 => devices = Devices::new(Arc::clone(&store)),
                _ => {
                    // Published: everything below the lowest not yet put.
                    let until = reserved.iter().min().map_or(next, |seq| seq - 1);
                    let since = match below(8) {
                        0 => None,
                        1 => Some(below(until + 1)),
                        _ => Some(until.saturating_sub(below(4))),
                    };
                    held.retain(|seq| since.is_none_or(|since| *seq > since));
                    let want: Vec<u64> = held.range(..=until).copied().collect();
                    assert_eq!(sync(&devices, since, until), want, "step {step}");
                    let prefix = keys::device_scoped(Keyspace::ToDevice, ALICE, "PHONE", &[]);
                    let stored = ReadView::scan_prefix(store.as_ref(), &prefix).unwrap();
                    assert_eq!(stored.len(), held.len(), "step {step}: left in the store");
                }
            }
        }
    }

    #[test]
    fn remembered_cleared_positions_are_capped() {
        let (_dir, devices) = devices();
        let cleared = || devices.to_device_cleared.lock().unwrap();
        cleared().extend((0..MAX_TO_DEVICE_CLEARED).map(|n| (n.to_be_bytes().to_vec(), 1)));
        sync(&devices, Some(1), 1);
        assert_eq!(cleared().len(), 1);
    }

    #[test]
    fn remembered_queue_sizes_are_capped() {
        let (_dir, devices) = devices();
        let held = || devices.to_device_held.lock().unwrap();
        held().extend((0..MAX_TO_DEVICE_HELD).map(|n| (n.to_be_bytes().to_vec(), 1)));
        devices
            .queue_to_device_capped(
                "@alice:example.org",
                "PHONE",
                1,
                &json!({ "seq": 1 }),
                3,
                "example.org",
            )
            .unwrap();
        assert_eq!(held().len(), 1, "all forgotten but the newest");
    }

    #[test]
    fn a_queue_found_on_disk_is_held_to_the_cap() {
        let (_dir, devices) = devices();
        let queue = |devices: &Devices, seq: u64| {
            devices
                .queue_to_device_capped(
                    "@alice:example.org",
                    "PHONE",
                    seq,
                    &json!({ "seq": seq }),
                    3,
                    "example.org",
                )
                .unwrap();
        };
        for seq in 1..=3 {
            queue(&devices, seq);
        }
        // As after a restart: the rows are there and nothing is remembered.
        let restarted = Devices::new(Arc::clone(&devices.store));
        queue(&restarted, 4);
        let kept: Vec<u64> = restarted
            .pending_to_device_in(0, u64::MAX)
            .unwrap()
            .into_iter()
            .map(|row| row.message["seq"].as_u64().unwrap())
            .collect();
        assert_eq!(kept, vec![2, 3, 4]);
    }

    #[test]
    fn a_flooding_sender_evicts_its_own_messages_first() {
        let (_dir, devices) = devices();
        let queue = |seq: u64, sender: &str| {
            devices
                .queue_to_device_capped(
                    "@alice:example.org",
                    "PHONE",
                    seq,
                    &json!({ "seq": seq, "sender": sender }),
                    4,
                    "example.org",
                )
                .unwrap();
        };
        queue(1, "@bob:example.org");
        queue(2, "@carol:remote.test");
        for seq in 3..=20 {
            queue(seq, "@mallory:evil.test");
        }
        let kept: Vec<u64> = devices
            .pending_to_device_in(0, u64::MAX)
            .unwrap()
            .into_iter()
            .map(|row| row.message["seq"].as_u64().unwrap())
            .collect();
        assert!(kept.contains(&1) && kept.contains(&2), "kept {kept:?}");
        assert_eq!(kept.len(), 4);
    }
}

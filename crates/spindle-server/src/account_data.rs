//! Per-user key-value data the server stores and never interprets.
//!
//! Account data is the one part of the client-server API where the server is
//! deliberately not a participant: `m.direct`, `m.push_rules`, a client's own
//! private settings — the server keeps the bytes, hands them back, and has no
//! opinion about what any of it means. So there is no validation here beyond
//! "it is JSON", and there deliberately never should be: a client inventing a
//! new `event_type` must work on a server that has never heard of it.
//!
//! Two kinds, global and per-room, in one keyspace. They differ only in
//! whether a room ID sits in the key, and `/sync` wants both.

use std::collections::HashSet;
use std::sync::Arc;

use serde_json::Value;
use spindle_core::keys;
use spindle_store::{Durability, FjallStore, ReadView, Store, StoreError};

/// MSC4380's account data type, stable and unstable spelling.
pub const INVITE_PERMISSION_CONFIG: &str = "m.invite_permission_config";
pub const INVITE_PERMISSION_CONFIG_UNSTABLE: &str = "org.matrix.msc4380.invite_permission_config";

/// The global account data type that lists the users a user ignores.
pub const IGNORED_USER_LIST: &str = "m.ignored_user_list";

/// The users somebody ignores, and what that hides from them: every event
/// those users send but state events, "to ensure parts, such as the room
/// name, do not appear different to the user".
#[derive(Debug, Default)]
pub struct IgnoredUsers(std::collections::HashSet<String>);

impl IgnoredUsers {
    /// Whether nobody is ignored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Hash the list, the same for the same users in any order.
    pub fn hash_users(&self, hasher: &mut impl std::hash::Hasher) {
        use std::hash::Hash as _;
        let mut users: Vec<&String> = self.0.iter().collect();
        users.sort_unstable();
        users.hash(hasher);
    }

    /// Whether `user_id` is ignored.
    #[must_use]
    pub fn contains(&self, user_id: &str) -> bool {
        self.0.contains(user_id)
    }

    /// Whether `event` is one the ignoring user is not to be sent.
    #[must_use]
    pub fn hides(&self, event: &Value) -> bool {
        !self.0.is_empty()
            && event.get("state_key").is_none()
            && event["sender"]
                .as_str()
                .is_some_and(|sender| self.contains(sender))
    }

    /// Take the hidden events out of a page of them.
    pub fn strip(&self, events: &mut Vec<Value>) {
        events.retain(|event| !self.hides(event));
    }
}

/// Reads and writes one user's account data.
pub struct AccountData {
    store: Arc<FjallStore>,
}

impl AccountData {
    #[must_use]
    pub fn new(store: Arc<FjallStore>) -> Self {
        Self { store }
    }

    /// Store one entry, replacing whatever was there.
    ///
    /// Pass an empty `room_id` for the global kind.
    ///
    /// # Errors
    ///
    /// Returns [`AccountDataError`] if the write fails.
    pub fn put(
        &self,
        user_id: &str,
        room_id: &str,
        event_type: &str,
        content: &Value,
        position: u64,
    ) -> Result<(), AccountDataError> {
        Store::commit(
            self.store.as_ref(),
            &[
                (
                    keys::account_data(user_id, room_id, event_type),
                    content.to_string().into_bytes(),
                ),
                (
                    keys::account_data_stream(user_id, room_id, event_type),
                    position.to_be_bytes().to_vec(),
                ),
            ],
            Durability::Group,
        )?;
        Ok(())
    }

    /// How many entries `user_id` has, global and per-room together.
    ///
    /// A scan of the user's whole prefix, which is bounded by the cap the
    /// caller is about to enforce, so the cost is proportional to the limit
    /// and not to the server.
    ///
    /// # Errors
    ///
    /// Returns [`AccountDataError`] if the scan fails.
    pub fn count(&self, user_id: &str) -> Result<usize, AccountDataError> {
        Ok(ReadView::scan_prefix(
            self.store.as_ref(),
            &keys::user_prefix(keys::Keyspace::AccountData, user_id),
        )?
        .len())
    }

    /// One entry, or `None` if the user has never set it.
    ///
    /// # Errors
    ///
    /// Returns [`AccountDataError::Corrupt`] if the stored bytes are not
    /// JSON, which would mean the store itself is damaged: the only writer is
    /// [`Self::put`], and it writes what `serde_json` produced.
    pub fn get(
        &self,
        user_id: &str,
        room_id: &str,
        event_type: &str,
    ) -> Result<Option<Value>, AccountDataError> {
        let Some(bytes) = ReadView::get(
            self.store.as_ref(),
            &keys::account_data(user_id, room_id, event_type),
        )?
        else {
            return Ok(None);
        };
        serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|error| AccountDataError::Corrupt(format!("{event_type}: {error}")))
    }

    /// Whether `user_id` has turned invites off (MSC4380): their global
    /// `m.invite_permission_config` says `default_action: "block"`.
    ///
    /// The stable type wins over the unstable one when both are set. A
    /// missing, unreadable or unknown value means invites are welcome, as
    /// the MSC asks, so a damaged entry never locks a user out of invites.
    #[must_use]
    pub fn invites_blocked(&self, user_id: &str) -> bool {
        [INVITE_PERMISSION_CONFIG, INVITE_PERMISSION_CONFIG_UNSTABLE]
            .iter()
            .find_map(|kind| self.get(user_id, "", kind).ok().flatten())
            .is_some_and(|content| content["default_action"] == "block")
    }

    /// The users `user_id` ignores: the keys of `ignored_users` in their
    /// global `m.ignored_user_list`. A missing or unreadable list ignores
    /// nobody, so a damaged entry never hides anybody's messages. Their own
    /// name on it counts for nothing: a user hidden from themselves could
    /// not see what they send.
    #[must_use]
    pub fn ignored_users(&self, user_id: &str) -> IgnoredUsers {
        IgnoredUsers(
            self.get(user_id, "", IGNORED_USER_LIST)
                .ok()
                .flatten()
                .and_then(|content| {
                    let users = content["ignored_users"].as_object()?;
                    Some(users.keys().filter(|id| *id != user_id).cloned().collect())
                })
                .unwrap_or_default(),
        )
    }

    /// Every entry of one kind, as `/sync` wants them: `{type, content}`.
    ///
    /// Pass an empty `room_id` for the global kind. Sorted by type, because a
    /// prefix scan is, and a stable order is worth having even where the spec
    /// does not require one.
    ///
    /// # Errors
    ///
    /// Returns [`AccountDataError`] if the scan fails or a stored value is
    /// not JSON.
    pub fn all(&self, user_id: &str, room_id: &str) -> Result<Vec<Value>, AccountDataError> {
        let prefix = keys::account_data_prefix(user_id, room_id);
        let mut out = Vec::new();
        for (key, bytes) in ReadView::scan_prefix(self.store.as_ref(), &prefix)? {
            let Some(event_type) = keys::account_data_type(user_id, room_id, &key) else {
                continue;
            };
            let content: Value = serde_json::from_slice(&bytes)
                .map_err(|error| AccountDataError::Corrupt(format!("{event_type}: {error}")))?;
            out.push(serde_json::json!({ "type": event_type, "content": content }));
        }
        Ok(out)
    }

    /// Entries changed in `(since, until]`, or every entry for an initial
    /// sync. Old stores have no marks for their existing rows; those rows are
    /// correctly part of an initial sync and not new in an incremental one.
    ///
    /// # Errors
    ///
    /// Returns [`AccountDataError`] if account data or its stream marks cannot
    /// be read, or if stored account data is not JSON.
    pub fn between(
        &self,
        user_id: &str,
        room_id: &str,
        since: Option<u64>,
        until: u64,
    ) -> Result<Vec<Value>, AccountDataError> {
        let all = self.all(user_id, room_id)?;
        let Some(since) = since else { return Ok(all) };
        let mut out = Vec::new();
        for event in all {
            let Some(event_type) = event["type"].as_str() else {
                continue;
            };
            let mark = ReadView::get(
                self.store.as_ref(),
                &keys::account_data_stream(user_id, room_id, event_type),
            )?;
            let changed = mark
                .as_deref()
                .and_then(|bytes| bytes.try_into().ok())
                .map(u64::from_be_bytes)
                .is_some_and(|position| position > since && position <= until);
            if changed {
                out.push(event);
            }
        }
        Ok(out)
    }

    /// The rooms whose entries of `user_id` changed in `(since, until]`,
    /// with the empty string for the global kind.
    ///
    /// One scan of the user's stream marks, which the per-user cap bounds,
    /// and no contents: `/sync` asks this on every incremental request and
    /// every long-poll wake. A room with only account-data news has no
    /// events for the sync's read to find, and per-room scans would price
    /// each request at the user's room count.
    ///
    /// # Errors
    ///
    /// Returns [`AccountDataError`] if the scan fails.
    pub fn rooms_changed_between(
        &self,
        user_id: &str,
        since: u64,
        until: u64,
    ) -> Result<HashSet<String>, AccountDataError> {
        let prefix = keys::account_data_stream_user_prefix(user_id);
        let mut rooms = HashSet::new();
        for (key, bytes) in ReadView::scan_prefix(self.store.as_ref(), &prefix)? {
            let changed = <[u8; 8]>::try_from(&bytes[..])
                .map(u64::from_be_bytes)
                .is_ok_and(|position| position > since && position <= until);
            if changed && let Some(room_id) = keys::account_data_stream_room(user_id, &key) {
                rooms.insert(room_id.to_owned());
            }
        }
        Ok(rooms)
    }
}

/// What can go wrong reading or writing account data.
#[derive(Debug)]
pub enum AccountDataError {
    Storage(StoreError),
    /// Stored bytes that are not JSON.
    ///
    /// Its own variant rather than a `Backend` failure, because it is not one:
    /// the backend returned exactly what it was given, and what it was given
    /// is wrong. Reporting damaged data as a backend error would send whoever
    /// is debugging it to the storage engine, which is the one place the fault
    /// cannot be.
    Corrupt(String),
}

impl From<StoreError> for AccountDataError {
    fn from(error: StoreError) -> Self {
        Self::Storage(error)
    }
}

impl std::fmt::Display for AccountDataError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Storage(error) => write!(formatter, "storage: {error}"),
            Self::Corrupt(what) => write!(formatter, "stored account data is not JSON: {what}"),
        }
    }
}

impl std::error::Error for AccountDataError {}

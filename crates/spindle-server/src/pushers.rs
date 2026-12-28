//! Pushers: where a user's devices asked to be told about events.
//!
//! Stored and served here; driven by `push::deliver_loop`, which reads the
//! registrations back for every event a user's rules say to notify about.
//! What a client registers is kept faithfully, per user and per
//! `(app_id, pushkey)`. Two things remove a registration behind the
//! client's back: its gateway reporting the pushkey `rejected`, and the end
//! of the session that made it (`Accounts::delete_device` and
//! `Accounts::logout_everywhere`).

use std::collections::HashSet;
use std::sync::{Arc, Mutex, PoisonError};

use serde_json::Value;
use spindle_core::keys;
use spindle_store::{FjallStore, ReadView, Store, StoreError};

pub struct Pushers {
    store: Arc<FjallStore>,
    /// Everyone who may hold a pusher, so that the push loop does not ask
    /// the store about each member of a room to find the few who do. Read
    /// from the store on first use.
    ///
    /// Added to by [`Self::set`] and never taken from: whoever is in here
    /// is still looked up, so a pusher removed anywhere (`accounts.rs`
    /// deletes the rows itself) costs one empty scan and nothing else.
    holders: Mutex<Option<HashSet<String>>>,
}

impl Pushers {
    #[must_use]
    pub fn new(store: Arc<FjallStore>) -> Self {
        Self {
            store,
            holders: Mutex::new(None),
        }
    }

    /// Of `users`, those who may hold a pusher. It leaves out nobody who
    /// holds one; [`Self::list`] says what each has.
    #[must_use]
    pub fn possible_holders(&self, users: &[String]) -> Vec<String> {
        let mut holders = self.holders.lock().unwrap_or_else(PoisonError::into_inner);
        if holders.is_none() {
            match self.read_holders() {
                Ok(found) => *holders = Some(found),
                Err(error) => {
                    tracing::warn!("push: reading who holds a pusher: {error}");
                    return users.to_vec();
                }
            }
        }
        let Some(holders) = holders.as_ref() else {
            return users.to_vec();
        };
        if holders.is_empty() {
            return Vec::new();
        }
        users
            .iter()
            .filter(|user| holders.contains(*user))
            .cloned()
            .collect()
    }

    fn read_holders(&self) -> Result<HashSet<String>, StoreError> {
        let mut holders = HashSet::new();
        let every = keys::keyspace_prefix(keys::Keyspace::Pusher);
        ReadView::visit_prefix(self.store.as_ref(), &every, &mut |key, _| {
            if let Some(user_id) = keys::pusher_user(key)
                && !holders.contains(user_id)
            {
                holders.insert(user_id.to_owned());
            }
            Ok(())
        })?;
        Ok(holders)
    }

    /// Every pusher `user_id` has registered, as the objects `/pushers`
    /// returns.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the scan fails.
    pub fn list(&self, user_id: &str) -> Result<Vec<Value>, StoreError> {
        Ok(
            ReadView::scan_prefix(self.store.as_ref(), &keys::pusher_prefix(user_id))?
                .into_iter()
                .filter_map(|(_, bytes)| serde_json::from_slice(&bytes).ok())
                .collect(),
        )
    }

    /// How many pushers `user_id` holds.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the scan fails.
    pub fn count(&self, user_id: &str) -> Result<usize, StoreError> {
        Ok(ReadView::scan_prefix(self.store.as_ref(), &keys::pusher_prefix(user_id))?.len())
    }

    /// Whether `user_id` already holds a pusher under `(app_id, pushkey)`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the read fails.
    pub fn holds(&self, user_id: &str, app_id: &str, pushkey: &str) -> Result<bool, StoreError> {
        Ok(ReadView::get(self.store.as_ref(), &keys::pusher(user_id, app_id, pushkey))?.is_some())
    }

    /// Register or replace the pusher under `(app_id, pushkey)`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the write fails.
    pub fn set(
        &self,
        user_id: &str,
        app_id: &str,
        pushkey: &str,
        pusher: &Value,
    ) -> Result<(), StoreError> {
        Store::put(
            self.store.as_ref(),
            &keys::pusher(user_id, app_id, pushkey),
            pusher.to_string().as_bytes(),
        )?;
        // After the row: a first read of the holders that runs beside this
        // either sees the row or leaves a set for this to add to.
        if let Some(holders) = self
            .holders
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_mut()
        {
            holders.insert(user_id.to_owned());
        }
        Ok(())
    }

    /// Remove the pusher under `(app_id, pushkey)`, if there is one.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the delete fails.
    pub fn remove(&self, user_id: &str, app_id: &str, pushkey: &str) -> Result<(), StoreError> {
        Store::delete(self.store.as_ref(), &keys::pusher(user_id, app_id, pushkey))
    }
}

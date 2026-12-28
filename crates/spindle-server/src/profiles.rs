//! Global user profiles: display name and avatar.
//!
//! A profile is **not** room state. The spec has each room's member event
//! *copy* the profile at the moment membership is set, so this row is the
//! source and the member events are the propagation — which is why setting
//! a display name touches every joined room, and why reading one back
//! never does.
//!
//! Federation asks for these over `query/profile`, which is how a server
//! renders the name of a user it has never shared a room with.

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use spindle_core::keys;
use spindle_store::{FjallStore, ReadView, Store, StoreError};

/// One user's profile, both fields optional the way the spec has them:
/// absent means "never set", and clearing writes an absence.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Profile {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub displayname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub avatar_url: Option<String>,
    /// Every other field (spec v1.16, MSC4133): a client may put any JSON
    /// under any key on its own profile, and the whole profile is capped
    /// at [`MAX_PROFILE_BYTES`].
    #[serde(flatten)]
    pub extra: std::collections::BTreeMap<String, serde_json::Value>,
}

/// The spec's cap on a profile's serialized size.
pub const MAX_PROFILE_BYTES: usize = 64 * 1024;

/// The spec's cap on a profile field's key.
pub const MAX_KEY_BYTES: usize = 255;

/// Why a profile field was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldRefusal {
    KeyTooLarge,
    ProfileTooLarge,
    /// `displayname` and `avatar_url` are strings, or absent.
    NotAString,
    /// `m.tz` (MSC4175) is not shaped like an IANA time zone name.
    BadTimeZone,
}

/// The profile key for a user's time zone (MSC4175).
pub const TIME_ZONE_KEY: &str = "m.tz";

/// Whether `value` is shaped like an IANA time zone name.
///
/// The MSC lets a server validate loosely, because servers and clients carry
/// different versions of the time zone database. So this checks the shape
/// (non-empty ASCII path segments of letters, digits and `_+-`) and not
/// membership in a list that would go stale.
#[must_use]
pub fn is_time_zone_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value.split('/').all(|segment| {
            !segment.is_empty()
                && segment
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'-'))
        })
}

/// The server's profile store.
pub struct Profiles {
    store: Arc<FjallStore>,
}

impl Profiles {
    #[must_use]
    pub fn new(store: Arc<FjallStore>) -> Self {
        Self { store }
    }

    /// The stored profile, empty rather than absent for a user who never
    /// set one — the spec's `GET /profile` answers `{}` for them.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the store cannot be read.
    pub fn get(&self, user_id: &str) -> Result<Profile, StoreError> {
        Ok(ReadView::get(self.store.as_ref(), &keys::profile(user_id))?
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default())
    }

    /// Set or clear one field by key (spec v1.16): `displayname` and
    /// `avatar_url` are the two the rest of the server reads, anything
    /// else is kept as given. `None` clears.
    ///
    /// # Errors
    ///
    /// Returns the [`FieldRefusal`] in the outer `Ok` when the key or the
    /// resulting profile is over the cap, and [`StoreError`] if the store
    /// cannot be read or written.
    pub fn set_field(
        &self,
        user_id: &str,
        key: &str,
        value: Option<serde_json::Value>,
    ) -> Result<Result<Profile, FieldRefusal>, StoreError> {
        if key.len() > MAX_KEY_BYTES {
            return Ok(Err(FieldRefusal::KeyTooLarge));
        }
        let mut profile = self.get(user_id)?;
        match key {
            "displayname" | "avatar_url" => {
                let text = match value {
                    None | Some(serde_json::Value::Null) => None,
                    Some(serde_json::Value::String(text)) => Some(text),
                    Some(_) => return Ok(Err(FieldRefusal::NotAString)),
                };
                if key == "displayname" {
                    profile.displayname = text;
                } else {
                    profile.avatar_url = text;
                }
            }
            TIME_ZONE_KEY => match value {
                None | Some(serde_json::Value::Null) => {
                    profile.extra.remove(key);
                }
                Some(serde_json::Value::String(name)) if is_time_zone_name(&name) => {
                    profile
                        .extra
                        .insert(key.to_owned(), serde_json::Value::String(name));
                }
                Some(_) => return Ok(Err(FieldRefusal::BadTimeZone)),
            },
            _ => match value {
                Some(value) => {
                    profile.extra.insert(key.to_owned(), value);
                }
                None => {
                    profile.extra.remove(key);
                }
            },
        }
        let encoded =
            serde_json::to_vec(&profile).map_err(|error| StoreError::Backend(error.to_string()))?;
        if encoded.len() > MAX_PROFILE_BYTES {
            return Ok(Err(FieldRefusal::ProfileTooLarge));
        }
        Store::put(self.store.as_ref(), &keys::profile(user_id), &encoded)?;
        Ok(Ok(profile))
    }

    /// Replace the whole profile with `fields` (MSC4437): what the body
    /// omits is deleted. Each field is held to the rules of
    /// [`Profiles::set_field`], and the candidate is built and checked in
    /// full before the one store write, so a refusal leaves the stored
    /// profile as it was. Returns the profile before and after.
    ///
    /// # Errors
    ///
    /// Returns the [`FieldRefusal`] in the outer `Ok` for the first field
    /// that fails, and [`StoreError`] if the store cannot be read or
    /// written.
    pub fn replace(
        &self,
        user_id: &str,
        fields: serde_json::Map<String, serde_json::Value>,
    ) -> Result<Result<(Profile, Profile), FieldRefusal>, StoreError> {
        let before = self.get(user_id)?;
        let mut after = Profile::default();
        for (key, value) in fields {
            if key.len() > MAX_KEY_BYTES {
                return Ok(Err(FieldRefusal::KeyTooLarge));
            }
            match key.as_str() {
                "displayname" | "avatar_url" => {
                    let text = match value {
                        serde_json::Value::Null => None,
                        serde_json::Value::String(text) => Some(text),
                        _ => return Ok(Err(FieldRefusal::NotAString)),
                    };
                    if key == "displayname" {
                        after.displayname = text;
                    } else {
                        after.avatar_url = text;
                    }
                }
                TIME_ZONE_KEY => match value {
                    serde_json::Value::Null => {}
                    serde_json::Value::String(name) if is_time_zone_name(&name) => {
                        after.extra.insert(key, serde_json::Value::String(name));
                    }
                    _ => return Ok(Err(FieldRefusal::BadTimeZone)),
                },
                _ => {
                    after.extra.insert(key, value);
                }
            }
        }
        let encoded =
            serde_json::to_vec(&after).map_err(|error| StoreError::Backend(error.to_string()))?;
        if encoded.len() > MAX_PROFILE_BYTES {
            return Ok(Err(FieldRefusal::ProfileTooLarge));
        }
        Store::put(self.store.as_ref(), &keys::profile(user_id), &encoded)?;
        Ok(Ok((before, after)))
    }

    /// Set one field, keeping the other.
    ///
    /// # Errors
    ///
    /// Returns [`FieldRefusal::ProfileTooLarge`] in the outer `Ok` when a
    /// new value leaves the profile over the cap, and [`StoreError`] if the
    /// store cannot be read or written.
    pub fn set(
        &self,
        user_id: &str,
        displayname: Option<Option<String>>,
        avatar_url: Option<Option<String>>,
    ) -> Result<Result<Profile, FieldRefusal>, StoreError> {
        let (profile, encoded) = match self.candidate(user_id, displayname, avatar_url)? {
            Ok(candidate) => candidate,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Store::put(self.store.as_ref(), &keys::profile(user_id), &encoded)?;
        Ok(Ok(profile))
    }

    /// Whether [`Profiles::set`] would take these values, without writing.
    /// A request that also creates or changes the account asks this first,
    /// so that a refusal leaves nothing half done.
    ///
    /// # Errors
    ///
    /// As [`Profiles::set`].
    pub fn check(
        &self,
        user_id: &str,
        displayname: Option<Option<String>>,
        avatar_url: Option<Option<String>>,
    ) -> Result<Result<(), FieldRefusal>, StoreError> {
        Ok(self
            .candidate(user_id, displayname, avatar_url)?
            .map(|_| ()))
    }

    /// The profile [`Profiles::set`] would store, and its stored form.
    #[allow(
        clippy::option_option,
        reason = "the arguments of `set`: leave alone, clear, or set"
    )]
    fn candidate(
        &self,
        user_id: &str,
        displayname: Option<Option<String>>,
        avatar_url: Option<Option<String>>,
    ) -> Result<Result<(Profile, Vec<u8>), FieldRefusal>, StoreError> {
        // A clear only shrinks the profile. It is never refused, so a row
        // stored over the cap before this check existed can still be cleared.
        let sets_value =
            matches!(displayname, Some(Some(_))) || matches!(avatar_url, Some(Some(_)));
        let mut profile = self.get(user_id)?;
        if let Some(displayname) = displayname {
            profile.displayname = displayname;
        }
        if let Some(avatar_url) = avatar_url {
            profile.avatar_url = avatar_url;
        }
        let encoded =
            serde_json::to_vec(&profile).map_err(|error| StoreError::Backend(error.to_string()))?;
        if sets_value && encoded.len() > MAX_PROFILE_BYTES {
            return Ok(Err(FieldRefusal::ProfileTooLarge));
        }
        Ok(Ok((profile, encoded)))
    }
}

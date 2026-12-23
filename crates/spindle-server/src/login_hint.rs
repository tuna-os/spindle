//! The `login_hint` of an authorization request (MSC4198).
//!
//! A hint says who the client thinks is about to sign in. It comes from a
//! URL that a stranger can write, so it only saves the person typing: it
//! fills in a form field here, or goes to the upstream provider, which asks
//! for its own proof. No account is looked up for it, so a page cannot say
//! whether the account exists.

use ruma::UserId;
use serde::{Deserialize, Deserializer, Serialize};

use crate::user_ids;

/// The prefix of a hint that is a Matrix ID. MSC4198 has it in lowercase.
const MXID_PREFIX: &str = "mxid:";

/// The spec's limit for a user ID. An email address is shorter (254).
const MAX_VALUE_BYTES: usize = 255;

/// A usable hint: `mxid:` and a full user ID, or a plain account address.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct LoginHint(String);

impl LoginHint {
    /// `None` for anything else, which a caller treats as no hint.
    fn parse(hint: &str) -> Option<Self> {
        let mxid = hint.strip_prefix(MXID_PREFIX);
        let value = mxid.unwrap_or(hint);
        let usable = value.len() <= MAX_VALUE_BYTES
            && if mxid.is_some() {
                is_user_id(value)
            } else {
                is_address(value)
            };
        usable.then(|| Self(hint.to_owned()))
    }

    /// The field of a query or a form. An unusable hint is `None` and not an
    /// error, because an error would stop the sign-in.
    pub(crate) fn lenient<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Self>, D::Error> {
        let hint = Option::<String>::deserialize(deserializer)?;
        Ok(hint.as_deref().and_then(Self::parse))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }

    /// The username to fill in on a sign-in page of `server_name`.
    pub(crate) fn username(&self, server_name: &str) -> Option<&str> {
        user_ids::local_localpart(self.0.strip_prefix(MXID_PREFIX)?, server_name)
    }

    /// The address to send to an upstream provider. A Matrix ID is not
    /// sent: it is not a name the provider gave out, and its localpart can
    /// be the name of a different person there.
    pub(crate) fn address(&self) -> Option<&str> {
        (!self.0.starts_with(MXID_PREFIX)).then_some(self.as_str())
    }
}

/// The spec's current grammar, not the historical one: no account here can
/// have a historical localpart, and that grammar allows markup.
fn is_user_id(value: &str) -> bool {
    <&UserId>::try_from(value).is_ok_and(|user| user.validate_strict().is_ok())
}

/// `name@domain`: the RFC 5322 dot-atom, without the quoted form, and a
/// hostname. That leaves out `:`, and so each hint type that MSC4198 may get
/// later: a type this server does not know is not an address.
fn is_address(value: &str) -> bool {
    value.split_once('@').is_some_and(|(name, domain)| {
        name.split('.').all(is_atom) && domain.split('.').all(is_hostname_label)
    })
}

fn is_atom(part: &str) -> bool {
    !part.is_empty()
        && part
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&byte))
}

fn is_hostname_label(label: &str) -> bool {
    (1..=63).contains(&label.len())
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

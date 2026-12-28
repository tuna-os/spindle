//! Short-lived admin tokens minted from the host (#1269).
//!
//! An operator with a shell on the host already owns the server, but the
//! admin API asks for a token, and getting one took a password or two
//! restarts. `spindle issue-admin-token` asks the running server for one
//! over a Unix socket ([`socket`]); this is what the server hands out.
//!
//! Two decisions keep the credential small.
//!
//! **It is not a session.** Only [`crate::admin::AdminActor`] looks here, so
//! the token opens the admin API and is unknown to every other route. A
//! session would read the admin's messages, add a device to their account,
//! and could trade itself through `/login/get_token` for one that never
//! expires.
//!
//! **It lives in memory.** A restart ends every token, and none is ever in
//! the store or in a backup of it. As in the store, what is kept is the
//! token's digest.

use std::collections::HashMap;
use std::sync::Mutex;

use crate::accounts::{random_id, random_token};

#[cfg(unix)]
pub mod socket;

/// The lifetime of a token when the operator names none: long enough for
/// the call it was issued for.
pub const DEFAULT_TTL_MS: u64 = 15 * 60 * 1000;

/// The longest lifetime an operator may ask for. Past an hour the right
/// credential is a login, which its holder can see and end.
pub const MAX_TTL_MS: u64 = 60 * 60 * 1000;

/// The most tokens live at once. Issuing refuses past it and never evicts,
/// so a script in a loop cannot end the token another operator is using.
pub const MAX_LIVE: usize = 64;

/// What every token starts with, which is how the admin API knows one it no
/// longer holds: without it an expired token would go to a delegated
/// provider for introspection.
const PREFIX: &str = "spadm";

/// A live token, without the token.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Grant {
    /// Names the token in the audit log and to `revoke-admin-token`. Not a
    /// secret.
    pub token_id: String,
    pub localpart: String,
    pub expires_at_ms: u64,
}

/// Every live token of this process.
#[derive(Default)]
pub struct Tokens {
    by_digest: Mutex<HashMap<[u8; 32], Grant>>,
}

impl Tokens {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether `token` is one of this kind, live or not.
    #[must_use]
    pub fn is_host_token(token: &str) -> bool {
        token
            .strip_prefix(PREFIX)
            .is_some_and(|rest| rest.starts_with('_'))
    }

    /// Mint a token for `localpart`, or `None` while [`MAX_LIVE`] are live.
    /// Whether the account may have one is the caller's question.
    #[must_use]
    pub fn mint(&self, localpart: &str, ttl_ms: u64, now_ms: u64) -> Option<(String, Grant)> {
        let token = random_token(PREFIX);
        let grant = Grant {
            token_id: random_id("HAT"),
            localpart: localpart.to_owned(),
            expires_at_ms: now_ms.saturating_add(ttl_ms),
        };
        let mut live = self.lock();
        live.retain(|_, grant| grant.expires_at_ms > now_ms);
        if live.len() >= MAX_LIVE {
            return None;
        }
        live.insert(digest(&token), grant.clone());
        Some((token, grant))
    }

    /// The grant behind `token`, if it is live at `now_ms`.
    #[must_use]
    pub fn find(&self, token: &str, now_ms: u64) -> Option<Grant> {
        self.lock()
            .get(&digest(token))
            .filter(|grant| grant.expires_at_ms > now_ms)
            .cloned()
    }

    /// End the token `token_id` names, returning what it was. `None` when
    /// none that is live at `now_ms` has that ID.
    pub fn revoke(&self, token_id: &str, now_ms: u64) -> Option<Grant> {
        let mut live = self.lock();
        live.retain(|_, grant| grant.expires_at_ms > now_ms);
        let key = live
            .iter()
            .find_map(|(key, grant)| (grant.token_id == token_id).then_some(*key))?;
        live.remove(&key)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<[u8; 32], Grant>> {
        self.by_digest
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

fn digest(token: &str) -> [u8; 32] {
    *blake3::hash(token.as_bytes()).as_bytes()
}

#[cfg(test)]
mod tests {
    use super::{MAX_LIVE, Tokens};

    #[test]
    fn a_token_is_live_until_its_expiry_and_not_at_it() {
        let tokens = Tokens::new();
        let (token, grant) = tokens.mint("alice", 1000, 5000).unwrap();
        assert!(Tokens::is_host_token(&token));
        assert_eq!(tokens.find(&token, 5999), Some(grant.clone()));
        assert_eq!(tokens.find(&token, 6000), None);
        assert_eq!(tokens.revoke(&grant.token_id, 6000), None);
    }

    #[test]
    fn revoking_ends_the_token_it_names_only() {
        let tokens = Tokens::new();
        let (first, grant) = tokens.mint("alice", 1000, 0).unwrap();
        let (second, _) = tokens.mint("alice", 1000, 0).unwrap();
        assert_eq!(tokens.revoke(&grant.token_id, 1), Some(grant.clone()));
        assert_eq!(tokens.find(&first, 1), None);
        assert!(tokens.find(&second, 1).is_some());
        assert_eq!(tokens.revoke(&grant.token_id, 1), None);
    }

    #[test]
    fn live_tokens_are_capped_and_expired_ones_make_room() {
        let tokens = Tokens::new();
        let (first, _) = tokens.mint("alice", 1000, 0).unwrap();
        for _ in 1..MAX_LIVE {
            tokens.mint("alice", 1000, 0).unwrap();
        }
        assert!(tokens.mint("alice", 1000, 999).is_none());
        assert!(tokens.find(&first, 999).is_some());
        assert!(tokens.mint("alice", 1000, 1000).is_some());
    }
}

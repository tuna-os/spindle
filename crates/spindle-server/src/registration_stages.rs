//! The stages that come before registration's last one: the policy
//! (`m.login.terms`) and the CAPTCHA (`m.login.recaptcha`).
//!
//! Registration is stateless: it keeps no table of half-finished flows.
//! So a completed stage hands back a session ID that proves itself: a
//! timestamp, the set of stages done and a keyed hash of both under a key
//! made at start-up. The next request presents that ID, and registration
//! checks it. A restart voids IDs in flight, and the client simply starts
//! the flow again. The stages run in a fixed order, policy first, so none
//! can be used to skip another.

use std::sync::{Mutex, OnceLock};

use axum::Json;
use axum::http::StatusCode;
use serde_json::{Value, json};

use crate::AppState;
use crate::registration_terms;

/// How long a session stays good.
const SESSION_TTL_MS: u64 = 60 * 60 * 1000;

const TERMS: u8 = 1;
const CAPTCHA: u8 = 2;

fn key() -> &'static [u8; 32] {
    static KEY: OnceLock<[u8; 32]> = OnceLock::new();
    KEY.get_or_init(|| {
        let mut key = [0_u8; 32];
        crate::secrets::fill(&mut key);
        key
    })
}

/// The stages this server asks for, in order, as `(bit, type)`.
#[must_use]
pub fn required(state: &AppState) -> Vec<(u8, &'static str)> {
    let mut stages = Vec::new();
    if registration_terms::enabled(state) {
        stages.push((TERMS, registration_terms::STAGE));
    }
    if state.captcha.is_some() {
        stages.push((CAPTCHA, crate::captcha::STAGE));
    }
    stages
}

/// The `params` of every stage in front of the last one.
#[must_use]
pub fn params(state: &AppState) -> Value {
    let mut params = json!({});
    if registration_terms::enabled(state) {
        params[registration_terms::STAGE] = registration_terms::params(state);
    }
    if let Some(captcha) = &state.captcha {
        params[crate::captcha::STAGE] = captcha.params();
    }
    params
}

fn mac(timestamp: u64, done: u8) -> String {
    blake3::keyed_hash(key(), format!("{timestamp}.{done}").as_bytes())
        .to_hex()
        .to_string()
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

/// A session ID that shows the stages in `done` are complete.
fn mint_session(done: u8) -> String {
    let timestamp = now_ms();
    format!("{timestamp}.{done}.{}", mac(timestamp, done))
}

/// The stages `session` proves, or `0` for one this server did not make or
/// that is stale.
fn session_done(session: &str) -> u8 {
    let mut parts = session.splitn(3, '.');
    let (Some(timestamp), Some(done), Some(tag)) = (parts.next(), parts.next(), parts.next())
    else {
        return 0;
    };
    let (Ok(timestamp), Ok(done)) = (timestamp.parse::<u64>(), done.parse::<u8>()) else {
        return 0;
    };
    let fresh = now_ms().saturating_sub(timestamp) < SESSION_TTL_MS;
    if fresh && crate::web::ct_eq(mac(timestamp, done).as_bytes(), tag.as_bytes()) {
        done
    } else {
        0
    }
}

/// Sessions that have already registered an account, by their MAC, kept
/// until they would have gone stale anyway. A completed session is a
/// pass, and a pass is spent by the registration it lets through:
/// without this, one solved CAPTCHA is a pass any number of clients can
/// attach to registrations for the session's whole hour, and the stage
/// adds one solve per hour and nothing more. Capped and swept like the
/// other in-memory tables, so the cure is not a new unbounded store.
static SPENT: OnceLock<Mutex<std::collections::HashMap<String, u64>>> = OnceLock::new();

const MAX_SPENT_SESSIONS: usize = 10_000;

fn spent() -> &'static Mutex<std::collections::HashMap<String, u64>> {
    SPENT.get_or_init(|| Mutex::new(std::collections::HashMap::new()))
}

/// Whether `session` has already registered an account.
fn is_spent(session: &str) -> bool {
    let Some(tag) = session.rsplit('.').next() else {
        return false;
    };
    spent()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .contains_key(tag)
}

/// Mark `session` as registering an account; `false` if it already did.
/// Called by the register handler before the account is made, so that of
/// two requests racing on one session only one gets through. A
/// registration that then fails gives it back with [`unspend`], so an
/// honest client can fix its request and retry with the stages it already
/// proved.
pub fn spend(session: &str) -> bool {
    let Some(tag) = session.rsplit('.').next() else {
        return false;
    };
    let now = now_ms();
    let mut spent = spent()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    spent.retain(|_, minted| now.saturating_sub(*minted) < SESSION_TTL_MS);
    if spent.len() >= MAX_SPENT_SESSIONS {
        // The oldest go first, as in the other capped tables: a session
        // near its own expiry is the one whose loss matters least.
        let mut by_age: Vec<(u64, String)> = spent
            .iter()
            .map(|(tag, minted)| (*minted, tag.clone()))
            .collect();
        by_age.sort_unstable();
        for (_, tag) in by_age.iter().take(spent.len() - MAX_SPENT_SESSIONS + 1) {
            spent.remove(tag);
        }
    }
    spent.insert(tag.to_owned(), now).is_none()
}

/// Give back a session whose registration did not happen.
pub fn unspend(session: &str) {
    if let Some(tag) = session.rsplit('.').next() {
        spent()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(tag);
    }
}

/// The stages in front of registration's last one. `None` lets the request
/// go on; `Some` is the 401 to send back.
///
/// The `challenge` is the registration challenge the caller builds, so the
/// flows and params the client sees stay in one place.
pub async fn gate(
    state: &AppState,
    auth: Option<&Value>,
    remote_ip: &str,
    challenge: (StatusCode, Json<Value>),
) -> Option<(StatusCode, Json<Value>)> {
    let stages = required(state);
    let all = stages.iter().fold(0, |mask, (bit, _)| mask | bit);
    let done = auth
        .and_then(|auth| auth["session"].as_str())
        .map_or(0, |session| {
            if is_spent(session) {
                0
            } else {
                session_done(session)
            }
        });
    if all != 0 && done & all == all {
        return None;
    }
    let (status, Json(mut body)) = challenge;
    let mut done = done & all;
    // Only the next stage in order can be completed.
    let next = stages.iter().find(|(bit, _)| done & bit == 0);
    if let (Some(auth), Some(&(bit, stage))) = (auth, next)
        && auth["type"] == stage
    {
        let passed = if bit == CAPTCHA {
            let token = auth["response"].as_str().unwrap_or_default();
            // `next` exists only when the verifier does.
            match &state.captcha {
                Some(captcha) => captcha.verify(token, Some(remote_ip)).await,
                None => false,
            }
        } else {
            true
        };
        if passed {
            done |= bit;
        } else {
            body["errcode"] = json!("M_UNAUTHORIZED");
            body["error"] = json!("the CAPTCHA was not solved");
        }
    }
    if done != 0 {
        body["completed"] = json!(
            stages
                .iter()
                .filter(|(bit, _)| done & bit != 0)
                .map(|(_, stage)| *stage)
                .collect::<Vec<_>>()
        );
        body["session"] = json!(mint_session(done));
    }
    Some((status, Json(body)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_session_verifies_and_a_forged_one_does_not() {
        let session = mint_session(TERMS);
        assert_eq!(session_done(&session), TERMS);
        assert_eq!(session_done("register"), 0);
        let (timestamp, rest) = session.split_once('.').unwrap();
        // The stage set is covered by the hash: claiming more is refused.
        assert_eq!(
            session_done(&format!(
                "{timestamp}.{}.{}",
                TERMS | CAPTCHA,
                rest.split_once('.').unwrap().1
            )),
            0
        );
        assert_eq!(
            session_done(&format!("{timestamp}.{TERMS}.{}", "0".repeat(64))),
            0
        );
    }

    #[test]
    fn a_stale_session_is_refused() {
        let old = now_ms() - SESSION_TTL_MS - 1;
        assert_eq!(
            session_done(&format!("{old}.{TERMS}.{}", mac(old, TERMS))),
            0
        );
    }
}

#[cfg(test)]
mod spend_tests {
    use super::{spend, unspend};

    /// Two registrations racing on one solved session: the first takes it,
    /// and only a registration that failed gives it back.
    #[test]
    fn a_session_is_taken_once_until_it_is_given_back() {
        let session = "1.3.spend-test-tag";
        assert!(spend(session));
        assert!(!spend(session));
        unspend(session);
        assert!(spend(session));
    }
}

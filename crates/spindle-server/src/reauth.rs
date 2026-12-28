//! Re-authentication through an upstream provider (#1272): what stands in
//! for the password stage when `[auth] password_login = false`.
//!
//! A change that a stolen access token must not be enough to make asks for
//! the `m.login.sso` stage of user-interactive authentication:
//!
//! 1. The 401 names a session. It belongs to one request: the account, the
//!    device that asked, the operation and its exact target.
//! 2. The client opens the fallback page for the session in a browser. The
//!    page names the change, and its buttons go to the provider, which must
//!    sign the person in again (`upstream.rs` checks that it did).
//! 3. The callback completes the session, and the client repeats the
//!    request with it. A session lets one request through.
//!
//! Sessions are in memory only: a restart closes them all, which costs a
//! person one more click and never lets a change through.

use std::collections::{BTreeSet, HashMap};
use std::fmt::Write as _;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::extract::{Form, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::AppState;
use crate::accounts::{Accounts, Identity};
use crate::errors::MatrixError;
use crate::routes::{localpart_of, password_uia, uia_exempt};
use crate::web::{self, FormTargets, escape, hidden, urlencode};

/// The stage, and the name of its fallback page.
const STAGE: &str = "m.login.sso";

/// From the challenge to the retry: long enough to sign in at a provider
/// with a second factor.
const SESSION_LIFETIME: Duration = Duration::from_secs(600);

/// The most open sessions of one account. The next one takes the place of
/// the account's own oldest.
const MAX_SESSIONS_PER_ACCOUNT: usize = 10;

/// The most open sessions of all accounts together. At the cap an account
/// with none is refused, and nobody loses a session to somebody else.
const MAX_SESSIONS: usize = 10_000;

/// The most bytes of target one session holds. The client writes the
/// target, so without this the caps above would not bound the memory.
/// Room for more than a thousand device IDs.
const MAX_TARGET_BYTES: usize = 16 * 1024;

/// What a session lets through, with its exact target.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Operation {
    DeleteDevice(String),
    /// A set, so the order and the repeats of the request do not matter.
    DeleteDevices(BTreeSet<String>),
    Deactivate,
    AddThreepid {
        sid: String,
        /// The address the `sid` is for, when the caller could name it.
        address: Option<String>,
    },
}

impl Operation {
    /// The fixed session name the password stage uses.
    fn password_session(&self) -> &'static str {
        match self {
            Self::DeleteDevice(_) => "delete_device",
            Self::DeleteDevices(_) => "delete_devices",
            Self::Deactivate => "deactivate",
            Self::AddThreepid { .. } => "add_threepid",
        }
    }

    fn target_bytes(&self) -> usize {
        match self {
            Self::DeleteDevice(id) => id.len(),
            Self::DeleteDevices(ids) => ids.iter().map(String::len).sum(),
            Self::Deactivate => 0,
            Self::AddThreepid { sid, address } => {
                sid.len() + address.as_ref().map_or(0, String::len)
            }
        }
    }

    /// The change in words, as HTML with its target escaped.
    fn describe(&self) -> String {
        match self {
            Self::DeleteDevice(id) => {
                format!("Sign out and remove the device <code>{}</code>", escape(id))
            }
            Self::DeleteDevices(ids) => {
                let mut html = "Sign out and remove these devices:".to_owned();
                for id in ids {
                    let _ = write!(html, " <code>{}</code>", escape(id));
                }
                html
            }
            Self::Deactivate => "Deactivate the account permanently".to_owned(),
            Self::AddThreepid { sid, address } => address.as_ref().map_or_else(
                || {
                    format!(
                        "Add the email address of the request <code>{}</code>",
                        escape(sid)
                    )
                },
                |address| format!("Add the email address <strong>{}</strong>", escape(address)),
            ),
        }
    }
}

/// One challenged request.
#[derive(Clone)]
struct Session {
    localpart: String,
    /// The device whose access token made the request.
    device_id: String,
    operation: Operation,
    expires: Instant,
    /// Whether the provider has confirmed the person.
    completed: bool,
}

impl Session {
    fn is_for(&self, identity: &Identity, localpart: &str, operation: &Operation) -> bool {
        self.localpart == localpart
            && self.device_id == identity.device_id
            && self.operation == *operation
    }
}

/// What a presented session is worth to a request.
#[derive(Debug, Eq, PartialEq)]
enum Presented {
    /// It was completed for this request, and is now spent.
    Taken,
    /// It is this request's, and the provider has not confirmed it yet.
    Open,
    /// Unknown, expired, or another request's.
    Nothing,
}

/// The open sessions, by the digest of their ID.
#[derive(Default)]
pub struct Sessions {
    open: Mutex<HashMap<[u8; 32], Session>>,
}

impl Sessions {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<[u8; 32], Session>> {
        self.open
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Open a session for one request; `None` when the server is full.
    fn open(
        &self,
        identity: &Identity,
        localpart: &str,
        operation: Operation,
        now: Instant,
    ) -> Option<String> {
        let mut open = self.lock();
        open.retain(|_, session| session.expires > now);
        let own = open
            .values()
            .filter(|session| session.localpart == localpart)
            .count();
        if own >= MAX_SESSIONS_PER_ACCOUNT || (own > 0 && open.len() >= MAX_SESSIONS) {
            let oldest = open
                .iter()
                .filter(|(_, session)| session.localpart == localpart)
                .min_by_key(|(_, session)| session.expires)
                .map(|(key, _)| *key)?;
            open.remove(&oldest);
        }
        if open.len() >= MAX_SESSIONS {
            return None;
        }
        let id = web::random_secret();
        open.insert(
            web::digest(&id),
            Session {
                localpart: localpart.to_owned(),
                device_id: identity.device_id.clone(),
                operation,
                expires: now + SESSION_LIFETIME,
                completed: false,
            },
        );
        Some(id)
    }

    /// Spend `id` on a request, if it was completed for exactly that one.
    /// Under one lock, so of two requests that race only one gets through.
    fn present(
        &self,
        id: &str,
        identity: &Identity,
        localpart: &str,
        operation: &Operation,
        now: Instant,
    ) -> Presented {
        let mut open = self.lock();
        let key = web::digest(id);
        match open.get(&key) {
            Some(session)
                if session.expires > now && session.is_for(identity, localpart, operation) =>
            {
                if session.completed {
                    open.remove(&key);
                    Presented::Taken
                } else {
                    Presented::Open
                }
            }
            _ => Presented::Nothing,
        }
    }

    /// Complete `id`, if it is open and `localpart`'s own.
    fn complete(&self, id: &str, localpart: &str, now: Instant) -> bool {
        match self.lock().get_mut(&web::digest(id)) {
            Some(session) if session.expires > now && session.localpart == localpart => {
                session.completed = true;
                true
            }
            _ => false,
        }
    }

    fn live(&self, id: &str, now: Instant) -> Option<Session> {
        self.lock()
            .get(&web::digest(id))
            .filter(|session| session.expires > now)
            .cloned()
    }
}

/// The upstream callback's half: the provider confirmed that the person
/// behind `localpart` signed in just now. `false` when the session is not
/// theirs, or not open any more.
pub(crate) fn complete(state: &AppState, session: &str, localpart: &str) -> bool {
    state.reauth.complete(session, localpart, Instant::now())
}

/// Prove the person again before `operation`: with the password, or
/// through the provider when passwords are off and the account is linked
/// to one. `Ok(Some(challenge))` is the 401 to answer with, `Ok(None)` lets
/// the operation through.
///
/// # Errors
///
/// Those of [`password_uia`], which includes the refusal of an account
/// that has neither a password to use nor a link; a target too large to
/// hold; or a server that is full of open sessions.
pub(crate) fn uia(
    state: &AppState,
    identity: &Identity,
    headers: &HeaderMap,
    auth: Option<&Value>,
    operation: Operation,
) -> Result<Option<Json<Value>>, MatrixError> {
    let localpart = localpart_of(&identity.user_id);
    if state.password_login_enabled()
        || uia_exempt(state, headers)
        || linked_providers(state, &localpart)?.is_empty()
    {
        let session = operation.password_session();
        return password_uia(state, &localpart, headers, auth, session);
    }
    if operation.target_bytes() > MAX_TARGET_BYTES {
        return Err(MatrixError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "M_TOO_LARGE",
            "too many devices for one request; remove them in smaller groups",
        ));
    }
    let now = Instant::now();
    // The spec's fallback retry carries the session alone, so a missing
    // type is this stage. Any other type is an attempt at another one.
    let presented = auth
        .filter(|auth| auth.get("type").is_none_or(|kind| kind == STAGE))
        .and_then(|auth| auth["session"].as_str());
    let mut session = None;
    if let Some(id) = presented {
        match state
            .reauth
            .present(id, identity, &localpart, &operation, now)
        {
            Presented::Taken => return Ok(None),
            // A client that asks before the person is done keeps the
            // session that the browser is busy with.
            Presented::Open => session = Some(id.to_owned()),
            Presented::Nothing => {}
        }
    }
    let session = session
        .or_else(|| state.reauth.open(identity, &localpart, operation, now))
        .ok_or_else(|| MatrixError::limit_exceeded(60_000))?;
    Ok(Some(Json(json!({
        "flows": [{ "stages": [STAGE] }],
        "params": {},
        "session": session,
    }))))
}

/// The configured providers that `localpart` has an identity at, as
/// `(id, label)`.
fn linked_providers(
    state: &AppState,
    localpart: &str,
) -> Result<Vec<(String, String)>, MatrixError> {
    let providers = &state.config.auth.upstream_oidc;
    let links = crate::upstream::links_of(
        state.store.as_ref(),
        providers.iter().map(|provider| provider.id.as_str()),
        localpart,
    )
    .map_err(|error| MatrixError::internal(&error.to_string()))?;
    Ok(providers
        .iter()
        .filter(|provider| links.iter().any(|(id, _)| *id == provider.id))
        .map(|provider| {
            let label = crate::upstream::label(provider).to_owned();
            (provider.id.clone(), label)
        })
        .collect())
}

pub fn routes() -> Router<AppState> {
    Router::new().route(
        "/_matrix/client/v3/auth/{auth_type}/fallback/web",
        get(fallback_page).post(fallback_start),
    )
}

#[derive(Deserialize)]
struct SessionQuery {
    #[serde(default)]
    session: String,
}

#[derive(Deserialize)]
struct StartForm {
    csrf: Option<String>,
    provider: Option<String>,
}

fn dead_session(state: &AppState) -> Response {
    crate::upstream::notice(
        state,
        StatusCode::NOT_FOUND,
        "Nothing to confirm",
        "This request does not exist, or it has expired. Go back to your application and \
         start again.",
    )
}

/// `GET /_matrix/client/v3/auth/m.login.sso/fallback/web?session=…`
///
/// It only asks. Someone with a stolen token can send this link to the
/// account's owner, so the page says what the session is for, and nothing
/// starts until the person presses a button.
async fn fallback_page(
    State(state): State<AppState>,
    Path(auth_type): Path<String>,
    Query(query): Query<SessionQuery>,
    headers: HeaderMap,
) -> Result<Response, MatrixError> {
    let session = state.reauth.live(&query.session, Instant::now());
    let Some(session) = session.filter(|_| auth_type == STAGE) else {
        return Ok(dead_session(&state));
    };
    if session.completed {
        return Ok(confirmed(&state));
    }
    let (csrf, set_csrf) = web::signed_out_csrf(&state, &headers);
    let mut buttons = String::new();
    for (id, label) in linked_providers(&state, &session.localpart)? {
        let _ = write!(
            buttons,
            "<button type=\"submit\" name=\"provider\" value=\"{}\">Continue with {}</button>",
            escape(&id),
            escape(&label),
        );
    }
    let accounts = Accounts::new(state.store.as_ref(), &state.config.server.name);
    let body = format!(
        "<h1>Confirm it is you</h1>\
         <p>An application asks to make this change to <strong>{user}</strong>:</p>\
         <p>{change}</p>\
         <p>Continue only if you started this yourself. You then sign in again at your \
         identity provider.</p>\
         <form method=\"post\" action=\"/_matrix/client/v3/auth/{STAGE}/fallback/web?session={id}\">\
         {csrf}{buttons}</form>",
        user = escape(&accounts.user_id(&session.localpart)),
        change = session.operation.describe(),
        id = escape(&urlencode(&query.session)),
        csrf = hidden("csrf", &csrf),
    );
    let response = web::html(
        StatusCode::OK,
        FormTargets::Redirecting,
        web::page(&state, "Confirm it is you", &body),
    );
    Ok(match set_csrf {
        Some(cookie) => web::with_cookie(response, &cookie),
        None => response,
    })
}

/// `POST` of the same: off to the provider the person chose.
async fn fallback_start(
    State(state): State<AppState>,
    Path(auth_type): Path<String>,
    Query(query): Query<SessionQuery>,
    headers: HeaderMap,
    Form(form): Form<StartForm>,
) -> Result<Response, MatrixError> {
    let session = state.reauth.live(&query.session, Instant::now());
    let Some(session) = session.filter(|_| auth_type == STAGE) else {
        return Ok(dead_session(&state));
    };
    let provider = linked_providers(&state, &session.localpart)?
        .into_iter()
        .map(|(id, _)| id)
        .find(|id| form.provider.as_ref() == Some(id));
    let provider = provider.filter(|_| web::signed_out_csrf_ok(&headers, form.csrf.as_deref()));
    let Some(provider) = provider else {
        return Ok(crate::upstream::notice(
            &state,
            StatusCode::FORBIDDEN,
            "That form has expired",
            "Go back, load the page again and try once more.",
        ));
    };
    crate::upstream::begin_reauth(&state, &provider, query.session).await
}

/// The last page: the client finishes the change, not the browser.
pub(crate) fn confirmed(state: &AppState) -> Response {
    crate::upstream::notice(
        state,
        StatusCode::OK,
        "Confirmed",
        "Go back to your application to finish. You can close this page.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity(localpart: &str) -> Identity {
        Identity {
            user_id: format!("@{localpart}:example.org"),
            device_id: "D".to_owned(),
        }
    }

    fn open(sessions: &Sessions, localpart: &str, now: Instant) -> Option<String> {
        sessions.open(&identity(localpart), localpart, Operation::Deactivate, now)
    }

    fn present(sessions: &Sessions, id: &str, localpart: &str, now: Instant) -> Presented {
        let who = identity(localpart);
        sessions.present(id, &who, localpart, &Operation::Deactivate, now)
    }

    #[test]
    fn a_session_expires_before_and_after_it_is_completed() {
        let sessions = Sessions::default();
        let start = Instant::now();
        let last = start + SESSION_LIFETIME.saturating_sub(Duration::from_secs(1));
        let lapsed = start + SESSION_LIFETIME;

        let id = open(&sessions, "alice", start).unwrap();
        assert!(!sessions.complete(&id, "alice", lapsed));
        assert!(sessions.live(&id, lapsed).is_none());
        assert!(!sessions.complete(&id, "bob", last));
        assert_eq!(present(&sessions, &id, "alice", last), Presented::Open);
        assert!(sessions.complete(&id, "alice", last));
        assert_eq!(present(&sessions, &id, "alice", lapsed), Presented::Nothing);
        assert_eq!(present(&sessions, &id, "alice", last), Presented::Taken);
        assert_eq!(present(&sessions, &id, "alice", last), Presented::Nothing);

        // An expired one is dropped by the next that opens.
        open(&sessions, "alice", start).unwrap();
        open(&sessions, "bob", lapsed).unwrap();
        assert_eq!(sessions.lock().len(), 1);
    }

    #[test]
    fn an_account_at_its_cap_loses_its_own_oldest_session() {
        let sessions = Sessions::default();
        let start = Instant::now();
        let bob = open(&sessions, "bob", start).unwrap();
        let ids: Vec<String> = (0..=MAX_SESSIONS_PER_ACCOUNT)
            .map(|n| {
                let at = start + Duration::from_secs(n as u64 + 1);
                open(&sessions, "alice", at).unwrap()
            })
            .collect();
        let now = start + Duration::from_secs(60);
        assert_eq!(sessions.lock().len(), MAX_SESSIONS_PER_ACCOUNT + 1);
        assert!(sessions.live(&ids[0], now).is_none());
        for id in ids[1..].iter().chain([&bob]) {
            assert!(sessions.live(id, now).is_some());
        }
    }

    #[test]
    fn a_full_server_refuses_a_new_account_and_evicts_nobody_else() {
        let sessions = Sessions::default();
        let start = Instant::now();
        let first = open(&sessions, "alice", start).unwrap();
        // Filled by hand: `open` sweeps, and 10 000 sweeps are slow.
        let filler = sessions.live(&first, start).unwrap();
        for n in 1..MAX_SESSIONS {
            let mut session = filler.clone();
            session.localpart = format!("user{n}");
            sessions.lock().insert(web::digest(&n.to_string()), session);
        }
        assert!(open(&sessions, "newcomer", start).is_none());
        assert!(sessions.live(&first, start).is_some());
        // Who has a session can replace it, at their own cost only.
        let second = open(&sessions, "alice", start).unwrap();
        assert!(sessions.live(&first, start).is_none());
        assert!(sessions.live(&second, start).is_some());
        assert_eq!(sessions.lock().len(), MAX_SESSIONS);
        // Room comes back as sessions expire.
        assert!(open(&sessions, "newcomer", start + SESSION_LIFETIME).is_some());
    }
}

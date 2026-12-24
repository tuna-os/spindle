//! The built-in OIDC provider (#159): modern auth from one binary.
//!
//! MSC3861 clients — Element X natively, Element Web behind a flag —
//! authenticate through an OAuth 2.0 provider or not at all. The
//! delegated path (`[auth.delegated]`, `delegated.rs`) hands that role
//! to a real MAS, which costs an operator a second service and the
//! `PostgreSQL` it requires. This module is the other answer: Spindle
//! itself speaks the small provider surface those clients need, over
//! the accounts, passwords and devices it already holds.
//!
//! The decisive simplification is that **the tokens this provider mints
//! are Spindle's native sessions**. There is no introspection hop, no
//! JWT machinery, no signing-key rotation surface: the token endpoint
//! calls `create_session`, and every later request resolves it exactly
//! the way a password login's token resolves. The OAuth layer is only
//! the front door — discovery, client registration, an authorization
//! page, a verification page for the device grant's clients with no
//! browser of their own (MSC4341), PKCE — and the house behind it
//! is unchanged.
//!
//! Around that front door sit the pages a user reaches from their client
//! (#607, `account.rs`): profile, password, sessions, deactivation — and
//! a browser session, so a second client's sign-in is "Continue as …"
//! rather than the password again. Upstream identity providers (#610)
//! are still absent; `docs/delegated-auth.md` describes where they hook in.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::extract::{Form, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::Digest;
use spindle_core::keys;
use spindle_store::{ReadView, Store};

use crate::AppState;
use crate::accounts::Accounts;
use crate::errors::MatrixError;
use crate::login_hint::LoginHint;
use crate::metrics::{GrantResult, LoginMethod, LoginResult, TokenGrant};
use crate::routes::ClientAddr;
use crate::web::{self, FormTargets, escape, hidden, urlencode};

/// An RFC 6749 error: `{"error": code, "error_description": …}` with
/// the right status. The callers of `/oauth2/*` are OAuth libraries
/// that branch on `error`, exactly as Matrix clients branch on
/// `errcode` — same argument, different spelling.
pub struct OAuthError {
    status: StatusCode,
    code: &'static str,
    description: String,
}

impl IntoResponse for OAuthError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(json!({
                "error": self.code,
                "error_description": self.description,
            })),
        )
            .into_response()
    }
}

impl From<MatrixError> for OAuthError {
    fn from(error: MatrixError) -> Self {
        Self {
            status: error.status,
            code: if error.status == StatusCode::NOT_FOUND {
                "invalid_request"
            } else {
                "server_error"
            },
            description: error.error,
        }
    }
}

/// How long an authorization code may sit unredeemed. Five minutes is
/// the RFC 6749 recommendation's upper bound; a code is one redirect's
/// worth of lifetime, not a credential.
const CODE_LIFETIME: Duration = Duration::from_secs(300);

/// The most codes one account may have waiting. A person signs a few
/// clients in at a time. The limit is for each account and not for the
/// server, so that one account cannot push out another person's sign-in.
const MAX_CODES_PER_ACCOUNT: usize = 16;

/// The most a `scope` and a `code_challenge` may be. A code holds both
/// until it is redeemed or lapses, so neither may be the size of a form
/// body. A real scope is the API scope and one device scope. RFC 7636
/// allows a challenge of 128 characters, and an S256 challenge is 43.
const MAX_SCOPE_BYTES: usize = 1024;
const MAX_CODE_CHALLENGE_BYTES: usize = 128;

/// The scopes that grant the client API: the stable spelling Matrix
/// 1.15 settled on, and the MSC2967 draft spelling older clients still
/// send. Element Web's bundled js-sdk moved from the second to the
/// first mid-2025; a provider accepting only one strands the other.
const API_SCOPES: [&str; 2] = [
    "urn:matrix:client:api:*",
    "urn:matrix:org.matrix.msc2967.client:api:*",
];

/// The scope prefixes that bind the session to one device — stable and
/// draft spellings, same story as [`API_SCOPES`]. The device ID after
/// the prefix is chosen by the client, exactly as it is in a password
/// login's `device_id` field.
const DEVICE_SCOPES: [&str; 2] = [
    "urn:matrix:client:device:",
    "urn:matrix:org.matrix.msc2967.client:device:",
];

/// One authorization code, waiting to be redeemed.
struct PendingCode {
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
    scope: String,
    localpart: String,
    device_id: String,
    expires: Instant,
}

/// The device grant's name, at the token endpoint and in discovery:
/// RFC 8628's URN, which MSC4341 adopts unchanged.
pub const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";

/// How long a device code may sit unanswered. Ten minutes is long
/// enough to find a second device and sign in on it, and short
/// enough that a photographed code goes stale quickly.
const DEVICE_CODE_LIFETIME: Duration = Duration::from_secs(600);

/// The first polling interval a device grant hands out. Five seconds
/// is RFC 8628's own default when a server says nothing; saying it
/// outright keeps a client from having to guess.
const DEVICE_POLL_INTERVAL: Duration = Duration::from_secs(5);

/// How much a `slow_down` answer adds to the polling interval, per
/// RFC 8628 §3.5: five seconds, for this and every later poll.
const SLOW_DOWN_STEP: Duration = Duration::from_secs(5);

/// The most device grants one client may have waiting. A client is
/// signing devices in, not stockpiling codes; the cap is per client,
/// so one client's flood cannot push out another's sign-in.
const MAX_DEVICE_CODES_PER_CLIENT: usize = 16;

/// The alphabet a user code is drawn from: the letters and digits a
/// person cannot mistake for each other when reading one screen and
/// typing on another — no 0/O, no 1/I/L. Eight symbols from these 31
/// are about 2^40 codes; the verification page's budgets price the
/// guessing that leaves.
const USER_CODE_ALPHABET: &[u8] = b"ABCDEFGHJKMNPQRSTUVWXYZ23456789";
const USER_CODE_SYMBOLS: usize = 8;

/// Whether the person has answered a device grant, and how.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeviceGrantState {
    /// Nobody has answered yet.
    Pending,
    /// The person approved; the grant may be redeemed once.
    Approved,
    /// The person refused; the polling client is told once.
    Denied,
}

/// One device grant, waiting for a person. Memory-only, like the
/// authorization codes: a grant that does not survive a restart
/// costs one more trip through the flow, while a durable device
/// code would be a credential at rest.
struct PendingDevice {
    client_id: String,
    scope: String,
    device_id: String,
    /// The user code as it is compared: upper case, no dash.
    user_code: String,
    state: DeviceGrantState,
    /// The account that approved, once one has. Redemption mints
    /// the session for this account and no other.
    approved_by: Option<String>,
    expires: Instant,
    /// The interval the polling client currently owes, as widened
    /// by every `slow_down` so far.
    interval: Duration,
    /// When the next poll counts as timely.
    next_poll: Instant,
}

/// What starting a device grant hands the client (RFC 8628 §3.2).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceGrantStarted {
    pub device_code: String,
    /// The user code in its typed shape: four symbols, a dash, four.
    pub user_code: String,
    pub expires_in: u64,
    pub interval: u64,
}

/// A device grant as the verification page reads it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceGrantInfo {
    pub client_id: String,
    pub scope: String,
    pub device_id: String,
    /// The user code in its typed shape, so the page can ask the
    /// person to check it against the device in front of them.
    pub user_code: String,
    pub state: DeviceGrantState,
}

/// The answer to one poll of the token endpoint (RFC 8628 §3.5).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DevicePoll {
    /// No grant by that code: unknown, or already redeemed.
    Unknown,
    /// The code belongs to another client; nothing changed.
    ClientMismatch,
    /// The grant lapsed unanswered; this poll swept it.
    Expired,
    /// The person refused; this poll swept the grant.
    Denied,
    /// The person has not answered, and this poll came inside the
    /// interval: the interval has grown by the slow-down step.
    TooFast,
    /// The person has not answered; the poll was timely.
    Pending,
    /// The person approved, and this poll redeems the grant — the
    /// one and only redemption, for the account that approved.
    Approved {
        localpart: String,
        scope: String,
        device_id: String,
    },
}

/// The answer to a person's decision on a device grant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeviceDecide {
    /// The decision is recorded.
    Decided,
    /// Someone — the same person, a second tab — already answered.
    AlreadyDecided,
    /// No live grant by that code.
    Unknown,
}

/// A fresh user code, in its stored shape: eight symbols, no dash.
/// Drawn by rejection from the random bytes, so every symbol of the
/// alphabet is equally likely; a modulo would lean on the first few,
/// and a user code is a credential until it lapses.
fn new_user_code() -> String {
    let mut code = String::with_capacity(USER_CODE_SYMBOLS);
    while code.len() < USER_CODE_SYMBOLS {
        let mut byte = [0_u8; 1];
        crate::secrets::fill(&mut byte);
        // 31 symbols × 8 = 248: the bytes below it map evenly.
        if byte[0] < 248 {
            code.push(char::from(USER_CODE_ALPHABET[usize::from(byte[0] % 31)]));
        }
    }
    code
}

/// The typed shape of a user code: `WDJB-MJHT`.
fn display_user_code(stored: &str) -> String {
    format!("{}-{}", &stored[..4], &stored[4..])
}

/// A user code as it is compared: the dash, the spaces and the case
/// a person types around it do not matter, so they are not kept.
fn normalize_user_code(typed: &str) -> String {
    typed
        .bytes()
        .map(|byte| byte.to_ascii_uppercase())
        .filter(|byte| USER_CODE_ALPHABET.contains(byte))
        .map(char::from)
        .collect()
}

/// The provider's in-flight state. Codes are memory-only on purpose: a
/// code that does not survive a restart costs the user one more login
/// page, while a durable code would be a credential at rest. The client
/// API's email validation sessions (`threepid.rs`) are held the same way
/// for the same reason.
pub struct BuiltinOidc {
    codes: Mutex<HashMap<String, PendingCode>>,
    device_codes: Mutex<HashMap<String, PendingDevice>>,
    pub(crate) threepid: crate::threepid::Sessions,
}

impl BuiltinOidc {
    #[must_use]
    pub fn new() -> Self {
        Self {
            codes: Mutex::new(HashMap::new()),
            device_codes: Mutex::new(HashMap::new()),
            threepid: crate::threepid::Sessions::default(),
        }
    }

    /// Hold `pending` until `code` is redeemed or lapses.
    ///
    /// Redeeming a code is the only other thing that takes one out, so a
    /// code that nobody redeems would stay for the life of the process.
    /// Lapsed codes go here, when the next one arrives. Then the oldest of
    /// this account go while it holds the most it may, so a signed-in
    /// browser that asks for codes without end keeps only the newest.
    fn keep_code(&self, code: String, pending: PendingCode, now: Instant) {
        let mut codes = self
            .codes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        codes.retain(|_, held| held.expires > now);
        let mut theirs: Vec<(Instant, String)> = codes
            .iter()
            .filter(|(_, held)| held.localpart == pending.localpart)
            .map(|(key, held)| (held.expires, key.clone()))
            .collect();
        if theirs.len() >= MAX_CODES_PER_ACCOUNT {
            theirs.sort_unstable();
            let excess = theirs.len() + 1 - MAX_CODES_PER_ACCOUNT;
            for (_, oldest) in theirs.into_iter().take(excess) {
                codes.remove(&oldest);
            }
        }
        codes.insert(code, pending);
    }

    /// Drop the codes and device grants `localpart` approved and no client
    /// has redeemed: each would otherwise become a new session after the
    /// account's sessions were ended.
    pub fn forget_approvals_of(&self, localpart: &str) {
        self.codes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|_, held| held.localpart != localpart);
        self.device_codes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|_, held| held.approved_by.as_deref() != Some(localpart));
    }

    /// Start a device grant for `client_id` (RFC 8628 §3.1): the
    /// device code the client polls with, and the user code the
    /// person carries to the verification page.
    ///
    /// Lapsed grants are swept as the new one arrives, and the
    /// client's oldest go while it holds the most it may — the same
    /// discipline [`BuiltinOidc::keep_code`] holds the authorization
    /// codes to, one table over.
    pub fn start_device_grant(
        &self,
        client_id: &str,
        scope: &str,
        device_id: &str,
        now: Instant,
    ) -> DeviceGrantStarted {
        let mut grants = self
            .device_codes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        grants.retain(|_, held| held.expires > now);
        let mut theirs: Vec<(Instant, String)> = grants
            .iter()
            .filter(|(_, held)| held.client_id == client_id)
            .map(|(key, held)| (held.expires, key.clone()))
            .collect();
        if theirs.len() >= MAX_DEVICE_CODES_PER_CLIENT {
            theirs.sort_unstable();
            let excess = theirs.len() + 1 - MAX_DEVICE_CODES_PER_CLIENT;
            for (_, oldest) in theirs.into_iter().take(excess) {
                grants.remove(&oldest);
            }
        }
        // A user code names one live grant: redraw while a live one
        // already carries it, so the page never has to choose.
        let user_code = loop {
            let candidate = new_user_code();
            if !grants.values().any(|held| held.user_code == candidate) {
                break candidate;
            }
        };
        let device_code = random_hex(32);
        grants.insert(
            device_code.clone(),
            PendingDevice {
                client_id: client_id.to_owned(),
                scope: scope.to_owned(),
                device_id: device_id.to_owned(),
                user_code: user_code.clone(),
                state: DeviceGrantState::Pending,
                approved_by: None,
                expires: now + DEVICE_CODE_LIFETIME,
                interval: DEVICE_POLL_INTERVAL,
                next_poll: now,
            },
        );
        DeviceGrantStarted {
            device_code,
            user_code: display_user_code(&user_code),
            expires_in: DEVICE_CODE_LIFETIME.as_secs(),
            interval: DEVICE_POLL_INTERVAL.as_secs(),
        }
    }

    /// The grant a user code names, as the verification page reads
    /// it. A lapsed grant is swept and reads as none.
    pub fn device_grant_info(&self, user_code: &str, now: Instant) -> Option<DeviceGrantInfo> {
        let wanted = normalize_user_code(user_code);
        let mut grants = self
            .device_codes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = grants
            .iter()
            .find(|(_, held)| held.user_code == wanted)
            .map(|(key, _)| key.clone())?;
        let held = grants.get(&key)?;
        if held.expires <= now {
            grants.remove(&key);
            return None;
        }
        Some(DeviceGrantInfo {
            client_id: held.client_id.clone(),
            scope: held.scope.clone(),
            device_id: held.device_id.clone(),
            user_code: display_user_code(&held.user_code),
            state: held.state,
        })
    }

    /// Record the person's answer to a device grant. The account
    /// that approves is bound here, at the answer, so the poll that
    /// redeems the grant later has no say in whose session it mints.
    pub fn decide_device_grant(
        &self,
        user_code: &str,
        localpart: &str,
        approve: bool,
        now: Instant,
    ) -> DeviceDecide {
        let wanted = normalize_user_code(user_code);
        let mut grants = self
            .device_codes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(key) = grants
            .iter()
            .find(|(_, held)| held.user_code == wanted)
            .map(|(key, _)| key.clone())
        else {
            return DeviceDecide::Unknown;
        };
        let Some(held) = grants.get_mut(&key) else {
            return DeviceDecide::Unknown;
        };
        if held.expires <= now {
            grants.remove(&key);
            return DeviceDecide::Unknown;
        }
        if held.state != DeviceGrantState::Pending {
            return DeviceDecide::AlreadyDecided;
        }
        held.state = if approve {
            DeviceGrantState::Approved
        } else {
            DeviceGrantState::Denied
        };
        if approve {
            held.approved_by = Some(localpart.to_owned());
        }
        DeviceDecide::Decided
    }

    /// One poll of the token endpoint (RFC 8628 §3.5), with the
    /// pacing kept here, where the interval lives: a timely poll
    /// while the person has not answered restarts the interval, an
    /// early one widens it, and an answered grant is taken out by
    /// its first poll either way — approved redeems exactly once,
    /// denied is reported exactly once.
    pub fn poll_device_grant(
        &self,
        device_code: &str,
        client_id: &str,
        now: Instant,
    ) -> DevicePoll {
        let mut grants = self
            .device_codes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(held) = grants.get(device_code) else {
            return DevicePoll::Unknown;
        };
        let (bound, lapsed, state) = (held.client_id == client_id, held.expires <= now, held.state);
        if !bound {
            return DevicePoll::ClientMismatch;
        }
        if lapsed {
            grants.remove(device_code);
            return DevicePoll::Expired;
        }
        match state {
            DeviceGrantState::Denied => {
                grants.remove(device_code);
                DevicePoll::Denied
            }
            DeviceGrantState::Approved => {
                let Some(held) = grants.remove(device_code) else {
                    return DevicePoll::Unknown;
                };
                let Some(localpart) = held.approved_by else {
                    return DevicePoll::Unknown;
                };
                DevicePoll::Approved {
                    localpart,
                    scope: held.scope,
                    device_id: held.device_id,
                }
            }
            DeviceGrantState::Pending => {
                let Some(held) = grants.get_mut(device_code) else {
                    return DevicePoll::Unknown;
                };
                if now < held.next_poll {
                    held.interval += SLOW_DOWN_STEP;
                    held.next_poll = now + held.interval;
                    DevicePoll::TooFast
                } else {
                    held.next_poll = now + held.interval;
                    DevicePoll::Pending
                }
            }
        }
    }
}

impl Default for BuiltinOidc {
    fn default() -> Self {
        Self::new()
    }
}

/// A dynamically registered client, as stored.
#[derive(Deserialize, Serialize)]
struct ClientRecord {
    client_id: String,
    redirect_uris: Vec<String>,
    client_name: Option<String>,
    /// The grants this client may use. Rows stored before
    /// registration recorded grants were all the one shape it meant
    /// then: the code grant, with refresh.
    #[serde(default = "legacy_grant_types")]
    grant_types: Vec<String>,
}

fn legacy_grant_types() -> Vec<String> {
    vec!["authorization_code".to_owned(), "refresh_token".to_owned()]
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/.well-known/openid-configuration", get(discovery))
        .route(
            "/oauth2/registration",
            post(register_client)
                .layer(axum::extract::DefaultBodyLimit::max(MAX_REGISTRATION_BODY)),
        )
        .route("/oauth2/authorize", get(authorize_page).post(authorize))
        .route("/oauth2/register", get(signup_page).post(signup))
        .route("/oauth2/device_authorization", post(device_authorization))
        .route("/oauth2/device", get(device_page).post(device_submit))
        .route("/oauth2/token", post(token))
        .route("/oauth2/revoke", post(revoke))
}

/// The provider, or the 404 an undelegated non-provider answers. The
/// same refusal shape as every other unconfigured feature: absence,
/// not a stub.
pub(crate) fn provider(state: &AppState) -> Result<&BuiltinOidc, MatrixError> {
    state.oidc.as_deref().ok_or_else(|| {
        MatrixError::new(
            StatusCode::NOT_FOUND,
            "M_UNRECOGNIZED",
            "this server is not an OIDC provider",
        )
    })
}

/// Where this provider says it lives, without the trailing slash:
/// `auth.oidc_issuer` when configured (#609), the client-facing base URL
/// otherwise. Every URL the discovery document advertises is built on
/// this, so a deployment that moves the issuer to its own host moves
/// every endpoint with it.
#[must_use]
pub fn issuer(state: &AppState) -> String {
    state.config.oidc_issuer_base()
}

/// The discovery document, served at the well-known path and relayed
/// verbatim by `/_matrix/client/v1/auth_metadata` (MSC2965).
#[must_use]
pub fn metadata(state: &AppState) -> Value {
    let issuer = issuer(state);
    json!({
        "issuer": format!("{issuer}/"),
        "authorization_endpoint": format!("{issuer}/oauth2/authorize"),
        "token_endpoint": format!("{issuer}/oauth2/token"),
        "registration_endpoint": format!("{issuer}/oauth2/registration"),
        "revocation_endpoint": format!("{issuer}/oauth2/revoke"),
        "device_authorization_endpoint": format!("{issuer}/oauth2/device_authorization"),
        "response_types_supported": ["code"],
        "response_modes_supported": ["query", "fragment"],
        "grant_types_supported": ["authorization_code", "refresh_token", DEVICE_GRANT],
        "token_endpoint_auth_methods_supported": ["none"],
        "code_challenge_methods_supported": ["S256"],
        "prompt_values_supported": ["login"],
        // MSC4191: where a client sends its user to manage the account,
        // and which of the pages it may deep-link to with `?action=`.
        "account_management_uri": crate::account::management_uri(state),
        "account_management_actions_supported": crate::account::ACTIONS_SUPPORTED,
    })
}

async fn discovery(State(state): State<AppState>) -> Result<Json<Value>, MatrixError> {
    provider(&state)?;
    Ok(Json(metadata(&state)))
}

#[derive(Deserialize)]
struct RegistrationRequest {
    #[serde(default)]
    redirect_uris: Vec<String>,
    client_name: Option<String>,
    /// Read, unlike the rest: whether a client holds the device
    /// grant is decided here, at registration, and a client
    /// registered for it alone needs no redirect URIs at all.
    #[serde(default)]
    grant_types: Vec<String>,
    // Everything else a client sends (response_types,
    // application_type, client_uri, logo_uri…) is accepted and
    // unread: this provider's clients are public, and PKCE is the
    // code grant's proof of continuity.
}

/// `POST /oauth2/registration` — RFC 7591 dynamic registration.
///
/// Clients persist their `client_id` across restarts, so registrations
/// are durable rows rather than memory. Public clients only: there is
/// no secret to issue, PKCE is the proof of continuity.
async fn register_client(
    State(state): State<AppState>,
    source: ClientAddr,
    Json(request): Json<RegistrationRequest>,
) -> Result<(StatusCode, Json<Value>), OAuthError> {
    provider(&state)?;
    // Registration is open by design: a client has no credential before it
    // has a client_id. Each call writes a durable row, so the budget and the
    // size checks are what keep one caller from growing the store (#833).
    if let Err(retry) = state.limiter.check(
        &format!("oidc-register:source:{source}"),
        crate::ratelimit::OIDC_REGISTER_PER_SOURCE,
    ) {
        return Err(oauth_error(
            StatusCode::TOO_MANY_REQUESTS,
            "temporarily_unavailable",
            &format!("too many registrations; retry in {} ms", retry.as_millis()),
        ));
    }
    let grants = check_registration(&request)?;
    let client_id = format!("oc_{}", random_hex(16));
    let record = ClientRecord {
        client_id: client_id.clone(),
        redirect_uris: request.redirect_uris.clone(),
        client_name: request.client_name.clone(),
        grant_types: grants.clone(),
    };
    Store::put(
        state.store.as_ref(),
        &keys::oidc_client(&client_id),
        serde_json::to_vec(&record)
            .map_err(|error| MatrixError::internal(&error.to_string()))?
            .as_slice(),
    )
    .map_err(|error| MatrixError::internal(&error.to_string()))?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "client_id": client_id,
            "redirect_uris": request.redirect_uris,
            "client_name": request.client_name,
            "token_endpoint_auth_method": "none",
            "grant_types": grants,
            "response_types": if record.grant_types.iter().any(|grant| grant == "authorization_code") {
                json!(["code"])
            } else {
                json!([])
            },
        })),
    ))
}

/// The most a registration request body may be.
const MAX_REGISTRATION_BODY: usize = 16 * 1024;
const MAX_REDIRECT_URIS: usize = 8;
const MAX_REDIRECT_URI_BYTES: usize = 2048;
const MAX_CLIENT_NAME_BYTES: usize = 256;

/// Refuse a registration that is oversized or names a redirect no honest
/// client uses.
///
/// The scheme matters because the authorization response is sent to this
/// URI: `javascript:` and its kin would turn the redirect into script in
/// the browser. RFC 8252 allows `https`, loopback `http`, and private-use
/// schemes written as a reversed domain name.
/// The grants a registration asks for, as this provider grants
/// them: the code grant (with refresh) when `grant_types` is absent
/// or names it — the one shape registration has always meant — plus
/// the device grant when it names that. Naming neither is a
/// registration for nothing, and is refused rather than stored.
fn granted_types(request: &RegistrationRequest) -> Result<Vec<String>, OAuthError> {
    let code = request.grant_types.is_empty()
        || request
            .grant_types
            .iter()
            .any(|grant| grant == "authorization_code");
    let device = request
        .grant_types
        .iter()
        .any(|grant| grant == DEVICE_GRANT);
    if !code && !device {
        return Err(oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
            "grant_types names no grant this provider supports",
        ));
    }
    let mut grants = Vec::new();
    if code {
        grants.push("authorization_code".to_owned());
        grants.push("refresh_token".to_owned());
    }
    if device {
        grants.push(DEVICE_GRANT.to_owned());
    }
    Ok(grants)
}

fn check_registration(request: &RegistrationRequest) -> Result<Vec<String>, OAuthError> {
    let grants = granted_types(request)?;
    let invalid =
        |reason: &str| oauth_error(StatusCode::BAD_REQUEST, "invalid_redirect_uri", reason);
    // Redirect URIs are the code grant's return address; a client
    // registered for the device grant alone has no use for one and
    // is not asked to invent one (MSC4341, and MAS the same).
    if grants.iter().any(|grant| grant == "authorization_code") && request.redirect_uris.is_empty()
    {
        return Err(invalid("at least one redirect_uri is required"));
    }
    if request.redirect_uris.len() > MAX_REDIRECT_URIS {
        return Err(invalid("too many redirect_uris"));
    }
    if request
        .client_name
        .as_ref()
        .is_some_and(|name| name.len() > MAX_CLIENT_NAME_BYTES)
    {
        return Err(oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
            "client_name is too long",
        ));
    }
    for uri in &request.redirect_uris {
        if uri.len() > MAX_REDIRECT_URI_BYTES
            || uri.chars().any(|c| c.is_control() || c.is_whitespace())
            || !redirect_scheme_allowed(uri)
            || carries_credentials(uri)
        {
            return Err(invalid("a redirect_uri is not acceptable"));
        }
    }
    Ok(grants)
}

fn redirect_scheme_allowed(uri: &str) -> bool {
    let Some((scheme, rest)) = uri.split_once(':') else {
        return false;
    };
    let scheme = scheme.to_ascii_lowercase();
    match scheme.as_str() {
        "https" => rest.starts_with("//") && rest.len() > 2,
        "http" => {
            let authority = rest.strip_prefix("//").unwrap_or_default();
            let host = authority.split(['/', '?', '#']).next().unwrap_or_default();
            let host = host.rsplit_once('@').map_or(host, |(_, host)| host);
            let name = if host.starts_with('[') {
                host.split(']').next().map_or("", |name| &name[1..])
            } else {
                host.split(':').next().unwrap_or_default()
            };
            matches!(name, "localhost" | "127.0.0.1" | "::1")
        }
        "javascript" | "data" | "vbscript" | "file" | "about" | "blob" | "ftp" => false,
        other => {
            other.contains('.')
                && other.starts_with(|c: char| c.is_ascii_lowercase())
                && other
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "+.-".contains(c))
        }
    }
}

/// Whether an authorization request's `redirect_uri` is one the client
/// registered.
///
/// Exact string equality, with one exception: a loopback `http` redirect
/// matches whatever port the request names. A native app listens on a port
/// the kernel picks at sign-in time, so RFC 8252 §7.3 says the server "MUST
/// allow any port to be specified at the time of the request for loopback IP
/// redirect URIs", and the Matrix spec (client-server API, "Redirect URI
/// validation") has clients register them with no port at all
/// (`http://127.0.0.1/callback`). Scheme, host, path and query must still
/// match, so a loopback registration never admits another host.
fn redirect_matches(registered: &str, requested: &str) -> bool {
    if registered == requested {
        return true;
    }
    let (Ok(registered), Ok(requested)) = (
        reqwest::Url::parse(registered),
        reqwest::Url::parse(requested),
    ) else {
        return false;
    };
    let loopback = |url: &reqwest::Url| {
        url.scheme() == "http"
            && matches!(url.host_str(), Some("127.0.0.1" | "[::1]" | "localhost"))
    };
    loopback(&registered)
        && loopback(&requested)
        && registered.host_str() == requested.host_str()
        && registered.path() == requested.path()
        && registered.query() == requested.query()
        && registered.fragment().is_none()
        && requested.fragment().is_none()
        && registered.username().is_empty()
        && requested.username().is_empty()
        && registered.password().is_none()
        && requested.password().is_none()
}

/// Whether a redirect has a user name or a password before its host.
///
/// `https://client.example@other.example/` goes to `other.example`. No
/// honest client registers such a URI, and its only use is to put a
/// trusted name in front of the person who reads it. The legacy SSO
/// redirect refuses the same thing (`upstream.rs`).
fn carries_credentials(uri: &str) -> bool {
    reqwest::Url::parse(uri).is_ok_and(|url| !url.username().is_empty() || url.password().is_some())
}

fn load_client(state: &AppState, client_id: &str) -> Result<Option<ClientRecord>, MatrixError> {
    ReadView::get(state.store.as_ref(), &keys::oidc_client(client_id))
        .map_err(|error| MatrixError::internal(&error.to_string()))?
        .map(|raw| {
            serde_json::from_slice(&raw).map_err(|error| MatrixError::internal(&error.to_string()))
        })
        .transpose()
}

/// The query parameters an authorization request carries, echoed
/// through the login form so the POST still knows them.
#[derive(Clone, Deserialize, Serialize)]
struct AuthorizeParams {
    client_id: String,
    redirect_uri: String,
    scope: String,
    state: Option<String>,
    code_challenge: String,
    #[serde(default = "default_challenge_method")]
    code_challenge_method: String,
    #[serde(default = "default_response_mode")]
    response_mode: String,
    response_type: Option<String>,
    /// OIDC's `prompt`: `login` asks for the password even when a browser
    /// session could continue. Anything else is ignored.
    prompt: Option<String>,
    /// Who the client thinks will sign in (MSC4198).
    #[serde(default, deserialize_with = "LoginHint::lenient")]
    login_hint: Option<LoginHint>,
}

impl AuthorizeParams {
    /// The authorization request as a query string, for a link back to
    /// the same request (the consent page's "use another account").
    fn query(&self, prompt: Option<&str>) -> String {
        let mut query = form_urlencoded::Serializer::new(String::new());
        query
            .append_pair("client_id", &self.client_id)
            .append_pair("redirect_uri", &self.redirect_uri)
            .append_pair("scope", &self.scope)
            .append_pair("code_challenge", &self.code_challenge)
            .append_pair("code_challenge_method", &self.code_challenge_method)
            .append_pair("response_mode", &self.response_mode)
            .append_pair("response_type", "code");
        if let Some(value) = &self.state {
            query.append_pair("state", value);
        }
        if let Some(prompt) = prompt {
            query.append_pair("prompt", prompt);
        }
        if let Some(hint) = &self.login_hint {
            query.append_pair("login_hint", hint.as_str());
        }
        query.finish()
    }

    /// The authorization request as hidden form fields.
    fn hidden_fields(&self) -> String {
        let mut fields = String::new();
        fields.push_str(&hidden("client_id", &self.client_id));
        fields.push_str(&hidden("redirect_uri", &self.redirect_uri));
        fields.push_str(&hidden("scope", &self.scope));
        fields.push_str(&hidden("code_challenge", &self.code_challenge));
        fields.push_str(&hidden(
            "code_challenge_method",
            &self.code_challenge_method,
        ));
        fields.push_str(&hidden("response_mode", &self.response_mode));
        fields.push_str(&hidden("response_type", "code"));
        if let Some(value) = &self.state {
            fields.push_str(&hidden("state", value));
        }
        if let Some(hint) = &self.login_hint {
            fields.push_str(&hidden("login_hint", hint.as_str()));
        }
        fields
    }
}

fn default_challenge_method() -> String {
    "plain".to_owned()
}

fn default_response_mode() -> String {
    "query".to_owned()
}

/// Validate everything about an authorization request that can be
/// validated before a human is involved. Errors here are pages, not
/// redirects: RFC 6749 §4.1.2.1 forbids redirecting to an unvalidated
/// `redirect_uri`, which is exactly what an open-redirect bug is.
fn check_authorize(state: &AppState, params: &AuthorizeParams) -> Result<(), OAuthError> {
    let client = load_client(state, &params.client_id)?.ok_or_else(|| {
        oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_client",
            "unknown client_id — register first",
        )
    })?;
    if !client
        .grant_types
        .iter()
        .any(|grant| grant == "authorization_code")
    {
        return Err(oauth_error(
            StatusCode::BAD_REQUEST,
            "unauthorized_client",
            "this client is not registered for the authorization code grant",
        ));
    }
    if !client
        .redirect_uris
        .iter()
        .any(|registered| redirect_matches(registered, &params.redirect_uri))
    {
        return Err(oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "redirect_uri is not one the client registered",
        ));
    }
    if params.response_type.as_deref() != Some("code") {
        return Err(oauth_error(
            StatusCode::BAD_REQUEST,
            "unsupported_response_type",
            "only response_type=code is supported",
        ));
    }
    // PKCE S256 is mandatory, not negotiable down to `plain`: a public
    // client without it is bearer-code auth, and `plain` exists only
    // for clients that cannot hash — none of ours.
    if params.code_challenge_method != "S256" || params.code_challenge.is_empty() {
        return Err(oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "PKCE with code_challenge_method=S256 is required",
        ));
    }
    if params.code_challenge.len() > MAX_CODE_CHALLENGE_BYTES {
        return Err(oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "code_challenge is too long",
        ));
    }
    check_scope(&params.scope)?;
    Ok(())
}

/// The scope half of a request, shared by the code grant and the
/// device grant, whose sessions are the same shape: the scope is
/// bounded, it carries the client API scope, and it names the
/// device the session binds to. Returns the device ID.
fn check_scope(scope: &str) -> Result<String, OAuthError> {
    if scope.len() > MAX_SCOPE_BYTES {
        return Err(oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_scope",
            "scope is too long",
        ));
    }
    if !scope.split(' ').any(|part| API_SCOPES.contains(&part)) {
        return Err(oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_scope",
            "the MSC2967 client API scope is required",
        ));
    }
    device_id_of(scope).ok_or_else(|| {
        oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_scope",
            "an MSC2967 device scope is required",
        )
    })
}

fn device_id_of(scope: &str) -> Option<String> {
    scope
        .split(' ')
        .find_map(|part| {
            DEVICE_SCOPES
                .iter()
                .find_map(|prefix| part.strip_prefix(prefix))
        })
        .filter(|device| !device.is_empty())
        .map(str::to_owned)
}

/// `GET /oauth2/authorize` — the login page, or "Continue as …".
///
/// Plain HTML, no scripts: the page's whole job is to carry the
/// authorization parameters through a password prompt. Values are
/// HTML-escaped on the way in; they came from a URL a stranger built.
/// A browser already signed in here (by an earlier authorization or the
/// account pages) is offered the account it is signed in as instead,
/// unless the client asked for `prompt=login`.
async fn authorize_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<AuthorizeParams>,
) -> Result<Response, OAuthError> {
    provider(&state)?;
    check_authorize(&state, &params)?;
    let client_name = client_name(&state, &params.client_id)?;
    if params.prompt.as_deref() != Some("login")
        && let Some(session) = web::browser_session(&state, &headers)?
    {
        return Ok(web::html(
            StatusCode::OK,
            FormTargets::Redirecting,
            consent_page(&state, &params, &client_name, &session),
        ));
    }
    // One button and no password form is no choice, so the page is skipped.
    // The return leaves `prompt` out: it has been honoured by then, and
    // kept it would send the browser upstream forever.
    if !state.password_login_enabled()
        && let Some(provider) = crate::upstream::only_provider(&state)
    {
        return Ok(crate::upstream::begin_page(
            &state,
            &provider,
            &return_to(&params),
            params.login_hint.as_ref(),
        )
        .await?);
    }
    Ok(login_response(
        &state,
        &headers,
        StatusCode::OK,
        &params,
        &client_name,
        None,
    ))
}

/// This authorization request as an upstream sign-in's destination: it ends
/// back here, where the browser session it started is found. The hint is
/// left out: the person has signed in by then.
fn return_to(params: &AuthorizeParams) -> String {
    let params = AuthorizeParams {
        login_hint: None,
        ..params.clone()
    };
    format!("/oauth2/authorize?{}", params.query(None))
}

fn client_name(state: &AppState, client_id: &str) -> Result<String, MatrixError> {
    Ok(load_client(state, client_id)?
        .and_then(|client| client.client_name)
        .unwrap_or_else(|| "an application".to_owned()))
}

/// The host a code would be sent to, shown so the person can tell an
/// impostor's registration from the client they meant.
///
/// The host is the one the URL parser reads, because that is where the
/// browser goes. The text after `://` is not: in
/// `https://client.example@other.example/` it begins with a user name.
/// Registration refuses such a URI now, but a row stored before it did
/// is still shown here.
fn redirect_host(redirect_uri: &str) -> String {
    let label = crate::upstream::destination_label(redirect_uri);
    if label.is_empty() {
        redirect_uri.to_owned()
    } else {
        label
    }
}

fn consent_page(
    state: &AppState,
    params: &AuthorizeParams,
    client_name: &str,
    session: &web::BrowserSession,
) -> String {
    let user_id =
        Accounts::new(state.store.as_ref(), &state.config.server.name).user_id(&session.localpart);
    let body = format!(
        "<h1>Continue to {client}?</h1>\
         <p><strong>{client}</strong> (<code>{host}</code>) is asking to sign in as you.</p>\
         <p>You are signed in as <strong>{user}</strong>.</p>\
         <form method=\"post\" action=\"/oauth2/authorize\">{fields}{csrf}\
         <button type=\"submit\">Continue as {user}</button></form>\
         <p><a href=\"/oauth2/authorize?{other}\">Use a different account</a></p>",
        client = escape(client_name),
        host = escape(&redirect_host(&params.redirect_uri)),
        user = escape(&user_id),
        fields = params.hidden_fields(),
        csrf = hidden("csrf", &session.csrf),
        other = escape(&params.query(Some("login"))),
    );
    web::page(state, "Continue", &body)
}

fn login_response(
    state: &AppState,
    headers: &HeaderMap,
    status: StatusCode,
    params: &AuthorizeParams,
    client_name: &str,
    error: Option<&str>,
) -> Response {
    let (csrf, set_csrf) = web::signed_out_csrf(state, headers);
    let response = web::html(
        status,
        FormTargets::Redirecting,
        login_page(state, params, client_name, error, &csrf),
    );
    match set_csrf {
        Some(cookie) => web::with_cookie(response, &cookie),
        None => response,
    }
}

fn login_page(
    state: &AppState,
    params: &AuthorizeParams,
    client_name: &str,
    error: Option<&str>,
    csrf: &str,
) -> String {
    let notice = error.map_or(String::new(), |message| {
        format!("<p class=\"error\">{}</p>", escape(message))
    });
    let forgot = crate::recovery::recovery_links(state);
    let upstream = crate::upstream::buttons(state, &return_to(params), params.login_hint.as_ref());
    let intro = format!(
        "<h1>Sign in to {server}</h1>\
         <p>{client} (<code>{host}</code>) is asking to sign in as you.</p>{notice}",
        server = escape(&state.config.server.name),
        client = escape(client_name),
        host = escape(&redirect_host(&params.redirect_uri)),
    );
    if !state.password_login_enabled() {
        return web::page(state, "Sign in", &format!("{intro}{upstream}"));
    }
    let username = params
        .login_hint
        .as_ref()
        .and_then(|hint| hint.username(&state.config.server.name))
        .map_or(String::new(), |name| format!(" value=\"{}\"", escape(name)));
    let body = format!(
        "<form method=\"post\" action=\"/oauth2/authorize\">{intro}{fields}{csrf}\
         <label>Username <input name=\"username\"{username} autocapitalize=\"none\" spellcheck=\"false\" autocomplete=\"username\" required></label>\
         <label>Password <input name=\"password\" type=\"password\" \
         autocomplete=\"current-password\" required></label>\
         <button type=\"submit\">Sign in</button></form>{upstream}{forgot}\
         <p><a href=\"/oauth2/register?{signup}\">Create an account</a></p>",
        fields = params.hidden_fields(),
        csrf = hidden("login_csrf", csrf),
        signup = escape(&params.query(None)),
    );
    web::page(state, "Sign in", &body)
}

/// The login form's fields — the authorization parameters spelled out
/// rather than `#[serde(flatten)]`, which form-urlencoded
/// deserialization does not reliably support. `username` and
/// `password` are absent on the "Continue as …" form, which carries the
/// browser session's `csrf` instead.
#[derive(Deserialize)]
struct AuthorizeForm {
    username: Option<String>,
    password: Option<String>,
    csrf: Option<String>,
    /// The double-submit token of the password form. Optional so that a
    /// client driving the form without cookies (the pre-#607 flow) still
    /// signs in: a login form is not a state change a third party can
    /// profit from forcing, since it needs the victim's own password.
    login_csrf: Option<String>,
    client_id: String,
    redirect_uri: String,
    scope: String,
    state: Option<String>,
    code_challenge: String,
    #[serde(default = "default_challenge_method")]
    code_challenge_method: String,
    #[serde(default = "default_response_mode")]
    response_mode: String,
    response_type: Option<String>,
    #[serde(default, deserialize_with = "LoginHint::lenient")]
    login_hint: Option<LoginHint>,
}

impl AuthorizeForm {
    fn params(&self) -> AuthorizeParams {
        AuthorizeParams {
            client_id: self.client_id.clone(),
            redirect_uri: self.redirect_uri.clone(),
            scope: self.scope.clone(),
            state: self.state.clone(),
            code_challenge: self.code_challenge.clone(),
            code_challenge_method: self.code_challenge_method.clone(),
            response_mode: self.response_mode.clone(),
            response_type: self.response_type.clone(),
            prompt: None,
            login_hint: self.login_hint.clone(),
        }
    }
}

/// `POST /oauth2/authorize` — check the password (or the browser
/// session), mint a code, redirect.
///
/// The password is counted against the same per-account and per-source
/// budgets as the client API's login, before the Argon2 work. A correct
/// password also starts a browser session, so the account pages and the
/// next client's authorization find the user signed in.
async fn authorize(
    State(state): State<AppState>,
    headers: HeaderMap,
    source: ClientAddr,
    Form(form): Form<AuthorizeForm>,
) -> Result<Response, OAuthError> {
    let oidc = provider(&state)?;
    let params = form.params();
    check_authorize(&state, &params)?;
    let client_name = client_name(&state, &params.client_id)?;
    let form_error = |status: StatusCode, message: &str| {
        login_response(
            &state,
            &headers,
            status,
            &params,
            &client_name,
            Some(message),
        )
    };

    let (localpart, new_session) = if let (None, Some(csrf)) = (&form.password, &form.csrf) {
        // "Continue as …": the browser session is the credential, and its
        // CSRF secret proves the form is the one this server rendered.
        let Some(session) = web::browser_session(&state, &headers)? else {
            return Ok(form_error(
                StatusCode::UNAUTHORIZED,
                "Your sign-in has expired. Please sign in again.",
            ));
        };
        if !session.csrf_ok(Some(csrf)) {
            return Ok(form_error(
                StatusCode::FORBIDDEN,
                "That form has expired. Please sign in again.",
            ));
        }
        state
            .metrics
            .record_login(LoginMethod::OidcSession, LoginResult::Success);
        (session.localpart, None)
    } else {
        match password_sign_in(
            &state,
            &headers,
            &source.to_string(),
            form.username.as_deref(),
            form.password.as_deref(),
            form.login_csrf.as_deref(),
        )? {
            Ok(localpart) => {
                let cookie = web::start_browser_session(&state, &localpart)?;
                (localpart, Some(cookie))
            }
            Err((status, message)) => return Ok(form_error(status, message)),
        }
    };

    let device_id = device_id_of(&params.scope)
        .ok_or_else(|| MatrixError::internal("checked scope lost its device"))?;
    let code = random_hex(32);
    let now = Instant::now();
    oidc.keep_code(
        code.clone(),
        PendingCode {
            client_id: params.client_id.clone(),
            redirect_uri: params.redirect_uri.clone(),
            code_challenge: params.code_challenge.clone(),
            scope: params.scope.clone(),
            localpart,
            device_id,
            expires: now + CODE_LIFETIME,
        },
        now,
    );
    let mut fragment_or_query = format!("code={}", urlencode(&code));
    if let Some(value) = &params.state {
        let _ = write!(fragment_or_query, "&state={}", urlencode(value));
    }
    let separator = if params.response_mode == "fragment" {
        '#'
    } else if params.redirect_uri.contains('?') {
        '&'
    } else {
        '?'
    };
    let target = format!("{}{separator}{fragment_or_query}", params.redirect_uri);
    let response = Redirect::to(&target).into_response();
    Ok(match new_session {
        Some(cookie) => web::with_cookie(response, &cookie),
        None => response,
    })
}

/// The password half of a provider form — the authorization form's,
/// and the device page's, which sign a person in the same way: the
/// localpart it signs in, or the status and message to re-render the
/// form with. Counted against the shared attempt budget before the
/// Argon2 work.
fn password_sign_in(
    state: &AppState,
    headers: &HeaderMap,
    source: &str,
    username: Option<&str>,
    password: Option<&str>,
    login_csrf: Option<&str>,
) -> Result<Result<String, (StatusCode, &'static str)>, OAuthError> {
    if !state.password_login_enabled() {
        return Ok(Err((
            StatusCode::FORBIDDEN,
            crate::errors::PASSWORD_LOGIN_DISABLED,
        )));
    }
    let (Some(username), Some(password)) = (username, password) else {
        return Ok(Err((
            StatusCode::BAD_REQUEST,
            "Enter your username and password.",
        )));
    };
    // A browser says where a form came from, and one that left the token out
    // is another site signing its visitor in as somebody. A script that says
    // nothing has no visitor to trick.
    let from_browser = headers.contains_key("origin") || headers.contains_key("sec-fetch-site");
    if (login_csrf.is_some() || from_browser) && !web::signed_out_csrf_ok(headers, login_csrf) {
        return Ok(Err((
            StatusCode::FORBIDDEN,
            "That form has expired. Please try again.",
        )));
    }
    let localpart = web::localpart_of(username);
    if web::spend_password_attempt(state, &localpart, source).is_err() {
        state
            .metrics
            .record_login(LoginMethod::Oidc, LoginResult::RateLimited);
        return Ok(Err((
            StatusCode::TOO_MANY_REQUESTS,
            "Too many attempts. Wait a minute and try again.",
        )));
    }
    let accounts = Accounts::new(state.store.as_ref(), &state.config.server.name);
    let good = match accounts.verify_password(&localpart, password) {
        Ok(good) => good,
        // The password was never checked (#571); back to the form, as for
        // a spent attempt budget.
        Err(crate::accounts::AccountError::Busy) => {
            state
                .metrics
                .record_login(LoginMethod::Oidc, LoginResult::RateLimited);
            return Ok(Err((StatusCode::TOO_MANY_REQUESTS, web::HASHER_BUSY)));
        }
        Err(error) => {
            state
                .metrics
                .record_login(LoginMethod::Oidc, LoginResult::Error);
            return Err(MatrixError::internal(&error.to_string()).into());
        }
    };
    if !good {
        // Back to the form, not an OAuth error: a typo'd password is the
        // human's business, and the flow is still alive.
        state
            .metrics
            .record_login(LoginMethod::Oidc, LoginResult::BadPassword);
        return Ok(Err((
            StatusCode::UNAUTHORIZED,
            "That username and password did not match.",
        )));
    }
    web::forget_password_attempts(state, &localpart, source);
    // The password is right, but an account awaiting approval (MSC3866)
    // gets no session. Say so here, where the human is, not after consent.
    match accounts.is_pending(&localpart) {
        Ok(false) => {}
        Ok(true) => {
            state
                .metrics
                .record_login(LoginMethod::Oidc, LoginResult::AwaitingApproval);
            return Ok(Err((
                StatusCode::FORBIDDEN,
                "This account is awaiting administrator approval.",
            )));
        }
        Err(error) => {
            state
                .metrics
                .record_login(LoginMethod::Oidc, LoginResult::Error);
            return Err(MatrixError::internal(&error.to_string()).into());
        }
    }
    state
        .metrics
        .record_login(LoginMethod::Oidc, LoginResult::Success);
    Ok(Ok(localpart))
}

// ---- Sign-up (#1024) -------------------------------------------------

/// The sign-up form's fields: the authorization parameters spelled out,
/// as [`AuthorizeForm`] does, then what a new account is asked for. The
/// CAPTCHA widget names its own field, which differs by provider.
#[derive(Deserialize)]
struct SignupForm {
    username: Option<String>,
    password: Option<String>,
    confirm: Option<String>,
    registration_token: Option<String>,
    accept_terms: Option<String>,
    login_csrf: Option<String>,
    #[serde(rename = "g-recaptcha-response")]
    recaptcha: Option<String>,
    #[serde(rename = "h-captcha-response")]
    hcaptcha: Option<String>,
    #[serde(rename = "cf-turnstile-response")]
    turnstile: Option<String>,
    client_id: String,
    redirect_uri: String,
    scope: String,
    state: Option<String>,
    code_challenge: String,
    #[serde(default = "default_challenge_method")]
    code_challenge_method: String,
    #[serde(default = "default_response_mode")]
    response_mode: String,
    response_type: Option<String>,
    #[serde(default, deserialize_with = "LoginHint::lenient")]
    login_hint: Option<LoginHint>,
}

impl SignupForm {
    fn params(&self) -> AuthorizeParams {
        AuthorizeParams {
            client_id: self.client_id.clone(),
            redirect_uri: self.redirect_uri.clone(),
            scope: self.scope.clone(),
            state: self.state.clone(),
            code_challenge: self.code_challenge.clone(),
            code_challenge_method: self.code_challenge_method.clone(),
            response_mode: self.response_mode.clone(),
            response_type: self.response_type.clone(),
            prompt: None,
            login_hint: self.login_hint.clone(),
        }
    }

    /// The token the CAPTCHA widget filled in, whichever provider it is.
    fn captcha_response(&self) -> &str {
        self.recaptcha
            .as_deref()
            .or(self.hcaptcha.as_deref())
            .or(self.turnstile.as_deref())
            .unwrap_or_default()
    }
}

/// `GET /oauth2/register` — the sign-up page, for the authorization
/// request in its query: the same request the sign-in page carries, so
/// a new account ends where a sign-in would.
async fn signup_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<AuthorizeParams>,
) -> Result<Response, OAuthError> {
    provider(&state)?;
    if let Some(refusal) = crate::account::password_login_refusal(&state) {
        return Ok(refusal);
    }
    check_authorize(&state, &params)?;
    let client_name = client_name(&state, &params.client_id)?;
    Ok(signup_response(
        &state,
        &headers,
        StatusCode::OK,
        &params,
        &client_name,
        None,
    ))
}

fn signup_response(
    state: &AppState,
    headers: &HeaderMap,
    status: StatusCode,
    params: &AuthorizeParams,
    client_name: &str,
    error: Option<&str>,
) -> Response {
    let (csrf, set_csrf) = web::signed_out_csrf(state, headers);
    let mut response = web::html(
        status,
        FormTargets::SelfOnly,
        signup_page_html(state, params, client_name, error, &csrf),
    );
    if let Some(captcha) = &state.captcha {
        web::allow_widget(&mut response, captcha.widget_csp());
    }
    match set_csrf {
        Some(cookie) => web::with_cookie(response, &cookie),
        None => response,
    }
}

/// The form asks for exactly what `[registration]` asks of the client
/// API's flow: a token when one is required, acceptance of the policy
/// when there is one, a solved CAPTCHA when one is configured.
fn signup_page_html(
    state: &AppState,
    params: &AuthorizeParams,
    client_name: &str,
    error: Option<&str>,
    csrf: &str,
) -> String {
    let notice = error.map_or(String::new(), |message| {
        format!("<p class=\"error\">{}</p>", escape(message))
    });
    let token = if state.config.registration.requires_token() {
        "<label>Registration token <input name=\"registration_token\" \
         autocomplete=\"off\" required></label>"
            .to_owned()
    } else {
        String::new()
    };
    let terms = state
        .config
        .registration
        .terms_url
        .as_deref()
        .map_or(String::new(), |url| {
            format!(
                "<label class=\"check\"><input type=\"checkbox\" name=\"accept_terms\" \
                 value=\"yes\" required> <span>I accept the <a href=\"{}\" rel=\"noopener\" \
                 target=\"_blank\">{}</a></span></label>",
                escape(url),
                escape(&state.config.registration.terms_name),
            )
        });
    let captcha = state
        .captcha
        .as_ref()
        .map_or(String::new(), |v| v.widget_html());
    let body = format!(
        "<form method=\"post\" action=\"/oauth2/register\">\
         <h1>Create an account on {server}</h1>\
         <p>{client} (<code>{host}</code>) will sign in as the new account.</p>{notice}\
         {fields}{csrf}\
         <label>Username <input name=\"username\" autocapitalize=\"none\" spellcheck=\"false\" autocomplete=\"username\" required></label>\
         <label>Password <input name=\"password\" type=\"password\" \
         autocomplete=\"new-password\" required></label>\
         <label>Repeat the password <input name=\"confirm\" type=\"password\" \
         autocomplete=\"new-password\" required></label>{token}{terms}{captcha}\
         <button type=\"submit\">Create account</button></form>\
         <p><a href=\"/oauth2/authorize?{signin}\">I already have an account</a></p>",
        server = escape(&state.config.server.name),
        client = escape(client_name),
        host = escape(&redirect_host(&params.redirect_uri)),
        fields = params.hidden_fields(),
        csrf = hidden("login_csrf", csrf),
        signin = escape(&params.query(None)),
    );
    web::page(state, "Create an account", &body)
}

/// `POST /oauth2/register` — make the account the client API's
/// `/register` would make, then send the browser on to the
/// authorization request signed in as it.
///
/// Gated like that flow, in the same order: the per-source registration
/// budget first (so a flood costs no CAPTCHA lookups or hashing), then
/// the policy, the CAPTCHA, the token; the account itself goes through
/// [`crate::account_routes::create_account`]. A page that stopped
/// short of an account says why and keeps the request alive.
#[allow(
    clippy::too_many_lines,
    reason = "one refusal for each control the client API's registration has"
)]
async fn signup(
    State(state): State<AppState>,
    headers: HeaderMap,
    source: ClientAddr,
    Form(form): Form<SignupForm>,
) -> Result<Response, OAuthError> {
    provider(&state)?;
    if let Some(refusal) = crate::account::password_login_refusal(&state) {
        return Ok(refusal);
    }
    let params = form.params();
    check_authorize(&state, &params)?;
    let client_name = client_name(&state, &params.client_id)?;
    let again = |status: StatusCode, message: &str| {
        signup_response(
            &state,
            &headers,
            status,
            &params,
            &client_name,
            Some(message),
        )
    };

    // Unlike the sign-in form, this one is always CSRF-checked: it
    // creates an account and spends a token whoever submits it.
    if !web::signed_out_csrf_ok(&headers, form.login_csrf.as_deref()) {
        return Ok(again(
            StatusCode::FORBIDDEN,
            "That form has expired. Please try again.",
        ));
    }
    if state
        .limiter
        .check(
            &format!("register:source:{source}"),
            crate::ratelimit::REGISTER_PER_SOURCE,
        )
        .is_err()
    {
        return Ok(again(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many attempts. Wait a few minutes and try again.",
        ));
    }
    let (Some(username), Some(password)) = (form.username.as_deref(), form.password.as_deref())
    else {
        return Ok(again(
            StatusCode::BAD_REQUEST,
            "Enter a username and a password.",
        ));
    };
    if password.is_empty() || form.confirm.as_deref() != Some(password) {
        return Ok(again(
            StatusCode::BAD_REQUEST,
            "The two passwords did not match.",
        ));
    }
    // The grammar of the localpart is the accounts layer's; a name the
    // client API would refuse is refused here, before a CAPTCHA is spent.
    let localpart = web::localpart_of(username);
    let accounts = Accounts::new(state.store.as_ref(), &state.config.server.name);
    match accounts.availability(&localpart) {
        Ok(()) => {}
        Err(crate::accounts::AccountError::UserInUse) => {
            return Ok(again(StatusCode::CONFLICT, "That username is taken."));
        }
        Err(crate::accounts::AccountError::InvalidUsername) => {
            return Ok(again(
                StatusCode::BAD_REQUEST,
                "That username is not valid.",
            ));
        }
        Err(error) => return Err(MatrixError::internal(&error.to_string()).into()),
    }
    if crate::account_routes::refuse_reserved_localpart(&state, &localpart).is_err() {
        return Ok(again(StatusCode::BAD_REQUEST, "That username is reserved."));
    }
    if crate::registration_terms::enabled(&state) && form.accept_terms.is_none() {
        return Ok(again(
            StatusCode::BAD_REQUEST,
            "You must accept the terms to create an account.",
        ));
    }
    if let Some(captcha) = &state.captcha
        && !captcha
            .verify(form.captcha_response(), Some(&source.to_string()))
            .await
    {
        return Ok(again(
            StatusCode::BAD_REQUEST,
            "The CAPTCHA was not solved. Please try again.",
        ));
    }
    let token = if state.config.registration.requires_token() {
        let token = form
            .registration_token
            .as_deref()
            .unwrap_or_default()
            .trim();
        let valid = crate::registration_tokens::RegistrationTokens::new(std::sync::Arc::clone(
            &state.store,
        ))
        .is_valid(token)
        .map_err(|error| MatrixError::internal(&error.to_string()))?;
        if !valid {
            return Ok(again(
                StatusCode::UNAUTHORIZED,
                "The registration token is not valid.",
            ));
        }
        Some(token.to_owned())
    } else {
        None
    };
    match crate::account_routes::create_account(&state, &localpart, password, token.as_deref()) {
        Ok(crate::account_routes::Created::Done) => {}
        Ok(crate::account_routes::Created::TokenRefused) => {
            return Ok(again(
                StatusCode::UNAUTHORIZED,
                "The registration token is not valid.",
            ));
        }
        // Lost a race for the name between the check and the insert.
        Err(error) if error.errcode == "M_USER_IN_USE" => {
            return Ok(again(StatusCode::CONFLICT, "That username is taken."));
        }
        Err(error) => return Err(error.into()),
    }

    if state.config.registration.require_approval {
        // A pending account gets no session (MSC3866); say so where the
        // human is, as the sign-in form does.
        let body = format!(
            "<h1>Account created</h1><p>Your account is awaiting administrator approval. \
             You can sign in once it is approved.</p>\
             <p><a href=\"/oauth2/authorize?{}\">Back to sign in</a></p>",
            escape(&params.query(None))
        );
        return Ok(web::html(
            StatusCode::OK,
            FormTargets::SelfOnly,
            web::page(&state, "Account created", &body),
        ));
    }
    // Signed in as the new account, the authorization page offers it
    // ("Continue as …"), which is the consent step a sign-in ends in.
    let cookie = web::start_browser_session(&state, &localpart)?;
    let response = web::see_other(&format!("/oauth2/authorize?{}", params.query(None)));
    Ok(web::with_cookie(response, &cookie))
}

#[derive(Deserialize)]
struct DeviceAuthorizationRequest {
    client_id: String,
    scope: String,
}

/// `POST /oauth2/device_authorization` — RFC 8628 §3.1, as MSC4341
/// profiles it: a client with no browser asks for a code a person
/// can carry to one. The client must have registered for the device
/// grant; the scope rules are the code grant's, since the session
/// this ends in is the same shape.
async fn device_authorization(
    State(state): State<AppState>,
    source: ClientAddr,
    Form(request): Form<DeviceAuthorizationRequest>,
) -> Result<Json<Value>, OAuthError> {
    let oidc = provider(&state)?;
    if let Err(retry) = state.limiter.check(
        &format!("oidc-device:source:{source}"),
        crate::ratelimit::DEVICE_CODE_PER_SOURCE,
    ) {
        return Err(oauth_error(
            StatusCode::TOO_MANY_REQUESTS,
            "temporarily_unavailable",
            &format!(
                "too many device authorization requests; retry in {} ms",
                retry.as_millis()
            ),
        ));
    }
    let client = load_client(&state, &request.client_id)?.ok_or_else(|| {
        oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_client",
            "unknown client_id — register first",
        )
    })?;
    if !client.grant_types.iter().any(|grant| grant == DEVICE_GRANT) {
        return Err(oauth_error(
            StatusCode::BAD_REQUEST,
            "unauthorized_client",
            "this client is not registered for the device grant",
        ));
    }
    let device_id = check_scope(&request.scope)?;
    let started = oidc.start_device_grant(
        &request.client_id,
        &request.scope,
        &device_id,
        Instant::now(),
    );
    let issuer = issuer(&state);
    Ok(Json(json!({
        "device_code": started.device_code,
        "user_code": started.user_code,
        "verification_uri": format!("{issuer}/oauth2/device"),
        "verification_uri_complete": format!(
            "{issuer}/oauth2/device?user_code={}",
            urlencode(&started.user_code)
        ),
        "expires_in": started.expires_in,
        "interval": started.interval,
    })))
}

#[derive(Deserialize)]
struct DeviceQuery {
    user_code: Option<String>,
}

/// `GET /oauth2/device` — the verification URI (RFC 8628 §3.3): the
/// page a person opens on a device with a browser to answer a grant
/// another device started. Approval requires the browser session,
/// exactly as the authorization page does; signed out, the page is
/// the sign-in form, carrying the code through.
async fn device_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    source: ClientAddr,
    Query(query): Query<DeviceQuery>,
) -> Result<Response, OAuthError> {
    let oidc = provider(&state)?;
    let Some(session) = web::browser_session(&state, &headers)? else {
        return Ok(device_login_response(
            &state,
            &headers,
            StatusCode::OK,
            query.user_code.as_deref(),
            None,
        ));
    };
    device_signed_in_page(
        &state,
        oidc,
        &session,
        &source.to_string(),
        query.user_code.as_deref(),
        None,
    )
}

#[derive(Deserialize)]
struct DeviceForm {
    username: Option<String>,
    password: Option<String>,
    login_csrf: Option<String>,
    csrf: Option<String>,
    user_code: Option<String>,
    decision: Option<String>,
}

/// `POST /oauth2/device` — the verification page's three answers: a
/// password (signed out), a code to look up (signed in), or a
/// decision on the grant the page showed (signed in).
async fn device_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    source: ClientAddr,
    Form(form): Form<DeviceForm>,
) -> Result<Response, OAuthError> {
    let oidc = provider(&state)?;
    if form.csrf.is_none() {
        // The password form. Sign in, then hand over to the signed-in
        // page under the session it starts, so the confirmation is
        // rendered by the same path a returning browser takes.
        return match password_sign_in(
            &state,
            &headers,
            &source.to_string(),
            form.username.as_deref(),
            form.password.as_deref(),
            form.login_csrf.as_deref(),
        )? {
            Ok(localpart) => {
                let cookie = web::start_browser_session(&state, &localpart)?;
                let target = match form
                    .user_code
                    .as_deref()
                    .map(str::trim)
                    .filter(|code| !code.is_empty())
                {
                    Some(code) => format!("/oauth2/device?user_code={}", urlencode(code)),
                    None => "/oauth2/device".to_owned(),
                };
                Ok(web::with_cookie(
                    Redirect::to(&target).into_response(),
                    &cookie,
                ))
            }
            Err((status, message)) => Ok(device_login_response(
                &state,
                &headers,
                status,
                form.user_code.as_deref(),
                Some(message),
            )),
        };
    }
    // The signed-in forms: the browser session is the credential,
    // and its CSRF secret proves the form is one this server
    // rendered for this account.
    let Some(session) = web::browser_session(&state, &headers)? else {
        return Ok(device_login_response(
            &state,
            &headers,
            StatusCode::UNAUTHORIZED,
            form.user_code.as_deref(),
            Some("Your sign-in has expired. Please sign in again."),
        ));
    };
    if !session.csrf_ok(form.csrf.as_deref()) {
        return Ok(device_login_response(
            &state,
            &headers,
            StatusCode::FORBIDDEN,
            form.user_code.as_deref(),
            Some("That form has expired. Please sign in again."),
        ));
    }
    let source = source.to_string();
    let Some(code) = form
        .user_code
        .as_deref()
        .map(str::trim)
        .filter(|code| !code.is_empty())
    else {
        return device_signed_in_page(&state, oidc, &session, &source, None, None);
    };
    let Some(decision) = &form.decision else {
        // Looking the code up: back to the GET, which renders the
        // confirmation (or the miss) under the session.
        let target = format!("/oauth2/device?user_code={}", urlencode(code));
        return Ok(Redirect::to(&target).into_response());
    };
    let approve = match decision.as_str() {
        "approve" => true,
        "deny" => false,
        _ => {
            return device_signed_in_page(
                &state,
                oidc,
                &session,
                &source,
                Some(code),
                Some("That answer was not one of the buttons. Nothing was decided."),
            );
        }
    };
    device_decision(&state, oidc, &session, &source, code, approve)
}

/// Record a decision the verification page posted, and render what
/// stands: the outcome, or — when the grant was answered between
/// the render and this post, the race the state machine arbitrates
/// — the answer that got there first.
fn device_decision(
    state: &AppState,
    oidc: &BuiltinOidc,
    session: &web::BrowserSession,
    source: &str,
    code: &str,
    approve: bool,
) -> Result<Response, OAuthError> {
    let Some(info) = oidc.device_grant_info(code, Instant::now()) else {
        return Ok(device_unknown_code(state, session, source));
    };
    if info.state != DeviceGrantState::Pending {
        return Ok(web::html(
            StatusCode::OK,
            FormTargets::SelfOnly,
            device_done_page(state, &client_name(state, &info.client_id)?, info.state),
        ));
    }
    match oidc.decide_device_grant(code, &session.localpart, approve, Instant::now()) {
        DeviceDecide::Decided => Ok(web::html(
            StatusCode::OK,
            FormTargets::SelfOnly,
            device_done_page(
                state,
                &client_name(state, &info.client_id)?,
                if approve {
                    DeviceGrantState::Approved
                } else {
                    DeviceGrantState::Denied
                },
            ),
        )),
        DeviceDecide::AlreadyDecided => match oidc.device_grant_info(code, Instant::now()) {
            Some(now) => Ok(web::html(
                StatusCode::OK,
                FormTargets::SelfOnly,
                device_done_page(state, &client_name(state, &now.client_id)?, now.state),
            )),
            None => Ok(device_unknown_code(state, session, source)),
        },
        DeviceDecide::Unknown => Ok(device_unknown_code(state, session, source)),
    }
}

/// The signed-in verification page for `user_code`: the entry form
/// when no code came, the confirmation while the grant waits, the
/// outcome once it is answered — and, for a code that matches
/// nothing, the entry form again with the miss priced against the
/// guessing budgets, since a user code is short enough to guess at.
fn device_signed_in_page(
    state: &AppState,
    oidc: &BuiltinOidc,
    session: &web::BrowserSession,
    source: &str,
    user_code: Option<&str>,
    notice: Option<&str>,
) -> Result<Response, OAuthError> {
    let Some(code) = user_code.map(str::trim).filter(|code| !code.is_empty()) else {
        return Ok(web::html(
            StatusCode::OK,
            FormTargets::SelfOnly,
            device_entry_page(state, session, notice),
        ));
    };
    match oidc.device_grant_info(code, Instant::now()) {
        Some(info) if info.state == DeviceGrantState::Pending => Ok(web::html(
            StatusCode::OK,
            FormTargets::SelfOnly,
            device_confirm_page(state, &info, &client_name(state, &info.client_id)?, session),
        )),
        Some(info) => Ok(web::html(
            StatusCode::OK,
            FormTargets::SelfOnly,
            device_done_page(state, &client_name(state, &info.client_id)?, info.state),
        )),
        None => Ok(device_unknown_code(state, session, source)),
    }
}

/// The verification page's answer to a code that names no live
/// grant: the entry form with an explanation, or a wait once the
/// guessing budgets are spent.
fn device_unknown_code(state: &AppState, session: &web::BrowserSession, source: &str) -> Response {
    if !spend_device_verify(state, session, source) {
        return web::html(
            StatusCode::TOO_MANY_REQUESTS,
            FormTargets::SelfOnly,
            device_entry_page(
                state,
                session,
                Some("Too many codes that did not match. Wait a minute and try again."),
            ),
        );
    }
    web::html(
        StatusCode::OK,
        FormTargets::SelfOnly,
        device_entry_page(
            state,
            session,
            Some("That code did not match a waiting device. Check it and try again."),
        ),
    )
}

/// Spend one failed user-code lookup against the verify budgets,
/// per account and per source. False when either is spent: the
/// answer becomes a wait, not another guess.
fn spend_device_verify(state: &AppState, session: &web::BrowserSession, source: &str) -> bool {
    state
        .limiter
        .check(
            &format!("oidc-device-verify:account:{}", session.localpart),
            crate::ratelimit::DEVICE_CODE_VERIFY_PER_SOURCE,
        )
        .is_ok()
        && state
            .limiter
            .check(
                &format!("oidc-device-verify:source:{source}"),
                crate::ratelimit::DEVICE_CODE_VERIFY_PER_SOURCE,
            )
            .is_ok()
}

fn device_login_response(
    state: &AppState,
    headers: &HeaderMap,
    status: StatusCode,
    user_code: Option<&str>,
    error: Option<&str>,
) -> Response {
    let (csrf, set_csrf) = web::signed_out_csrf(state, headers);
    let response = web::html(
        status,
        FormTargets::SelfOnly,
        device_login_page(state, user_code, error, &csrf),
    );
    match set_csrf {
        Some(cookie) => web::with_cookie(response, &cookie),
        None => response,
    }
}

/// The signed-out verification page: sign in first, then the code
/// is answered. The code rides along in its own field, so signing
/// in does not lose it.
fn device_login_page(
    state: &AppState,
    user_code: Option<&str>,
    error: Option<&str>,
    csrf: &str,
) -> String {
    let notice = error.map_or(String::new(), |message| {
        format!("<p class=\"error\">{}</p>", escape(message))
    });
    let forgot = crate::recovery::recovery_links(state);
    let return_to = match user_code.map(str::trim).filter(|code| !code.is_empty()) {
        Some(code) => format!("/oauth2/device?user_code={}", urlencode(code)),
        None => "/oauth2/device".to_owned(),
    };
    let upstream = crate::upstream::buttons(state, &return_to, None);
    let intro = format!(
        "<h1>Sign in to {server}</h1>\
         <p>A device is asking to sign in to your account. Sign in, then check its code before you approve anything.</p>{notice}",
        server = escape(&state.config.server.name),
    );
    if !state.password_login_enabled() {
        return web::page(state, "Sign in", &format!("{intro}{upstream}"));
    }
    let body = format!(
        "<form method=\"post\" action=\"/oauth2/device\">{intro}\
         <label>Code from the device <input name=\"user_code\" value=\"{code}\" placeholder=\"XXXX-XXXX\" autocomplete=\"off\"></label>\
         <label>Username <input name=\"username\" autocapitalize=\"none\" spellcheck=\"false\" autocomplete=\"username\" required></label>\
         <label>Password <input name=\"password\" type=\"password\" autocomplete=\"current-password\" required></label>{csrf}\
         <button type=\"submit\">Sign in</button></form>{upstream}{forgot}",
        code = escape(user_code.unwrap_or_default()),
        csrf = hidden("login_csrf", csrf),
    );
    web::page(state, "Sign in", &body)
}

fn device_entry_page(
    state: &AppState,
    session: &web::BrowserSession,
    error: Option<&str>,
) -> String {
    let user_id =
        Accounts::new(state.store.as_ref(), &state.config.server.name).user_id(&session.localpart);
    let notice = error.map_or(String::new(), |message| {
        format!("<p class=\"error\">{}</p>", escape(message))
    });
    let body = format!(
        "<h1>Sign a device in</h1>\
         <p>You are signed in as <strong>{user}</strong>. Enter the code shown on the device you want to sign in.</p>{notice}\
         <form method=\"post\" action=\"/oauth2/device\">\
         <label>Code from the device <input name=\"user_code\" placeholder=\"XXXX-XXXX\" autocomplete=\"off\" required></label>{csrf}\
         <button type=\"submit\">Continue</button></form>",
        user = escape(&user_id),
        csrf = hidden("csrf", &session.csrf),
    );
    web::page(state, "Sign a device in", &body)
}

/// The confirmation: who is asking, for what device, with which
/// scopes, and the code to check against the device itself — the
/// page a person must be able to refuse as easily as approve.
fn device_confirm_page(
    state: &AppState,
    info: &DeviceGrantInfo,
    client_name: &str,
    session: &web::BrowserSession,
) -> String {
    let user_id =
        Accounts::new(state.store.as_ref(), &state.config.server.name).user_id(&session.localpart);
    let mut scopes = String::new();
    for scope in info.scope.split(' ') {
        let _ = write!(scopes, "<li><code>{}</code></li>", escape(scope));
    }
    let body = format!(
        "<h1>Approve this sign-in?</h1>\
         <p><strong>{client}</strong> is asking to sign in as <strong>{user}</strong> on a new device.</p>\
         <p>Device: <code>{device}</code></p>\
         <p>The code on that device should read <strong>{code}</strong>. If it does not, deny.</p>\
         <p>It is asking for:</p><ul>{scopes}</ul>\
         <p>Only approve if you started this sign-in. Approving signs that device in as you, with your messages and rooms.</p>\
         <form method=\"post\" action=\"/oauth2/device\">{fields}{csrf}\
         <button type=\"submit\" name=\"decision\" value=\"approve\">Approve</button>\
         <button type=\"submit\" name=\"decision\" value=\"deny\">Deny</button></form>",
        client = escape(client_name),
        user = escape(&user_id),
        device = escape(&info.device_id),
        code = escape(&info.user_code),
        fields = hidden("user_code", &info.user_code),
        csrf = hidden("csrf", &session.csrf),
    );
    web::page(state, "Approve sign-in", &body)
}

fn device_done_page(state: &AppState, client_name: &str, grant_state: DeviceGrantState) -> String {
    let (title, body) = match grant_state {
        DeviceGrantState::Approved => (
            "Approved",
            format!(
                "<h1>Approved</h1><p>You approved the sign-in for <strong>{}</strong>. Go back to the device; it finishes on its own.</p>",
                escape(client_name)
            ),
        ),
        DeviceGrantState::Denied => (
            "Denied",
            format!(
                "<h1>Denied</h1><p>You refused the sign-in for <strong>{}</strong>. Nothing was signed in. If you did not start it, someone showed you a code that was not yours to approve.</p>",
                escape(client_name)
            ),
        ),
        DeviceGrantState::Pending => (
            "Sign a device in",
            "<h1>Nothing to answer yet</h1><p>That sign-in is still waiting.</p>".to_owned(),
        ),
    };
    web::page(state, title, &body)
}

#[derive(Deserialize)]
struct TokenRequest {
    grant_type: String,
    code: Option<String>,
    redirect_uri: Option<String>,
    client_id: Option<String>,
    code_verifier: Option<String>,
    refresh_token: Option<String>,
    device_code: Option<String>,
}

/// `POST /oauth2/token`
///
/// Redeems a code (or rotates a refresh token) into a **native Spindle
/// session** — the same `syt_`/`syr_` pair, device-bound and expiring,
/// that a password login with refresh mints. From here on the OAuth
/// layer is out of the picture.
async fn token(
    State(state): State<AppState>,
    Form(request): Form<TokenRequest>,
) -> Result<Json<Value>, OAuthError> {
    let oidc = provider(&state)?;
    let grant = match request.grant_type.as_str() {
        "authorization_code" => Some(TokenGrant::AuthorizationCode),
        "refresh_token" => Some(TokenGrant::RefreshToken),
        DEVICE_GRANT => Some(TokenGrant::DeviceCode),
        _ => None,
    };
    let outcome = grant_token(&state, oidc, &request);
    if let Some(grant) = grant {
        let result = match &outcome {
            Ok(_) => GrantResult::Success,
            Err(error) if error.code == "invalid_grant" => GrantResult::InvalidGrant,
            Err(error) if error.code == "invalid_request" => GrantResult::InvalidRequest,
            // The device grant's waiting answers are a result of
            // their own, not failures: a sign-in polls through
            // several on its way to success.
            Err(error) if error.code == "authorization_pending" || error.code == "slow_down" => {
                GrantResult::Pending
            }
            Err(error) if error.code == "access_denied" || error.code == "expired_token" => {
                GrantResult::InvalidGrant
            }
            Err(_) => GrantResult::Error,
        };
        state.metrics.record_token_grant(grant, result);
    }
    outcome
}

fn grant_token(
    state: &AppState,
    oidc: &BuiltinOidc,
    request: &TokenRequest,
) -> Result<Json<Value>, OAuthError> {
    let accounts = Accounts::new(state.store.as_ref(), &state.config.server.name);
    match request.grant_type.as_str() {
        "authorization_code" => {
            let (Some(code), Some(verifier)) = (&request.code, &request.code_verifier) else {
                return Err(oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "code and code_verifier are required",
                ));
            };
            // Taken, not read: a code redeems exactly once, and a replay
            // finds nothing whether the first redemption succeeded or not.
            let pending = oidc
                .codes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(code);
            let Some(pending) = pending.filter(|pending| pending.expires > Instant::now()) else {
                return Err(oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "unknown, used, or expired code",
                ));
            };
            if request.client_id.as_deref() != Some(pending.client_id.as_str())
                || request.redirect_uri.as_deref() != Some(pending.redirect_uri.as_str())
            {
                return Err(oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "client_id and redirect_uri must match the authorization",
                ));
            }
            let hashed = sha2::Sha256::digest(verifier.as_bytes());
            if base64url_unpadded(&hashed) != pending.code_challenge {
                return Err(oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "PKCE verification failed",
                ));
            }
            let session = accounts
                .create_session(&pending.localpart, Some(pending.device_id), None, true)
                .map_err(session_error)?;
            Ok(Json(session_json(&session, Some(&pending.scope))))
        }
        "refresh_token" => {
            let Some(refresh_token) = &request.refresh_token else {
                return Err(oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "refresh_token is required",
                ));
            };
            let session = accounts.refresh(refresh_token).map_err(|_| {
                oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "that refresh token is not live",
                )
            })?;
            // The scope the code grant echoed is gone by now, and the
            // validator treats scope as optional — omitted beats
            // reconstructed in a spelling the client did not use.
            Ok(Json(session_json(&session, None)))
        }
        DEVICE_GRANT => grant_device_code(state, oidc, request),
        other => Err(oauth_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            &format!("unsupported grant_type {other:?}"),
        )),
    }
}

/// The device grant at the token endpoint (RFC 8628 §3.5): one
/// poll, answered from the state machine. The poll itself decides
/// pacing, expiry and the single redemption under its lock, so two
/// polls racing cannot both be answered with a session.
fn grant_device_code(
    state: &AppState,
    oidc: &BuiltinOidc,
    request: &TokenRequest,
) -> Result<Json<Value>, OAuthError> {
    let accounts = Accounts::new(state.store.as_ref(), &state.config.server.name);
    let (Some(device_code), Some(client_id)) = (&request.device_code, &request.client_id) else {
        return Err(oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "device_code and client_id are required",
        ));
    };
    match oidc.poll_device_grant(device_code, client_id, Instant::now()) {
        DevicePoll::Approved {
            localpart,
            scope,
            device_id,
        } => {
            let session = accounts
                .create_session(&localpart, Some(device_id), None, true)
                .map_err(session_error)?;
            Ok(Json(session_json(&session, Some(&scope))))
        }
        DevicePoll::Pending => Err(oauth_error(
            StatusCode::BAD_REQUEST,
            "authorization_pending",
            "the person has not answered yet",
        )),
        DevicePoll::TooFast => Err(oauth_error(
            StatusCode::BAD_REQUEST,
            "slow_down",
            "polling faster than the interval; the interval has grown",
        )),
        DevicePoll::Denied => Err(oauth_error(
            StatusCode::BAD_REQUEST,
            "access_denied",
            "the person refused this sign-in",
        )),
        DevicePoll::Expired => Err(oauth_error(
            StatusCode::BAD_REQUEST,
            "expired_token",
            "the device code has expired",
        )),
        DevicePoll::Unknown => Err(oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "unknown, used, or expired device code",
        )),
        DevicePoll::ClientMismatch => Err(oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "client_id must match the device authorization",
        )),
    }
}

/// RFC 6749 §5.1's response, shaped for matrix-js-sdk's validator: an
/// optional field that is absent must be *absent*, because a `null`
/// where a string may be fails its type guard and kills the login at
/// the last step.
fn session_json(session: &crate::accounts::Session, scope: Option<&str>) -> Value {
    let mut body = json!({
        "access_token": session.access_token,
        "token_type": "Bearer",
        "expires_in": session.expires_in_ms.map_or(3600, |ms| ms / 1000),
    });
    if let Some(refresh) = &session.refresh_token {
        body["refresh_token"] = json!(refresh);
    }
    if let Some(scope) = scope {
        body["scope"] = json!(scope);
    }
    body
}

#[derive(Deserialize)]
struct RevokeRequest {
    token: String,
}

/// `POST /oauth2/revoke` — RFC 7009. Revoking either half of the pair
/// ends the session; per the RFC, an unknown token still answers 200,
/// because "already gone" is the state the caller asked for.
async fn revoke(
    State(state): State<AppState>,
    Form(request): Form<RevokeRequest>,
) -> Result<Json<Value>, OAuthError> {
    provider(&state)?;
    let accounts = Accounts::new(state.store.as_ref(), &state.config.server.name);
    crate::mas::end_local_session(&state, &accounts, &request.token)?;
    Ok(Json(json!({})))
}

/// A refused session at a token endpoint: a pending account (MSC3866) is
/// `access_denied`, so a client can tell "wait" from "broken".
fn session_error(error: crate::accounts::AccountError) -> OAuthError {
    match error {
        crate::accounts::AccountError::AwaitingApproval => oauth_error(
            StatusCode::FORBIDDEN,
            "access_denied",
            "the account is awaiting administrator approval",
        ),
        crate::accounts::AccountError::Deactivated => oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "the account is deactivated",
        ),
        other => MatrixError::internal(&other.to_string()).into(),
    }
}

fn oauth_error(status: StatusCode, code: &'static str, description: &str) -> OAuthError {
    OAuthError {
        status,
        code,
        description: description.to_owned(),
    }
}

fn random_hex(bytes: usize) -> String {
    let mut raw = vec![0_u8; bytes];
    crate::secrets::fill(&mut raw);
    raw.iter().fold(String::new(), |mut out, byte| {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
        out
    })
}

/// RFC 7636's base64url without padding, for PKCE challenges -- and RFC
/// 7515's, which is the same alphabet, for the JWTs `livekit` mints.
pub(crate) fn base64url_unpadded(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let byte = |index: usize| -> u32 { chunk.get(index).copied().unwrap_or(0).into() };
        let triple = (byte(0) << 16) | (byte(1) << 8) | byte(2);
        for slot in 0..=chunk.len() {
            let index = (triple >> (18 - 6 * slot)) & 0x3f;
            out.push(char::from(ALPHABET[index as usize]));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pending(localpart: &str, expires: Instant) -> PendingCode {
        PendingCode {
            client_id: "oc_test".to_owned(),
            redirect_uri: "https://element.example/callback".to_owned(),
            code_challenge: String::new(),
            scope: String::new(),
            localpart: localpart.to_owned(),
            device_id: "DEVICE".to_owned(),
            expires,
        }
    }

    #[test]
    fn a_client_keeps_only_its_newest_device_codes() {
        let oidc = BuiltinOidc::new();
        let start = Instant::now();
        let other = oidc.start_device_grant("oc_other", "scope", "DEVICE", start);
        let mut now = start;
        let mut first = String::new();
        for n in 0..=MAX_DEVICE_CODES_PER_CLIENT {
            now += Duration::from_millis(1);
            let started = oidc.start_device_grant("oc_cli", "scope", "DEVICE", now);
            if n == 0 {
                first = started.device_code;
            }
        }
        // The client's oldest grant went to make room; its newest and
        // the other client's are untouched.
        assert_eq!(
            oidc.poll_device_grant(&first, "oc_cli", now),
            DevicePoll::Unknown
        );
        assert_eq!(
            oidc.poll_device_grant(&other.device_code, "oc_other", now),
            DevicePoll::Pending
        );
        let grants = oidc.device_codes.lock().unwrap();
        assert_eq!(
            grants
                .values()
                .filter(|held| held.client_id == "oc_cli")
                .count(),
            MAX_DEVICE_CODES_PER_CLIENT
        );
    }

    #[test]
    fn a_code_nobody_redeems_goes_when_it_lapses() {
        let oidc = BuiltinOidc::new();
        let start = Instant::now();
        oidc.keep_code(
            "abandoned".to_owned(),
            pending("alice", start + CODE_LIFETIME),
            start,
        );
        assert!(oidc.codes.lock().unwrap().contains_key("abandoned"));

        // The next sign-in, by anybody, after the first code has lapsed.
        let later = start + CODE_LIFETIME;
        oidc.keep_code(
            "the-next-one".to_owned(),
            pending("bob", later + CODE_LIFETIME),
            later,
        );
        let codes = oidc.codes.lock().unwrap();
        assert!(!codes.contains_key("abandoned"), "a lapsed code stayed");
        assert!(codes.contains_key("the-next-one"));
        assert_eq!(codes.len(), 1);
    }

    #[test]
    fn an_account_keeps_only_its_newest_codes() {
        let oidc = BuiltinOidc::new();
        let start = Instant::now();
        oidc.keep_code(
            "bobs-code".to_owned(),
            pending("bob", start + CODE_LIFETIME),
            start,
        );
        // One more than the account may hold, each a moment after the last.
        let mut now = start;
        for n in 0..=MAX_CODES_PER_ACCOUNT {
            now += Duration::from_millis(1);
            oidc.keep_code(
                format!("alice-code-{n}"),
                pending("alice", now + CODE_LIFETIME),
                now,
            );
        }
        let codes = oidc.codes.lock().unwrap();
        let newest = format!("alice-code-{MAX_CODES_PER_ACCOUNT}");
        assert!(!codes.contains_key("alice-code-0"), "the oldest stayed");
        assert!(codes.contains_key("alice-code-1"));
        assert!(codes.contains_key(&newest));
        assert!(codes.contains_key("bobs-code"), "bob lost a code");
        assert_eq!(codes.len(), MAX_CODES_PER_ACCOUNT + 1);
    }

    #[test]
    fn a_loopback_redirect_matches_any_port_and_nothing_else() {
        // RFC 8252 §7.3; the Matrix spec registers loopback with no port.
        assert!(redirect_matches(
            "http://127.0.0.1/callback",
            "http://127.0.0.1:41787/callback"
        ));
        assert!(redirect_matches(
            "http://127.0.0.1:1/callback",
            "http://127.0.0.1:41787/callback"
        ));
        assert!(redirect_matches(
            "http://[::1]/callback",
            "http://[::1]:5000/callback"
        ));
        assert!(redirect_matches(
            "http://localhost/cb",
            "http://localhost:8080/cb"
        ));
        // Everything but the port still has to be the same.
        assert!(!redirect_matches(
            "http://127.0.0.1/callback",
            "http://127.0.0.1:41787/other"
        ));
        assert!(!redirect_matches(
            "http://127.0.0.1/callback",
            "http://localhost:41787/callback"
        ));
        assert!(!redirect_matches(
            "http://127.0.0.1/callback",
            "http://127.0.0.1:41787/callback?x=1"
        ));
        assert!(!redirect_matches(
            "http://127.0.0.1/callback",
            "http://evil.example:41787/callback"
        ));
        assert!(!redirect_matches(
            "http://127.0.0.1/callback",
            "https://127.0.0.1:41787/callback"
        ));
        // Not loopback: exact match only, ports included.
        assert!(redirect_matches(
            "https://element.example/callback",
            "https://element.example/callback"
        ));
        assert!(!redirect_matches(
            "https://element.example/callback",
            "https://element.example:8443/callback"
        ));
    }

    #[test]
    fn a_redirect_is_named_by_the_host_the_browser_goes_to() {
        assert_eq!(
            redirect_host("https://element.example/callback"),
            "element.example"
        );
        assert_eq!(
            redirect_host("http://localhost:8080/callback"),
            "localhost:8080"
        );
        assert_eq!(
            redirect_host("https://element.example@evil.example/cb"),
            "evil.example"
        );

        assert!(carries_credentials("https://a.example@b.example/cb"));
        assert!(carries_credentials("https://a.example:x@b.example/cb"));
        assert!(!carries_credentials("https://element.example/callback"));
        assert!(!carries_credentials("io.element.android:/"));
    }
}

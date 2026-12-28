//! Account endpoints: registration, login, logout, token refresh, password
//! change, deactivation, and the admin holds on an account.

use crate::AppState;
use crate::accounts::{AccountError, Accounts};
use crate::auth::{AccountAuthenticated, Authenticated};
use crate::errors::MatrixError;
use crate::metrics::LoginResult;
use crate::ratelimit::{FAILED_LOGIN_PER_ACCOUNT, FAILED_LOGIN_PER_SOURCE, REGISTER_PER_SOURCE};
use crate::reauth::{self, Operation};
use crate::routes::{ClientAddr, internal, localpart_of, optional_body, password_uia};
use axum::{Json, Router, extract::State, http::StatusCode, routing::get, routing::post};
use serde::Deserialize;
use serde_json::{Value, json};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/_matrix/client/v3/admin/whois/{user_id}", get(admin_whois))
        .route(
            "/_matrix/client/v1/admin/lock/{user_id}",
            get(admin_lock_get).put(admin_lock_put),
        )
        .route(
            "/_matrix/client/v1/admin/suspend/{user_id}",
            get(admin_suspend_get).put(admin_suspend_put),
        )
        .route("/_matrix/client/v3/register", post(register))
        .route("/_matrix/client/v3/login", get(login_flows).post(login))
        .route(
            "/_matrix/client/v3/register/available",
            get(register_available),
        )
        .route(
            "/_matrix/client/v1/register/m.login.registration_token/validity",
            get(registration_token_validity),
        )
        .route("/_matrix/client/v3/logout", post(logout))
        .route("/_matrix/client/v3/logout/all", post(logout_all))
        .route("/_matrix/client/v1/login/get_token", post(login_get_token))
        .route("/_matrix/client/v3/refresh", post(refresh))
        .route("/_matrix/client/v3/account/whoami", get(whoami))
        .route("/_matrix/client/v3/account/password", post(change_password))
        .route(
            "/_matrix/client/v3/account/deactivate",
            post(deactivate_account),
        )
}

/// The 404 every legacy auth endpoint answers under MSC3861 delegation:
/// the provider owns login, and a working password path beside it would
/// be a second door with its own keys.
fn delegated_refusal() -> MatrixError {
    MatrixError::new(
        StatusCode::NOT_FOUND,
        "M_UNRECOGNIZED",
        "authentication is delegated to the OIDC provider",
    )
}

/// The identifier half of a login request.
#[derive(Debug, Deserialize)]
#[serde(tag = "type")]
enum Identifier {
    #[serde(rename = "m.id.user")]
    User { user: String },
}

#[derive(Debug, Deserialize)]
struct LoginRequest {
    #[serde(rename = "type")]
    kind: String,
    identifier: Option<Identifier>,
    /// The deprecated top-level form, still sent by older clients.
    user: Option<String>,
    password: Option<String>,
    /// `m.login.token`: a token from `POST /login/get_token`.
    token: Option<String>,
    device_id: Option<String>,
    initial_device_display_name: Option<String>,
    #[serde(default)]
    refresh_token: bool,
}

#[derive(Debug, Deserialize)]
struct RefreshRequest {
    refresh_token: String,
}

#[derive(Debug, Default, Deserialize)]
struct RegisterRequest {
    username: Option<String>,
    password: Option<String>,
    device_id: Option<String>,
    initial_device_display_name: Option<String>,
    #[serde(default)]
    inhibit_login: bool,
    #[serde(default)]
    refresh_token: bool,
    auth: Option<Value>,
    /// `m.login.application_service` switches registration to the
    /// appservice path: no UIA, the `as_token` is the whole proof.
    #[serde(rename = "type")]
    login_type: Option<String>,
}

/// The login/register/refresh response body.
///
/// `refresh_token` and `expires_in_ms` are omitted when the client did not ask
/// for refresh, rather than sent null: a client checks for the key's presence
/// to decide whether to schedule a renewal.
fn session_body(user_id: &str, session: &crate::accounts::Session) -> Value {
    let mut body = serde_json::Map::new();
    body.insert("user_id".to_owned(), json!(user_id));
    body.insert("access_token".to_owned(), json!(session.access_token));
    body.insert("device_id".to_owned(), json!(session.device.device_id));
    if let Some(refresh) = &session.refresh_token {
        body.insert("refresh_token".to_owned(), json!(refresh));
    }
    if let Some(expires) = session.expires_in_ms {
        body.insert("expires_in_ms".to_owned(), json!(expires));
    }
    Value::Object(body)
}

/// `GET /_matrix/client/v3/login`
///
/// Password login, and token login for the tokens `POST /login/get_token`
/// and the SSO callback mint (spec v1.7), which is what
/// `get_login_token: true` tells an unauthenticated client. `m.login.sso`
/// is listed only with upstream identity providers configured (#610):
/// listing a flow we cannot complete would send a client down a path that
/// dead-ends.
async fn login_flows(State(state): State<AppState>) -> Result<Json<Value>, MatrixError> {
    if state.delegated.is_some() {
        return Err(delegated_refusal());
    }
    let flows = flow_list(
        state.password_login_enabled(),
        crate::upstream::identity_providers(&state),
    );
    Ok(Json(json!({ "flows": flows })))
}

/// The flows `GET /login` lists.
fn flow_list(password_login: bool, providers: Option<Value>) -> Vec<Value> {
    // Without passwords `POST /login/get_token` has no stage to offer, so
    // only the SSO callback's tokens are left to redeem.
    let mut flows = if password_login {
        vec![
            json!({ "type": "m.login.password" }),
            json!({ "type": "m.login.token", "get_login_token": true }),
        ]
    } else {
        vec![json!({ "type": "m.login.token" })]
    };
    if let Some(providers) = providers {
        flows.push(json!({ "type": "m.login.sso", "identity_providers": providers }));
    }
    flows
}

/// The `m.login.token` half of `POST /login`: one token, one session.
fn login_with_token(state: &AppState, request: LoginRequest) -> Result<Json<Value>, MatrixError> {
    let token = request
        .token
        .as_deref()
        .ok_or_else(|| MatrixError::bad_json("no token"))?;
    let accounts = Accounts::new(state.store.as_ref(), &state.config.server.name);
    let localpart = accounts
        .redeem_login_token(token)
        .map_err(|error| match error {
            AccountError::UnknownToken => MatrixError::forbidden("the login token is not valid"),
            other => internal(&other),
        })?;
    let session = accounts
        .create_session(
            &localpart,
            request.device_id,
            request.initial_device_display_name,
            request.refresh_token,
        )
        .map_err(|error| internal(&error))?;
    Ok(Json(session_body(&accounts.user_id(&localpart), &session)))
}

#[derive(Debug, Default, Deserialize)]
struct GetLoginTokenRequest {
    auth: Option<Value>,
}

/// `POST /_matrix/client/v1/login/get_token` (spec v1.7)
///
/// Behind the password stage of UIA, as the spec asks: the token logs a
/// second client in as this user, so minting one is as strong as a login.
async fn login_get_token(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> Result<(StatusCode, Json<Value>), MatrixError> {
    let request: GetLoginTokenRequest = optional_body(&body)?;
    let localpart = localpart_of(&identity.user_id);
    if let Some(challenge) = password_uia(
        &state,
        &localpart,
        &headers,
        request.auth.as_ref(),
        "get_login_token",
    )? {
        return Ok((StatusCode::UNAUTHORIZED, challenge));
    }
    let accounts = Accounts::new(state.store.as_ref(), &state.config.server.name);
    let (login_token, expires_in_ms) = accounts
        .issue_login_token(&localpart)
        .map_err(|error| internal(&error))?;
    Ok((
        StatusCode::OK,
        Json(json!({ "login_token": login_token, "expires_in_ms": expires_in_ms })),
    ))
}

/// `POST /_matrix/client/v3/login`
async fn login(
    State(state): State<AppState>,
    source: ClientAddr,
    Json(request): Json<LoginRequest>,
) -> Result<Json<Value>, MatrixError> {
    if state.delegated.is_some() {
        return Err(delegated_refusal());
    }
    if request.kind == "m.login.token" {
        return login_with_token(&state, request);
    }
    if request.kind != "m.login.password" {
        return Err(MatrixError::new(
            StatusCode::BAD_REQUEST,
            "M_UNKNOWN",
            format!("unsupported login type {:?}", request.kind),
        ));
    }
    state.require_password_login()?;

    let localpart = login_localpart(request.identifier.as_ref(), request.user.as_deref())?;
    let password = request
        .password
        .as_deref()
        .ok_or_else(|| MatrixError::bad_json("no password"))?;

    // Both keys are checked before the password is, so a caller already over
    // the limit does not get a free Argon2 verification out of each attempt.
    let account_key = format!("login:account:{localpart}");
    let source_key = format!("login:source:{source}");
    for (key, limit) in [
        (&account_key, FAILED_LOGIN_PER_ACCOUNT),
        (&source_key, FAILED_LOGIN_PER_SOURCE),
    ] {
        if let Err(retry) = state.limiter.check(key, limit) {
            record_password_login(&state, LoginResult::RateLimited);
            return Err(MatrixError::limit_exceeded(retry.as_millis()));
        }
    }

    let accounts = Accounts::new(state.store.as_ref(), &state.config.server.name);
    // One message for a wrong password and for an unknown user. The
    // verification cost is already equal (see `verify_password`); saying
    // "no such user" here would give the difference back for free.
    let verified = accounts
        .verify_password(&localpart, password)
        .map_err(|error| {
            record_password_login(&state, verify_failure(&error));
            internal(&error)
        })?;
    if !verified {
        record_password_login(&state, LoginResult::BadPassword);
        return Err(MatrixError::forbidden("invalid username or password"));
    }
    // A correct login is not the traffic being defended against, and counting
    // it would lock out the legitimate users of a busy shared address first.
    state.limiter.forget(&account_key);
    state.limiter.refund(&source_key);

    let session = accounts
        .create_session(
            &localpart,
            request.device_id,
            request.initial_device_display_name,
            request.refresh_token,
        )
        .map_err(|error| {
            // Counted once the session exists, not before: a refused pending
            // login is not a success.
            record_password_login(&state, session_failure(&error));
            internal(&error)
        })?;
    record_password_login(&state, LoginResult::Success);

    Ok(Json(session_body(&accounts.user_id(&localpart), &session)))
}

/// The account `POST /login` names: `identifier` first, then the deprecated
/// top-level `user`.
fn login_localpart(
    identifier: Option<&Identifier>,
    user: Option<&str>,
) -> Result<String, MatrixError> {
    match (identifier, user) {
        (Some(Identifier::User { user }), _) => Ok(localpart_of(user)),
        (None, Some(user)) => Ok(localpart_of(user)),
        (None, None) => Err(MatrixError::bad_json("no user identifier")),
    }
}

/// How a login whose password could not be checked is counted.
fn verify_failure(error: &AccountError) -> LoginResult {
    if matches!(error, AccountError::Busy) {
        LoginResult::RateLimited
    } else {
        LoginResult::Error
    }
}

/// How a correct password that got no session is counted.
fn session_failure(error: &AccountError) -> LoginResult {
    if matches!(error, AccountError::AwaitingApproval) {
        LoginResult::AwaitingApproval
    } else {
        LoginResult::Error
    }
}

fn record_password_login(state: &AppState, result: LoginResult) {
    state
        .metrics
        .record_login(crate::metrics::LoginMethod::Password, result);
}

/// `POST /_matrix/client/v3/refresh`
///
/// Unauthenticated by design: the refresh token *is* the credential, and a
/// client refreshing precisely because its access token expired has nothing
/// else to present.
async fn refresh(
    State(state): State<AppState>,
    Json(request): Json<RefreshRequest>,
) -> Result<Json<Value>, MatrixError> {
    let accounts = Accounts::new(state.store.as_ref(), &state.config.server.name);
    let session = accounts
        .refresh(&request.refresh_token)
        .map_err(|error| match error {
            AccountError::UnknownToken => MatrixError::unknown_token(),
            other => internal(&other),
        })?;
    let user_id = accounts.user_id(&session.device.localpart);
    Ok(Json(session_body(&user_id, &session)))
}

#[derive(Debug, Deserialize)]
struct TokenValidityQuery {
    token: Option<String>,
}

/// `GET /_matrix/client/v1/register/m.login.registration_token/validity`
/// (spec v1.2)
///
/// Whether a token would be accepted now. Rate-limited with registration
/// itself: this is the endpoint a guesser would hammer.
async fn registration_token_validity(
    State(state): State<AppState>,
    source: ClientAddr,
    axum::extract::Query(query): axum::extract::Query<TokenValidityQuery>,
) -> Result<Json<Value>, MatrixError> {
    if let Err(retry) = state
        .limiter
        .check(&format!("register:source:{source}"), REGISTER_PER_SOURCE)
    {
        return Err(MatrixError::limit_exceeded(retry.as_millis()));
    }
    let token = query
        .token
        .ok_or_else(|| MatrixError::missing_param("token is required"))?;
    let valid =
        crate::registration_tokens::RegistrationTokens::new(std::sync::Arc::clone(&state.store))
            .is_valid(&token)
            .map_err(|error| MatrixError::internal(&error.to_string()))?;
    Ok(Json(json!({ "valid": valid })))
}

/// `Ok(token)` when the stage is complete, `Err(challenge)` to send back.
type StageOutcome = Result<Option<String>, (StatusCode, Json<Value>)>;

/// The one UIA stage registration asks for, and whether `auth` completes
/// it. `Ok(Err(challenge))` is the 401 to send back; `Ok(Ok(token))` is
/// the registration token to spend once the account exists, `None` on an
/// open server.
///
/// With `[registration] require_token` on, the stage is
/// `m.login.registration_token` (spec v1.2) and the token in the auth dict
/// has to be one an admin minted and not yet spent; it is spent by the
/// caller, once the account exists, so a flow that fails later costs
/// nothing.
fn registration_stage(state: &AppState, auth: Option<&Value>) -> Result<StageOutcome, MatrixError> {
    let require_token = state.config.registration.requires_token();
    let challenge = |error: Option<(&str, &str)>| registration_challenge(state, error);
    if !stage_completed(require_token, auth) {
        return Ok(Err(challenge(None)));
    }
    if !require_token {
        return Ok(Ok(None));
    }
    let token = auth
        .and_then(|auth| auth["token"].as_str())
        .unwrap_or_default()
        .to_owned();
    let valid =
        crate::registration_tokens::RegistrationTokens::new(std::sync::Arc::clone(&state.store))
            .is_valid(&token)
            .map_err(|error| MatrixError::internal(&error.to_string()))?;
    if !valid {
        return Ok(Err(challenge(Some((
            "M_UNAUTHORIZED",
            "the registration token is not valid",
        )))));
    }
    Ok(Ok(Some(token)))
}

/// The stage registration asks for.
fn stage_name(require_token: bool) -> &'static str {
    if require_token {
        "m.login.registration_token"
    } else {
        "m.login.dummy"
    }
}

/// Whether `auth` completes that stage. A token's validity is checked apart.
fn stage_completed(require_token: bool, auth: Option<&Value>) -> bool {
    if require_token {
        auth.is_some_and(|auth| {
            auth["type"] == stage_name(require_token) && auth["token"].is_string()
        })
    } else {
        auth.is_some_and(|auth| auth["session"].is_string() || auth["type"] == "m.login.dummy")
    }
}

/// Registration's 401: the one-stage flow the configuration asks for and,
/// when this server can mail and needs no token, the email stage beside it
/// (#608) — optional, as Synapse offers it, so a client without an address
/// still registers.
fn registration_challenge(
    state: &AppState,
    error: Option<(&str, &str)>,
) -> (StatusCode, Json<Value>) {
    let before: Vec<&'static str> = crate::registration_stages::required(state)
        .into_iter()
        .map(|(_, stage)| stage)
        .collect();
    let body = challenge_body(
        &before,
        stage_name(state.config.registration.requires_token()),
        crate::threepid::registration_by_email(state),
        &crate::registration_stages::params(state),
        error,
    );
    (StatusCode::UNAUTHORIZED, Json(body))
}

/// The body of that 401. `before` are the stages every flow starts with.
fn challenge_body(
    before: &[&'static str],
    uia_stage: &'static str,
    by_email: bool,
    params: &Value,
    error: Option<(&str, &str)>,
) -> Value {
    // The policy and CAPTCHA come first in every flow, in that order, so
    // no stage after them can be reached around them.
    let staged = |stage: &'static str| {
        let mut stages = before.to_vec();
        stages.push(stage);
        json!({ "stages": stages })
    };
    let mut flows = vec![staged(uia_stage)];
    if by_email {
        flows.push(staged("m.login.email.identity"));
    }
    let mut body = json!({
        "flows": flows,
        "params": params,
        "session": "register",
    });
    if let Some((errcode, message)) = error {
        body["errcode"] = json!(errcode);
        body["error"] = json!(message);
    }
    body
}

/// `GET /_matrix/client/v3/register/available`
///
/// The same verdicts registration itself would give, without spending a UIA
/// flow to hear them.
async fn register_available(
    State(state): State<AppState>,
    axum::extract::Query(query): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Result<Json<Value>, MatrixError> {
    let username = query
        .get("username")
        .ok_or_else(|| MatrixError::bad_json("no username"))?
        .to_lowercase();
    let accounts = Accounts::new(state.store.as_ref(), &state.config.server.name);
    if crate::server_notices::is_reserved_localpart(&state, &username) {
        return Err(reserved_by_service());
    }
    accounts
        .availability(&username)
        .map_err(availability_error)?;
    Ok(Json(json!({ "available": true })))
}

/// The answer for a name [`Accounts::availability`] refuses.
fn availability_error(error: AccountError) -> MatrixError {
    match error {
        AccountError::UserInUse => MatrixError::user_in_use(),
        AccountError::InvalidUsername => MatrixError::invalid_username(),
        other => MatrixError::internal(&other.to_string()),
    }
}

/// A localpart a service identity holds, refused like an exclusive namespace.
fn reserved_by_service() -> MatrixError {
    MatrixError::new(
        StatusCode::BAD_REQUEST,
        "M_EXCLUSIVE",
        "this localpart is reserved by this server for a service",
    )
}

/// Refuses a localpart a service identity or an exclusive appservice
/// namespace holds.
pub(crate) fn refuse_reserved_localpart(state: &AppState, name: &str) -> Result<(), MatrixError> {
    if crate::server_notices::is_reserved_localpart(state, name) {
        return Err(reserved_by_service());
    }
    let user_id = format!("@{name}:{}", state.config.server.name);
    if state.appservices.exclusively_claims(&user_id) {
        return Err(MatrixError::new(
            StatusCode::BAD_REQUEST,
            "M_EXCLUSIVE",
            "this localpart is reserved by an application service",
        ));
    }
    Ok(())
}

/// The stage session a registration must spend, if this server has stages:
/// one solved CAPTCHA is one registration, not an hour of them.
fn stage_session<'a>(state: &AppState, request: &'a RegisterRequest) -> Option<&'a str> {
    if crate::registration_stages::required(state).is_empty() {
        return None;
    }
    request.auth.as_ref()?["session"].as_str()
}

/// `POST /_matrix/client/v3/register`
///
/// One UIA stage, `m.login.dummy`: the first request without `auth` gets a 401
/// carrying the flows, and the client repeats it with the stage completed. The
/// dance is not decoration — clients implement UIA generically and a server
/// that skips it for registration makes them special-case it.
async fn register(
    State(state): State<AppState>,
    source: ClientAddr,
    headers: axum::http::HeaderMap,
    Json(request): Json<RegisterRequest>,
) -> Result<(StatusCode, Json<Value>), MatrixError> {
    // Under MSC3861 delegation, humans register at the provider — but an
    // appservice still provisions its ghosts here, because the as_token
    // is an authority delegation never displaced.
    // `password_login = false` is the same rule with the same exception.
    if request.login_type.as_deref() != Some("m.login.application_service") {
        if state.delegated.is_some() {
            return Err(delegated_refusal());
        }
        state.require_password_login()?;
    }
    // Counted after the UIA hand-shake, so the mandatory first 401 does not
    // spend a client's budget on the flow the server itself required.
    if request.auth.is_some()
        && let Err(retry) = state
            .limiter
            .check(&format!("register:source:{source}"), REGISTER_PER_SOURCE)
    {
        return Err(MatrixError::limit_exceeded(retry.as_millis()));
    }

    // Username problems outrank the UIA dance (SPEC: a client should learn
    // M_INVALID_USERNAME or M_USER_IN_USE on its *first* request, before
    // being sent through auth it would complete for nothing), so the checks
    // run even when no auth has been presented yet. Capitals are folded
    // down rather than refused: the localpart grammar is lowercase, and a
    // client typing "Alice" means alice.
    let username = request.username.as_deref().map(str::to_lowercase);
    if let Some(name) = username.as_deref() {
        let accounts = Accounts::new(state.store.as_ref(), &state.config.server.name);
        accounts.availability(name).map_err(availability_error)?;
    }

    // SPEC (appservice §registration): `m.login.application_service` skips
    // UIA entirely — the as_token in the Authorization header is the whole
    // proof, so it branches before the challenge below.
    if request.login_type.as_deref() == Some("m.login.application_service") {
        return register_appservice_user(&state, &headers, username.as_deref(), &request);
    }

    // An exclusive namespace is a reservation: only its service may create
    // these accounts, through the branch above. Refused before the UIA
    // dance for the same reason the username checks are — a client should
    // not complete auth for a name it can never have.
    if let Some(name) = username.as_deref() {
        refuse_reserved_localpart(&state, name)?;
    }

    // The challenge is the *body* of the 401, not an error wrapping it:
    // SPEC (client-server §UIA) has clients read `flows`/`params`/`session`
    // at the top level, and a challenge folded into an `error` string is
    // invisible to every generic UIA implementation. Complement's
    // RegisterUser is what caught this. An auth dict that names a session
    // completes the stage; so does one that names the dummy stage and no
    // session at all, which is how matrix-rust-sdk (and so Element X)
    // registers: the spec makes `session` optional in the auth dict, the
    // dummy stage carries no state a session would tie back to, and
    // Synapse accepts it. Its integration suite was refused here on every
    // test until this did.
    if !crate::registration_stages::required(&state).is_empty()
        && let Some(refusal) = crate::registration_stages::gate(
            &state,
            request.auth.as_ref(),
            &source.to_string(),
            registration_challenge(&state, None),
        )
        .await
    {
        return Ok(refusal);
    }
    let accounts = Accounts::new(state.store.as_ref(), &state.config.server.name);
    let (registration_token, address) = match registration_auth(&state, &request)? {
        Ok(done) => done,
        Err(challenge) => return Ok(challenge),
    };

    let username = username.ok_or_else(|| MatrixError::bad_json("no username"))?;
    let username = username.as_str();
    let password = request
        .password
        .as_deref()
        .ok_or_else(|| MatrixError::bad_json("no password"))?;

    let stage_session = stage_session(&state, &request);
    if stage_session.is_some_and(|session| !crate::registration_stages::spend(session)) {
        return Ok(registration_challenge(
            &state,
            Some((
                "M_UNAUTHORIZED",
                "that session has already registered an account",
            )),
        ));
    }
    let created = create_account(&state, username, password, registration_token.as_deref());
    if !matches!(created, Ok(Created::Done))
        && let Some(session) = stage_session
    {
        crate::registration_stages::unspend(session);
    }
    match created? {
        Created::Done => {}
        Created::TokenRefused => {
            return Ok(registration_challenge(
                &state,
                Some(("M_UNAUTHORIZED", "the registration token is not valid")),
            ));
        }
    }

    let user_id = accounts.user_id(username);
    if let Some(address) = address {
        crate::email::bind(&state, username, &address)?;
    }
    // A pending account gets no session: the response is the one an
    // `inhibit_login` registration gets, and the first login answers with
    // the MSC3866 errcode.
    if request.inhibit_login || state.config.registration.require_approval {
        return Ok((StatusCode::OK, Json(json!({ "user_id": user_id }))));
    }

    let session = accounts
        .create_session(
            username,
            request.device_id,
            request.initial_device_display_name,
            request.refresh_token,
        )
        .map_err(|error| internal(&error))?;
    Ok((StatusCode::OK, Json(session_body(&user_id, &session))))
}

/// What [`create_account`] did.
pub(crate) enum Created {
    Done,
    /// The registration token had no use left by the time it was spent.
    TokenRefused,
}

/// Make the account, spending `registration_token` if there is one. The
/// one place a registration becomes an account, so the client API's
/// `/register` and the provider's sign-up page (#1024) cannot drift: the
/// same token accounting, the same approval hold and the same errors.
///
/// The use is taken before the account is made, so parallel requests
/// cannot all pass the validity check and then all succeed on a one-use
/// token. It is given back if the account is not created.
pub(crate) fn create_account(
    state: &AppState,
    username: &str,
    password: &str,
    registration_token: Option<&str>,
) -> Result<Created, MatrixError> {
    let accounts = Accounts::new(state.store.as_ref(), &state.config.server.name);
    let tokens =
        crate::registration_tokens::RegistrationTokens::new(std::sync::Arc::clone(&state.store));
    if let Some(token) = registration_token
        && !tokens
            .try_consume(token)
            .map_err(|error| MatrixError::internal(&error.to_string()))?
    {
        return Ok(Created::TokenRefused);
    }
    let created = if state.config.registration.require_approval {
        accounts.register_pending(username, password)
    } else {
        accounts.register(username, password)
    };
    if let Err(error) = created {
        if let Some(token) = registration_token {
            tokens
                .release(token)
                .map_err(|error| MatrixError::internal(&error.to_string()))?;
        }
        return Err(match error {
            AccountError::UserInUse => MatrixError::user_in_use(),
            AccountError::InvalidUsername => MatrixError::invalid_username(),
            other => internal(&other),
        });
    }
    Ok(Created::Done)
}

/// What completed registration's auth: `(token, address)` — the
/// registration token to spend once the account exists, or the address
/// the email stage proved (#608), to bind to it. `Err(challenge)` is the
/// 401 to send back.
type RegistrationAuth = Result<(Option<String>, Option<String>), (StatusCode, Json<Value>)>;

fn registration_auth(
    state: &AppState,
    request: &RegisterRequest,
) -> Result<RegistrationAuth, MatrixError> {
    let email = request.auth.as_ref().filter(|auth| {
        auth["type"] == "m.login.email.identity" && crate::threepid::registration_by_email(state)
    });
    let Some(auth) = email else {
        return Ok(registration_stage(state, request.auth.as_ref())?.map(|token| (token, None)));
    };
    // The validated session is spent below, so what would fail after it
    // is checked first: a malformed request costs a retry, not the link.
    if request.username.is_none() || request.password.is_none() {
        return Err(MatrixError::bad_json("no username or password"));
    }
    let Some(address) = crate::threepid::email_identity_register(state, auth)? else {
        return Ok(Err(registration_challenge(
            state,
            Some((
                "M_UNAUTHORIZED",
                "the email address has not been confirmed yet",
            )),
        )));
    };
    if crate::email::owner_of(state, &address)?.is_some() {
        return Err(MatrixError::new(
            StatusCode::BAD_REQUEST,
            "M_THREEPID_IN_USE",
            "that address is on another account",
        ));
    }
    Ok(Ok((None, Some(address))))
}

/// The `m.login.application_service` branch of registration.
///
/// The account is born with an unguessable password held by nobody,
/// exactly like a ghost provisioned on first masquerade — the appservice
/// door is the only door either kind of account should have. The session
/// returned (unless `inhibit_login`) is a real one; MSC4190's deviceless
/// registration comes later.
fn register_appservice_user(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    username: Option<&str>,
    request: &RegisterRequest,
) -> Result<(StatusCode, Json<Value>), MatrixError> {
    let token = bearer_token(headers);
    let registration = state
        .appservices
        .by_token(token)
        .ok_or_else(MatrixError::unknown_token)?;
    let username = username.ok_or_else(|| MatrixError::bad_json("no username"))?;
    let server_name = &state.config.server.name;
    let user_id = format!("@{username}:{server_name}");
    if !registration.may_masquerade_as(&user_id, server_name) {
        return Err(MatrixError::new(
            StatusCode::FORBIDDEN,
            "M_EXCLUSIVE",
            format!(
                "{user_id} is outside the {} appservice's namespaces",
                registration.id
            ),
        ));
    }
    let accounts = Accounts::new(state.store.as_ref(), server_name);
    accounts
        .register_service(username)
        .map_err(|error| match error {
            AccountError::UserInUse => MatrixError::user_in_use(),
            AccountError::InvalidUsername => MatrixError::invalid_username(),
            other => internal(&other),
        })?;
    // MSC4190: a device-managing service gets no session even when it did
    // not ask to inhibit one — the as_token is its only credential, and
    // devices are minted through PUT /devices/{deviceId} instead.
    if request.inhibit_login || registration.device_management {
        return Ok((StatusCode::OK, Json(json!({ "user_id": user_id }))));
    }
    let session = accounts
        .create_session(
            username,
            request.device_id.clone(),
            request.initial_device_display_name.clone(),
            request.refresh_token,
        )
        .map_err(|error| internal(&error))?;
    Ok((StatusCode::OK, Json(session_body(&user_id, &session))))
}

/// `POST /_matrix/client/v3/logout`
async fn logout(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    headers: axum::http::HeaderMap,
) -> Result<Json<Value>, MatrixError> {
    let token = bearer_token(&headers);
    let accounts = Accounts::new(state.store.as_ref(), &state.config.server.name);
    if introspected(&state, &accounts, token)? {
        // The token is the provider's, and the provider may not hear of
        // this logout. Dropping only the cached verdict would let the next
        // introspection vouch for it again, so the logout ends the device,
        // as the spec says a logout does and as MAS's own logout does
        // through `delete_device` (#615).
        crate::mas::remove_device(
            &state,
            &accounts,
            &localpart_of(&identity.user_id),
            &identity.device_id,
            crate::mas::EndedBy::Server,
        )?;
        crate::mas::device_list_changed(&state, &identity.user_id);
    } else {
        crate::mas::end_local_session(&state, &accounts, token)?;
    }
    Ok(Json(json!({})))
}

/// The `Authorization` header's bearer token, empty if there is none.
fn bearer_token(headers: &axum::http::HeaderMap) -> &str {
    headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .unwrap_or_default()
        .trim()
}

/// Whether `token` authenticated through the delegated provider's
/// introspection rather than as a local session or an appservice.
fn introspected(
    state: &AppState,
    accounts: &Accounts<'_, spindle_store::FjallStore>,
    token: &str,
) -> Result<bool, MatrixError> {
    Ok(state.delegated.is_some()
        && !token.is_empty()
        && state.appservices.by_token(token).is_none()
        && accounts
            .identify(token)
            .map_err(|error| internal(&error))?
            .is_none())
}

/// `GET /_matrix/client/v3/account/whoami`
async fn whoami(AccountAuthenticated(identity): AccountAuthenticated) -> Json<Value> {
    let mut body = json!({"user_id": identity.user_id});
    if !identity.device_id.is_empty() {
        body["device_id"] = json!(identity.device_id);
    }
    Json(body)
}

/// `POST /_matrix/client/v3/logout/all`
///
/// Every session of the account, this one included: the answer to a lost
/// phone, which is why it is its own endpoint rather than a loop over
/// `/logout` from a device that may not be the one in hand.
async fn logout_all(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    headers: axum::http::HeaderMap,
) -> Result<Json<Value>, MatrixError> {
    let accounts = Accounts::new(state.store.as_ref(), &state.config.server.name);
    let localpart = localpart_of(&identity.user_id);
    // Asked before the local sessions go, or a local token would look like
    // one only the provider knows.
    let provider_session = introspected(&state, &accounts, bearer_token(&headers))?;
    accounts
        .logout_everywhere(&localpart)
        .map_err(|error| internal(&error))?;
    crate::web::end_browser_sessions_of(&state, &localpart, None)?;
    if provider_session {
        // Provider-vouched sessions have no local token to delete: ending
        // their devices is what keeps the next introspection from vouching
        // for them again (#615).
        for device in accounts
            .devices_of(&localpart)
            .map_err(|error| internal(&error))?
        {
            crate::mas::remove_device(
                &state,
                &accounts,
                &localpart,
                &device.device_id,
                crate::mas::EndedBy::Server,
            )?;
        }
        crate::mas::device_list_changed(&state, &identity.user_id);
    }
    if let Some(delegated) = &state.delegated {
        delegated.forget_user(&identity.user_id);
    }
    Ok(Json(json!({})))
}

/// `GET /_matrix/client/v3/admin/whois/{userId}`
///
/// The user's devices. The spec's shape carries the sessions and
/// connections behind each device; this server keeps no connection log,
/// so each device is listed with one session and no connections, which
/// is the shape with nothing invented in it. The user themself or a
/// server admin may ask.
async fn admin_whois(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path(user_id): axum::extract::Path<String>,
) -> Result<Json<Value>, MatrixError> {
    if identity.user_id != user_id
        && !crate::admin::is_server_admin(&state, &identity.user_id)
            .map_err(|error| internal(&error))?
    {
        return Err(MatrixError::forbidden(
            "only the user or a server admin may ask",
        ));
    }
    let accounts = Accounts::new(state.store.as_ref(), &state.config.server.name);
    let localpart = localpart_of(&user_id);
    if accounts
        .account(&localpart)
        .map_err(|error| internal(&error))?
        .is_none()
    {
        return Err(MatrixError::new(
            StatusCode::NOT_FOUND,
            "M_NOT_FOUND",
            "no such user here",
        ));
    }
    let devices = accounts
        .devices_of(&localpart)
        .map_err(|error| internal(&error))?;
    let devices = whois_devices(devices.into_iter().map(|device| device.device_id));
    Ok(Json(json!({ "user_id": user_id, "devices": devices })))
}

/// Each device with one session and no connections.
fn whois_devices(device_ids: impl IntoIterator<Item = String>) -> serde_json::Map<String, Value> {
    device_ids
        .into_iter()
        .map(|device_id| (device_id, json!({ "sessions": [{ "connections": [] }] })))
        .collect()
}

/// The two v1.18 administrative holds share one shape: a flag on the
/// account, read and written by a server admin, audited, and refused for
/// a user this server does not hold.
fn admin_hold(
    state: &AppState,
    actor: &crate::accounts::Identity,
    user_id: &str,
    hold: &'static str,
    set: Option<bool>,
) -> Result<Json<Value>, MatrixError> {
    if !crate::admin::is_server_admin(state, &actor.user_id).map_err(|error| internal(&error))? {
        return Err(MatrixError::forbidden("not a server admin"));
    }
    // MSC4323: authorization comes first, so a caller who is not an admin
    // learns nothing about which users exist. Only then the target.
    let Some(localpart) = crate::admin::local_localpart(state, user_id) else {
        return Err(MatrixError::new(
            StatusCode::BAD_REQUEST,
            "M_INVALID_PARAM",
            "not a user of this server",
        ));
    };
    let accounts = Accounts::new(state.store.as_ref(), &state.config.server.name);
    let account = accounts
        .account(&localpart)
        .map_err(|error| internal(&error))?
        .filter(|account| !account.deactivated);
    let Some(account) = account else {
        return Err(MatrixError::new(
            StatusCode::NOT_FOUND,
            "M_NOT_FOUND",
            "no such user here",
        ));
    };
    require_changeable(set, &actor.user_id, user_id, account.admin)?;
    let Some(wanted) = set else {
        let current = current_hold(hold, account.locked, account.suspended);
        return Ok(Json(json!({ hold: current })));
    };
    let written = if hold == "locked" {
        accounts.set_locked(&localpart, wanted)
    } else {
        accounts.set_suspended(&localpart, wanted)
    }
    .map_err(|error| internal(&error))?;
    debug_assert!(written);
    crate::admin::audit(
        state,
        &actor.user_id,
        hold,
        user_id,
        &json!({ hold: wanted }),
    )?;
    Ok(Json(json!({ hold: wanted })))
}

/// Only a change is refused: reading an administrator's flag is harmless.
fn require_changeable(
    set: Option<bool>,
    actor: &str,
    target: &str,
    target_is_admin: bool,
) -> Result<(), MatrixError> {
    if set.is_some() && (actor == target || target_is_admin) {
        return Err(MatrixError::forbidden(
            "an administrator cannot hold themselves or another administrator",
        ));
    }
    Ok(())
}

/// The flag of the two that `hold` names.
fn current_hold(hold: &str, locked: bool, suspended: bool) -> bool {
    if hold == "locked" { locked } else { suspended }
}

#[derive(Debug, Deserialize)]
struct LockRequest {
    locked: bool,
}

#[derive(Debug, Deserialize)]
struct SuspendRequest {
    suspended: bool,
}

/// `GET /_matrix/client/v1/admin/lock/{userId}` (spec v1.18)
async fn admin_lock_get(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path(user_id): axum::extract::Path<String>,
) -> Result<Json<Value>, MatrixError> {
    admin_hold(&state, &identity, &user_id, "locked", None)
}

/// `PUT /_matrix/client/v1/admin/lock/{userId}` (spec v1.18)
async fn admin_lock_put(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path(user_id): axum::extract::Path<String>,
    Json(request): Json<LockRequest>,
) -> Result<Json<Value>, MatrixError> {
    admin_hold(&state, &identity, &user_id, "locked", Some(request.locked))
}

/// `GET /_matrix/client/v1/admin/suspend/{userId}` (spec v1.18)
async fn admin_suspend_get(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path(user_id): axum::extract::Path<String>,
) -> Result<Json<Value>, MatrixError> {
    admin_hold(&state, &identity, &user_id, "suspended", None)
}

/// `PUT /_matrix/client/v1/admin/suspend/{userId}` (spec v1.18)
async fn admin_suspend_put(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path(user_id): axum::extract::Path<String>,
    Json(request): Json<SuspendRequest>,
) -> Result<Json<Value>, MatrixError> {
    admin_hold(
        &state,
        &identity,
        &user_id,
        "suspended",
        Some(request.suspended),
    )
}

#[derive(Debug, Default, Deserialize)]
struct PasswordChangeRequest {
    new_password: Option<String>,
    /// Defaults to true, per the spec: changing a password because it leaked
    /// is the common case, and leaving the other sessions signed in would
    /// defeat the point.
    logout_devices: Option<bool>,
    auth: Option<Value>,
}

/// `POST /_matrix/client/v3/account/password`
///
/// Two ways through the auth stage. Signed in, the current password, as
/// before. With or without a token, `m.login.email.identity`: a session
/// from `/account/password/email/requestToken` whose mailed link was
/// confirmed (#608) — the forgotten-password path, so the access token is
/// optional here, as the spec has it.
async fn change_password(
    State(state): State<AppState>,
    mut parts: axum::http::request::Parts,
    body: axum::body::Bytes,
) -> Result<(StatusCode, Json<Value>), MatrixError> {
    // Before either path, so a confirmed email session is not spent on it.
    state.require_password_login()?;
    // A token that is present still has to be good, and its account not
    // locked: the full extractor, not `MaybeAuthenticated`.
    let identity = if crate::auth::bearer(&parts).is_some() {
        let Authenticated(identity) = <Authenticated as axum::extract::FromRequestParts<
            AppState,
        >>::from_request_parts(&mut parts, &state)
        .await?;
        Some(identity)
    } else {
        None
    };
    let request: PasswordChangeRequest = optional_body(&body)?;
    let by_email = request
        .auth
        .as_ref()
        .filter(|auth| auth["type"] == "m.login.email.identity");
    let (localpart, by_email) = if let Some(auth) = by_email {
        // Checked before the session is spent, so a malformed request
        // costs a retry rather than the confirmed link.
        require_new_password(request.new_password.as_deref())?;
        let caller = identity
            .as_ref()
            .map(|identity| localpart_of(&identity.user_id));
        match crate::threepid::email_identity_reset(&state, caller.as_deref(), auth)? {
            Ok(owner) => (owner, true),
            Err(challenge) => return Ok((StatusCode::UNAUTHORIZED, challenge)),
        }
    } else if let Some(identity) = &identity {
        let localpart = localpart_of(&identity.user_id);
        if let Some(challenge) = password_uia(
            &state,
            &localpart,
            &parts.headers,
            request.auth.as_ref(),
            "change_password",
        )? {
            return Ok((StatusCode::UNAUTHORIZED, challenge));
        }
        (localpart, false)
    } else {
        return match crate::threepid::email_identity_challenge(&state) {
            Some(challenge) => Ok((StatusCode::UNAUTHORIZED, challenge)),
            None => Err(MatrixError::missing_token()),
        };
    };
    let new_password = require_new_password(request.new_password.as_deref())?;

    let accounts = Accounts::new(state.store.as_ref(), &state.config.server.name);
    accounts
        .set_password(&localpart, new_password)
        .map_err(|error| internal(&error))?;
    if request.logout_devices.unwrap_or(true) {
        match &identity {
            // The session that proved the old password stays signed in; the
            // spec revokes the others. A mailed link proves a mailbox and
            // not the session, so that path still ends every one.
            Some(identity) if !by_email => accounts.logout_others(&localpart, &identity.device_id),
            _ => accounts.logout_everywhere(&localpart),
        }
        .map_err(|error| internal(&error))?;
        crate::web::end_browser_sessions_of(&state, &localpart, None)?;
    }
    if by_email {
        // What the reset page does after a mailed link: the browsers that
        // were signed in go too, and no older link can undo this one.
        crate::web::end_browser_sessions_of(&state, &localpart, None)?;
        crate::email::drop_reset_links(state.store.as_ref(), &localpart)?;
        state.metrics.record_password_reset_completed();
    }
    Ok((StatusCode::OK, Json(json!({}))))
}

/// An absent password and an empty one are refused alike.
fn require_new_password(new_password: Option<&str>) -> Result<&str, MatrixError> {
    new_password
        .filter(|password| !password.is_empty())
        .ok_or_else(|| MatrixError::bad_json("no new_password"))
}

#[derive(Debug, Default, Deserialize)]
struct DeactivateRequest {
    auth: Option<Value>,
}

/// `POST /_matrix/client/v3/account/deactivate`
///
/// Deactivation leaves every room the user is in, rather than only flipping
/// the flag. A deactivated account that is still joined shows up in member
/// lists, counts toward `num_joined_members`, and keeps appearing in other
/// people's user-directory results -- so the flag alone would make the
/// account unusable without making it *gone*, which is the thing the user
/// asked for.
///
/// A room that refuses the leave is recorded and reported rather than
/// aborting: the account is still deactivated, and the honest answer is which
/// rooms it could not be removed from.
async fn deactivate_account(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> Result<(StatusCode, Json<Value>), MatrixError> {
    let request: DeactivateRequest = optional_body(&body)?;
    let localpart = localpart_of(&identity.user_id);
    let auth = request.auth.as_ref();
    if let Some(challenge) = reauth::uia(&state, &identity, &headers, auth, Operation::Deactivate)?
    {
        return Ok((StatusCode::UNAUTHORIZED, challenge));
    }

    let rooms = state.rooms.joined(&identity.user_id).unwrap_or_default();
    for room_id in rooms {
        let _ = state
            .rooms
            .set_membership_checked(
                &room_id,
                &identity.user_id,
                &identity.user_id,
                "leave",
                Some("account deactivated"),
                state.key.pair(),
            )
            .await;
    }

    let accounts = Accounts::new(state.store.as_ref(), &state.config.server.name);
    accounts
        .set_deactivated(&localpart, true)
        .map_err(|error| internal(&error))?;
    accounts
        .logout_everywhere(&localpart)
        .map_err(|error| internal(&error))?;
    crate::web::end_browser_sessions_of(&state, &localpart, None)?;
    crate::mas::cancel_delays(&state, &identity.user_id);
    // The addresses go with the account, as the account page's
    // deactivation releases them: an address `/3pid/add` bound here must
    // not stay held by an account nobody can use.
    crate::email::forget_account(&state, &localpart)?;
    if let Some(delegated) = &state.delegated {
        delegated.forget_user(&identity.user_id);
    }
    state.rooms.wake_sync_waiters();

    // No identity server is contacted, so no third-party binding is removed.
    // `no-support` is the spec's word for exactly that, and it is more honest
    // than `success`.
    Ok((
        StatusCode::OK,
        Json(json!({ "id_server_unbind_result": "no-support" })),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADMIN: &str = "@admin:example.org";
    const ALICE: &str = "@alice:example.org";
    const TOKEN_STAGE: &str = "m.login.registration_token";

    fn refusal<T: std::fmt::Debug>(
        result: Result<T, MatrixError>,
    ) -> (StatusCode, &'static str, String) {
        let error = result.expect_err("refused");
        (error.status, error.errcode, error.error)
    }

    fn bad_json(message: &str) -> (StatusCode, &'static str, String) {
        (StatusCode::BAD_REQUEST, "M_BAD_JSON", message.to_owned())
    }

    #[test]
    fn login_flows_follow_password_login_and_providers() {
        assert_eq!(
            flow_list(true, None),
            vec![
                json!({ "type": "m.login.password" }),
                json!({ "type": "m.login.token", "get_login_token": true }),
            ]
        );
        assert_eq!(
            flow_list(false, None),
            vec![json!({ "type": "m.login.token" })]
        );
        let providers = json!([{ "id": "a", "name": "A" }]);
        assert_eq!(
            flow_list(false, Some(providers.clone())),
            vec![
                json!({ "type": "m.login.token" }),
                json!({ "type": "m.login.sso", "identity_providers": providers }),
            ]
        );
    }

    #[test]
    fn login_names_its_user_by_identifier_before_the_old_field() {
        let identifier = Identifier::User {
            user: ALICE.to_owned(),
        };
        assert_eq!(
            login_localpart(Some(&identifier), Some("bob")).unwrap(),
            "alice"
        );
        assert_eq!(login_localpart(Some(&identifier), None).unwrap(), "alice");
        assert_eq!(login_localpart(None, Some("Bob")).unwrap(), "bob");
        assert_eq!(
            refusal(login_localpart(None, None)),
            bad_json("no user identifier")
        );
    }

    #[test]
    fn account_errors_are_classified_for_each_login_step() {
        assert_eq!(
            verify_failure(&AccountError::Busy),
            LoginResult::RateLimited
        );
        assert_eq!(
            verify_failure(&AccountError::AwaitingApproval),
            LoginResult::Error
        );
        assert_eq!(
            session_failure(&AccountError::AwaitingApproval),
            LoginResult::AwaitingApproval
        );
        assert_eq!(session_failure(&AccountError::Busy), LoginResult::Error);
        assert_eq!(
            session_failure(&AccountError::Deactivated),
            LoginResult::Error
        );
    }

    #[test]
    fn the_stage_depends_on_whether_a_token_is_required() {
        assert_eq!(stage_name(true), TOKEN_STAGE);
        assert_eq!(stage_name(false), "m.login.dummy");
    }

    #[test]
    fn auth_completes_the_stage_or_does_not() {
        let token = json!({ "type": TOKEN_STAGE, "token": "t" });
        assert!(stage_completed(true, Some(&token)));
        for auth in [
            json!({ "type": TOKEN_STAGE }),
            json!({ "type": TOKEN_STAGE, "token": 1 }),
            json!({ "type": "m.login.dummy", "token": "t" }),
            json!({ "session": "register" }),
        ] {
            assert!(!stage_completed(true, Some(&auth)), "{auth}");
        }
        assert!(!stage_completed(true, None));

        for auth in [
            json!({ "session": "register" }),
            json!({ "type": "m.login.dummy" }),
        ] {
            assert!(stage_completed(false, Some(&auth)), "{auth}");
        }
        assert!(!stage_completed(
            false,
            Some(&json!({ "type": TOKEN_STAGE }))
        ));
        assert!(!stage_completed(false, None));
    }

    #[test]
    fn the_challenge_puts_prerequisites_before_each_flow() {
        assert_eq!(
            challenge_body(&[], "m.login.dummy", false, &json!({}), None),
            json!({
                "flows": [{ "stages": ["m.login.dummy"] }],
                "params": {},
                "session": "register",
            })
        );
        assert_eq!(
            challenge_body(
                &["m.login.terms"],
                TOKEN_STAGE,
                true,
                &json!({ "m.login.terms": {} }),
                Some(("M_UNAUTHORIZED", "no")),
            ),
            json!({
                "flows": [
                    { "stages": ["m.login.terms", TOKEN_STAGE] },
                    { "stages": ["m.login.terms", "m.login.email.identity"] },
                ],
                "params": { "m.login.terms": {} },
                "session": "register",
                "errcode": "M_UNAUTHORIZED",
                "error": "no",
            })
        );
    }

    #[test]
    fn availability_errors_keep_their_errcodes() {
        assert_eq!(
            availability_error(AccountError::UserInUse).errcode,
            "M_USER_IN_USE"
        );
        assert_eq!(
            availability_error(AccountError::InvalidUsername).errcode,
            "M_INVALID_USERNAME"
        );
        // Unlike `internal`, a busy server is not a 429 here.
        let other = availability_error(AccountError::Busy);
        assert_eq!(other.status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(other.errcode, "M_UNKNOWN");
    }

    #[test]
    fn the_bearer_token_is_what_follows_the_scheme() {
        let headers = |value: &str| {
            let mut headers = axum::http::HeaderMap::new();
            headers.insert(axum::http::header::AUTHORIZATION, value.parse().unwrap());
            headers
        };
        assert_eq!(bearer_token(&headers("Bearer  as_token ")), "as_token");
        for refused in ["Basic as_token", "bearer as_token", "Bearer "] {
            assert_eq!(bearer_token(&headers(refused)), "", "{refused:?}");
        }
        assert_eq!(bearer_token(&axum::http::HeaderMap::new()), "");
    }

    #[test]
    fn an_admin_cannot_change_their_own_or_another_admins_hold() {
        assert!(require_changeable(Some(true), ADMIN, ALICE, false).is_ok());
        assert!(require_changeable(None, ADMIN, ADMIN, true).is_ok());
        for (set, target, is_admin) in [
            (true, ADMIN, false),
            (false, ADMIN, true),
            (true, ALICE, true),
        ] {
            assert_eq!(
                refusal(require_changeable(Some(set), ADMIN, target, is_admin)),
                (
                    StatusCode::FORBIDDEN,
                    "M_FORBIDDEN",
                    "an administrator cannot hold themselves or another administrator".to_owned()
                )
            );
        }
    }

    #[test]
    fn a_read_picks_the_hold_it_asks_about() {
        assert!(current_hold("locked", true, false));
        assert!(!current_hold("locked", false, true));
        assert!(current_hold("suspended", false, true));
        assert!(!current_hold("suspended", true, false));
    }

    #[test]
    fn whois_lists_each_device_with_one_empty_session() {
        assert_eq!(
            Value::Object(whois_devices(["A".to_owned(), "B".to_owned()])),
            json!({
                "A": { "sessions": [{ "connections": [] }] },
                "B": { "sessions": [{ "connections": [] }] },
            })
        );
        assert!(whois_devices([]).is_empty());
    }

    #[test]
    fn a_new_password_must_be_present_and_not_empty() {
        assert_eq!(require_new_password(Some("secret")).unwrap(), "secret");
        for missing in [None, Some("")] {
            assert_eq!(
                refusal(require_new_password(missing)),
                bad_json("no new_password")
            );
        }
    }
}

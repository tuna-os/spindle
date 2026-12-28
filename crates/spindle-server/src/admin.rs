//! The admin API — `/_spindle/admin/v1`, with the
//! `/_synapse/admin/v1` compatibility alias existing tooling drives.
//!
//! The shape is deliberately Synapse's (#83): operators have tooling and
//! muscle memory, and inventing a different spelling for the same
//! operations buys nothing. Element Admin, the console the ESS deployment
//! ships, is the strictest of those tools: it validates every response
//! against Synapse's schema, so a missing field breaks a whole page.
//! What is *not* Synapse's is the auth model — an `admin` flag on an
//! ordinary account, or a delegated token carrying the
//! `urn:synapse:admin:*` scope, rather than a shared secret, so every
//! audit record names who acted — and the audit log itself: an
//! append-only record per mutating request, in its own keyspace, exempt
//! from purge.
//!
//! The honest-advertisement rule from `surface.rs` applies here in its
//! sternest form: an admin endpoint that is routed must work, because a
//! stub returning `{}` is indistinguishable from success to the tooling
//! that calls it. Where Synapse reports something this server does not
//! record (when an account was created, where a device was last seen),
//! the field is present and `null`, never invented.
//!
//! This module carries the users, rooms, event-report, registration-token
//! and server-notice groups. Background room deletion and the
//! `scheduled_tasks` listing are in `admin_tasks`, federation
//! destinations in `admin_federation`, and media in `admin_media`.

use axum::extract::{FromRequestParts, Path, Query, State};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::routing::{get, post};
use axum::{Json, Router};
use hmac::{Hmac, KeyInit as _, Mac as _};
use serde::Deserialize;
use serde_json::{Value, json};
use sha1::Sha1;
use spindle_core::keys;
use spindle_store::Store;

use crate::AppState;
use crate::accounts::{Account, Accounts, unguessable_password};
use crate::auth::Authenticated;
use crate::errors::MatrixError;
use crate::routes::ClientAddr;
use crate::upstream::LinkRefusal;

#[allow(clippy::too_many_lines, reason = "one row per route")]
pub fn routes() -> Router<AppState> {
    let group = |prefix: &str| {
        Router::new()
            .route(&format!("{prefix}/server_version"), get(server_version))
            .route(&format!("{prefix}/users"), get(list_users))
            .route(
                &format!("{prefix}/users/{{user_id}}"),
                get(get_user).put(put_user),
            )
            .route(
                &format!("{prefix}/users/{{user_id}}/deactivate"),
                post(deactivate),
            )
            .route(
                &format!("{prefix}/users/{{user_id}}/reset_password"),
                post(reset_password),
            )
            .route(
                &format!("{prefix}/users/{{user_id}}/password_hash"),
                post(set_password_hash),
            )
            .route(
                &format!("{prefix}/users/{{user_id}}/reset_link"),
                post(issue_reset_link),
            )
            .route(&format!("{prefix}/users/{{user_id}}/devices"), get(devices))
            .route(
                &format!("{prefix}/users/{{user_id}}/devices/{{device_id}}"),
                get(get_device).put(put_device).delete(delete_device),
            )
            .route(
                &format!("{prefix}/users/{{user_id}}/admin"),
                get(get_user_admin).put(put_user_admin),
            )
            .route(
                &format!("{prefix}/username_available"),
                get(username_available),
            )
            .route(
                &format!("{prefix}/users/{{user_id}}/joined_rooms"),
                get(joined_rooms),
            )
            .route(&format!("{prefix}/whois/{{user_id}}"), get(whois))
            .route(&format!("{prefix}/rooms"), get(list_rooms))
            .route(
                &format!("{prefix}/rooms/{{room_id}}"),
                get(room_detail).delete(delete_room),
            )
            .route(
                &format!("{prefix}/rooms/{{room_id}}/members"),
                get(room_members),
            )
            .route(
                &format!("{prefix}/rooms/{{room_id}}/block"),
                get(get_room_block).put(put_room_block),
            )
            .route(
                &format!("{prefix}/rooms/{{room_id}}/state"),
                get(room_state),
            )
            .route(
                &format!("{prefix}/rooms/{{room_id}}/state_at"),
                get(room_state_at),
            )
            .route(
                &format!("{prefix}/rooms/{{room_id}}/timeline"),
                get(room_timeline),
            )
            .route(
                &format!("{prefix}/rooms/{{room_id}}/purge_history"),
                post(purge_history),
            )
            .route(
                &format!("{prefix}/rooms/{{room_id}}/make_room_admin"),
                post(make_room_admin),
            )
            .route(&format!("{prefix}/event_reports"), get(list_event_reports))
            .route(
                &format!("{prefix}/event_reports/{{report_id}}"),
                get(get_event_report).delete(delete_event_report),
            )
            .route(&format!("{prefix}/audit"), get(audit_log))
            .route(&format!("{prefix}/backup"), post(create_backup))
            .route(
                &format!("{prefix}/registration_tokens"),
                get(list_registration_tokens),
            )
            .route(
                &format!("{prefix}/registration_tokens/new"),
                post(new_registration_token),
            )
            .route(
                &format!("{prefix}/registration_tokens/{{token}}"),
                get(get_registration_token)
                    .put(update_registration_token)
                    .delete(delete_registration_token),
            )
            .route(
                &format!("{prefix}/registrations/pending"),
                get(list_pending_registrations),
            )
            .route(
                &format!("{prefix}/registrations/pending/{{user_id}}/approve"),
                post(approve_registration),
            )
            .route(
                &format!("{prefix}/registrations/pending/{{user_id}}/reject"),
                post(reject_registration),
            )
            .route(
                &format!("{prefix}/send_server_notice"),
                post(send_server_notice),
            )
            .route(
                &format!("{prefix}/rtc/sfu"),
                get(sfu_status).put(sfu_switch),
            )
            .route(
                &format!("{prefix}/auth_providers/{{provider}}/users/{{external_id}}"),
                get(user_by_external_id),
            )
    };
    group("/_spindle/admin/v1")
        .route("/_spindle/admin/v1/backup/stream", get(stream_backup))
        .merge(group("/_synapse/admin/v1"))
        .merge(synapse_spellings())
}

/// The paths Synapse spells differently, so that the tooling written
/// against it -- synadm, the admin panels -- drives this server without
/// a patch. Same handlers; only the URL differs. Synapse's v2 user
/// endpoints are its current ones (v1's were retired), its `deactivate`,
/// `reset_password` and `purge_history` put the verb first and the target
/// second, and `delete_devices` takes a list where this API takes one
/// device per DELETE.
fn synapse_spellings() -> Router<AppState> {
    Router::new()
        .route(
            "/_synapse/admin/v1/register",
            get(shared_secret_nonce).post(shared_secret_register),
        )
        .route("/_synapse/admin/v2/users", get(list_users))
        .route(
            "/_synapse/admin/v2/users/{user_id}",
            get(get_user).put(put_user),
        )
        .route("/_synapse/admin/v2/users/{user_id}/devices", get(devices))
        .route(
            "/_synapse/admin/v2/users/{user_id}/devices/{device_id}",
            get(get_device).put(put_device).delete(delete_device),
        )
        .route(
            "/_synapse/admin/v2/users/{user_id}/delete_devices",
            post(delete_devices),
        )
        .route("/_synapse/admin/v1/deactivate/{user_id}", post(deactivate))
        .route(
            "/_synapse/admin/v1/reset_password/{user_id}",
            post(reset_password),
        )
        .route(
            "/_synapse/admin/v1/purge_history/{room_id}",
            post(purge_history),
        )
}

/// `GET /_synapse/admin/v1/register` — one short-lived registration nonce.
async fn shared_secret_nonce(
    State(state): State<AppState>,
    source: ClientAddr,
) -> Result<Json<Value>, MatrixError> {
    shared_registration_secret(&state)?;
    // The store of nonces is one cap for everybody and refuses at the cap, so
    // a source with no budget of its own could keep it full (#1103).
    if let Err(retry) = state.limiter.check(
        &format!("register-nonce:source:{source}"),
        crate::ratelimit::NONCE_PER_SOURCE,
    ) {
        return Err(MatrixError::limit_exceeded(retry.as_millis()));
    }
    let nonce = state
        .registration_nonces
        .issue()
        .ok_or_else(|| MatrixError::limit_exceeded(60_000))?;
    Ok(Json(json!({ "nonce": nonce })))
}

#[derive(Deserialize)]
struct SharedSecretRegistration {
    nonce: String,
    username: String,
    password: String,
    #[serde(default)]
    displayname: Option<String>,
    #[serde(default)]
    admin: bool,
    mac: String,
}

/// `POST /_synapse/admin/v1/register` — Synapse's shared-secret fixture API.
async fn shared_secret_register(
    State(state): State<AppState>,
    source: ClientAddr,
    Json(request): Json<SharedSecretRegistration>,
) -> Result<Json<Value>, MatrixError> {
    // The same per-source budget as the main register route, on the same
    // key: this route creates administrators, and a source that has
    // spent its registrations at the front door has spent them here.
    if let Err(retry) = state.limiter.check(
        &format!("register:source:{source}"),
        crate::ratelimit::REGISTER_PER_SOURCE,
    ) {
        return Err(MatrixError::limit_exceeded(retry.as_millis()));
    }
    let secret = shared_registration_secret(&state)?;
    // Spent before the MAC is judged. A failed guess does not leave a live
    // challenge to brute-force, and two concurrent requests cannot both win.
    if !state.registration_nonces.consume(&request.nonce) {
        return Err(MatrixError::forbidden(
            "the registration nonce is not valid",
        ));
    }
    let supplied = decode_hex(&request.mac)
        .ok_or_else(|| MatrixError::forbidden("the registration MAC is not valid"))?;
    let mut expected = Hmac::<Sha1>::new_from_slice(secret.as_bytes())
        .map_err(|_| MatrixError::internal("the registration secret is not valid"))?;
    for (index, part) in [
        request.nonce.as_str(),
        request.username.as_str(),
        request.password.as_str(),
        if request.admin { "admin" } else { "notadmin" },
    ]
    .iter()
    .enumerate()
    {
        if index > 0 {
            expected.update(&[0]);
        }
        expected.update(part.as_bytes());
    }
    expected
        .verify_slice(&supplied)
        .map_err(|_| MatrixError::forbidden("the registration MAC is not valid"))?;

    let accounts = Accounts::new(state.store.as_ref(), &state.config.server.name);
    let user_id = accounts.user_id(&request.username);
    // Before the account exists: a refusal after it would keep the name.
    state
        .profiles
        .check(&user_id, request.displayname.clone().map(Some), None)
        .map_err(|error| MatrixError::internal(&error.to_string()))?
        .map_err(crate::profile_routes::field_refusal)?;
    accounts
        .register(&request.username, &request.password)
        .map_err(|error| match error {
            crate::accounts::AccountError::UserInUse => MatrixError::user_in_use(),
            crate::accounts::AccountError::InvalidUsername => MatrixError::invalid_username(),
            other => crate::routes::internal(&other),
        })?;
    if request.admin {
        accounts
            .set_admin(&request.username, true)
            .map_err(|error| MatrixError::internal(&error.to_string()))?;
    }
    if let Some(displayname) = request.displayname {
        state
            .profiles
            .set(&user_id, Some(Some(displayname)), None)
            .map_err(|error| MatrixError::internal(&error.to_string()))?
            .map_err(crate::profile_routes::field_refusal)?;
    }
    let session = accounts
        .create_session(&request.username, None, None, false)
        .map_err(|error| MatrixError::internal(&error.to_string()))?;
    Ok(Json(json!({
        "access_token": session.access_token,
        "user_id": user_id,
        "home_server": state.config.server.name,
        "device_id": session.device.device_id,
    })))
}

fn shared_registration_secret(state: &AppState) -> Result<&str, MatrixError> {
    state
        .config
        .registration
        .shared_secret
        .as_deref()
        // An empty secret is one anybody knows; treat it as no secret.
        .filter(|secret| !secret.is_empty())
        .ok_or_else(|| MatrixError::new(StatusCode::NOT_FOUND, "M_NOT_FOUND", "not found"))
}

fn decode_hex(value: &str) -> Option<Vec<u8>> {
    if !value.len().is_multiple_of(2) {
        return None;
    }
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let high = (pair[0] as char).to_digit(16)?;
            let low = (pair[1] as char).to_digit(16)?;
            u8::try_from((high << 4) | low).ok()
        })
        .collect()
}

/// The caller, proven to be a server admin.
///
/// An extractor for the same reason [`Authenticated`] is one: a handler
/// in this module either takes this and is authorized, or cannot see
/// the request at all. The acceptance test iterates every route with a
/// non-admin token; this type is why that test cannot find a gap.
pub struct AdminActor(crate::accounts::Identity);

impl AdminActor {
    /// Who the admin is. The field itself stays private: the type is a
    /// capability -- [`crate::rooms::Rooms::admin`] asks for one as proof -- and a
    /// public field would let any handler in the crate mint that proof
    /// out of an ordinary identity (#311).
    #[must_use]
    pub fn identity(&self) -> &crate::accounts::Identity {
        &self.0
    }

    /// A second handle on the same proof, for work an admin request hands
    /// to a background task (`admin_tasks`). Only an existing proof can be
    /// duplicated, so this mints nothing a handler did not already hold.
    #[must_use]
    pub(crate) fn duplicate(&self) -> Self {
        Self(self.0.clone())
    }
}

impl FromRequestParts<AppState> for AdminActor {
    type Rejection = MatrixError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let accounts = Accounts::new(state.store.as_ref(), &state.config.server.name);
        let token = crate::auth::bearer(parts).ok_or_else(MatrixError::missing_token)?;
        if crate::host_admin::Tokens::is_host_token(&token) {
            return host_admin_actor(parts, state, &token);
        }
        if let Some(delegated) = &state.delegated
            && accounts
                .identify(&token)
                .map_err(|error| MatrixError::internal(&error.to_string()))?
                .is_none()
            && state.appservices.by_token(&token).is_none()
        {
            let identity = delegated
                .identify_admin(state.store.as_ref(), &state.config.server.name, &token)
                .await?;
            let localpart = local_localpart(state, &identity.user_id)
                .ok_or_else(|| MatrixError::forbidden("only local accounts can be admins"))?;
            if accounts
                .account(&localpart)
                .map_err(|error| MatrixError::internal(&error.to_string()))?
                .is_none_or(|account| account.deactivated || account.locked || account.suspended)
            {
                return Err(MatrixError::forbidden(
                    "account cannot administer the server",
                ));
            }
            return Ok(Self(identity));
        }
        let Authenticated(identity) = Authenticated::from_request_parts(parts, state).await?;
        let accounts = Accounts::new(state.store.as_ref(), &state.config.server.name);
        let localpart = local_localpart(state, &identity.user_id)
            .ok_or_else(|| MatrixError::forbidden("only local accounts can be admins"))?;
        let is_admin = accounts
            .account(&localpart)
            .map_err(|error| MatrixError::internal(&error.to_string()))?
            .is_some_and(|account| {
                account.admin && !account.deactivated && !account.locked && !account.suspended
            });
        if !is_admin {
            return Err(MatrixError::forbidden("not a server admin"));
        }
        Ok(Self(identity))
    }
}

/// The admin a token issued on the host (#1269) acts as.
///
/// Every request with one is audited, reads included: whoever holds it is
/// not known to be the admin it names, so the record of what it reached is
/// what an operator has to go by. No record, no request.
fn host_admin_actor(
    parts: &Parts,
    state: &AppState,
    token: &str,
) -> Result<AdminActor, MatrixError> {
    let grant = state
        .host_admin
        .find(token, now_ms())
        .ok_or_else(MatrixError::unknown_token)?;
    let user_id = format!("@{}:{}", grant.localpart, state.config.server.name);
    // Asked again on each use, so a demotion or a hold ends the token too.
    if !is_server_admin(state, &user_id)
        .map_err(|error| MatrixError::internal(&error.to_string()))?
    {
        return Err(MatrixError::forbidden("not a server admin"));
    }
    // The route's template, not the path: a path can carry a registration
    // token, and the handler's own record names its target.
    let route = parts
        .extensions
        .get::<axum::extract::MatchedPath>()
        .map_or("unmatched", axum::extract::MatchedPath::as_str);
    audit(
        state,
        &user_id,
        "use_admin_token",
        route,
        &json!({ "token_id": grant.token_id, "method": parts.method.as_str() }),
    )?;
    Ok(AdminActor(crate::accounts::Identity {
        user_id,
        device_id: grant.token_id,
    }))
}

/// `POST /backup` (#813)
///
/// Writes a backup of the running store to a new file in
/// `[storage] backup_dir`, and says where. The rows come from one store
/// snapshot, so the file is of one moment however many writes land while it
/// is written. The file name is chosen here: the request carries no path.
/// Media is not in the file; take the store backup first, then copy media,
/// so that `verify-media` finds every blob the store names.
async fn create_backup(
    State(state): State<AppState>,
    actor: AdminActor,
) -> Result<Json<Value>, MatrixError> {
    let Some(dir) = state.config.storage.backup_dir.clone() else {
        return Err(MatrixError::bad_json(
            "online backup is off: set [storage] backup_dir",
        ));
    };
    // Two at once would double the read load of a backup meant to be cheap
    // enough to run on a live server. The slot frees itself on drop, so a
    // panic cannot wedge it.
    let Some(slot) = state.metrics.begin_backup() else {
        return Err(backup_busy());
    };
    let started = now_ms();
    let path = dir.join(format!("spindle-{started}.backup"));
    let store = state.store.clone();
    let target = path.clone();
    let rows = tokio::task::spawn_blocking(move || {
        // `?` on a missing directory would say nothing useful later.
        std::fs::create_dir_all(target.parent().unwrap_or(std::path::Path::new(".")))
            .map_err(spindle_store::backup::BackupError::Io)?;
        let snapshot = store.snapshot().ok_or_else(|| {
            spindle_store::backup::BackupError::Io(std::io::Error::other(
                "the store has no snapshot, so it cannot be backed up while it runs",
            ))
        })?;
        spindle_store::backup::write_backup_file(&*snapshot, &target)
    })
    .await
    .map_err(|error| MatrixError::internal(&error.to_string()))?
    .map_err(|error| MatrixError::internal(&error.to_string()))?;
    drop(slot);
    state.metrics.set_last_backup(started / 1000);
    audit(
        &state,
        &actor.identity().user_id,
        "backup",
        &path.display().to_string(),
        &json!({ "rows": rows }),
    )?;
    Ok(Json(
        json!({ "path": path.display().to_string(), "rows": rows }),
    ))
}

/// The error for a backup asked for while another runs, file or stream.
fn backup_busy() -> MatrixError {
    MatrixError::new(
        StatusCode::CONFLICT,
        "M_CONFLICT",
        "another backup is running; only one backup, file or stream, runs at a time",
    )
}

/// `GET /backup/stream` (#813)
///
/// Streams the same bytes `POST /backup` writes to a file, as the response
/// body, from one store snapshot. Memory stays bounded: a blocking task writes
/// through a small channel, so a slow client slows the scan. A client that
/// disconnects stops it. The stream ends with the digest `spindle restore`
/// checks, so a client must treat a body that ends early as no backup.
/// `[storage] backup_dir` is not needed. The last-backup metric is not set,
/// since the server cannot know the client kept the bytes.
async fn stream_backup(
    State(state): State<AppState>,
    actor: AdminActor,
) -> Result<axum::response::Response, MatrixError> {
    let Some(slot) = state.metrics.begin_backup_owned() else {
        return Err(backup_busy());
    };
    let actor_id = actor.identity().user_id.clone();
    let audit_state = state.clone();
    let stream = crate::backup_stream::BackupStream::start(
        state.store.clone(),
        slot,
        crate::backup_stream::Limits::default(),
        move |result, stats| {
            // Audited when the write ends, as `POST /backup` is: the record
            // says what happened. A failed or abandoned stream is not a backup.
            let Ok(rows) = result else {
                tracing::warn!("a streamed backup did not finish");
                return;
            };
            let detail = json!({ "rows": rows, "bytes": stats.total_sent() });
            if let Err(error) = audit(&audit_state, &actor_id, "backup_stream", "stream", &detail) {
                tracing::error!(%error.error, "could not audit a streamed backup");
            }
        },
    );
    axum::response::Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/octet-stream")
        .header(
            "content-disposition",
            format!("attachment; filename=\"spindle-{}.backup\"", now_ms()),
        )
        .header("cache-control", "no-store")
        .body(stream.into_body())
        .map_err(|error| MatrixError::internal(&error.to_string()))
}

/// Append one audit record. Every mutating handler calls this after the
/// action succeeded — the record says what happened, not what was
/// attempted, and a storage failure writing it is a server error the
/// caller hears about rather than a silent gap in the log.
pub(crate) fn audit(
    state: &AppState,
    actor: &str,
    action: &str,
    target: &str,
    detail: &Value,
) -> Result<(), MatrixError> {
    let stream_write = state.rooms.reserve_stream_id();
    let (key, record) = audit_row(stream_write.id(), actor, action, target, detail);
    Store::put(state.store.as_ref(), &key, &record)
        .map_err(|error| MatrixError::internal(&error.to_string()))
}

/// One audit record as the store holds it. Apart from [`audit`] for the
/// offline commands, which have no [`AppState`] and write the record in one
/// batch with the change it describes.
pub(crate) fn audit_row(
    seq: u64,
    actor: &str,
    action: &str,
    target: &str,
    detail: &Value,
) -> spindle_store::Record {
    let record = json!({
        "actor": actor,
        "action": action,
        "target": target,
        "detail": detail,
        "ts_ms": now_ms(),
    });
    (keys::audit_entry(seq), record.to_string().into_bytes())
}

/// File one event report and return its id.
///
/// Called from the client `/report` handler, which has already checked
/// the reporter may see the event; this only records. The id is a fresh
/// stream sequence number, so reports list in the order they were filed
/// and an operator can quote one without ambiguity.
pub(crate) fn file_event_report(
    state: &AppState,
    reporter: &str,
    room_id: &str,
    event_id: &str,
    sender: Option<&str>,
    reason: Option<&str>,
) -> Result<u64, MatrixError> {
    file_report(
        state,
        reporter,
        Some(room_id),
        Some(event_id),
        sender,
        reason,
    )
}

/// File a report about an event, a room (spec v1.13) or a user (spec
/// v1.14): the same queue, with the parts the report is about filled in.
/// `sender` is the reported user: an event's sender, or the user
/// reported directly.
pub(crate) fn file_report(
    state: &AppState,
    reporter: &str,
    room_id: Option<&str>,
    event_id: Option<&str>,
    sender: Option<&str>,
    reason: Option<&str>,
) -> Result<u64, MatrixError> {
    let stream_write = state.rooms.reserve_stream_id();
    let seq = stream_write.id();
    let record = json!({
        "id": seq,
        "received_ts": now_ms(),
        "room_id": room_id,
        "event_id": event_id,
        "user_id": reporter,
        "sender": sender,
        "reason": reason,
        // MSC4277 dropped the score from the client API. The key stays,
        // null, so the Synapse-shaped admin listing keeps its fields.
        "score": null,
    });
    Store::put(
        state.store.as_ref(),
        &keys::event_report(seq),
        serde_json::to_vec(&record)
            .map_err(|error| MatrixError::internal(&error.to_string()))?
            .as_slice(),
    )
    .map_err(|error| MatrixError::internal(&error.to_string()))?;
    Ok(seq)
}

pub(crate) fn now_ms() -> u64 {
    u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_millis()),
    )
    .unwrap_or(u64::MAX)
}

/// `@name:this.server` → `name`; anything else is not ours.
/// Whether `user_id` is a live admin account on this server.
///
/// The same predicate [`AdminActor`] enforces, exposed for handlers that treat
/// admin as *one* way to be allowed rather than the only one -- the extractor
/// rejects a non-admin outright, which is the wrong shape when membership also
/// grants the right.
///
/// # Errors
///
/// Returns [`crate::accounts::AccountError`] if the account cannot be read.
pub fn is_server_admin(
    state: &AppState,
    user_id: &str,
) -> Result<bool, crate::accounts::AccountError> {
    let accounts = Accounts::new(state.store.as_ref(), &state.config.server.name);
    let Some(localpart) = local_localpart(state, user_id) else {
        return Ok(false);
    };
    Ok(accounts.account(&localpart)?.is_some_and(|account| {
        account.admin && !account.deactivated && !account.locked && !account.suspended
    }))
}

pub(crate) fn local_localpart(state: &AppState, user_id: &str) -> Option<String> {
    crate::user_ids::local_localpart(user_id, &state.config.server.name).map(str::to_owned)
}

/// The path accepts a full user ID (what Synapse tooling sends) and
/// resolves it to a local account, or says which of the two failed.
fn target_account(state: &AppState, user_id: &str) -> Result<(String, Account), MatrixError> {
    let localpart = local_localpart(state, user_id).ok_or_else(|| {
        MatrixError::new(
            StatusCode::BAD_REQUEST,
            "M_INVALID_PARAM",
            "not a user of this server",
        )
    })?;
    let account = Accounts::new(state.store.as_ref(), &state.config.server.name)
        .account(&localpart)
        .map_err(|error| MatrixError::internal(&error.to_string()))?
        .ok_or_else(|| MatrixError::new(StatusCode::NOT_FOUND, "M_NOT_FOUND", "no such user"))?;
    Ok((localpart, account))
}

/// One account in the shape of Synapse's user listing.
///
/// The fields Synapse reports that this server does not track are
/// present with the value that is true here: no guests, no shadow bans,
/// no user types, no consent tracking, every account approved. When an
/// account was created and when it was last seen are not recorded, and
/// are `null` rather than invented.
fn user_json(state: &AppState, account: &Account) -> Value {
    let accounts = Accounts::new(state.store.as_ref(), &state.config.server.name);
    let user_id = accounts.user_id(&account.localpart);
    let profile = state.profiles.get(&user_id).unwrap_or_default();
    json!({
        "name": user_id,
        "user_type": null,
        "is_guest": false,
        "admin": account.admin,
        "deactivated": account.deactivated,
        "erased": account.erased,
        "shadow_banned": false,
        "displayname": profile.displayname,
        "avatar_url": profile.avatar_url,
        "creation_ts": null,
        "approved": !account.pending_approval,
        "locked": account.locked,
        "suspended": account.suspended,
        "last_seen_ts": null,
    })
}

/// One account in the shape of Synapse's user detail: the listing's
/// fields, its email addresses as third-party IDs, and the fields this
/// server has no counterpart for.
fn user_detail_json(state: &AppState, account: &Account) -> Value {
    let mut user = user_json(state, account);
    let threepids: Vec<Value> = crate::email::addresses_of(state, &account.localpart)
        .unwrap_or_default()
        .into_iter()
        .map(|(address, added_at)| {
            json!({
                "medium": "email",
                "address": address,
                "added_at": added_at,
                "validated_at": added_at,
            })
        })
        .collect();
    user["threepids"] = json!(threepids);
    user["external_ids"] = json!(external_ids_of(state, &account.localpart).unwrap_or_default());
    user["appservice_id"] = Value::Null;
    user["consent_server_notice_sent"] = Value::Null;
    user["consent_version"] = Value::Null;
    user["consent_ts"] = Value::Null;
    user
}

/// `GET /server_version`
async fn server_version(
    State(state): State<AppState>,
    _actor: AdminActor,
) -> Result<Json<Value>, MatrixError> {
    let _ = &state;
    Ok(Json(json!({
        "server_version": format!("spindle {}", crate::VERSION),
    })))
}

#[derive(Deserialize)]
struct ListQuery {
    #[serde(default)]
    from: usize,
    limit: Option<usize>,
    actor: Option<String>,
    action: Option<String>,
}

#[derive(Deserialize)]
struct UsersQuery {
    from: Option<String>,
    limit: Option<i64>,
    user_id: Option<String>,
    name: Option<String>,
    /// Accepted for Synapse's callers. There are no guest accounts, so
    /// including or excluding them changes nothing.
    #[allow(dead_code, reason = "accepted and ignored, as documented")]
    guests: Option<bool>,
    admins: Option<bool>,
    deactivated: Option<bool>,
    locked: Option<bool>,
    suspended: Option<bool>,
    order_by: Option<String>,
    dir: Option<String>,
}

/// The user listing's `from`, `limit`, sort field and whether it ascends.
fn user_listing_params(query: &UsersQuery) -> Result<(usize, usize, &str, bool), MatrixError> {
    let from = match query.from.as_deref() {
        None => 0,
        Some(from) => from.parse::<usize>().map_err(|_| {
            invalid_param("Query parameter from must be a string representing a positive integer.")
        })?,
    };
    let limit = usize::try_from(query.limit.unwrap_or(100))
        .map_err(|_| invalid_param("Query parameter limit must be a positive integer."))?;
    let order_by = query.order_by.as_deref().unwrap_or("name");
    if !matches!(
        order_by,
        "name"
            | "is_guest"
            | "admin"
            | "user_type"
            | "deactivated"
            | "shadow_banned"
            | "displayname"
            | "avatar_url"
            | "creation_ts"
            | "last_seen_ts"
            | "locked"
            | "suspended"
            | "approved"
    ) {
        return Err(invalid_param(format!(
            "Unknown value for order_by: {order_by}"
        )));
    }
    let ascending = match query.dir.as_deref().unwrap_or("f") {
        "f" => true,
        "b" => false,
        other => return Err(invalid_param(format!("Unknown direction: {other}"))),
    };
    Ok((from, limit, order_by, ascending))
}

/// Whether an account passes the listing's flag filters.
fn account_matches(account: &Account, query: &UsersQuery) -> bool {
    query
        .deactivated
        .is_none_or(|wanted| account.deactivated == wanted)
        && query.admins.is_none_or(|wanted| account.admin == wanted)
        && query.locked.is_none_or(|wanted| account.locked == wanted)
        && query
            .suspended
            .is_none_or(|wanted| account.suspended == wanted)
}

/// Whether a listed user passes the `user_id` and `name` searches, both
/// lowercased once for the whole listing.
fn user_matches(user: &Value, user_needle: Option<&str>, name_needle: Option<&str>) -> bool {
    let id = user["name"].as_str().unwrap_or_default().to_lowercase();
    let displayname = user["displayname"]
        .as_str()
        .unwrap_or_default()
        .to_lowercase();
    user_needle.is_none_or(|needle| id.contains(needle))
        && name_needle.is_none_or(|needle| id.contains(needle) || displayname.contains(needle))
}

/// Sort every matching user and cut the page out of them.
fn user_listing_body(
    mut users: Vec<Value>,
    from: usize,
    limit: usize,
    order_by: &str,
    ascending: bool,
) -> Value {
    users.sort_by(|a, b| {
        let order = compare_field(&a[order_by], &b[order_by])
            .then_with(|| compare_field(&a["name"], &b["name"]));
        if ascending { order } else { order.reverse() }
    });
    let total = users.len();
    let page: Vec<Value> = users.into_iter().skip(from).take(limit).collect();
    let mut body = json!({ "users": page, "total": total });
    if from + limit < total && limit > 0 {
        body["next_token"] = json!((from + limit).to_string());
    }
    body
}

/// `GET /users` — Synapse's v2 listing.
///
/// `user_id` matches part of the user ID; `name` matches part of the user
/// ID or the display name, either case-insensitively. `deactivated`,
/// `admins`, `locked` and `suspended` narrow to accounts with or without
/// the flag. `guests=true` adds nothing, since there are no guests.
/// `from` is an offset, and `next_token` the next one, as a string.
async fn list_users(
    State(state): State<AppState>,
    _actor: AdminActor,
    Query(query): Query<UsersQuery>,
) -> Result<Json<Value>, MatrixError> {
    let (from, limit, order_by, ascending) = user_listing_params(&query)?;
    let accounts = Accounts::new(state.store.as_ref(), &state.config.server.name);
    let all = accounts
        .all_accounts()
        .map_err(|error| MatrixError::internal(&error.to_string()))?;
    let user_needle = query.user_id.as_deref().map(str::to_lowercase);
    let name_needle = query.name.as_deref().map(str::to_lowercase);
    let users: Vec<Value> = all
        .iter()
        .filter(|account| account_matches(account, &query))
        .map(|account| user_json(&state, account))
        .filter(|user| user_matches(user, user_needle.as_deref(), name_needle.as_deref()))
        .collect();
    Ok(Json(user_listing_body(
        users, from, limit, order_by, ascending,
    )))
}

/// `GET /users/{userId}`
async fn get_user(
    State(state): State<AppState>,
    _actor: AdminActor,
    Path(user_id): Path<String>,
) -> Result<Json<Value>, MatrixError> {
    let (_, account) = target_account(&state, &user_id)?;
    Ok(Json(user_detail_json(&state, &account)))
}

#[derive(Deserialize)]
struct Threepid {
    medium: String,
    address: String,
}

#[derive(Deserialize)]
struct PutUser {
    displayname: Option<String>,
    avatar_url: Option<String>,
    admin: Option<bool>,
    deactivated: Option<bool>,
    locked: Option<bool>,
    password: Option<String>,
    /// Synapse signs the user out everywhere when an administrator sets
    /// their password, unless told not to.
    logout_devices: Option<bool>,
    /// The account's verified third-party IDs, replacing the ones it has,
    /// as Synapse's `threepids`. Each address is bound as verified: an
    /// administrator says it belongs to the account, so no confirmation
    /// mail is involved. Addresses already on another account are refused,
    /// an empty list removes every address, and an omitted field changes
    /// nothing.
    threepids: Option<Vec<Threepid>>,
    /// The account's upstream identities, replacing the ones it has, as
    /// Synapse's `external_ids`: how an existing account is tied to an
    /// identity provider added later, without a sign-in by email.
    external_ids: Option<Vec<ExternalId>>,
}

/// Check every requested address before any is bound, so a bad or taken
/// entry refuses the whole call rather than leaving half the change behind.
fn verified_threepids(
    localpart: &str,
    threepids: &[Threepid],
    owner_of: impl Fn(&str) -> Result<Option<String>, MatrixError>,
) -> Result<Vec<String>, MatrixError> {
    let mut addresses = Vec::with_capacity(threepids.len());
    for threepid in threepids {
        if threepid.medium != "email" {
            return Err(invalid_param(format!(
                "only email threepids are supported, not {}",
                threepid.medium
            )));
        }
        let address = crate::email::normalize(&threepid.address)
            .ok_or_else(|| invalid_param("not a valid email address"))?;
        let owner = owner_of(&address)?;
        if owner.is_some() && owner.as_deref() != Some(localpart) {
            return Err(MatrixError::new(
                StatusCode::BAD_REQUEST,
                "M_THREEPID_IN_USE",
                "that address is on another account",
            ));
        }
        if !addresses.contains(&address) {
            addresses.push(address);
        }
    }
    Ok(addresses)
}

/// Make the addresses [`verified_threepids`] passed the account's only ones.
fn set_threepids(
    state: &AppState,
    localpart: &str,
    addresses: &[String],
) -> Result<(), MatrixError> {
    for (held, _) in crate::email::addresses_of(state, localpart)? {
        if !addresses.contains(&held) {
            crate::email::unbind(state, localpart, &held)?;
        }
    }
    for address in addresses {
        // Re-binding an address the account already holds would only move
        // its `added_at`, so leave it as it is.
        if crate::email::owner_of(state, address)?.as_deref() != Some(localpart) {
            crate::email::bind(state, localpart, address)?;
        }
    }
    Ok(())
}

/// One upstream identity: the `id` of an `[[auth.upstream_oidc]]` provider
/// and the `sub` it gives the person.
#[derive(Clone, Deserialize, serde::Serialize, PartialEq, Eq)]
struct ExternalId {
    auth_provider: String,
    external_id: String,
}

/// The account's upstream identities in Synapse's shape, for the providers
/// configured now.
fn external_ids_of(state: &AppState, localpart: &str) -> Result<Vec<Value>, MatrixError> {
    let providers = state
        .config
        .auth
        .upstream_oidc
        .iter()
        .map(|p| p.id.as_str());
    Ok(
        crate::upstream::links_of(state.store.as_ref(), providers, localpart)
            .map_err(|error| MatrixError::internal(&error.to_string()))?
            .into_iter()
            .map(|(provider, subject)| json!({ "auth_provider": provider, "external_id": subject }))
            .collect(),
    )
}

/// How a refused link is answered.
fn link_refusal(refusal: LinkRefusal) -> MatrixError {
    match refusal {
        LinkRefusal::UnknownProvider(_) => MatrixError::new(
            StatusCode::BAD_REQUEST,
            "M_INVALID_PARAM",
            refusal.to_string(),
        ),
        LinkRefusal::EmptySubject => MatrixError::new(
            StatusCode::BAD_REQUEST,
            "M_INVALID_PARAM",
            "external_id is empty",
        ),
        LinkRefusal::Taken => MatrixError::new(
            StatusCode::CONFLICT,
            "M_UNKNOWN",
            "External id is already in use.",
        ),
        LinkRefusal::Storage(error) => MatrixError::internal(&error.to_string()),
    }
}

/// Refuse `external_ids` before anything is written: a provider that is
/// not configured, an empty subject, or an identity linked to someone else
/// (Synapse's 409).
fn check_external_ids(
    state: &AppState,
    localpart: &str,
    wanted: &[ExternalId],
) -> Result<(), MatrixError> {
    for id in wanted {
        crate::upstream::check_link(
            state.store.as_ref(),
            &state.config.auth.upstream_oidc,
            &id.auth_provider,
            &id.external_id,
            localpart,
        )
        .map_err(link_refusal)?;
    }
    Ok(())
}

/// Make the account's links exactly `wanted`. A link it already has keeps
/// its original time.
fn set_external_ids(
    state: &AppState,
    localpart: &str,
    wanted: &[ExternalId],
) -> Result<(), MatrixError> {
    let providers = state
        .config
        .auth
        .upstream_oidc
        .iter()
        .map(|p| p.id.as_str());
    let internal = |error: spindle_store::StoreError| MatrixError::internal(&error.to_string());
    let held =
        crate::upstream::links_of(state.store.as_ref(), providers, localpart).map_err(internal)?;
    for (provider, subject) in &held {
        if !wanted
            .iter()
            .any(|id| &id.auth_provider == provider && &id.external_id == subject)
        {
            crate::upstream::drop_link(state.store.as_ref(), provider, subject)
                .map_err(internal)?;
        }
    }
    for id in wanted {
        if !held
            .iter()
            .any(|(provider, subject)| provider == &id.auth_provider && subject == &id.external_id)
        {
            crate::upstream::store_link(
                state.store.as_ref(),
                &id.auth_provider,
                &id.external_id,
                localpart,
            )
            .map_err(internal)?;
        }
    }
    Ok(())
}

/// `GET /auth_providers/{provider}/users/{external_id}` -- the account an
/// upstream identity is linked to, as Synapse answers it.
async fn user_by_external_id(
    State(state): State<AppState>,
    _actor: AdminActor,
    Path((provider, external_id)): Path<(String, String)>,
) -> Result<Json<Value>, MatrixError> {
    let localpart = crate::upstream::linked_account(state.store.as_ref(), &provider, &external_id)
        .map_err(|error| MatrixError::internal(&error.to_string()))?
        .ok_or_else(|| MatrixError::new(StatusCode::NOT_FOUND, "M_NOT_FOUND", "User not found"))?;
    let accounts = Accounts::new(state.store.as_ref(), &state.config.server.name);
    Ok(Json(json!({ "user_id": accounts.user_id(&localpart) })))
}

/// Refuse a display name or avatar that the profile cannot hold.
fn check_names(state: &AppState, user_id: &str, request: &PutUser) -> Result<(), MatrixError> {
    state
        .profiles
        .check(
            user_id,
            request.displayname.clone().map(Some),
            request.avatar_url.clone().map(Some),
        )
        .map_err(|error| MatrixError::internal(&error.to_string()))?
        .map_err(crate::profile_routes::field_refusal)?;
    Ok(())
}

/// Store the display name and avatar the request carries, if any.
fn set_names(state: &AppState, user_id: &str, request: &PutUser) -> Result<(), MatrixError> {
    if request.displayname.is_none() && request.avatar_url.is_none() {
        return Ok(());
    }
    state
        .profiles
        .set(
            user_id,
            request.displayname.clone().map(Some),
            request.avatar_url.clone().map(Some),
        )
        .map_err(|error| MatrixError::internal(&error.to_string()))?
        .map_err(crate::profile_routes::field_refusal)?;
    Ok(())
}

/// `PUT /users/{userId}` — create or modify.
async fn put_user(
    State(state): State<AppState>,
    actor: AdminActor,
    Path(user_id): Path<String>,
    Json(request): Json<PutUser>,
) -> Result<(StatusCode, Json<Value>), MatrixError> {
    let localpart = local_localpart(&state, &user_id).ok_or_else(|| {
        MatrixError::new(
            StatusCode::BAD_REQUEST,
            "M_INVALID_PARAM",
            "not a user of this server",
        )
    })?;
    if let Some(wanted) = &request.external_ids {
        check_external_ids(&state, &localpart, wanted)?;
    }
    let accounts = Accounts::new(state.store.as_ref(), &state.config.server.name);
    // Every requested address is checked before the first change, so a
    // malformed or taken one refuses the call with the account untouched.
    let threepids = request
        .threepids
        .as_deref()
        .map(|threepids| {
            verified_threepids(&localpart, threepids, |address| {
                crate::email::owner_of(&state, address)
            })
        })
        .transpose()?;
    // The profile too: its size is known before anything is written.
    let profile_id = accounts.user_id(&localpart);
    check_names(&state, &profile_id, &request)?;
    let existed = accounts
        .account(&localpart)
        .map_err(|error| MatrixError::internal(&error.to_string()))?
        .is_some();
    if !existed {
        let password = request
            .password
            .clone()
            .unwrap_or_else(unguessable_password);
        accounts
            .register(&localpart, &password)
            .map_err(|error| crate::routes::internal(&error))?;
    } else if let Some(password) = &request.password {
        accounts
            .set_password(&localpart, password)
            .map_err(|error| crate::routes::internal(&error))?;
        if request.logout_devices.unwrap_or(true) {
            end_every_session(&state, &accounts, &localpart)?;
        }
    }
    if let Some(admin) = request.admin {
        accounts
            .set_admin(&localpart, admin)
            .map_err(|error| MatrixError::internal(&error.to_string()))?;
    }
    if let Some(true) = request.deactivated {
        crate::mas::deactivate_user(&state, &localpart, false, crate::mas::EndedBy::Server)?;
    } else if let Some(false) = request.deactivated {
        accounts
            .set_deactivated(&localpart, false)
            .map_err(|error| MatrixError::internal(&error.to_string()))?;
    }
    if let Some(locked) = request.locked {
        accounts
            .set_locked(&localpart, locked)
            .map_err(|error| MatrixError::internal(&error.to_string()))?;
    }
    set_names(&state, &profile_id, &request)?;
    if let Some(addresses) = &threepids {
        set_threepids(&state, &localpart, addresses)?;
    }
    if let Some(wanted) = &request.external_ids {
        set_external_ids(&state, &localpart, wanted)?;
    }
    // The password never enters the audit record; that it changed does.
    audit(
        &state,
        &actor.identity().user_id,
        "put_user",
        &user_id,
        &json!({
            "created": !existed,
            "password_changed": request.password.is_some(),
            "admin": request.admin,
            "deactivated": request.deactivated,
            "locked": request.locked,
            "displayname": request.displayname,
            "avatar_url": request.avatar_url,
            "threepids": threepids.map(|addresses| {
                addresses
                    .into_iter()
                    .map(|address| json!({ "medium": "email", "address": address }))
                    .collect::<Vec<_>>()
            }),
            "external_ids": request.external_ids,
        }),
    )?;
    let (_, account) = target_account(&state, &user_id)?;
    let status = if existed {
        StatusCode::OK
    } else {
        StatusCode::CREATED
    };
    Ok((status, Json(user_detail_json(&state, &account))))
}

#[derive(Deserialize)]
struct Deactivate {
    #[serde(default)]
    erase: bool,
}

/// `POST /users/{userId}/deactivate`
async fn deactivate(
    State(state): State<AppState>,
    actor: AdminActor,
    Path(user_id): Path<String>,
    body: Option<Json<Deactivate>>,
) -> Result<Json<Value>, MatrixError> {
    let (localpart, _) = target_account(&state, &user_id)?;
    let erase = body.is_some_and(|Json(body)| body.erase);
    crate::mas::deactivate_user(&state, &localpart, erase, crate::mas::EndedBy::Server)?;
    audit(
        &state,
        &actor.identity().user_id,
        "deactivate",
        &user_id,
        &json!({ "erase": erase }),
    )?;
    Ok(Json(json!({ "id_server_unbind_result": "no-support" })))
}

#[derive(Deserialize)]
struct ResetPassword {
    new_password: String,
    logout_devices: Option<bool>,
}

/// Sign an account out everywhere: its devices, its browsers, and the
/// sign-ins it approved that no client has collected.
fn end_every_session(
    state: &AppState,
    accounts: &Accounts<'_, spindle_store::FjallStore>,
    localpart: &str,
) -> Result<(), MatrixError> {
    accounts
        .logout_everywhere(localpart)
        .map_err(|error| MatrixError::internal(&error.to_string()))?;
    crate::web::end_browser_sessions_of(state, localpart, None)
}

/// `POST /users/{userId}/reset_password`
async fn reset_password(
    State(state): State<AppState>,
    actor: AdminActor,
    Path(user_id): Path<String>,
    Json(request): Json<ResetPassword>,
) -> Result<Json<Value>, MatrixError> {
    let (localpart, _) = target_account(&state, &user_id)?;
    let accounts = Accounts::new(state.store.as_ref(), &state.config.server.name);
    accounts
        .set_password(&localpart, &request.new_password)
        .map_err(|error| crate::routes::internal(&error))?;
    let logout = request.logout_devices.unwrap_or(true);
    if logout {
        end_every_session(&state, &accounts, &localpart)?;
    }
    audit(
        &state,
        &actor.identity().user_id,
        "reset_password",
        &user_id,
        &json!({ "logout_devices": logout }),
    )?;
    Ok(Json(json!({})))
}

#[derive(Deserialize)]
struct SetPasswordHash {
    password_hash: String,
    /// Off by default, unlike `reset_password`: importing the hash a user
    /// already signs in with elsewhere changes nothing they know, and
    /// signing every migrated user out would be the migration's only
    /// visible effect.
    #[serde(default)]
    logout_devices: bool,
}

/// `POST /users/{userId}/password_hash` (#611)
///
/// Store an Argon2 PHC or bcrypt hash computed elsewhere — a Matrix Authentication
/// Service's `user_passwords.hashed_password`, typically — so its user
/// signs in here with the password they already have. The hash is
/// validated (`accounts::validate_password_hash`) and refused with
/// `M_INVALID_PARAM` when it cannot verify. Works while authentication is
/// still delegated, which is the point: hashes land before the cutover.
/// Neither the hash nor any part of it reaches the audit log.
async fn set_password_hash(
    State(state): State<AppState>,
    actor: AdminActor,
    Path(user_id): Path<String>,
    Json(request): Json<SetPasswordHash>,
) -> Result<Json<Value>, MatrixError> {
    let (localpart, _) = target_account(&state, &user_id)?;
    let accounts = Accounts::new(state.store.as_ref(), &state.config.server.name);
    accounts
        .set_password_hash(&localpart, &request.password_hash)
        .map_err(|error| match error {
            crate::accounts::AccountError::InvalidHash(why) => {
                MatrixError::new(StatusCode::BAD_REQUEST, "M_INVALID_PARAM", why)
            }
            other => MatrixError::internal(&other.to_string()),
        })?;
    if request.logout_devices {
        end_every_session(&state, &accounts, &localpart)?;
    }
    let algorithm = request
        .password_hash
        .split('$')
        .nth(1)
        .unwrap_or_default()
        .to_owned();
    audit(
        &state,
        &actor.identity().user_id,
        "set_password_hash",
        &user_id,
        &json!({ "algorithm": algorithm, "logout_devices": request.logout_devices }),
    )?;
    Ok(Json(json!({})))
}

#[derive(Default, Deserialize)]
struct ResetLinkRequest {
    /// How long the link works, as `24h`, `30m`, `2d` or seconds; a day
    /// when absent, a week at most.
    ttl: Option<String>,
}

/// `POST /users/{userId}/reset_link` — a password-reset link for a user
/// who cannot sign in, issued by an administrator rather than mailed: the
/// recovery path for a server without SMTP. The URL is in the response
/// and nowhere else — it is the only time the token exists in clear — and
/// opens the same page a mailed link does, which signs every device out.
/// Single-use, expiring, newest-only. The audit log records the issuance
/// and its lifetime, never the token.
async fn issue_reset_link(
    State(state): State<AppState>,
    actor: AdminActor,
    Path(user_id): Path<String>,
    body: Option<Json<ResetLinkRequest>>,
) -> Result<Json<Value>, MatrixError> {
    if state.oidc.is_none() {
        return Err(MatrixError::new(
            StatusCode::NOT_FOUND,
            "M_UNRECOGNIZED",
            "reset links open the built-in provider's pages, and it is not enabled",
        ));
    }
    let (localpart, _) = target_account(&state, &user_id)?;
    let request = body.map(|Json(request)| request).unwrap_or_default();
    let ttl_ms = match request.ttl.as_deref() {
        Some(text) => crate::email::parse_ttl(text)
            .map_err(|why| MatrixError::new(StatusCode::BAD_REQUEST, "M_INVALID_PARAM", why))?,
        None => crate::email::DEFAULT_RESET_LINK_TTL_MS,
    };
    let (url, expires_at_ms) =
        crate::email::issue_reset_link(state.store.as_ref(), &state.config, &localpart, ttl_ms)
            .map_err(|why| MatrixError::new(StatusCode::BAD_REQUEST, "M_INVALID_PARAM", why))?;
    state.metrics.record_reset_link_issued();
    audit(
        &state,
        &actor.identity().user_id,
        "issue_reset_link",
        &user_id,
        &json!({ "ttl_ms": ttl_ms }),
    )?;
    Ok(Json(
        json!({ "reset_url": url, "expires_at_ms": expires_at_ms }),
    ))
}

/// `GET /users/{userId}/devices`
async fn devices(
    State(state): State<AppState>,
    _actor: AdminActor,
    Path(user_id): Path<String>,
) -> Result<Json<Value>, MatrixError> {
    let (localpart, _) = target_account(&state, &user_id)?;
    let accounts = Accounts::new(state.store.as_ref(), &state.config.server.name);
    let user_id = accounts.user_id(&localpart);
    let devices: Vec<Value> = accounts
        .devices_of(&localpart)
        .map_err(|error| MatrixError::internal(&error.to_string()))?
        .iter()
        .map(|device| device_json(&user_id, device))
        .collect();
    Ok(Json(json!({ "total": devices.len(), "devices": devices })))
}

/// One device in Synapse's shape. Where and when a device was last seen
/// is not recorded here, so those fields are `null`, as Synapse reports a
/// device it has never seen.
fn device_json(user_id: &str, device: &crate::accounts::Device) -> Value {
    json!({
        "device_id": device.device_id,
        "display_name": device.display_name,
        "last_seen_ip": null,
        "last_seen_ts": null,
        "last_seen_user_agent": null,
        "user_id": user_id,
        "dehydrated": false,
    })
}

fn target_device(
    state: &AppState,
    user_id: &str,
    device_id: &str,
) -> Result<(String, crate::accounts::Device), MatrixError> {
    let (localpart, _) = target_account(state, user_id)?;
    let device = Accounts::new(state.store.as_ref(), &state.config.server.name)
        .device(&localpart, device_id)
        .map_err(|error| MatrixError::internal(&error.to_string()))?
        .ok_or_else(|| MatrixError::new(StatusCode::NOT_FOUND, "M_NOT_FOUND", "No device found"))?;
    Ok((localpart, device))
}

/// `GET /users/{userId}/devices/{deviceId}`
async fn get_device(
    State(state): State<AppState>,
    _actor: AdminActor,
    Path((user_id, device_id)): Path<(String, String)>,
) -> Result<Json<Value>, MatrixError> {
    let (localpart, device) = target_device(&state, &user_id, &device_id)?;
    let user_id =
        Accounts::new(state.store.as_ref(), &state.config.server.name).user_id(&localpart);
    Ok(Json(device_json(&user_id, &device)))
}

#[derive(Deserialize)]
struct PutDevice {
    display_name: Option<String>,
}

/// `PUT /users/{userId}/devices/{deviceId}` — `{display_name}`.
async fn put_device(
    State(state): State<AppState>,
    actor: AdminActor,
    Path((user_id, device_id)): Path<(String, String)>,
    Json(request): Json<PutDevice>,
) -> Result<Json<Value>, MatrixError> {
    let (localpart, _) = target_device(&state, &user_id, &device_id)?;
    let accounts = Accounts::new(state.store.as_ref(), &state.config.server.name);
    accounts
        .put_device(&localpart, &device_id, request.display_name.clone())
        .map_err(|error| MatrixError::internal(&error.to_string()))?;
    crate::mas::device_list_changed(&state, &accounts.user_id(&localpart));
    audit(
        &state,
        &actor.identity().user_id,
        "rename_device",
        &user_id,
        &json!({ "device_id": device_id, "display_name": request.display_name }),
    )?;
    Ok(Json(json!({})))
}

/// `GET /users/{userId}/admin` — `{admin}`.
async fn get_user_admin(
    State(state): State<AppState>,
    _actor: AdminActor,
    Path(user_id): Path<String>,
) -> Result<Json<Value>, MatrixError> {
    let (_, account) = target_account(&state, &user_id)?;
    Ok(Json(json!({ "admin": account.admin })))
}

#[derive(Deserialize)]
struct SetAdmin {
    admin: bool,
}

fn check_self_demotion(actor: &str, user_id: &str, admin: bool) -> Result<(), MatrixError> {
    if !admin && actor == user_id {
        return Err(MatrixError::new(
            StatusCode::BAD_REQUEST,
            "M_UNKNOWN",
            "You may not demote yourself.",
        ));
    }
    Ok(())
}

/// `PUT /users/{userId}/admin` — `{admin}`. As in Synapse, an admin
/// cannot take their own admin flag away: the last admin doing so by
/// mistake leaves nobody able to give it back.
async fn put_user_admin(
    State(state): State<AppState>,
    actor: AdminActor,
    Path(user_id): Path<String>,
    Json(request): Json<SetAdmin>,
) -> Result<Json<Value>, MatrixError> {
    let (localpart, _) = target_account(&state, &user_id)?;
    check_self_demotion(&actor.identity().user_id, &user_id, request.admin)?;
    Accounts::new(state.store.as_ref(), &state.config.server.name)
        .set_admin(&localpart, request.admin)
        .map_err(|error| MatrixError::internal(&error.to_string()))?;
    audit(
        &state,
        &actor.identity().user_id,
        "set_admin",
        &user_id,
        &json!({ "admin": request.admin }),
    )?;
    Ok(Json(json!({})))
}

/// `GET /rtc/sfu` — the SFU program's status: the switch, the model, the
/// minter's address, the supervised child's health. Same document `spindle
/// sfu status` prints, from the same function, so the two never disagree.
async fn sfu_status(
    State(state): State<AppState>,
    _actor: AdminActor,
) -> Result<Json<Value>, MatrixError> {
    Ok(Json(crate::livekit::status_json(
        &state.config,
        &state.store,
        &state.sfu,
    )))
}

#[derive(Deserialize)]
struct SfuSwitch {
    enabled: bool,
}

/// The SFU program cannot be switched on without its configuration.
fn check_sfu_switch(enabled: bool, configured: bool) -> Result<(), MatrixError> {
    if enabled && !configured {
        return Err(MatrixError::new(
            StatusCode::BAD_REQUEST,
            "M_UNKNOWN",
            "the LiveKit SFU program is not configured — set [rtc.livekit] first",
        ));
    }
    Ok(())
}

/// `PUT /rtc/sfu` — `{enabled}`. The runtime switch: stored server-side,
/// surviving restarts, never rewriting the operator's config file. Turning
/// off stops the supervised child and silences every minter path to
/// `M_UNRECOGNIZED`; turning on starts the child again on the next tick.
async fn sfu_switch(
    State(state): State<AppState>,
    actor: AdminActor,
    Json(request): Json<SfuSwitch>,
) -> Result<Json<Value>, MatrixError> {
    check_sfu_switch(request.enabled, state.config.rtc.livekit.is_some())?;
    crate::livekit::set_switch(&state.store, request.enabled)
        .map_err(|error| MatrixError::internal(&error))?;
    if request.enabled {
        state.sfu.tick();
    } else {
        state.sfu.stop();
    }
    audit(
        &state,
        &actor.identity().user_id,
        "sfu_switch",
        "rtc/sfu",
        &json!({ "enabled": request.enabled }),
    )?;
    Ok(Json(crate::livekit::status_json(
        &state.config,
        &state.store,
        &state.sfu,
    )))
}

#[derive(Deserialize)]
struct UsernameQuery {
    username: String,
}

/// The localpart a username asks for, if it is one an account can have.
fn checked_username(username: &str) -> Result<String, MatrixError> {
    let localpart = username.to_lowercase();
    if localpart.is_empty()
        || !localpart.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._=-/+".contains(&byte)
        })
    {
        return Err(MatrixError::invalid_username());
    }
    Ok(localpart)
}

/// `GET /username_available?username=` — `{available: true}`, or a 400
/// `M_USER_IN_USE` / `M_INVALID_USERNAME`, as Synapse answers.
async fn username_available(
    State(state): State<AppState>,
    _actor: AdminActor,
    Query(query): Query<UsernameQuery>,
) -> Result<Json<Value>, MatrixError> {
    let localpart = checked_username(&query.username)?;
    let taken = Accounts::new(state.store.as_ref(), &state.config.server.name)
        .account(&localpart)
        .map_err(|error| MatrixError::internal(&error.to_string()))?
        .is_some();
    if taken {
        return Err(MatrixError::user_in_use());
    }
    Ok(Json(json!({ "available": true })))
}

/// `DELETE /users/{userId}/devices/{deviceId}`
async fn delete_device(
    State(state): State<AppState>,
    actor: AdminActor,
    Path((user_id, device_id)): Path<(String, String)>,
) -> Result<Json<Value>, MatrixError> {
    let (localpart, _) = target_account(&state, &user_id)?;
    let accounts = Accounts::new(state.store.as_ref(), &state.config.server.name);
    crate::mas::remove_device(
        &state,
        &accounts,
        &localpart,
        &device_id,
        crate::mas::EndedBy::Server,
    )?;
    crate::mas::device_list_changed(&state, &accounts.user_id(&localpart));
    audit(
        &state,
        &actor.identity().user_id,
        "delete_device",
        &user_id,
        &json!({ "device_id": device_id }),
    )?;
    Ok(Json(json!({})))
}

#[derive(Deserialize)]
struct DeleteDevices {
    #[serde(default)]
    devices: Vec<String>,
}

/// `POST /_synapse/admin/v2/users/{userId}/delete_devices`, Synapse's
/// list form of the DELETE above: one audit record per device, as if each
/// had been deleted on its own, so the log reads the same either way.
async fn delete_devices(
    State(state): State<AppState>,
    actor: AdminActor,
    Path(user_id): Path<String>,
    Json(request): Json<DeleteDevices>,
) -> Result<Json<Value>, MatrixError> {
    let (localpart, _) = target_account(&state, &user_id)?;
    let accounts = Accounts::new(state.store.as_ref(), &state.config.server.name);
    for device_id in &request.devices {
        crate::mas::remove_device(
            &state,
            &accounts,
            &localpart,
            device_id,
            crate::mas::EndedBy::Server,
        )?;
        audit(
            &state,
            &actor.identity().user_id,
            "delete_device",
            &user_id,
            &json!({ "device_id": device_id }),
        )?;
    }
    if !request.devices.is_empty() {
        crate::mas::device_list_changed(&state, &accounts.user_id(&localpart));
    }
    Ok(Json(json!({})))
}

/// `GET /users/{userId}/joined_rooms`
async fn joined_rooms(
    State(state): State<AppState>,
    _actor: AdminActor,
    Path(user_id): Path<String>,
) -> Result<Json<Value>, MatrixError> {
    // The membership index answers for remote users too, which is the
    // point of the admin view: "which of my rooms is this stranger in".
    let rooms = state
        .rooms
        .joined(&user_id)
        .map_err(|error| MatrixError::internal(&error.to_string()))?;
    Ok(Json(json!({ "total": rooms.len(), "joined_rooms": rooms })))
}

/// `GET /whois/{userId}`
///
/// The devices are real; connection detail (IPs, user agents) is not
/// tracked by this server, and the sessions lists are honestly empty
/// rather than invented.
async fn whois(
    State(state): State<AppState>,
    _actor: AdminActor,
    Path(user_id): Path<String>,
) -> Result<Json<Value>, MatrixError> {
    let (localpart, _) = target_account(&state, &user_id)?;
    let accounts = Accounts::new(state.store.as_ref(), &state.config.server.name);
    let mut devices = serde_json::Map::new();
    for device in accounts
        .devices_of(&localpart)
        .map_err(|error| MatrixError::internal(&error.to_string()))?
    {
        devices.insert(device.device_id, json!({ "sessions": [] }));
    }
    Ok(Json(json!({ "user_id": user_id, "devices": devices })))
}

/// One room as Synapse's admin room listing describes it.
///
/// Everything here is read from the room's current state and metadata —
/// nothing is cached or estimated, because an operator acting on this
/// view (blocking, purging) needs it to be the room, not a summary of
/// last week's room. Each field is one state lookup, not a read of the
/// whole state: a listing reads every room, and some rooms' state runs
/// to tens of thousands of events.
///
/// `public` is Synapse's: whether the room is in this server's room
/// directory, not whether its join rule is public.
fn room_json(
    state: &AppState,
    actor: &AdminActor,
    room_id: &str,
) -> Result<Value, crate::rooms::RoomError> {
    let joined = state.rooms.joined_member_ids(room_id)?;
    let content = |event_type: &str, field: &str| -> Value {
        state
            .rooms
            .admin(actor)
            .state_event(room_id, event_type, "")
            .map_or(Value::Null, |content| content[field].clone())
    };
    let create = state
        .rooms
        .state_event_full(room_id, "m.room.create", "")
        .ok();
    let local_suffix = format!(":{}", state.config.server.name);
    let joined_local = joined
        .iter()
        .filter(|user| user.ends_with(&local_suffix))
        .count();
    let public = state.directory.is_published(room_id).unwrap_or(false);
    let string_or_null = |value: Value| {
        if value.is_string() {
            value
        } else {
            Value::Null
        }
    };
    Ok(json!({
        "room_id": room_id,
        "name": string_or_null(content("m.room.name", "name")),
        "canonical_alias": string_or_null(content("m.room.canonical_alias", "alias")),
        "joined_members": joined.len(),
        "joined_local_members": joined_local,
        // The spec's default when m.room.create names no version.
        "version": create
            .as_ref()
            .and_then(|event| event["content"]["room_version"].as_str())
            .unwrap_or("1"),
        "creator": create
            .as_ref()
            .and_then(|event| event["content"]["creator"].as_str().or_else(|| event["sender"].as_str()))
            .unwrap_or_default(),
        "encryption": string_or_null(content("m.room.encryption", "algorithm")),
        "federatable": create
            .as_ref()
            .is_none_or(|event| event["content"]["m.federate"] != false),
        "public": public,
        "join_rules": string_or_null(content("m.room.join_rules", "join_rule")),
        "guest_access": string_or_null(content("m.room.guest_access", "guest_access")),
        "history_visibility": string_or_null(content("m.room.history_visibility", "history_visibility")),
        "state_events": state.rooms.admin(actor).state_entry_count(room_id)?,
        "room_type": create
            .as_ref()
            .map_or(Value::Null, |event| string_or_null(event["content"]["type"].clone())),
    }))
}

/// The room as Synapse's room detail describes it: the listing's fields,
/// and the topic, avatar, local device count and whether every local
/// member has forgotten it.
fn room_detail_json(
    state: &AppState,
    actor: &AdminActor,
    room_id: &str,
) -> Result<Value, crate::rooms::RoomError> {
    let mut room = room_json(state, actor, room_id)?;
    let content = |event_type: &str, field: &str| -> Value {
        state
            .rooms
            .admin(actor)
            .state_event(room_id, event_type, "")
            .ok()
            .map(|content| content[field].clone())
            .filter(Value::is_string)
            .unwrap_or(Value::Null)
    };
    room["topic"] = content("m.room.topic", "topic");
    room["avatar"] = content("m.room.avatar", "url");
    let accounts = Accounts::new(state.store.as_ref(), &state.config.server.name);
    let joined = state.rooms.joined_member_ids(room_id)?;
    let devices: usize = joined
        .iter()
        .filter_map(|user| local_localpart(state, user))
        .map(|localpart| {
            accounts
                .devices_of(&localpart)
                .map_or(0, |devices| devices.len())
        })
        .sum();
    room["joined_local_devices"] = json!(devices);
    // Synapse: true once every local user who was ever in the room has
    // forgotten it. Nobody local still joined is the cheap first test;
    // only then are the room's member events read.
    let forgotten = room["joined_local_members"] == 0 && {
        let local_suffix = format!(":{}", state.config.server.name);
        let locals: Vec<String> = state
            .rooms
            .state(room_id)?
            .iter()
            .filter(|event| event["type"] == "m.room.member")
            .filter_map(|event| event["state_key"].as_str())
            .filter(|user| user.ends_with(&local_suffix))
            .map(str::to_owned)
            .collect();
        !locals.is_empty()
            && locals
                .iter()
                .all(|user| state.rooms.is_forgotten(user, room_id).unwrap_or(false))
    };
    room["forgotten"] = json!(forgotten);
    Ok(room)
}

#[derive(Deserialize)]
struct RoomsQuery {
    from: Option<i64>,
    limit: Option<i64>,
    order_by: Option<String>,
    dir: Option<String>,
    search_term: Option<String>,
    public_rooms: Option<bool>,
    empty_rooms: Option<bool>,
}

fn invalid_param(message: impl Into<String>) -> MatrixError {
    MatrixError::new(StatusCode::BAD_REQUEST, "M_INVALID_PARAM", message)
}

/// Synapse's alias search, `LOWER(canonical_alias) LIKE '#%term%:%'`: the
/// term must fall in the alias's localpart, before a `:`. A search for a
/// server name therefore does not match every alias on that server.
fn alias_matches(alias: &str, needle: &str) -> bool {
    alias
        .to_lowercase()
        .strip_prefix('#')
        .and_then(|rest| {
            rest.find(needle)
                .map(|at| rest[at + needle.len()..].contains(':'))
        })
        .unwrap_or(false)
}

/// Synapse's room orderings: the field each sorts on, and whether it
/// sorts ascending before `dir=b` flips it.
///
/// These are Synapse's defaults (`get_rooms_paginate`): the counts and the
/// room version sort descending by default, so `dir=b` lists the
/// *smallest* rooms first, and the text columns sort ascending, so
/// `name&dir=b` puts unnamed rooms first, as `PostgreSQL` does with `NULL`
/// in a descending sort. Text compares byte by byte, as under the `C`
/// collation Synapse requires, so the room version `"6"` sorts above
/// `"12"`. Element Admin sends no `order_by`, and gets `name` ascending.
fn room_order(order_by: &str) -> Option<(&'static str, bool)> {
    Some(match order_by {
        "name" | "alphabetical" => ("name", true),
        "size" | "joined_members" => ("joined_members", false),
        "joined_local_members" => ("joined_local_members", false),
        "version" => ("version", false),
        "state_events" => ("state_events", false),
        "canonical_alias" => ("canonical_alias", true),
        "creator" => ("creator", true),
        "encryption" => ("encryption", true),
        "federatable" => ("federatable", true),
        "public" => ("public", true),
        "join_rules" => ("join_rules", true),
        "guest_access" => ("guest_access", true),
        "history_visibility" => ("history_visibility", true),
        _ => return None,
    })
}

/// Compare two JSON values of one room field. A null sorts after every
/// value, as `PostgreSQL` sorts `NULL` ascending, so it comes last ascending
/// and first descending.
fn compare_field(a: &Value, b: &Value) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    match (a, b) {
        (Value::Null, Value::Null) => Ordering::Equal,
        (Value::Null, _) => Ordering::Greater,
        (_, Value::Null) => Ordering::Less,
        (Value::Number(a), Value::Number(b)) => a
            .as_u64()
            .unwrap_or_default()
            .cmp(&b.as_u64().unwrap_or_default()),
        (Value::Bool(a), Value::Bool(b)) => a.cmp(b),
        (Value::String(a), Value::String(b)) => a.cmp(b),
        _ => Ordering::Equal,
    }
}

/// The listing's `from`, `limit`, sort field and whether it ascends.
fn room_listing_params(
    query: &RoomsQuery,
) -> Result<(usize, usize, &'static str, bool), MatrixError> {
    let from = usize::try_from(query.from.unwrap_or(0))
        .map_err(|_| invalid_param("Query parameter from must be a non-negative integer."))?;
    let limit = usize::try_from(query.limit.unwrap_or(100))
        .map_err(|_| invalid_param("Query parameter limit must be a non-negative integer."))?;
    let order_by = query.order_by.as_deref().unwrap_or("name");
    let (field, ascending) = room_order(order_by)
        .ok_or_else(|| invalid_param(format!("Unknown value for order_by: {order_by}")))?;
    let ascending = match query.dir.as_deref().unwrap_or("f") {
        "f" => ascending,
        "b" => !ascending,
        other => return Err(invalid_param(format!("Unknown direction: {other}"))),
    };
    Ok((from, limit, field, ascending))
}

/// Whether a listed room passes the search and the filters. `needle` is
/// the search term lowercased, once for the whole listing.
fn room_matches(room: &Value, room_id: &str, query: &RoomsQuery, needle: Option<&str>) -> bool {
    needle.is_none_or(|needle| {
        room_id == query.search_term.as_deref().unwrap_or_default()
            || room["name"]
                .as_str()
                .is_some_and(|name| name.to_lowercase().contains(needle))
            || room["canonical_alias"]
                .as_str()
                .is_some_and(|alias| alias_matches(alias, needle))
    }) && query
        .public_rooms
        .is_none_or(|public| room["public"] == public)
        && query
            .empty_rooms
            .is_none_or(|empty| (room["joined_members"] == 0) == empty)
}

/// Sort every matching room and cut the page out of them.
fn room_listing_body(
    mut rooms: Vec<Value>,
    from: usize,
    limit: usize,
    field: &str,
    ascending: bool,
) -> Value {
    rooms.sort_by(|a, b| {
        let order = compare_field(&a[field], &b[field])
            .then_with(|| compare_field(&a["room_id"], &b["room_id"]));
        if ascending { order } else { order.reverse() }
    });
    let total = rooms.len();
    let page: Vec<Value> = rooms.into_iter().skip(from).take(limit).collect();
    let mut body = json!({ "rooms": page, "offset": from, "total_rooms": total });
    if from + limit < total {
        body["next_batch"] = json!(from + limit);
    }
    if from > 0 {
        body["prev_batch"] = json!(from.saturating_sub(limit));
    }
    body
}

/// `GET /rooms?from&limit&order_by&dir&search_term&public_rooms&empty_rooms`
///
/// Synapse's room listing, field for field: `search_term` matches a
/// room's name or canonical alias case-insensitively, or its ID exactly;
/// `public_rooms` filters on the directory; `empty_rooms` on whether
/// anyone is joined. `from` is an offset, and the page carries
/// `offset`, `total_rooms`, and `next_batch`/`prev_batch` offsets.
async fn list_rooms(
    State(state): State<AppState>,
    actor: AdminActor,
    Query(query): Query<RoomsQuery>,
) -> Result<Json<Value>, MatrixError> {
    let (from, limit, field, ascending) = room_listing_params(&query)?;
    let needle = query.search_term.as_deref().map(str::to_lowercase);

    let mut rooms = Vec::new();
    for room_id in state
        .rooms
        .admin(&actor)
        .all_room_ids()
        .map_err(|error| MatrixError::internal(&error.to_string()))?
    {
        let room = match room_json(&state, &actor, &room_id) {
            Ok(room) => room,
            // A room whose metadata row outlived its log is not a room
            // anyone can act on; one bad room must not blank the list.
            Err(crate::rooms::RoomError::UnknownRoom(_)) => continue,
            Err(error) => return Err(crate::routes::room_error(error)),
        };
        if room_matches(&room, &room_id, &query, needle.as_deref()) {
            rooms.push(room);
        }
    }
    Ok(Json(room_listing_body(
        rooms, from, limit, field, ascending,
    )))
}

/// `GET /rooms/{roomId}`
async fn room_detail(
    State(state): State<AppState>,
    actor: AdminActor,
    Path(room_id): Path<String>,
) -> Result<Json<Value>, MatrixError> {
    let room = room_detail_json(&state, &actor, &room_id).map_err(crate::routes::room_error)?;
    Ok(Json(room))
}

/// `GET /rooms/{roomId}/members`
async fn room_members(
    State(state): State<AppState>,
    _actor: AdminActor,
    Path(room_id): Path<String>,
) -> Result<Json<Value>, MatrixError> {
    // The IDs alone: rendering every member's profile to throw it away
    // is most of the cost of a large room.
    let members = state
        .rooms
        .joined_member_ids(&room_id)
        .map_err(crate::routes::room_error)?;
    Ok(Json(
        json!({ "total": members.len(), "members": members.as_slice() }),
    ))
}

/// `GET /rooms/{roomId}/state`
async fn room_state(
    State(state): State<AppState>,
    _actor: AdminActor,
    Path(room_id): Path<String>,
) -> Result<Json<Value>, MatrixError> {
    let events = state
        .rooms
        .state(&room_id)
        .map_err(crate::routes::room_error)?;
    Ok(Json(json!({ "state": events })))
}

#[derive(Deserialize)]
struct StateAtQuery {
    li: Option<i64>,
    ts: Option<u64>,
    event_id: Option<String>,
}

/// The one point a `state_at` request names.
fn state_at_anchor(
    li: Option<i64>,
    ts: Option<u64>,
    event_id: Option<String>,
) -> Result<crate::rooms::StateAtAnchor, MatrixError> {
    use crate::rooms::StateAtAnchor;
    match (li, ts, event_id) {
        (Some(li), None, None) => Ok(StateAtAnchor::Li(li)),
        (None, Some(ts), None) => Ok(StateAtAnchor::Ts(ts)),
        (None, None, Some(event_id)) => Ok(StateAtAnchor::Event(event_id)),
        _ => Err(invalid_param("exactly one of li, ts, event_id")),
    }
}

/// `GET /rooms/{roomId}/state_at?li|ts|event_id`
///
/// The capability #83 §4 gives its own endpoint: "what did this room
/// look like at that point" as one seek plus a trie root, rather than a
/// forensic exercise. Exactly one anchor is required — a request naming
/// two is ambiguous about which point it means, and refused rather than
/// second-guessed. The response says which entry it resolved to and
/// whether the answer came from the resident window or was rehydrated.
async fn room_state_at(
    State(state): State<AppState>,
    actor: AdminActor,
    Path(room_id): Path<String>,
    Query(query): Query<StateAtQuery>,
) -> Result<Json<Value>, MatrixError> {
    let anchor = state_at_anchor(query.li, query.ts, query.event_id)?;
    let (li, event_id, resident, events) = state
        .rooms
        .admin(&actor)
        .admin_state_at(&room_id, &anchor)
        .map_err(crate::routes::room_error)?;
    let ts = state
        .rooms
        .event(&room_id, &event_id)
        .ok()
        .and_then(|event| event["origin_server_ts"].as_u64());
    Ok(Json(json!({
        "room_id": room_id,
        "li": li,
        "event_id": event_id,
        "origin_server_ts": ts,
        "source": if resident { "resident" } else { "rehydrated" },
        "state": events,
    })))
}

#[derive(Deserialize)]
struct TimelineQuery {
    from: Option<i64>,
    limit: Option<usize>,
    dir: Option<String>,
}

/// Whether the timeline is read forward.
fn timeline_forward(dir: Option<&str>) -> Result<bool, MatrixError> {
    match dir.unwrap_or("f") {
        "f" => Ok(true),
        "b" => Ok(false),
        other => Err(invalid_param(format!(
            "dir must be \"f\" or \"b\", not {other:?}"
        ))),
    }
}

fn timeline_body(events: Vec<crate::rooms::AdminTimelineEntry>, next: Option<i64>) -> Value {
    let chunk: Vec<Value> = events
        .into_iter()
        .map(|entry| {
            json!({
                "li": entry.li,
                "event_id": entry.event_id,
                "chain": entry.chain.map(hex),
                "purged": entry.json.is_none(),
                "event": entry.json,
            })
        })
        .collect();
    let mut body = json!({ "chunk": chunk });
    if let Some(next) = next {
        body["next_token"] = json!(next);
    }
    body
}

/// `GET /rooms/{roomId}/timeline?from&limit&dir`
///
/// The admin view of the log, in storage order — which for this store
/// *is* the topological order, the query #83's table calls trivial.
/// Forward is the default because the operator's question is "what does
/// the log say", read the way the log is written.
async fn room_timeline(
    State(state): State<AppState>,
    actor: AdminActor,
    Path(room_id): Path<String>,
    Query(query): Query<TimelineQuery>,
) -> Result<Json<Value>, MatrixError> {
    let forward = timeline_forward(query.dir.as_deref())?;
    let (events, next) = state
        .rooms
        .admin(&actor)
        .admin_timeline(&room_id, query.from, query.limit.unwrap_or(100), forward)
        .map_err(crate::routes::room_error)?;
    Ok(Json(timeline_body(events, next)))
}

/// Lowercase hex, for the 32-byte chain values the admin timeline shows.
fn hex(bytes: [u8; 32]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(64), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}

#[derive(Deserialize)]
struct PurgeRequest {
    before_li: Option<i64>,
    before_ts: Option<u64>,
    /// Also remove the log entries and indexes below the cutoff (#817).
    /// Off by default: the old purge keeps the spine.
    #[serde(default)]
    truncate: bool,
}

/// The one point a purge request names.
#[derive(Debug, PartialEq, Eq)]
enum PurgeCutoff {
    Li(i64),
    Ts(u64),
}

fn purge_cutoff(
    before_li: Option<i64>,
    before_ts: Option<u64>,
) -> Result<PurgeCutoff, MatrixError> {
    match (before_li, before_ts) {
        (Some(li), None) => Ok(PurgeCutoff::Li(li)),
        (None, Some(ts)) => Ok(PurgeCutoff::Ts(ts)),
        _ => Err(MatrixError::new(
            StatusCode::BAD_REQUEST,
            "M_INVALID_PARAM",
            "exactly one of before_li, before_ts",
        )),
    }
}

/// The purge's answer, and the detail its audit record carries.
fn purge_report(
    before_li: i64,
    purged: u64,
    truncation: Option<&crate::rooms::TruncationReport>,
) -> (Value, Value) {
    let mut answer = json!({ "purged_up_to": before_li, "events_purged": purged });
    if let Some(report) = truncation {
        answer["truncated"] = json!({
            "floor": report.floor,
            "refused": report.refused,
            "entries_removed": report.entries,
            "bodies_removed": report.bodies,
            "index_rows_removed": report.index_rows,
        });
    }
    let mut detail = json!({ "before_li": before_li, "events_purged": purged });
    if let Some(truncated) = answer.get("truncated") {
        detail["truncated"] = truncated.clone();
    }
    (answer, detail)
}

/// `POST /rooms/{roomId}/purge_history` — `{before_li}` or `{before_ts}`.
///
/// Deletes the bodies, keeps the spine (#83 §3): entries below the cutoff
/// lose their content but keep `(li, event_id, chain)`, so the chain
/// still verifies over the purged range and a reader can tell "purged"
/// from "never existed". State event bodies survive — current state and
/// `state_at` keep folding from the log. The one audit record names how
/// far and how many.
///
/// With `"truncate": true` it also removes the log, its indexes and the
/// old state below a safe floor (#817), and the answer says how far that
/// went and why it stopped short.
async fn purge_history(
    State(state): State<AppState>,
    actor: AdminActor,
    Path(room_id): Path<String>,
    Json(request): Json<PurgeRequest>,
) -> Result<Json<Value>, MatrixError> {
    use crate::rooms::StateAtAnchor;
    let before_li = match purge_cutoff(request.before_li, request.before_ts)? {
        PurgeCutoff::Li(li) => li,
        PurgeCutoff::Ts(ts) => {
            // "Everything at or before this time" purges up to, and
            // including, the entry that anchor resolves to.
            let (li, _) = state
                .rooms
                .resolve_anchor(&room_id, &StateAtAnchor::Ts(ts))
                .map_err(crate::routes::room_error)?;
            li + 1
        }
    };
    let admin = state.rooms.admin(&actor);
    let (purged, truncation) = if request.truncate {
        let (purged, report) = admin
            .truncate_history(&room_id, before_li)
            .map_err(crate::routes::room_error)?;
        (purged, Some(report))
    } else {
        let purged = admin
            .purge_history(&room_id, before_li)
            .map_err(crate::routes::room_error)?;
        (purged, None)
    };
    let (answer, detail) = purge_report(before_li, purged, truncation.as_ref());
    audit(
        &state,
        &actor.identity().user_id,
        "purge_history",
        &room_id,
        &detail,
    )?;
    Ok(Json(answer))
}

/// The body of Synapse's room deletion, v1 and v2 alike.
#[derive(Clone, Deserialize)]
pub(crate) struct DeleteRoom {
    #[serde(default)]
    pub(crate) block: bool,
    /// Synapse's default is to purge; a caller that wants the history
    /// kept says `"purge": false`.
    #[serde(default = "purge_by_default")]
    pub(crate) purge: bool,
    pub(crate) new_room_user_id: Option<String>,
    pub(crate) room_name: Option<String>,
    pub(crate) message: Option<String>,
    /// Accepted for Synapse's callers. This server's purge keeps the
    /// spine and needs no members gone first, so there is nothing to
    /// force.
    #[serde(default)]
    #[allow(dead_code, reason = "accepted and ignored, as documented")]
    pub(crate) force_purge: bool,
}

const fn purge_by_default() -> bool {
    true
}

/// A fresh room owned by `creator` with nothing in it yet: no topic, no
/// preset, and no profile on the creator's join, since an
/// administrator creating a room on a user's behalf is not that user
/// joining it.
fn bare_room(state: &AppState, creator: &str) -> Result<String, MatrixError> {
    state
        .rooms
        .create(
            creator,
            state.key.pair(),
            None,
            None,
            None,
            &[],
            &[],
            None,
            None,
            None,
            &serde_json::Map::new(),
        )
        .map_err(crate::routes::room_error)
}

/// A replacement room is opened by a user this server can act as.
fn check_new_room_owner(
    new_room_user_id: Option<&str>,
    server_name: &str,
) -> Result<(), MatrixError> {
    if let Some(creator) = new_room_user_id
        && crate::user_ids::local_localpart(creator, server_name).is_none()
    {
        return Err(MatrixError::new(
            StatusCode::BAD_REQUEST,
            "M_INVALID_PARAM",
            "new_room_user_id must be a user of this server",
        ));
    }
    Ok(())
}

/// The members a deletion evicts: the ones on this server.
fn local_members<'a>(members: impl Iterator<Item = &'a String>, server_name: &str) -> Vec<String> {
    let local_suffix = format!(":{server_name}");
    members
        .filter(|user| user.ends_with(&local_suffix))
        .cloned()
        .collect()
}

/// Check what can be checked before a deletion starts, so the v2 endpoint
/// refuses a bad request rather than scheduling a task that will fail.
pub(crate) fn validate_delete(state: &AppState, request: &DeleteRoom) -> Result<(), MatrixError> {
    check_new_room_owner(
        request.new_room_user_id.as_deref(),
        &state.config.server.name,
    )
}

/// Delete a room as Synapse's `DELETE /rooms/{roomId}` does: block it if
/// asked, take its local aliases out of the directory, evict every local
/// member, optionally open a replacement room, and purge.
///
/// Every departure is a real leave event through the ordinary append
/// path (#83 §2) — the log records the eviction the same way it records
/// any other membership change, so a peer replaying it computes the
/// same room. The block row is written first so nobody rejoins between
/// the eviction and the block; `purge` reuses `purge_history` over the
/// whole log, so the spine and the chain survive even total deletion.
///
/// A room this server does not hold can still be blocked, so a room
/// can be refused before anyone here joins it; anything else about an
/// unknown room is a 404. Returns Synapse's `shutdown_room` result.
#[allow(
    clippy::too_many_lines,
    reason = "one sequence, in the order Synapse performs it"
)]
pub(crate) async fn shutdown_room(
    state: &AppState,
    actor: &AdminActor,
    room_id: &str,
    request: &DeleteRoom,
) -> Result<Value, MatrixError> {
    validate_delete(state, request)?;
    let members = match state.rooms.joined_members(room_id) {
        Ok(members) => Some(members),
        Err(crate::rooms::RoomError::UnknownRoom(_)) if request.block => None,
        Err(error) => return Err(crate::routes::room_error(error)),
    };
    let locals = members
        .as_ref()
        .map(|members| local_members(members.keys(), &state.config.server.name))
        .unwrap_or_default();

    if request.block {
        state
            .rooms
            .admin(actor)
            .set_room_block(room_id, &json!({ "actor": actor.identity().user_id }))
            .map_err(crate::routes::room_error)?;
    }
    let Some(_) = members else {
        return Ok(json!({
            "kicked_users": [],
            "failed_to_kick_users": [],
            "local_aliases": [],
            "new_room_id": null,
        }));
    };

    // The room leaves this server's directory, and its aliases stop
    // resolving to it: Synapse moves them to the replacement room when
    // there is one, and so does this.
    let local_aliases = state
        .directory
        .for_room(room_id)
        .map_err(|error| MatrixError::internal(&error.to_string()))?;
    for alias in &local_aliases {
        Store::delete(state.store.as_ref(), &keys::alias(alias))
            .map_err(|error| MatrixError::internal(&error.to_string()))?;
    }
    state
        .directory
        .unpublish(room_id)
        .map_err(|error| MatrixError::internal(&error.to_string()))?;

    // The replacement room, when asked for: created by the named local
    // user, opening with the administrator's message, every evicted
    // local user invited into it.
    let new_room = match &request.new_room_user_id {
        Some(creator) => {
            let new_room = bare_room(state, creator)?;
            let name = request
                .room_name
                .as_deref()
                .unwrap_or("Content Violation Notification");
            state
                .rooms
                .set_state_checked(
                    &new_room,
                    creator,
                    state.key.pair(),
                    "m.room.name",
                    "",
                    &json!({ "name": name }),
                )
                .await
                .map_err(crate::routes::room_error)?;
            if let Some(message) = &request.message {
                state
                    .rooms
                    .send_checked(
                        &new_room,
                        creator,
                        state.key.pair(),
                        "m.room.message",
                        &json!({ "msgtype": "m.text", "body": message }),
                    )
                    .await
                    .map_err(crate::routes::room_error)?;
            }
            for alias in &local_aliases {
                // Best-effort, as the invites below are: an alias the
                // new room cannot take must not stop the deletion.
                let _ = state.directory.create(alias, &new_room, creator);
            }
            Some(new_room)
        }
        None => None,
    };

    let mut kicked = Vec::new();
    let mut failed = Vec::new();
    for user in &locals {
        if let (Some(new_room), Some(creator)) = (&new_room, &request.new_room_user_id)
            && user != creator
        {
            // Best-effort: an invite the new room refuses must not stop
            // the eviction from the old one.
            let _ = state
                .rooms
                .set_membership_checked(new_room, creator, user, "invite", None, state.key.pair())
                .await;
        }
        match state
            .rooms
            .set_membership_checked(
                room_id,
                user,
                user,
                "leave",
                request.message.as_deref(),
                state.key.pair(),
            )
            .await
        {
            Ok(_) => kicked.push(user.clone()),
            Err(_) => failed.push(user.clone()),
        }
    }

    if request.purge {
        state
            .rooms
            .admin(actor)
            .purge_history(room_id, i64::MAX)
            .map_err(crate::routes::room_error)?;
    }

    audit(
        state,
        &actor.identity().user_id,
        "delete_room",
        room_id,
        &json!({
            "block": request.block,
            "purge": request.purge,
            "kicked": kicked.len(),
            "new_room_id": new_room,
            "local_aliases": local_aliases,
        }),
    )?;
    Ok(json!({
        "kicked_users": kicked,
        "failed_to_kick_users": failed,
        "local_aliases": local_aliases,
        "new_room_id": new_room,
    }))
}

/// `DELETE /rooms/{roomId}` — `{block, purge, new_room_user_id, room_name,
/// message}`, synchronously: Synapse's v1. The v2 spelling, which runs the
/// same deletion as a background task, is in `admin_tasks`.
async fn delete_room(
    State(state): State<AppState>,
    actor: AdminActor,
    Path(room_id): Path<String>,
    Json(request): Json<DeleteRoom>,
) -> Result<Json<Value>, MatrixError> {
    shutdown_room(&state, &actor, &room_id, &request)
        .await
        .map(Json)
}

/// `GET /rooms/{roomId}/block` — `{block, user_id}` when blocked, and
/// `{block: false}` otherwise. Answers for a room this server does not
/// hold, since a room can be blocked before anyone here joins it.
async fn get_room_block(
    State(state): State<AppState>,
    _actor: AdminActor,
    Path(room_id): Path<String>,
) -> Result<Json<Value>, MatrixError> {
    legal_room_id(&room_id)?;
    let block = state
        .rooms
        .room_block(&room_id)
        .map_err(crate::routes::room_error)?;
    Ok(Json(match block {
        Some(record) => json!({ "block": true, "user_id": record["actor"] }),
        None => json!({ "block": false }),
    }))
}

#[derive(Deserialize)]
struct BlockRequest {
    block: bool,
}

/// `PUT /rooms/{roomId}/block` — `{block}`. Blocking stops local users
/// joining; it evicts nobody (that is what deleting the room does).
async fn put_room_block(
    State(state): State<AppState>,
    actor: AdminActor,
    Path(room_id): Path<String>,
    Json(request): Json<BlockRequest>,
) -> Result<Json<Value>, MatrixError> {
    legal_room_id(&room_id)?;
    let admin = state.rooms.admin(&actor);
    if request.block {
        admin
            .set_room_block(&room_id, &json!({ "actor": actor.identity().user_id }))
            .map_err(crate::routes::room_error)?;
    } else {
        admin
            .clear_room_block(&room_id)
            .map_err(crate::routes::room_error)?;
    }
    audit(
        &state,
        &actor.identity().user_id,
        if request.block {
            "block_room"
        } else {
            "unblock_room"
        },
        &room_id,
        &json!({}),
    )?;
    Ok(Json(json!({ "block": request.block })))
}

fn legal_room_id(room_id: &str) -> Result<(), MatrixError> {
    if room_id.starts_with('!') && room_id.contains(':') {
        Ok(())
    } else {
        Err(invalid_param(format!("{room_id} is not a legal room ID")))
    }
}

#[derive(Deserialize)]
struct MakeRoomAdmin {
    user_id: Option<String>,
}

/// The local member who can author the power-level grant, and the level
/// it gives `target`: the author's own.
fn plan_room_admin<'a>(
    levels: &Value,
    members: impl Iterator<Item = &'a String>,
    server_name: &str,
    target: &str,
) -> Result<(String, i64), MatrixError> {
    // Room versions before 10 allow a level written as a string.
    let parse = crate::rooms::power_level;
    let users_default = parse(&levels["users_default"]).unwrap_or(0);
    let level_of = |user: &str| -> i64 { parse(&levels["users"][user]).unwrap_or(users_default) };
    let required = parse(&levels["events"]["m.room.power_levels"])
        .or_else(|| parse(&levels["state_default"]))
        .unwrap_or(50);

    let local_suffix = format!(":{server_name}");
    let author = members
        .filter(|user| user.ends_with(&local_suffix))
        .max_by_key(|user| level_of(user))
        .filter(|user| level_of(user) >= required)
        .cloned()
        .ok_or_else(|| {
            MatrixError::new(
                StatusCode::BAD_REQUEST,
                "M_UNKNOWN",
                "no local user has the power to author m.room.power_levels here",
            )
        })?;
    let granted = level_of(&author);
    if level_of(target) >= granted {
        return Err(MatrixError::new(
            StatusCode::BAD_REQUEST,
            "M_UNKNOWN",
            "the user is already at or above the highest local power level",
        ));
    }
    Ok((author, granted))
}

/// `POST /rooms/{roomId}/make_room_admin` — `{user_id}`, default caller.
///
/// Authors a real `m.room.power_levels` event *as a local user who has
/// the power to* (#83 §2), never by writing state directly: state here
/// is the fold of the log, and surgery would produce a room whose state
/// no peer could recompute. The grant is the author's own level — the
/// auth rules cap a grant at the granter's power, and this endpoint
/// works inside the rules rather than around them. When no local user
/// can author the event, it says so.
async fn make_room_admin(
    State(state): State<AppState>,
    actor: AdminActor,
    Path(room_id): Path<String>,
    Json(request): Json<MakeRoomAdmin>,
) -> Result<Json<Value>, MatrixError> {
    let target = request
        .user_id
        .unwrap_or_else(|| actor.identity().user_id.clone());
    let members = state
        .rooms
        .joined_members(&room_id)
        .map_err(crate::routes::room_error)?;
    let levels = state
        .rooms
        .admin(&actor)
        .state_event(&room_id, "m.room.power_levels", "")
        .unwrap_or_else(|_| json!({}));
    let (author, granted) =
        plan_room_admin(&levels, members.keys(), &state.config.server.name, &target)?;

    let mut content = levels;
    content["users"][&target] = json!(granted);
    let event_id = state
        .rooms
        .set_state_checked(
            &room_id,
            &author,
            state.key.pair(),
            "m.room.power_levels",
            "",
            &content,
        )
        .await
        .map_err(crate::routes::room_error)?;

    audit(
        &state,
        &actor.identity().user_id,
        "make_room_admin",
        &room_id,
        &json!({ "user_id": target, "granted": granted, "authored_by": author }),
    )?;
    Ok(Json(json!({
        "event_id": event_id,
        "user_id": target,
        "power_level": granted,
    })))
}

/// The room's current name and canonical alias, as Synapse's report
/// listing carries them: read at listing time, so a renamed room shows
/// its present name, and null rather than an error for a room that has
/// neither or is gone.
fn report_room_labels(state: &AppState, actor: &AdminActor, record: &mut Value) {
    let Some(room_id) = record["room_id"].as_str().map(str::to_owned) else {
        return;
    };
    let admin = state.rooms.admin(actor);
    let content = |event_type: &str, field: &str| -> Value {
        admin
            .state_event(&room_id, event_type, "")
            .map_or(Value::Null, |content| content[field].clone())
    };
    record["name"] = content("m.room.name", "name");
    record["canonical_alias"] = content("m.room.canonical_alias", "alias");
}

#[derive(Deserialize)]
struct ReportsQuery {
    from: Option<i64>,
    limit: Option<i64>,
    dir: Option<String>,
    room_id: Option<String>,
    user_id: Option<String>,
    event_sender_user_id: Option<String>,
}

/// The report listing's `from`, `limit` and whether it is newest first.
fn report_params(
    from: Option<i64>,
    limit: Option<i64>,
    dir: Option<&str>,
) -> Result<(usize, usize, bool), MatrixError> {
    let from = usize::try_from(from.unwrap_or(0))
        .map_err(|_| invalid_param("The start parameter must be a positive integer."))?;
    let limit = usize::try_from(limit.unwrap_or(100))
        .map_err(|_| invalid_param("The limit parameter must be a positive integer."))?;
    let newest_first = match dir.unwrap_or("b") {
        "b" => true,
        "f" => false,
        other => return Err(invalid_param(format!("Unknown direction: {other}"))),
    };
    Ok((from, limit, newest_first))
}

/// `room_id` and `user_id` match part of the record's; `sender` is exact.
fn report_matches(
    record: &Value,
    room_id: Option<&str>,
    user_id: Option<&str>,
    sender: Option<&str>,
) -> bool {
    let contains = |field: &str, wanted: Option<&str>| {
        wanted.is_none_or(|wanted| {
            record[field]
                .as_str()
                .is_some_and(|value| value.contains(wanted))
        })
    };
    contains("room_id", room_id)
        && contains("user_id", user_id)
        && sender.is_none_or(|sender| record["sender"] == sender)
}

/// One page of the matching reports, and how many match in all.
/// `records` come oldest first.
fn page_reports(
    records: impl Iterator<Item = Result<Value, MatrixError>>,
    matches: impl Fn(&Value) -> bool,
    from: usize,
    limit: usize,
    newest_first: bool,
) -> Result<(Vec<Value>, usize), MatrixError> {
    // The page is taken as the scan goes, not after it: every match is
    // counted for `total`, but only the window the page needs is held.
    // Newest first reads its window off the end of the ascending scan,
    // so the window is the last `from + limit` matches, kept as they
    // pass and reversed at the end.
    let window = from.saturating_add(limit);
    let mut kept: std::collections::VecDeque<Value> = std::collections::VecDeque::new();
    let mut total = 0_usize;
    for record in records {
        let record = record?;
        if !matches(&record) {
            continue;
        }
        total += 1;
        if newest_first {
            if window > 0 {
                if kept.len() == window {
                    kept.pop_front();
                }
                kept.push_back(record);
            }
        } else if total > from && kept.len() < limit {
            kept.push_back(record);
        }
    }
    let mut held: Vec<Value> = kept.into_iter().collect();
    if newest_first {
        held.reverse();
    }
    // Forward, `held` is the page itself; newest-first, it is the head
    // of the reversed list and the page is cut from it.
    let page: Vec<Value> = if newest_first {
        held.into_iter().skip(from).take(limit).collect()
    } else {
        held
    };
    Ok((page, total))
}

fn report_body(page: &[Value], total: usize, from: usize, limit: usize) -> Value {
    let mut body = json!({ "event_reports": page, "total": total });
    if from + limit < total && limit > 0 {
        body["next_token"] = json!(from + limit);
    }
    body
}

/// `GET /event_reports?from&limit&dir&room_id&user_id&event_sender_user_id`
///
/// Newest first by default, as Synapse lists them: the report an operator
/// has not yet seen is the one filed most recently. `dir=f` is oldest
/// first. `user_id` matches part of the reporter's ID; `room_id` part of
/// the room's; `event_sender_user_id` is the reported user, exactly.
/// `next_token` is an integer offset, as Synapse's is.
async fn list_event_reports(
    State(state): State<AppState>,
    actor: AdminActor,
    Query(query): Query<ReportsQuery>,
) -> Result<Json<Value>, MatrixError> {
    let (from, limit, newest_first) = report_params(query.from, query.limit, query.dir.as_deref())?;
    let records =
        spindle_store::ReadView::scan_prefix(state.store.as_ref(), &keys::event_reports_prefix())
            .map_err(|error| MatrixError::internal(&error.to_string()))?
            .into_iter()
            .map(|(_, raw)| {
                serde_json::from_slice(&raw)
                    .map_err(|error| MatrixError::internal(&error.to_string()))
            });
    let (page, total) = page_reports(
        records,
        |record| {
            report_matches(
                record,
                query.room_id.as_deref(),
                query.user_id.as_deref(),
                query.event_sender_user_id.as_deref(),
            )
        },
        from,
        limit,
        newest_first,
    )?;
    let page: Vec<Value> = page
        .into_iter()
        .map(|mut record| {
            report_room_labels(&state, &actor, &mut record);
            record
        })
        .collect();
    Ok(Json(report_body(&page, total, from, limit)))
}

/// `DELETE /event_reports/{reportId}` — the report is dealt with.
async fn delete_event_report(
    State(state): State<AppState>,
    actor: AdminActor,
    Path(report_id): Path<String>,
) -> Result<Json<Value>, MatrixError> {
    let not_found = || {
        MatrixError::new(
            StatusCode::NOT_FOUND,
            "M_NOT_FOUND",
            "Event report not found",
        )
    };
    let seq: u64 = report_id.parse().map_err(|_| {
        invalid_param("The report_id parameter must be a string representing a positive integer.")
    })?;
    let key = keys::event_report(seq);
    spindle_store::ReadView::get(state.store.as_ref(), &key)
        .map_err(|error| MatrixError::internal(&error.to_string()))?
        .ok_or_else(not_found)?;
    Store::delete(state.store.as_ref(), &key)
        .map_err(|error| MatrixError::internal(&error.to_string()))?;
    audit(
        &state,
        &actor.identity().user_id,
        "delete_event_report",
        &report_id,
        &json!({}),
    )?;
    Ok(Json(json!({})))
}

/// `GET /event_reports/{reportId}`
///
/// The report with the reported event itself under `event_json`, so the
/// operator reads what was reported without a second round trip. The
/// event is read through the operator's view rather than the reporter's:
/// the report is the reason it is being looked at. If the event has been
/// purged since, `event_json` is null and the report still stands.
async fn get_event_report(
    State(state): State<AppState>,
    actor: AdminActor,
    Path(report_id): Path<String>,
) -> Result<Json<Value>, MatrixError> {
    let not_found = || MatrixError::new(StatusCode::NOT_FOUND, "M_NOT_FOUND", "no such report");
    let seq: u64 = report_id.parse().map_err(|_| not_found())?;
    let raw = spindle_store::ReadView::get(state.store.as_ref(), &keys::event_report(seq))
        .map_err(|error| MatrixError::internal(&error.to_string()))?
        .ok_or_else(not_found)?;
    let mut record: Value =
        serde_json::from_slice(&raw).map_err(|error| MatrixError::internal(&error.to_string()))?;
    report_room_labels(&state, &actor, &mut record);
    let event = match (record["room_id"].as_str(), record["event_id"].as_str()) {
        (Some(room_id), Some(event_id)) => state.rooms.event(room_id, event_id).ok(),
        _ => None,
    };
    record["event_json"] = event.unwrap_or(Value::Null);
    Ok(Json(record))
}

#[derive(Deserialize)]
struct TokenListQuery {
    valid: Option<bool>,
}

fn tokens(state: &AppState) -> crate::registration_tokens::RegistrationTokens {
    crate::registration_tokens::RegistrationTokens::new(std::sync::Arc::clone(&state.store))
}

fn store_error(error: &spindle_store::StoreError) -> MatrixError {
    MatrixError::internal(&error.to_string())
}

/// `GET /registration_tokens?valid=`
async fn list_registration_tokens(
    State(state): State<AppState>,
    _actor: AdminActor,
    Query(query): Query<TokenListQuery>,
) -> Result<Json<Value>, MatrixError> {
    let list = tokens(&state)
        .list(query.valid)
        .map_err(|error| store_error(&error))?;
    Ok(Json(json!({ "registration_tokens": list })))
}

#[derive(Deserialize)]
struct NewTokenRequest {
    token: Option<String>,
    uses_allowed: Option<u64>,
    expiry_time: Option<u64>,
    length: Option<usize>,
}

/// How a token the store would not create is answered.
fn token_refusal(error: crate::registration_tokens::TokenError) -> MatrixError {
    use crate::registration_tokens::TokenError;
    match error {
        TokenError::InUse | TokenError::Invalid => MatrixError::new(
            StatusCode::BAD_REQUEST,
            "M_INVALID_PARAM",
            error.to_string(),
        ),
        TokenError::Storage(inner) => store_error(&inner),
    }
}

/// `POST /registration_tokens/new`
async fn new_registration_token(
    State(state): State<AppState>,
    actor: AdminActor,
    Json(request): Json<NewTokenRequest>,
) -> Result<Json<Value>, MatrixError> {
    use crate::registration_tokens::DEFAULT_TOKEN_LEN;
    let row = tokens(&state)
        .create(
            request.token,
            request.uses_allowed,
            request.expiry_time,
            request.length.unwrap_or(DEFAULT_TOKEN_LEN),
        )
        .map_err(token_refusal)?;
    audit(
        &state,
        &actor.identity().user_id,
        "registration_token.create",
        &row.token,
        &json!({ "uses_allowed": row.uses_allowed, "expiry_time": row.expiry_time }),
    )?;
    Ok(Json(serde_json::to_value(row).unwrap_or_default()))
}

/// `GET /registration_tokens/{token}`
async fn get_registration_token(
    State(state): State<AppState>,
    _actor: AdminActor,
    Path(token): Path<String>,
) -> Result<Json<Value>, MatrixError> {
    match tokens(&state)
        .get(&token)
        .map_err(|error| store_error(&error))?
    {
        Some(row) => Ok(Json(serde_json::to_value(row).unwrap_or_default())),
        None => Err(no_such_token()),
    }
}

fn no_such_token() -> MatrixError {
    MatrixError::new(
        StatusCode::NOT_FOUND,
        "M_NOT_FOUND",
        "no such registration token",
    )
}

/// One limit of a token update: absent keeps it, `null` clears it.
#[allow(
    clippy::option_option,
    reason = "the shape `RegistrationTokens::update` takes: keep, clear or set"
)]
fn token_bound(request: &Value, field: &str) -> Result<Option<Option<u64>>, MatrixError> {
    match request.get(field) {
        None => Ok(None),
        Some(Value::Null) => Ok(Some(None)),
        Some(value) => value
            .as_u64()
            .map(|n| Some(Some(n)))
            .ok_or_else(|| invalid_param(format!("{field} is a non-negative integer or null"))),
    }
}

/// `PUT /registration_tokens/{token}` with `uses_allowed` and
/// `expiry_time`, each absent to keep, `null` to clear.
async fn update_registration_token(
    State(state): State<AppState>,
    actor: AdminActor,
    Path(token): Path<String>,
    Json(request): Json<Value>,
) -> Result<Json<Value>, MatrixError> {
    let uses_allowed = token_bound(&request, "uses_allowed")?;
    let expiry_time = token_bound(&request, "expiry_time")?;
    let Some(row) = tokens(&state)
        .update(&token, uses_allowed, expiry_time)
        .map_err(|error| store_error(&error))?
    else {
        return Err(no_such_token());
    };
    audit(
        &state,
        &actor.identity().user_id,
        "registration_token.update",
        &token,
        &json!({ "uses_allowed": row.uses_allowed, "expiry_time": row.expiry_time }),
    )?;
    Ok(Json(serde_json::to_value(row).unwrap_or_default()))
}

/// `DELETE /registration_tokens/{token}`
async fn delete_registration_token(
    State(state): State<AppState>,
    actor: AdminActor,
    Path(token): Path<String>,
) -> Result<Json<Value>, MatrixError> {
    if !tokens(&state)
        .delete(&token)
        .map_err(|error| store_error(&error))?
    {
        return Err(no_such_token());
    }
    audit(
        &state,
        &actor.identity().user_id,
        "registration_token.delete",
        &token,
        &json!({}),
    )?;
    Ok(Json(json!({})))
}

/// `GET /registrations/pending` (MSC3866): the accounts that finished
/// registration and wait for an admin, oldest localpart first.
async fn list_pending_registrations(
    State(state): State<AppState>,
    _actor: AdminActor,
) -> Result<Json<Value>, MatrixError> {
    let accounts = Accounts::new(state.store.as_ref(), &state.config.server.name);
    let mut pending = accounts
        .pending_accounts()
        .map_err(|error| MatrixError::internal(&error.to_string()))?;
    pending.sort_by(|a, b| a.localpart.cmp(&b.localpart));
    let list: Vec<Value> = pending
        .iter()
        .map(|account| json!({ "user_id": accounts.user_id(&account.localpart) }))
        .collect();
    Ok(Json(json!({ "pending": list, "total": list.len() })))
}

/// `POST /registrations/pending/{user_id}/approve`
async fn approve_registration(
    State(state): State<AppState>,
    actor: AdminActor,
    Path(user): Path<String>,
) -> Result<Json<Value>, MatrixError> {
    resolve_registration(&state, &actor, &user, false)
}

/// `POST /registrations/pending/{user_id}/reject`: the account is
/// deactivated, which keeps its name taken, as any deactivation does.
async fn reject_registration(
    State(state): State<AppState>,
    actor: AdminActor,
    Path(user): Path<String>,
) -> Result<Json<Value>, MatrixError> {
    resolve_registration(&state, &actor, &user, true)
}

fn resolve_registration(
    state: &AppState,
    actor: &AdminActor,
    user: &str,
    reject: bool,
) -> Result<Json<Value>, MatrixError> {
    let accounts = Accounts::new(state.store.as_ref(), &state.config.server.name);
    let localpart = user
        .strip_prefix('@')
        .and_then(|rest| rest.split_once(':'))
        .map_or(user, |(localpart, _)| localpart);
    let outcome = if reject {
        accounts.reject(localpart)
    } else {
        accounts.approve(localpart)
    }
    .map_err(|error| MatrixError::internal(&error.to_string()))?;
    if outcome != Some(true) {
        return Err(MatrixError::new(
            StatusCode::NOT_FOUND,
            "M_NOT_FOUND",
            "no such pending registration",
        ));
    }
    let user_id = accounts.user_id(localpart);
    audit(
        state,
        &actor.identity().user_id,
        if reject {
            "registration.reject"
        } else {
            "registration.approve"
        },
        &user_id,
        &json!({}),
    )?;
    Ok(Json(json!({ "user_id": user_id })))
}

#[derive(Deserialize)]
struct ServerNoticeRequest {
    user_id: String,
    content: Value,
    #[serde(rename = "type")]
    event_type: Option<String>,
}

/// The event type a notice is sent as, once its content can be sent.
fn notice_type<'a>(content: &Value, event_type: Option<&'a str>) -> Result<&'a str, MatrixError> {
    if !content.is_object() {
        return Err(MatrixError::bad_json("content is an object"));
    }
    Ok(event_type.unwrap_or("m.room.message"))
}

/// `POST /send_server_notice`
///
/// A message from the operator to one user, as a real event in a room
/// this server opens for the two of them (`crate::server_notices`).
async fn send_server_notice(
    State(state): State<AppState>,
    actor: AdminActor,
    Json(request): Json<ServerNoticeRequest>,
) -> Result<Json<Value>, MatrixError> {
    let event_type = notice_type(&request.content, request.event_type.as_deref())?;
    let event_id = crate::server_notices::send(
        &state,
        &crate::server_notices::Notice {
            user_id: &request.user_id,
            content: &request.content,
            event_type,
        },
    )
    .await?;
    audit(
        &state,
        &actor.identity().user_id,
        "server_notice",
        &request.user_id,
        &json!({ "event_id": event_id, "type": event_type }),
    )?;
    Ok(Json(json!({ "event_id": event_id })))
}

fn audit_matches(record: &Value, actor: Option<&str>, action: Option<&str>) -> bool {
    actor.is_none_or(|actor| record["actor"] == actor)
        && action.is_none_or(|action| record["action"] == action)
}

/// One page of the matching audit records, and how many match in all.
fn page_audit(
    records: impl Iterator<Item = Result<Value, MatrixError>>,
    actor: Option<&str>,
    action: Option<&str>,
    from: usize,
    limit: usize,
) -> Result<(Vec<Value>, usize), MatrixError> {
    // As the report list: count every match, hold only the page.
    let mut page: Vec<Value> = Vec::new();
    let mut total = 0_usize;
    for record in records {
        let record = record?;
        if audit_matches(&record, actor, action) {
            total += 1;
            if total > from && page.len() < limit {
                page.push(record);
            }
        }
    }
    Ok((page, total))
}

/// Unlike the report list's, this `next_token` is a string.
fn audit_body(page: &[Value], total: usize, from: usize, limit: usize) -> Value {
    let mut body = json!({ "entries": page, "total": total });
    if from + limit < total {
        body["next_token"] = json!((from + limit).to_string());
    }
    body
}

/// `GET /audit?from&limit&actor&action`
async fn audit_log(
    State(state): State<AppState>,
    _actor: AdminActor,
    Query(query): Query<ListQuery>,
) -> Result<Json<Value>, MatrixError> {
    let prefix = [keys::KEY_SCHEMA_VERSION, keys::Keyspace::AuditLog as u8];
    let limit = query.limit.unwrap_or(100);
    let records = spindle_store::ReadView::scan_prefix(state.store.as_ref(), &prefix)
        .map_err(|error| MatrixError::internal(&error.to_string()))?
        .into_iter()
        .map(|(_, raw)| {
            serde_json::from_slice(&raw).map_err(|error| MatrixError::internal(&error.to_string()))
        });
    let (page, total) = page_audit(
        records,
        query.actor.as_deref(),
        query.action.as_deref(),
        query.from,
        limit,
    )?;
    Ok(Json(audit_body(&page, total, query.from, limit)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cmp::Ordering;

    const SERVER: &str = "example.org";

    fn refusal<T: std::fmt::Debug>(result: Result<T, MatrixError>) -> (StatusCode, String, String) {
        let error = result.expect_err("refused");
        (error.status, error.errcode.to_string(), error.error)
    }

    fn invalid(message: &str) -> (StatusCode, String, String) {
        (
            StatusCode::BAD_REQUEST,
            "M_INVALID_PARAM".to_owned(),
            message.to_owned(),
        )
    }

    fn numbered(count: usize) -> impl Iterator<Item = Result<Value, MatrixError>> {
        (0..count).map(|n| {
            let actor = if n % 2 == 0 { "@even:x" } else { "@odd:x" };
            Ok(json!({ "n": n, "actor": actor, "action": "a" }))
        })
    }

    fn ns(records: &[Value]) -> Vec<u64> {
        records.iter().filter_map(|r| r["n"].as_u64()).collect()
    }

    #[test]
    fn report_page_parameters() {
        assert_eq!(report_params(None, None, None).unwrap(), (0, 100, true));
        assert_eq!(
            report_params(Some(2), Some(0), Some("f")).unwrap(),
            (2, 0, false)
        );
        assert!(report_params(None, None, Some("b")).unwrap().2);
        assert_eq!(
            refusal(report_params(Some(-1), Some(-1), Some("x"))),
            invalid("The start parameter must be a positive integer.")
        );
        assert_eq!(
            refusal(report_params(None, Some(-1), Some("x"))),
            invalid("The limit parameter must be a positive integer.")
        );
        assert_eq!(
            refusal(report_params(None, None, Some("x"))),
            invalid("Unknown direction: x")
        );
    }

    #[test]
    fn report_filter() {
        let record = json!({ "room_id": "!abc:x", "user_id": "@rep:x", "sender": "@bad:x" });
        assert!(report_matches(&record, None, None, None));
        assert!(report_matches(
            &record,
            Some("abc"),
            Some("rep"),
            Some("@bad:x")
        ));
        assert!(!report_matches(&record, Some("zzz"), None, None));
        assert!(!report_matches(&record, None, Some("zzz"), None));
        // The reported user is matched exactly, not by part.
        assert!(!report_matches(&record, None, None, Some("bad")));
        assert!(!report_matches(&json!({}), Some(""), None, None));
    }

    #[test]
    fn report_paging_in_both_directions() {
        let page = |from, limit, newest_first| {
            let even = |r: &Value| r["actor"] == "@even:x";
            let (page, total) =
                page_reports(numbered(10), even, from, limit, newest_first).unwrap();
            (ns(&page), total)
        };
        assert_eq!(page(0, 2, false), (vec![0, 2], 5));
        assert_eq!(page(4, 2, false), (vec![8], 5));
        assert_eq!(page(5, 2, false), (vec![], 5));
        assert_eq!(page(0, 2, true), (vec![8, 6], 5));
        assert_eq!(page(4, 2, true), (vec![0], 5));
        assert_eq!(page(5, 2, true), (vec![], 5));
        assert_eq!(page(0, 0, false), (vec![], 5));
        assert_eq!(page(0, 0, true), (vec![], 5));
    }

    #[test]
    fn report_paging_stops_at_a_bad_record() {
        let records = vec![Ok(json!({})), Err(MatrixError::internal("broken"))];
        assert!(page_reports(records.into_iter(), |_| true, 0, 1, false).is_err());
    }

    #[test]
    fn report_answer_offers_a_numeric_next_token() {
        let body = |from, limit, total| report_body(&[], total, from, limit);
        assert_eq!(body(0, 2, 3)["next_token"], json!(2));
        assert_eq!(body(0, 2, 3)["total"], json!(3));
        assert_eq!(body(0, 2, 3)["event_reports"], json!([]));
        assert!(body(1, 2, 3).get("next_token").is_none());
        assert!(body(0, 0, 3).get("next_token").is_none());
    }

    #[test]
    fn audit_filter_and_paging() {
        let record = json!({ "actor": "@a:x", "action": "purge" });
        assert!(audit_matches(&record, None, None));
        assert!(audit_matches(&record, Some("@a:x"), Some("purge")));
        assert!(!audit_matches(&record, Some("@a"), None));
        assert!(!audit_matches(&record, None, Some("other")));

        let page = |actor, from, limit| {
            let (page, total) = page_audit(numbered(6), actor, None, from, limit).unwrap();
            (ns(&page), total)
        };
        assert_eq!(page(None, 0, 2), (vec![0, 1], 6));
        assert_eq!(page(Some("@odd:x"), 1, 2), (vec![3, 5], 3));
        assert_eq!(page(Some("@odd:x"), 3, 2), (vec![], 3));
        assert_eq!(page(None, 0, 0), (vec![], 6));
        let records = vec![Err(MatrixError::internal("broken"))];
        assert!(page_audit(records.into_iter(), None, None, 0, 1).is_err());
    }

    #[test]
    fn audit_answer_offers_a_string_next_token() {
        let body = |from, limit, total| audit_body(&[], total, from, limit);
        assert_eq!(body(0, 2, 3)["next_token"], json!("2"));
        assert_eq!(body(0, 2, 3)["entries"], json!([]));
        assert_eq!(body(0, 2, 3)["total"], json!(3));
        assert!(body(1, 2, 3).get("next_token").is_none());
        // Unlike the report list, an empty page still points onward.
        assert_eq!(body(0, 0, 3)["next_token"], json!("0"));
    }

    #[test]
    fn purge_takes_exactly_one_cutoff() {
        assert_eq!(purge_cutoff(Some(3), None).unwrap(), PurgeCutoff::Li(3));
        assert_eq!(purge_cutoff(None, Some(4)).unwrap(), PurgeCutoff::Ts(4));
        for (li, ts) in [(None, None), (Some(1), Some(1))] {
            assert_eq!(
                refusal(purge_cutoff(li, ts)),
                invalid("exactly one of before_li, before_ts")
            );
        }
    }

    #[test]
    fn purge_answer_and_audit_detail() {
        let (answer, detail) = purge_report(7, 2, None);
        assert_eq!(answer, json!({ "purged_up_to": 7, "events_purged": 2 }));
        assert_eq!(detail, json!({ "before_li": 7, "events_purged": 2 }));

        let report = crate::rooms::TruncationReport {
            refused: Some("why"),
            floor: 5,
            entries: 1,
            bodies: 2,
            index_rows: 3,
        };
        let (answer, detail) = purge_report(7, 2, Some(&report));
        let truncated = json!({
            "floor": 5,
            "refused": "why",
            "entries_removed": 1,
            "bodies_removed": 2,
            "index_rows_removed": 3,
        });
        assert_eq!(answer["truncated"], truncated);
        assert_eq!(detail["truncated"], truncated);
    }

    #[test]
    fn local_members_are_this_servers() {
        let members = [
            "@a:example.org".to_owned(),
            "@b:other.example.org".to_owned(),
            "@c:elsewhere".to_owned(),
        ];
        assert_eq!(local_members(members.iter(), SERVER), ["@a:example.org"]);
        assert!(local_members(std::iter::empty(), SERVER).is_empty());
    }

    #[test]
    fn replacement_room_owner_must_be_local() {
        assert!(check_new_room_owner(None, SERVER).is_ok());
        assert!(check_new_room_owner(Some("@a:example.org"), SERVER).is_ok());
        for user in ["@a:elsewhere", "a"] {
            assert_eq!(
                refusal(check_new_room_owner(Some(user), SERVER)),
                invalid("new_room_user_id must be a user of this server")
            );
        }
    }

    #[test]
    fn room_admin_grant() {
        let members = [
            "@high:elsewhere".to_owned(),
            "@low:example.org".to_owned(),
            "@mod:example.org".to_owned(),
        ];
        let plan = |levels: &Value, target| plan_room_admin(levels, members.iter(), SERVER, target);
        let levels = json!({ "users": {
            "@high:elsewhere": 100, "@mod:example.org": "75",
        } });
        assert_eq!(
            plan(&levels, "@low:example.org").unwrap(),
            ("@mod:example.org".to_owned(), 75)
        );
        let refused = |result| {
            let (status, errcode, message) = refusal(result);
            assert_eq!(
                (status, errcode.as_str()),
                (StatusCode::BAD_REQUEST, "M_UNKNOWN")
            );
            message
        };
        assert_eq!(
            refused(plan(&levels, "@high:elsewhere")),
            "the user is already at or above the highest local power level"
        );
        assert_eq!(
            refused(plan(&levels, "@mod:example.org")),
            "the user is already at or above the highest local power level"
        );
        let unpowered = "no local user has the power to author m.room.power_levels here";
        assert_eq!(refused(plan(&json!({}), "@x:elsewhere")), unpowered);
        // The event's own level comes before `state_default`.
        let levels = json!({
            "users_default": 10, "state_default": 90,
            "events": { "m.room.power_levels": 10 },
        });
        assert_eq!(
            plan(&levels, "@x:elsewhere").unwrap_err().error.as_str(),
            "the user is already at or above the highest local power level"
        );
        let levels = json!({ "users_default": 10, "state_default": 11 });
        assert_eq!(refused(plan(&levels, "@x:elsewhere")), unpowered);
    }

    fn query(value: Value) -> RoomsQuery {
        serde_json::from_value(value).expect("query")
    }

    #[test]
    fn room_listing_parameters() {
        let params = |value| room_listing_params(&query(value));
        assert_eq!(params(json!({})).unwrap(), (0, 100, "name", true));
        assert_eq!(
            params(json!({ "from": 1, "limit": 2, "order_by": "size", "dir": "b" })).unwrap(),
            (1, 2, "joined_members", true)
        );
        assert_eq!(
            refusal(params(json!({ "from": -1, "limit": -1 }))),
            invalid("Query parameter from must be a non-negative integer.")
        );
        assert_eq!(
            refusal(params(json!({ "limit": -1, "order_by": "x" }))),
            invalid("Query parameter limit must be a non-negative integer.")
        );
        assert_eq!(
            refusal(params(json!({ "order_by": "x", "dir": "x" }))),
            invalid("Unknown value for order_by: x")
        );
        assert_eq!(
            refusal(params(json!({ "dir": "x" }))),
            invalid("Unknown direction: x")
        );
    }

    #[test]
    fn room_listing_filter() {
        let room = json!({
            "name": "The Lounge", "canonical_alias": "#tea:example.org",
            "public": true, "joined_members": 0,
        });
        let matches = |value| {
            let query = query(value);
            let needle = query.search_term.as_deref().map(str::to_lowercase);
            room_matches(&room, "!Id:x", &query, needle.as_deref())
        };
        assert!(matches(json!({})));
        for term in ["lounge", "TEA", "!Id:x"] {
            assert!(matches(json!({ "search_term": term })), "{term}");
        }
        for term in ["!id:x", "example", "coffee"] {
            assert!(!matches(json!({ "search_term": term })), "{term}");
        }
        assert!(matches(
            json!({ "public_rooms": true, "empty_rooms": true })
        ));
        assert!(!matches(json!({ "public_rooms": false })));
        assert!(!matches(json!({ "empty_rooms": false })));
    }

    #[test]
    fn room_listing_sorts_and_pages() {
        let rooms = || {
            vec![
                json!({ "room_id": "!c", "name": null }),
                json!({ "room_id": "!b", "name": "x" }),
                json!({ "room_id": "!a", "name": "x" }),
            ]
        };
        let ids = |body: &Value| -> Vec<String> {
            body["rooms"]
                .as_array()
                .expect("rooms")
                .iter()
                .filter_map(|room| room["room_id"].as_str().map(str::to_owned))
                .collect()
        };
        let first = room_listing_body(rooms(), 0, 2, "name", true);
        assert_eq!(ids(&first), ["!a", "!b"]);
        assert_eq!(first["offset"], json!(0));
        assert_eq!(first["total_rooms"], json!(3));
        assert_eq!(first["next_batch"], json!(2));
        assert!(first.get("prev_batch").is_none());
        let last = room_listing_body(rooms(), 1, 2, "name", true);
        assert_eq!(ids(&last), ["!b", "!c"]);
        assert!(last.get("next_batch").is_none());
        assert_eq!(last["prev_batch"], json!(0));
        let reversed = room_listing_body(rooms(), 0, 3, "name", false);
        assert_eq!(ids(&reversed), ["!c", "!b", "!a"]);
    }

    #[test]
    fn plain_room_helpers() {
        assert!(alias_matches("#Tea:example.org", "tea"));
        assert!(!alias_matches("#tea:example.org", "example"));
        assert!(!alias_matches("tea:example.org", "tea"));
        assert_eq!(room_order("alphabetical"), Some(("name", true)));
        assert_eq!(room_order("size"), Some(("joined_members", false)));
        assert_eq!(room_order("topic"), None);
        assert_eq!(compare_field(&Value::Null, &json!("a")), Ordering::Greater);
        assert_eq!(compare_field(&json!(2), &json!(10)), Ordering::Less);
        assert_eq!(compare_field(&json!("6"), &json!("12")), Ordering::Greater);
        assert!(legal_room_id("!a:x").is_ok());
        for id in ["a:x", "!a"] {
            assert_eq!(
                refusal(legal_room_id(id)),
                invalid(&format!("{id} is not a legal room ID"))
            );
        }
    }

    fn users_query(value: Value) -> UsersQuery {
        serde_json::from_value(value).expect("query")
    }

    #[test]
    fn user_listing_parameters() {
        let params = |value| {
            user_listing_params(&users_query(value))
                .map(|(from, limit, field, ascending)| (from, limit, field.to_owned(), ascending))
        };
        assert_eq!(
            params(json!({})).unwrap(),
            (0, 100, "name".to_owned(), true)
        );
        assert_eq!(
            params(json!({ "from": "1", "limit": 0, "order_by": "admin", "dir": "b" })).unwrap(),
            (1, 0, "admin".to_owned(), false)
        );
        assert_eq!(
            refusal(params(json!({ "from": "-1", "limit": -1 }))),
            invalid("Query parameter from must be a string representing a positive integer.")
        );
        assert_eq!(
            refusal(params(json!({ "limit": -1, "order_by": "x" }))),
            invalid("Query parameter limit must be a positive integer.")
        );
        assert_eq!(
            refusal(params(json!({ "order_by": "x", "dir": "x" }))),
            invalid("Unknown value for order_by: x")
        );
        assert_eq!(
            refusal(params(json!({ "dir": "x" }))),
            invalid("Unknown direction: x")
        );
    }

    #[test]
    fn user_listing_filters() {
        let account: Account =
            serde_json::from_value(json!({ "localpart": "a", "password_hash": "", "admin": true }))
                .expect("account");
        let flags = |value| account_matches(&account, &users_query(value));
        assert!(flags(json!({})));
        assert!(flags(json!({
            "admins": true, "deactivated": false, "locked": false, "suspended": false,
        })));
        for refused in [
            json!({ "admins": false }),
            json!({ "deactivated": true }),
            json!({ "locked": true }),
            json!({ "suspended": true }),
        ] {
            assert!(!flags(refused));
        }

        let user = json!({ "name": "@Ann:x", "displayname": "Bee" });
        assert!(user_matches(&user, None, None));
        assert!(user_matches(&user, Some("ann"), Some("bee")));
        assert!(user_matches(&user, None, Some("ann")));
        // `user_id` does not look at the display name.
        assert!(!user_matches(&user, Some("bee"), None));
        assert!(!user_matches(&user, None, Some("cat")));
    }

    #[test]
    fn user_listing_sorts_and_pages() {
        let users = || {
            vec![
                json!({ "name": "@c", "displayname": null }),
                json!({ "name": "@b", "displayname": "x" }),
                json!({ "name": "@a", "displayname": "x" }),
            ]
        };
        let names = |body: &Value| -> Vec<String> {
            body["users"]
                .as_array()
                .expect("users")
                .iter()
                .filter_map(|user| user["name"].as_str().map(str::to_owned))
                .collect()
        };
        let first = user_listing_body(users(), 0, 2, "displayname", true);
        assert_eq!(names(&first), ["@a", "@b"]);
        assert_eq!(first["total"], json!(3));
        assert_eq!(first["next_token"], json!("2"));
        let last = user_listing_body(users(), 1, 2, "displayname", true);
        assert_eq!(names(&last), ["@b", "@c"]);
        assert!(last.get("next_token").is_none());
        let reversed = user_listing_body(users(), 0, 3, "displayname", false);
        assert_eq!(names(&reversed), ["@c", "@b", "@a"]);
        let empty = user_listing_body(users(), 0, 0, "name", true);
        assert!(empty.get("next_token").is_none());
    }

    #[test]
    fn registration_token_bounds() {
        let request = json!({ "clear": null, "set": 3, "negative": -1, "text": "3" });
        assert_eq!(token_bound(&request, "absent").unwrap(), None);
        assert_eq!(token_bound(&request, "clear").unwrap(), Some(None));
        assert_eq!(token_bound(&request, "set").unwrap(), Some(Some(3)));
        for field in ["negative", "text"] {
            assert_eq!(
                refusal(token_bound(&request, field)),
                invalid(&format!("{field} is a non-negative integer or null"))
            );
        }
    }

    #[test]
    fn registration_token_refusals() {
        use crate::registration_tokens::TokenError;
        for error in [TokenError::InUse, TokenError::Invalid] {
            let message = error.to_string();
            assert_eq!(refusal::<()>(Err(token_refusal(error))), invalid(&message));
        }
    }

    #[test]
    fn state_at_takes_exactly_one_anchor() {
        use crate::rooms::StateAtAnchor;
        let id = || Some("$e".to_owned());
        assert!(matches!(
            state_at_anchor(Some(1), None, None),
            Ok(StateAtAnchor::Li(1))
        ));
        assert!(matches!(
            state_at_anchor(None, Some(2), None),
            Ok(StateAtAnchor::Ts(2))
        ));
        assert!(matches!(
            state_at_anchor(None, None, id()),
            Ok(StateAtAnchor::Event(event)) if event == "$e"
        ));
        for (li, ts, event) in [
            (None, None, None),
            (Some(1), Some(2), None),
            (None, Some(2), id()),
        ] {
            let Err(error) = state_at_anchor(li, ts, event) else {
                panic!("accepted");
            };
            assert_eq!(error.error, "exactly one of li, ts, event_id");
            assert_eq!(error.status, StatusCode::BAD_REQUEST);
        }
    }

    #[test]
    fn timeline_direction_and_answer() {
        assert!(timeline_forward(None).unwrap());
        assert!(timeline_forward(Some("f")).unwrap());
        assert!(!timeline_forward(Some("b")).unwrap());
        assert_eq!(
            refusal(timeline_forward(Some("x"))),
            invalid("dir must be \"f\" or \"b\", not \"x\"")
        );

        let entry = crate::rooms::AdminTimelineEntry {
            li: 4,
            event_id: "$e".to_owned(),
            chain: Some([0xab; 32]),
            json: None,
        };
        let body = timeline_body(vec![entry], Some(5));
        assert_eq!(
            body,
            json!({
                "chunk": [{
                    "li": 4, "event_id": "$e", "chain": "ab".repeat(32),
                    "purged": true, "event": null,
                }],
                "next_token": 5,
            })
        );
        assert_eq!(timeline_body(Vec::new(), None), json!({ "chunk": [] }));
    }

    #[test]
    fn an_admin_may_not_demote_themselves() {
        assert!(check_self_demotion("@a:x", "@a:x", true).is_ok());
        assert!(check_self_demotion("@a:x", "@b:x", false).is_ok());
        assert_eq!(
            refusal(check_self_demotion("@a:x", "@a:x", false)),
            (
                StatusCode::BAD_REQUEST,
                "M_UNKNOWN".to_owned(),
                "You may not demote yourself.".to_owned()
            )
        );
    }

    #[test]
    fn username_grammar() {
        assert_eq!(checked_username("Ann.0_=-/+").unwrap(), "ann.0_=-/+");
        for name in ["", "a b", "@a:x"] {
            assert_eq!(
                refusal(checked_username(name)).1,
                "M_INVALID_USERNAME",
                "{name}"
            );
        }
    }

    #[test]
    fn sfu_switches_on_only_when_configured() {
        assert!(check_sfu_switch(true, true).is_ok());
        assert!(check_sfu_switch(false, false).is_ok());
        assert_eq!(refusal(check_sfu_switch(true, false)).1, "M_UNKNOWN");
    }

    #[test]
    fn server_notice_type() {
        assert_eq!(notice_type(&json!({}), None).unwrap(), "m.room.message");
        assert_eq!(notice_type(&json!({}), Some("t")).unwrap(), "t");
        assert_eq!(refusal(notice_type(&json!("hi"), None)).1, "M_BAD_JSON");
    }

    #[test]
    fn requested_threepids() {
        let wanted = |medium: &str, address: &str| Threepid {
            medium: medium.to_owned(),
            address: address.to_owned(),
        };
        let owner_of = |address: &str| {
            Ok(match address {
                "mine@example.org" => Some("me".to_owned()),
                "theirs@example.org" => Some("them".to_owned()),
                _ => None,
            })
        };
        let check = |threepids: &[Threepid]| verified_threepids("me", threepids, owner_of);
        assert_eq!(
            check(&[
                wanted("email", "mine@example.org"),
                wanted("email", "new@example.org"),
                wanted("email", "new@example.org"),
            ])
            .unwrap(),
            ["mine@example.org", "new@example.org"]
        );
        assert_eq!(
            refusal(check(&[wanted("msisdn", "1")])),
            invalid("only email threepids are supported, not msisdn")
        );
        assert_eq!(
            refusal(check(&[wanted("email", "nonsense")])),
            invalid("not a valid email address")
        );
        assert_eq!(
            refusal(check(&[wanted("email", "theirs@example.org")])).1,
            "M_THREEPID_IN_USE"
        );
    }

    #[test]
    fn external_id_refusals() {
        let answer = |refused| {
            let error = link_refusal(refused);
            (error.status, error.errcode.to_string())
        };
        let invalid_param = (StatusCode::BAD_REQUEST, "M_INVALID_PARAM".to_owned());
        assert_eq!(
            answer(LinkRefusal::UnknownProvider("p".to_owned())),
            invalid_param
        );
        assert_eq!(answer(LinkRefusal::EmptySubject), invalid_param);
        assert_eq!(
            answer(LinkRefusal::Taken),
            (StatusCode::CONFLICT, "M_UNKNOWN".to_owned())
        );
    }
}

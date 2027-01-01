//! End-to-end encryption endpoints: device and cross-signing keys, key
//! backups, and send-to-device messages.

use crate::AppState;
use crate::auth::Authenticated;
use crate::errors::MatrixError;
use crate::routes::{device_list_updates, limit_exceeded};
use crate::user_ids::is_on;
use axum::{Json, Router, extract::State, http::StatusCode, routing::get, routing::post};
use serde::Deserialize;
use serde_json::{Value, json};

/// Keys, key backups and send-to-device.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/_matrix/client/v3/keys/upload", post(upload_keys))
        .route("/_matrix/client/v3/keys/query", post(query_keys))
        .route("/_matrix/client/v3/keys/claim", post(claim_keys))
        .route("/_matrix/client/v3/keys/changes", get(key_changes))
        .route(
            "/_matrix/client/v3/keys/device_signing/upload",
            post(upload_cross_signing),
        )
        .route(
            "/_matrix/client/v3/keys/signatures/upload",
            post(upload_signatures),
        )
        .route(
            "/_matrix/client/v3/room_keys/version",
            post(create_backup_version).get(latest_backup_version),
        )
        .route(
            "/_matrix/client/v3/room_keys/version/{version}",
            get(get_backup_version)
                .put(update_backup_version)
                .delete(delete_backup_version),
        )
        .route(
            "/_matrix/client/v3/room_keys/keys",
            axum::routing::put(put_backup_keys)
                .get(get_backup_keys)
                .delete(delete_backup_keys),
        )
        .route(
            "/_matrix/client/v3/room_keys/keys/{room_id}",
            axum::routing::put(put_backup_room)
                .get(get_backup_room)
                .delete(delete_backup_room),
        )
        .route(
            "/_matrix/client/v3/room_keys/keys/{room_id}/{session_id}",
            axum::routing::put(put_backup_session)
                .get(get_backup_session)
                .delete(delete_backup_session),
        )
        .route(
            "/_matrix/client/v3/sendToDevice/{event_type}/{txn_id}",
            axum::routing::put(send_to_device),
        )
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
// The postfix repetition is the spec's: these are `/keys/upload`'s three
// wire field names, verbatim.
#[allow(clippy::struct_field_names)]
struct UploadKeysRequest {
    device_keys: Option<Value>,
    one_time_keys: Option<serde_json::Map<String, Value>>,
    fallback_keys: Option<serde_json::Map<String, Value>>,
}

/// `POST /_matrix/client/v3/keys/upload`
async fn upload_keys(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    Json(request): Json<UploadKeysRequest>,
) -> Result<Json<Value>, MatrixError> {
    if let Some(device_keys) = &request.device_keys {
        require_own_device_keys(device_keys, &identity.user_id, &identity.device_id)?;
        state
            .devices
            .upload_device_keys(&identity.user_id, &identity.device_id, device_keys)
            .map_err(|error| MatrixError::internal(&error.to_string()))?;
        // Identity keys changing is what "device list changed" means — other
        // users must re-query before encrypting to this user again. One-time
        // and fallback keys are consumables and do not move the watermark.
        let stream_write = state.rooms.reserve_stream_id();
        let seq = stream_write.id();
        state
            .devices
            .mark_device_list_changed(&identity.user_id, seq)
            .map_err(|error| MatrixError::internal(&error.to_string()))?;
        // Anyone long-polling `/sync` should hear about it now, not at the
        // timeout: encrypting to a stale device set is the failure mode.
        state.rooms.wake_sync_waiters();
        // And every server sharing a room with this user, through the
        // outbox, so a peer's clients re-query before encrypting.
        crate::e2ee_federation::announce_device_change(
            &state,
            &identity.user_id,
            &identity.device_id,
            Some(device_keys),
            seq,
        );
    }
    if let Some(fallback_keys) = &request.fallback_keys {
        state
            .devices
            .upload_fallback_keys(&identity.user_id, &identity.device_id, fallback_keys)
            .map_err(|error| MatrixError::internal(&error.to_string()))?;
    }
    let counts = match &request.one_time_keys {
        Some(one_time_keys) => {
            // Counted before the write, against what the device already
            // holds plus what it is sending. A key that re-uses an id it
            // already uploaded is counted twice here; that errs toward
            // refusing at the cap, and a client at the cap has no business
            // uploading more.
            let cap = state.config.limits.one_time_keys_per_device;
            let held = state
                .devices
                .one_time_key_total(&identity.user_id, &identity.device_id)
                .map_err(|error| MatrixError::internal(&error.to_string()))?;
            if held.saturating_add(one_time_keys.len()) > cap {
                return Err(limit_exceeded("one-time keys per device", cap));
            }
            state
                .devices
                .upload_one_time_keys(&identity.user_id, &identity.device_id, one_time_keys)
                .map_err(|error| MatrixError::internal(&error.to_string()))?
        }
        None => state
            .devices
            .one_time_key_counts(&identity.user_id, &identity.device_id)
            .map_err(|error| MatrixError::internal(&error.to_string()))?,
    };
    Ok(Json(json!({ "one_time_key_counts": counts })))
}

/// The claim inside `device_keys` must match the authenticated caller.
/// Accepting a body that names another user or device would let any account
/// plant keys on another's identity, and verification downstream trusts
/// exactly this mapping.
fn require_own_device_keys(
    device_keys: &Value,
    user_id: &str,
    device_id: &str,
) -> Result<(), MatrixError> {
    if device_keys["user_id"].as_str() != Some(user_id)
        || device_keys["device_id"].as_str() != Some(device_id)
    {
        return Err(MatrixError::forbidden(
            "device_keys must belong to the uploading device",
        ));
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
struct QueryKeysRequest {
    device_keys: serde_json::Map<String, Value>,
    /// How long to wait for other servers, in ms: see
    /// [`crate::e2ee_federation::remote_keys_deadline`].
    timeout: Option<Value>,
}

/// `POST /_matrix/client/v3/keys/query`
async fn query_keys(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    Json(request): Json<QueryKeysRequest>,
) -> Result<Json<Value>, MatrixError> {
    let deadline = crate::e2ee_federation::remote_keys_deadline(request.timeout.as_ref());
    let mut device_keys = serde_json::Map::new();
    // A user the store knows nothing about, who exists only through an
    // appservice, gets MSC3984's second chance: the service answers for its
    // own users' keys. Local keys win when present — the store is what this
    // server vouched for.
    let mut from_services = serde_json::Map::new();
    let local = |user_id: &str| is_on(user_id, &state.config.server.name);
    for (user_id, wanted) in &request.device_keys {
        if !local(user_id) {
            continue;
        }
        let all = state
            .devices
            .all_device_keys(user_id)
            .map_err(|error| MatrixError::internal(&error.to_string()))?;
        let narrowed = narrow_device_keys(all, wanted);
        if narrowed.is_empty() && state.appservices.exclusive_claimant(user_id).is_some() {
            from_services.insert(user_id.clone(), wanted.clone());
        }
        device_keys.insert(user_id.clone(), Value::Object(narrowed));
    }
    let mut response = serde_json::Map::new();
    response.insert("device_keys".to_owned(), Value::Object(device_keys));
    response.insert("failures".to_owned(), json!({}));
    // Users elsewhere are asked of their servers, one request per server, and
    // the services of theirs, all at once: neither uses up the other's time.
    let ((), from_services) = tokio::join!(
        crate::e2ee_federation::query_remote_keys(
            &state,
            &request.device_keys,
            deadline,
            &mut response,
        ),
        state.appservices.proxy_key_query(from_services, deadline),
    );
    for (user_id, theirs) in from_services {
        if theirs.is_object() {
            response["device_keys"][user_id] = theirs;
        }
    }
    // Cross-signing keys ride along for every queried user. The
    // user-signing key is the exception: it exists to sign *other people*,
    // which is nobody else's business — only its owner gets it back.
    let mut master_keys = serde_json::Map::new();
    let mut self_signing_keys = serde_json::Map::new();
    let mut user_signing_keys = serde_json::Map::new();
    for user_id in request.device_keys.keys().filter(|user_id| local(user_id)) {
        let fetch = |key_type: &str| {
            state
                .devices
                .cross_signing_key(user_id, key_type)
                .map_err(|error| MatrixError::internal(&error.to_string()))
        };
        if let Some(key) = fetch("master")? {
            master_keys.insert(
                user_id.clone(),
                signatures_visible_to(key, user_id, &identity.user_id),
            );
        }
        if let Some(key) = fetch("self_signing")? {
            self_signing_keys.insert(
                user_id.clone(),
                signatures_visible_to(key, user_id, &identity.user_id),
            );
        }
        if user_id == &identity.user_id
            && let Some(key) = fetch("user_signing")?
        {
            user_signing_keys.insert(user_id.clone(), key);
        }
    }
    for (section, ours) in [
        ("master_keys", master_keys),
        ("self_signing_keys", self_signing_keys),
        ("user_signing_keys", user_signing_keys),
    ] {
        // What other servers said of their own users is there already.
        if let Some(section) = response
            .entry(section)
            .or_insert_with(|| json!({}))
            .as_object_mut()
        {
            section.extend(ours);
        }
    }
    Ok(Json(Value::Object(response)))
}

/// The devices of `all` that `wanted` asks for. An empty list, or anything
/// that is not a list, means every device; a non-empty one narrows.
fn narrow_device_keys(
    all: serde_json::Map<String, Value>,
    wanted: &Value,
) -> serde_json::Map<String, Value> {
    match wanted.as_array() {
        Some(list) if !list.is_empty() => {
            let names: Vec<&str> = list.iter().filter_map(Value::as_str).collect();
            all.into_iter()
                .filter(|(device_id, _)| names.contains(&device_id.as_str()))
                .collect()
        }
        _ => all,
    }
}

#[derive(Debug, Deserialize)]
struct ClaimKeysRequest {
    one_time_keys: serde_json::Map<String, Value>,
    /// As [`QueryKeysRequest::timeout`].
    timeout: Option<Value>,
}

/// `POST /_matrix/client/v3/keys/claim`
async fn claim_keys(
    State(state): State<AppState>,
    Authenticated(_identity): Authenticated,
    Json(request): Json<ClaimKeysRequest>,
) -> Result<Json<Value>, MatrixError> {
    let deadline = crate::e2ee_federation::remote_keys_deadline(request.timeout.as_ref());
    let mut claimed = serde_json::Map::new();
    let mut failures = serde_json::Map::new();
    let elsewhere = crate::e2ee_federation::claim_remote_keys(
        &state,
        &request.one_time_keys,
        deadline,
        &mut claimed,
        &mut failures,
    );
    let here = claim_here(&state, &request.one_time_keys, deadline);
    // At once, so that a silent server does not use up a service's time.
    let ((), local) = tokio::join!(elsewhere, here);
    let local = local?;
    claimed.extend(local);
    Ok(Json(
        json!({ "one_time_keys": claimed, "failures": failures }),
    ))
}

/// Claim keys for this server's users: from the store, and what it has none
/// of from the services the users belong to.
async fn claim_here(
    state: &AppState,
    requested: &serde_json::Map<String, Value>,
    deadline: tokio::time::Instant,
) -> Result<serde_json::Map<String, Value>, MatrixError> {
    let mut local = crate::e2ee_federation::claim_local(state, requested)?;
    // A device with none left is simply absent from the response, which is
    // the spec's shape: absence says "no key", and the caller falls back to
    // the fallback key or fails the session. Unless the user exists only
    // through an appservice — then MSC3983 gives that service the chance to
    // hand over a key directly, because its key store is the real one.
    let mut missing = serde_json::Map::new();
    for (user_id, devices) in requested {
        if !is_on(user_id, &state.config.server.name)
            || state.appservices.exclusive_claimant(user_id).is_none()
        {
            continue;
        }
        let held = local.get(user_id);
        let wanted: serde_json::Map<String, Value> = devices
            .as_object()
            .into_iter()
            .flatten()
            .filter(|(device_id, algorithm)| {
                algorithm.is_string()
                    && held.is_none_or(|keys| keys.get(device_id.as_str()).is_none())
            })
            .map(|(device_id, algorithm)| (device_id.clone(), json!([algorithm])))
            .collect();
        if !wanted.is_empty() {
            missing.insert(user_id.clone(), Value::Object(wanted));
        }
    }
    let answer = state
        .appservices
        .proxy_otk_claim(missing.clone(), deadline)
        .await;
    for (user_id, wanted) in &missing {
        for device_id in wanted.as_object().into_iter().flatten().map(|(id, _)| id) {
            let keys = answer
                .get(user_id)
                .and_then(|devices| devices[device_id].as_object());
            if let Some(keys) = keys
                && !keys.is_empty()
            {
                local.entry(user_id).or_insert_with(|| json!({}))[device_id] =
                    Value::Object(keys.clone());
            }
        }
    }
    Ok(local)
}

#[derive(Debug, Deserialize)]
struct KeyChangesQuery {
    from: String,
    to: String,
}

/// `GET /_matrix/client/v3/keys/changes`
///
/// The catch-up form of `device_lists.changed`: a client that was offline
/// asks for the window between the token it went to sleep on and the token
/// its first sync just returned. Same computation, same visibility rule —
/// only the window is caller-chosen.
async fn key_changes(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Query(query): axum::extract::Query<KeyChangesQuery>,
) -> Result<axum::response::Response, MatrixError> {
    let from = resume_position(&query.from)?.unwrap_or(0);
    let to = resume_position(&query.to)?.unwrap_or_else(|| state.rooms.stream_position());
    let reads = state.reads.of(&identity.user_id);
    reads
        .answer(move || {
            let updates = device_list_updates(&state, &identity, from, to, None)?;
            Ok(json!({ "changed": updates.changed, "left": updates.left }))
        })
        .await
}

/// The stream position that a `from` or `to` of `/keys/changes` names.
///
/// A Synapse token from before the migration is a point this server cannot
/// place, so it is `None`: as `from` it widens the window to everything,
/// which costs the client a few key downloads and loses no change; as `to`
/// it is now (#568).
///
/// MSC4543 lets either end be a sliding-sync `pos` (`s{stream}.{number}`),
/// which names the same stream; a token that is neither is `M_UNKNOWN_POS`,
/// the error a client answers by dropping the token.
fn resume_position(token: &str) -> Result<Option<u64>, MatrixError> {
    let stream = match token.split_once('.') {
        Some((stream, number)) if number.parse::<u64>().is_ok() => stream,
        _ => token,
    };
    let resume = crate::tokens::Sync::resume(Some(stream)).map_err(|error| {
        MatrixError::new(StatusCode::BAD_REQUEST, "M_UNKNOWN_POS", error.to_string())
    })?;
    Ok(resume.position())
}

// The postfix repetition is the spec's: these are the endpoint's three wire
// field names, verbatim.
#[allow(clippy::struct_field_names)]
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct CrossSigningUpload {
    auth: Option<Value>,
    master_key: Option<Value>,
    self_signing_key: Option<Value>,
    user_signing_key: Option<Value>,
}

/// Every uploaded cross-signing key must name the caller.
fn require_own_signing_keys<'a>(
    keys: impl IntoIterator<Item = &'a Value>,
    user_id: &str,
) -> Result<(), MatrixError> {
    if keys
        .into_iter()
        .any(|key| key["user_id"].as_str() != Some(user_id))
    {
        return Err(MatrixError::forbidden(
            "cross-signing keys must belong to the uploading user",
        ));
    }
    Ok(())
}

/// Whether `upload` replaces the `current` key with different `keys`.
fn replaces_key(current: Option<&Value>, upload: &Value) -> bool {
    current.is_some_and(|current| current["keys"] != upload["keys"])
}

/// `POST /_matrix/client/v3/keys/device_signing/upload`
async fn upload_cross_signing(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    headers: axum::http::HeaderMap,
    Json(request): Json<CrossSigningUpload>,
) -> Result<axum::response::Response, MatrixError> {
    use axum::response::IntoResponse;
    let uploads = [
        ("master", &request.master_key),
        ("self_signing", &request.self_signing_key),
        ("user_signing", &request.user_signing_key),
    ];
    // Validate ownership before any UIA stage is spent: the body's claim
    // must match the authenticated caller, or any account could plant a
    // master key on another's identity and own every verification derived
    // from it. Checking here also means a malformed body does not consume
    // a provider approval (MSC4312) the user would have to re-obtain.
    require_own_signing_keys(
        uploads.iter().filter_map(|(_, key)| key.as_ref()),
        &identity.user_id,
    )?;
    // Planting keys on a user with none is free; replacing keys that exist
    // is the step a stolen token must not be enough for, so it needs UIA.
    let mut replaces = false;
    for (key_type, key) in uploads {
        let Some(key) = key else { continue };
        let current = state
            .devices
            .cross_signing_key(&identity.user_id, key_type)
            .map_err(|error| MatrixError::internal(&error.to_string()))?;
        replaces |= replaces_key(current.as_ref(), key);
    }
    if replaces {
        let manages = crate::routes::appservice_of(&state, &headers)
            .is_some_and(|registration| registration.device_management);
        if state.delegated.is_some() && !manages {
            // MSC4312: the stage completes once the provider has approved.
            let flow_stages = ["m.oauth", "org.matrix.cross_signing_reset"];
            let completed = request.auth.as_ref().is_some_and(|auth| {
                auth["session"].is_string()
                    && auth["type"]
                        .as_str()
                        .is_some_and(|stage| flow_stages.contains(&stage))
            }) && state.devices.take_cross_signing_reset(&identity.user_id);
            if !completed {
                let params = json!({ "url": crate::account::management_uri(&state) });
                return Ok((
                    StatusCode::UNAUTHORIZED,
                    Json(json!({
                        "session": "cross_signing_reset",
                        "flows": flow_stages.map(|stage| json!({ "stages": [stage] })),
                        "params": { "m.oauth": params, "org.matrix.cross_signing_reset": params },
                    })),
                )
                    .into_response());
            }
        } else if !manages && crate::oidc::provider(&state).is_ok() {
            // Built-in provider (MSC4312): the user may approve on its
            // account page instead of typing the password, so the OAuth
            // stages sit beside the password one.
            let oauth_stages = ["m.oauth", "org.matrix.cross_signing_reset"];
            let oauth_attempt = request.auth.as_ref().is_some_and(|auth| {
                auth["session"].is_string()
                    && auth["type"]
                        .as_str()
                        .is_some_and(|stage| oauth_stages.contains(&stage))
            });
            if oauth_attempt {
                if !state.devices.take_cross_signing_reset(&identity.user_id) {
                    return Ok(builtin_reset_challenge(&state, None).into_response());
                }
            } else if !state.password_login_enabled() {
                // The approval page is the way through, so a password
                // attempt gets the challenge that names it, not a refusal.
                return Ok(builtin_reset_challenge(&state, None).into_response());
            } else if let Some(challenge) = crate::routes::password_uia(
                &state,
                &crate::routes::localpart_of(&identity.user_id),
                &headers,
                request.auth.as_ref(),
                "cross_signing_reset",
            )? {
                return Ok(builtin_reset_challenge(&state, Some(&challenge.0)).into_response());
            }
        } else if let Some(challenge) = crate::routes::password_uia(
            &state,
            &crate::routes::localpart_of(&identity.user_id),
            &headers,
            request.auth.as_ref(),
            "cross_signing_reset",
        )? {
            return Ok((StatusCode::UNAUTHORIZED, challenge).into_response());
        }
    }
    for (key_type, key) in uploads {
        let Some(key) = key else { continue };
        state
            .devices
            .upload_cross_signing(&identity.user_id, key_type, key)
            .map_err(|error| MatrixError::internal(&error.to_string()))?;
    }
    // New cross-signing keys are a device-list change: peers must re-query
    // before they can trust (or distrust) the new signing tree.
    let stream_write = state.rooms.reserve_stream_id();
    let seq = stream_write.id();
    state
        .devices
        .mark_device_list_changed(&identity.user_id, seq)
        .map_err(|error| MatrixError::internal(&error.to_string()))?;
    state.rooms.wake_sync_waiters();
    crate::e2ee_federation::announce_signing_keys(&state, &identity.user_id);
    Ok(Json(json!({})).into_response())
}

/// The 401 for a replacement under the built-in provider: the password
/// flow `password_uia` offers (while passwords are on), plus the two OAuth
/// stages that complete once the user approves on the account page.
fn builtin_reset_challenge(
    state: &AppState,
    password: Option<&Value>,
) -> (StatusCode, Json<Value>) {
    let session = password
        .as_ref()
        .and_then(|challenge| challenge["session"].as_str())
        .unwrap_or("cross_signing_reset")
        .to_owned();
    let params = json!({ "url": crate::account::management_uri(state) });
    let mut flows = vec![
        json!({ "stages": ["m.oauth"] }),
        json!({ "stages": ["org.matrix.cross_signing_reset"] }),
    ];
    if state.password_login_enabled() {
        flows.insert(0, json!({ "stages": ["m.login.password"] }));
    }
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({
            "session": session,
            "flows": flows,
            "params": { "m.oauth": params, "org.matrix.cross_signing_reset": params },
        })),
    )
}

/// `POST /_matrix/client/v3/keys/signatures/upload`
async fn upload_signatures(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    Json(request): Json<serde_json::Map<String, Value>>,
) -> Result<Json<Value>, MatrixError> {
    let mut failures = serde_json::Map::new();
    let mut signed_users = std::collections::BTreeSet::new();
    // The caller's own devices whose stored keys gained or changed a
    // signature, with the keys as they now read.
    let mut resigned = Vec::new();
    for (user_id, targets) in &request {
        let Some(targets) = targets.as_object() else {
            continue;
        };
        for (target, signed) in targets {
            let held = |state: &AppState| {
                state
                    .devices
                    .device_keys(user_id, target)
                    .map_err(|error| MatrixError::internal(&error.to_string()))
            };
            let own = user_id == &identity.user_id;
            let before = if own { held(&state)? } else { None };
            let added = state
                .devices
                .add_signatures(&identity.user_id, user_id, target, signed)
                .map_err(|error| MatrixError::internal(&error.to_string()))?;
            if added {
                signed_users.insert(user_id.clone());
                if let Some(before) = before
                    && let Some(after) = held(&state)?
                    && after != before
                {
                    resigned.push((target.clone(), after));
                }
            }
            if !added {
                add_signature_failure(&mut failures, user_id, target);
            }
        }
    }
    // A new signature is a device-list change for the user whose key
    // carries it. Without this the signer's own client never hears that
    // its signature landed: it re-queries a user's keys only when a sync
    // names them in `device_lists.changed`, and until it does the identity
    // it just verified stays unverified in its own store.
    for user_id in &signed_users {
        let stream_write = state.rooms.reserve_stream_id();
        let seq = stream_write.id();
        state
            .devices
            .mark_device_list_changed(user_id, seq)
            .map_err(|error| MatrixError::internal(&error.to_string()))?;
        if user_id == &identity.user_id {
            crate::e2ee_federation::announce_signing_keys(&state, user_id);
            // A peer holds the device keys as they were last announced,
            // usually unsigned from login, and a signing-key update does
            // not make it fetch them again. Without this it treats a
            // verified device as unverified and drops what it sends.
            for (device_id, keys) in &resigned {
                crate::e2ee_federation::announce_device_change(
                    &state,
                    user_id,
                    device_id,
                    Some(keys),
                    seq,
                );
            }
        }
    }
    if !signed_users.is_empty() {
        state.rooms.wake_sync_waiters();
    }
    Ok(Json(json!({ "failures": failures })))
}

/// The spec's failure shape: per-target errors, not a failed request — the
/// other signatures in the batch still landed.
fn add_signature_failure(
    failures: &mut serde_json::Map<String, Value>,
    user_id: &str,
    target: &str,
) {
    failures
        .entry(user_id.to_owned())
        .or_insert_with(|| Value::Object(serde_json::Map::new()))
        .as_object_mut()
        .expect("just inserted an object")
        .insert(
            target.to_owned(),
            json!({ "errcode": "M_NOT_FOUND", "error": "no such key" }),
        );
}

/// A key as `viewer` may see it: signatures by anyone other than the
/// key's owner or the viewer are dropped. A user-signing signature is the
/// signer's private opinion of who they have verified; the spec has the
/// server return it to the signer alone.
fn signatures_visible_to(mut key: Value, owner: &str, viewer: &str) -> Value {
    if let Some(signatures) = key["signatures"].as_object_mut() {
        signatures.retain(|signer, _| signer == owner || signer == viewer);
    }
    key
}

/// The API's version is a string; storage counts. Anything non-numeric can
/// name no stored version, and "no such version" is 404 territory.
fn parse_backup_version(version: &str) -> Result<u64, MatrixError> {
    version.parse::<u64>().map_err(|_| no_such_version(version))
}

fn no_such_version(version: impl std::fmt::Display) -> MatrixError {
    MatrixError::new(
        StatusCode::NOT_FOUND,
        "M_NOT_FOUND",
        format!("no backup version {version}"),
    )
}

/// Same algorithm only: changing the algorithm mid-version would leave a
/// backup whose entries no one recipe decrypts. A new algorithm is a new
/// version.
fn require_same_algorithm(existing: &str, requested: &str) -> Result<(), MatrixError> {
    if requested != existing {
        return Err(MatrixError::bad_json(
            "the algorithm of an existing backup cannot change".to_owned(),
        ));
    }
    Ok(())
}

fn backup_version_body(info: &crate::backups::VersionInfo) -> Value {
    json!({
        "algorithm": info.algorithm,
        "auth_data": info.auth_data,
        "count": info.count,
        "etag": info.etag.to_string(),
        "version": info.version.to_string(),
    })
}

fn backup_error(error: &spindle_store::StoreError) -> MatrixError {
    MatrixError::internal(&error.to_string())
}

#[derive(Debug, Deserialize)]
struct CreateBackupRequest {
    algorithm: String,
    auth_data: Value,
}

/// `POST /_matrix/client/v3/room_keys/version`
async fn create_backup_version(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    Json(request): Json<CreateBackupRequest>,
) -> Result<Json<Value>, MatrixError> {
    let version = state
        .backups
        .create_version(&identity.user_id, &request.algorithm, &request.auth_data)
        .map_err(|error| backup_error(&error))?;
    Ok(Json(json!({ "version": version.to_string() })))
}

/// `GET /_matrix/client/v3/room_keys/version`
async fn latest_backup_version(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
) -> Result<Json<Value>, MatrixError> {
    let Some(info) = state
        .backups
        .latest_version(&identity.user_id)
        .map_err(|error| backup_error(&error))?
    else {
        return Err(MatrixError::new(
            StatusCode::NOT_FOUND,
            "M_NOT_FOUND",
            "no backup exists".to_owned(),
        ));
    };
    Ok(Json(backup_version_body(&info)))
}

/// `GET /_matrix/client/v3/room_keys/version/{version}`
async fn get_backup_version(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path(version): axum::extract::Path<String>,
) -> Result<Json<Value>, MatrixError> {
    let version = parse_backup_version(&version)?;
    let Some(info) = state
        .backups
        .version(&identity.user_id, version)
        .map_err(|error| backup_error(&error))?
    else {
        return Err(no_such_version(version));
    };
    Ok(Json(backup_version_body(&info)))
}

/// `PUT /_matrix/client/v3/room_keys/version/{version}`
async fn update_backup_version(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path(version): axum::extract::Path<String>,
    Json(request): Json<CreateBackupRequest>,
) -> Result<Json<Value>, MatrixError> {
    let version = parse_backup_version(&version)?;
    let Some(info) = state
        .backups
        .version(&identity.user_id, version)
        .map_err(|error| backup_error(&error))?
    else {
        return Err(no_such_version(version));
    };
    require_same_algorithm(&info.algorithm, &request.algorithm)?;
    state
        .backups
        .update_version(
            &identity.user_id,
            version,
            &request.algorithm,
            &request.auth_data,
        )
        .map_err(|error| backup_error(&error))?;
    Ok(Json(json!({})))
}

/// `DELETE /_matrix/client/v3/room_keys/version/{version}`
async fn delete_backup_version(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path(version): axum::extract::Path<String>,
) -> Result<Json<Value>, MatrixError> {
    let version = parse_backup_version(&version)?;
    state
        .backups
        .delete_version(&identity.user_id, version)
        .map_err(|error| backup_error(&error))?;
    // Deleting the already-deleted succeeds quietly: the state the caller
    // asked for is the state that holds.
    Ok(Json(json!({})))
}

#[derive(Debug, Deserialize)]
struct BackupQuery {
    version: String,
}

/// Reads may name any *live* version; a deleted or never-created one is 404.
///
/// Returning an empty backup instead would be worse than the error: a
/// restoring client would conclude its history is simply gone.
fn require_live_version(
    state: &AppState,
    user_id: &str,
    requested: &str,
) -> Result<u64, MatrixError> {
    let version = parse_backup_version(requested)?;
    let live = state
        .backups
        .is_live(user_id, version)
        .map_err(|error| backup_error(&error))?;
    if !live {
        return Err(no_such_version(version));
    }
    Ok(version)
}

/// The version every write must name: the *current* one.
///
/// A client writing to an old version is a client that missed a reset —
/// its recovery key no longer opens the live backup, and accepting the
/// write would strand those keys where no restore will look. 403 with the
/// current version is the spec's way of saying "re-fetch and re-encrypt".
fn require_current_version(
    state: &AppState,
    user_id: &str,
    requested: &str,
) -> Result<u64, MatrixError> {
    let requested = parse_backup_version(requested)?;
    let current = state
        .backups
        .latest_version_number(user_id)
        .map_err(|error| backup_error(&error))?
        .ok_or_else(|| {
            MatrixError::new(
                StatusCode::NOT_FOUND,
                "M_NOT_FOUND",
                "no backup exists".to_owned(),
            )
        })?;
    require_named_version(requested, current)?;
    Ok(requested)
}

/// Whether the version a write names is the `current` one.
fn require_named_version(requested: u64, current: u64) -> Result<(), MatrixError> {
    if requested != current {
        return Err(MatrixError::new(
            StatusCode::FORBIDDEN,
            "M_WRONG_ROOM_KEYS_VERSION",
            format!("the current backup version is {current}"),
        ));
    }
    Ok(())
}

fn backup_summary(state: &AppState, user_id: &str, version: u64) -> Result<Value, MatrixError> {
    let info = state
        .backups
        .version(user_id, version)
        .map_err(|error| backup_error(&error))?
        .ok_or_else(|| MatrixError::internal("backup vanished mid-request"))?;
    Ok(json!({ "etag": info.etag.to_string(), "count": info.count }))
}

/// `PUT /_matrix/client/v3/room_keys/keys`
async fn put_backup_keys(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Query(query): axum::extract::Query<BackupQuery>,
    Json(request): Json<Value>,
) -> Result<Json<Value>, MatrixError> {
    let version = require_current_version(&state, &identity.user_id, &query.version)?;
    if let Some(rooms) = request["rooms"].as_object() {
        for (room_id, room) in rooms {
            store_backup_room(&state, &identity.user_id, version, room_id, room)?;
        }
    }
    Ok(Json(backup_summary(&state, &identity.user_id, version)?))
}

fn store_backup_room(
    state: &AppState,
    user_id: &str,
    version: u64,
    room_id: &str,
    room: &Value,
) -> Result<(), MatrixError> {
    if let Some(sessions) = room["sessions"].as_object() {
        for (session_id, data) in sessions {
            state
                .backups
                .put_key(user_id, version, room_id, session_id, data)
                .map_err(|error| backup_error(&error))?;
        }
    }
    Ok(())
}

/// `GET /_matrix/client/v3/room_keys/keys`
async fn get_backup_keys(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Query(query): axum::extract::Query<BackupQuery>,
) -> Result<axum::response::Response, MatrixError> {
    let reads = state.reads.of(&identity.user_id);
    reads
        .answer(move || {
            let version = require_live_version(&state, &identity.user_id, &query.version)?;
            let rooms = state
                .backups
                .keys(&identity.user_id, version)
                .map_err(|error| backup_error(&error))?;
            Ok(json!({ "rooms": rooms }))
        })
        .await
}

/// `PUT /_matrix/client/v3/room_keys/keys/{room_id}`
async fn put_backup_room(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path(room_id): axum::extract::Path<String>,
    axum::extract::Query(query): axum::extract::Query<BackupQuery>,
    Json(request): Json<Value>,
) -> Result<Json<Value>, MatrixError> {
    let version = require_current_version(&state, &identity.user_id, &query.version)?;
    store_backup_room(&state, &identity.user_id, version, &room_id, &request)?;
    Ok(Json(backup_summary(&state, &identity.user_id, version)?))
}

/// `GET /_matrix/client/v3/room_keys/keys/{room_id}`
async fn get_backup_room(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path(room_id): axum::extract::Path<String>,
    axum::extract::Query(query): axum::extract::Query<BackupQuery>,
) -> Result<axum::response::Response, MatrixError> {
    let reads = state.reads.of(&identity.user_id);
    reads
        .answer(move || {
            let version = require_live_version(&state, &identity.user_id, &query.version)?;
            let sessions = state
                .backups
                .room_sessions(&identity.user_id, version, &room_id)
                .map_err(|error| backup_error(&error))?;
            Ok(json!({ "sessions": sessions }))
        })
        .await
}

/// `PUT /_matrix/client/v3/room_keys/keys/{room_id}/{session_id}`
async fn put_backup_session(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path((room_id, session_id)): axum::extract::Path<(String, String)>,
    axum::extract::Query(query): axum::extract::Query<BackupQuery>,
    Json(data): Json<Value>,
) -> Result<Json<Value>, MatrixError> {
    let version = require_current_version(&state, &identity.user_id, &query.version)?;
    state
        .backups
        .put_key(&identity.user_id, version, &room_id, &session_id, &data)
        .map_err(|error| backup_error(&error))?;
    Ok(Json(backup_summary(&state, &identity.user_id, version)?))
}

/// The shared body of the three DELETE granularities.
///
/// Deletes go through the current-version rule like writes do: a client
/// deleting from a superseded version thinks it is trimming the live
/// backup, and quietly deleting somewhere else would let it believe it did.
fn delete_backup(
    state: &AppState,
    user_id: &str,
    requested: &str,
    room_id: Option<&str>,
    session_id: Option<&str>,
) -> Result<Json<Value>, MatrixError> {
    let version = require_current_version(state, user_id, requested)?;
    state
        .backups
        .delete_keys(user_id, version, room_id, session_id)
        .map_err(|error| backup_error(&error))?;
    Ok(Json(backup_summary(state, user_id, version)?))
}

/// `DELETE /_matrix/client/v3/room_keys/keys`
async fn delete_backup_keys(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Query(query): axum::extract::Query<BackupQuery>,
) -> Result<Json<Value>, MatrixError> {
    delete_backup(&state, &identity.user_id, &query.version, None, None)
}

/// `DELETE /_matrix/client/v3/room_keys/keys/{room_id}`
async fn delete_backup_room(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path(room_id): axum::extract::Path<String>,
    axum::extract::Query(query): axum::extract::Query<BackupQuery>,
) -> Result<Json<Value>, MatrixError> {
    delete_backup(
        &state,
        &identity.user_id,
        &query.version,
        Some(&room_id),
        None,
    )
}

/// `DELETE /_matrix/client/v3/room_keys/keys/{room_id}/{session_id}`
async fn delete_backup_session(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path((room_id, session_id)): axum::extract::Path<(String, String)>,
    axum::extract::Query(query): axum::extract::Query<BackupQuery>,
) -> Result<Json<Value>, MatrixError> {
    delete_backup(
        &state,
        &identity.user_id,
        &query.version,
        Some(&room_id),
        Some(&session_id),
    )
}

/// `GET /_matrix/client/v3/room_keys/keys/{room_id}/{session_id}`
async fn get_backup_session(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path((room_id, session_id)): axum::extract::Path<(String, String)>,
    axum::extract::Query(query): axum::extract::Query<BackupQuery>,
) -> Result<Json<Value>, MatrixError> {
    let version = require_live_version(&state, &identity.user_id, &query.version)?;
    let session = state
        .backups
        .session(&identity.user_id, version, &room_id, &session_id)
        .map_err(|error| backup_error(&error))?;
    Ok(Json(require_session(session)?))
}

fn require_session(session: Option<Value>) -> Result<Value, MatrixError> {
    session.ok_or_else(|| {
        MatrixError::new(
            StatusCode::NOT_FOUND,
            "M_NOT_FOUND",
            "no such session in the backup".to_owned(),
        )
    })
}

#[derive(Debug, Deserialize)]
struct SendToDeviceRequest {
    messages: serde_json::Map<String, Value>,
}

/// `PUT /_matrix/client/v3/sendToDevice/{event_type}/{txn_id}`
async fn send_to_device(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path((event_type, txn_id)): axum::extract::Path<(String, String)>,
    Json(request): Json<SendToDeviceRequest>,
) -> Result<Json<Value>, MatrixError> {
    // Same replay table as /send: a retried batch must not deliver twice.
    // The stored value is unused here — presence is the answer.
    let txn_key = spindle_core::keys::transaction(
        &identity.user_id,
        &identity.device_id,
        &format!("to-device/{txn_id}"),
    );
    if let Ok(Some(_)) = spindle_store::ReadView::get(state.store.as_ref(), &txn_key) {
        return Ok(Json(json!({})));
    }

    // Recipients on other servers go out as one EDU per server.
    crate::e2ee_federation::queue_remote_to_device(
        &state,
        &identity.user_id,
        &event_type,
        &txn_id,
        &request.messages,
    );
    // Hold publication through the batch, so its N recipients need one
    // sync wake rather than N complete response assemblies. Each message
    // still has its own id, including wildcard/explicit-device overlaps.
    let mut batch_write = None;
    for (target_user, per_device) in &request.messages {
        if !is_on(target_user, &state.config.server.name) {
            continue;
        }
        let Some(per_device) = per_device.as_object() else {
            continue;
        };
        for (target_device, content) in per_device {
            let devices: Vec<String> = if target_device == "*" {
                state
                    .devices
                    .all_device_keys(target_user)
                    .map_err(|error| MatrixError::internal(&error.to_string()))?
                    .keys()
                    .cloned()
                    .collect()
            } else {
                vec![target_device.clone()]
            };
            // A device that does not exist has no reader, so its rows
            // would never be deleted. Dropped, as the same message from
            // another server is.
            let devices = devices.into_iter().filter(|device_id| {
                crate::e2ee_federation::device_takes_mail(&state, target_user, device_id)
            });
            for device_id in devices {
                batch_write.get_or_insert_with(|| state.rooms.reserve_stream_id());
                let stream_write = state.rooms.reserve_stream_id();
                let seq = stream_write.id();
                let message = json!({
                    "type": event_type,
                    "sender": identity.user_id,
                    "content": content,
                });
                state
                    .devices
                    .queue_to_device_capped(
                        target_user,
                        &device_id,
                        seq,
                        &message,
                        state.config.limits.to_device_per_device,
                        &state.config.server.name,
                    )
                    .map_err(|error| MatrixError::internal(&error.to_string()))?;
            }
        }
    }
    spindle_store::Store::put(state.store.as_ref(), &txn_key, b"")
        .map_err(|error| MatrixError::internal(&error.to_string()))?;
    // A recipient may be blocked in a long-poll right now, and a to-device
    // message lands in no room, so nothing else would wake them.
    state.rooms.wake_sync_waiters();
    Ok(Json(json!({})))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALICE: &str = "@alice:example.org";

    fn refusal<T: std::fmt::Debug>(
        result: Result<T, MatrixError>,
    ) -> (StatusCode, &'static str, String) {
        let error = result.expect_err("refused");
        (error.status, error.errcode, error.error)
    }

    fn not_found(message: &str) -> (StatusCode, &'static str, String) {
        (StatusCode::NOT_FOUND, "M_NOT_FOUND", message.to_owned())
    }

    #[test]
    fn device_keys_must_name_the_uploading_device() {
        let keys = |user: &str, device: &str| json!({ "user_id": user, "device_id": device });
        assert!(require_own_device_keys(&keys(ALICE, "D"), ALICE, "D").is_ok());
        for other in [
            keys("@bob:example.org", "D"),
            keys(ALICE, "E"),
            json!({ "user_id": ALICE }),
            json!({ "device_id": "D" }),
        ] {
            assert_eq!(
                refusal(require_own_device_keys(&other, ALICE, "D")),
                (
                    StatusCode::FORBIDDEN,
                    "M_FORBIDDEN",
                    "device_keys must belong to the uploading device".to_owned()
                )
            );
        }
    }

    #[test]
    fn every_cross_signing_key_must_name_the_caller() {
        let own = json!({ "user_id": ALICE });
        let other = json!({ "user_id": "@bob:example.org" });
        assert!(require_own_signing_keys([], ALICE).is_ok());
        assert!(require_own_signing_keys([&own, &own], ALICE).is_ok());
        for bad in [&other, &json!({})] {
            assert_eq!(
                refusal(require_own_signing_keys([&own, bad], ALICE)),
                (
                    StatusCode::FORBIDDEN,
                    "M_FORBIDDEN",
                    "cross-signing keys must belong to the uploading user".to_owned()
                )
            );
        }
    }

    #[test]
    fn only_different_keys_replace_an_existing_key() {
        let held = json!({ "keys": { "ed25519:a": "a" }, "signatures": {} });
        let same = json!({ "keys": { "ed25519:a": "a" } });
        let new = json!({ "keys": { "ed25519:b": "b" } });
        assert!(!replaces_key(None, &new));
        assert!(!replaces_key(Some(&held), &same));
        assert!(replaces_key(Some(&held), &new));
    }

    #[test]
    fn a_wanted_list_narrows_the_devices() {
        let all: serde_json::Map<String, Value> =
            [("A".to_owned(), json!(1)), ("B".to_owned(), json!(2))]
                .into_iter()
                .collect();
        for every in [json!([]), json!(null), json!("A"), json!({ "A": 1 })] {
            assert_eq!(narrow_device_keys(all.clone(), &every), all);
        }
        assert_eq!(
            Value::Object(narrow_device_keys(all.clone(), &json!(["B", "C", 3]))),
            json!({ "B": 2 })
        );
        assert!(narrow_device_keys(all, &json!([3])).is_empty());
    }

    #[test]
    fn a_change_window_end_may_be_either_kind_of_token() {
        let token = crate::tokens::Sync(7).to_string();
        assert_eq!(resume_position(&token).unwrap(), Some(7));
        // The sliding-sync `pos` names the same stream.
        assert_eq!(resume_position(&format!("{token}.3")).unwrap(), Some(7));
        for bad in ["nonsense", &format!("{token}.x")] {
            let (status, errcode, _) = refusal(resume_position(bad));
            assert_eq!(
                (status, errcode),
                (StatusCode::BAD_REQUEST, "M_UNKNOWN_POS")
            );
        }
    }

    #[test]
    fn signature_failures_are_grouped_by_user() {
        let mut failures = serde_json::Map::new();
        add_signature_failure(&mut failures, ALICE, "A");
        add_signature_failure(&mut failures, ALICE, "B");
        let failure = json!({ "errcode": "M_NOT_FOUND", "error": "no such key" });
        assert_eq!(
            Value::Object(failures),
            json!({ ALICE: { "A": failure, "B": failure } })
        );
    }

    #[test]
    fn a_missing_backup_version_is_not_found() {
        assert_eq!(
            refusal(Err::<(), _>(no_such_version(4))),
            not_found("no backup version 4")
        );
        assert_eq!(
            refusal(parse_backup_version("abc")),
            not_found("no backup version abc")
        );
    }

    #[test]
    fn a_backup_keeps_its_algorithm() {
        assert!(require_same_algorithm("a", "a").is_ok());
        assert_eq!(
            refusal(require_same_algorithm("a", "b")),
            (
                StatusCode::BAD_REQUEST,
                "M_BAD_JSON",
                "the algorithm of an existing backup cannot change".to_owned()
            )
        );
    }

    #[test]
    fn a_write_must_name_the_current_version() {
        assert!(require_named_version(2, 2).is_ok());
        for stale in [1, 3] {
            assert_eq!(
                refusal(require_named_version(stale, 2)),
                (
                    StatusCode::FORBIDDEN,
                    "M_WRONG_ROOM_KEYS_VERSION",
                    "the current backup version is 2".to_owned()
                )
            );
        }
    }

    #[test]
    fn a_session_the_backup_lacks_is_not_found() {
        assert_eq!(
            require_session(Some(json!({ "k": 1 }))).unwrap(),
            json!({ "k": 1 })
        );
        assert_eq!(
            refusal(require_session(None)),
            not_found("no such session in the backup")
        );
    }
}

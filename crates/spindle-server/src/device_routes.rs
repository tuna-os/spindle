//! Device management: listing, renaming and deleting a user's devices.

use crate::AppState;
use crate::accounts::{Accounts, Device};
use crate::auth::Authenticated;
use crate::errors::MatrixError;
use crate::reauth::{self, Operation};
use crate::routes::{appservice_of, internal, localpart_of, optional_body};
use axum::{Json, Router, extract::State, http::StatusCode, routing::get, routing::post};
use serde::Deserialize;
use serde_json::{Value, json};
use spindle_store::Store;

/// Device management: listing, renaming, deletion — and MSC4190's
/// appservice half, where PUT mints a device with no session behind it.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/_matrix/client/v3/devices", get(list_devices))
        .route("/_matrix/client/v3/delete_devices", post(delete_devices))
        .route(
            "/_matrix/client/v3/devices/{device_id}",
            get(get_device).put(put_device).delete(delete_device),
        )
}

/// A device as the spec's `Device` object. Spindle does not track
/// last-seen data, and the spec has those fields optional, so they are
/// absent rather than present-and-wrong; a device never named has no
/// `display_name` for the same reason, since the spec's field is a string
/// and a null is neither absent nor one.
fn device_body(device: &Device) -> Value {
    let mut body = json!({ "device_id": device.device_id });
    if let Some(name) = &device.display_name {
        body["display_name"] = json!(name);
    }
    body
}

/// The body of `GET /devices`. Like the other rules below it takes the
/// account store, not `AppState`, so a test needs only a store (#498).
fn device_list<S: Store>(
    accounts: &Accounts<'_, S>,
    localpart: &str,
) -> Result<Value, MatrixError> {
    let devices = accounts
        .devices_of(localpart)
        .map_err(|error| internal(&error))?;
    Ok(json!({
        "devices": devices.iter().map(device_body).collect::<Vec<_>>(),
    }))
}

/// One of the user's own devices, or the 404 every device route answers.
fn find_device<S: Store>(
    accounts: &Accounts<'_, S>,
    localpart: &str,
    device_id: &str,
) -> Result<Device, MatrixError> {
    accounts
        .device(localpart, device_id)
        .map_err(|error| internal(&error))?
        .ok_or_else(no_such_device)
}

fn no_such_device() -> MatrixError {
    MatrixError::new(StatusCode::NOT_FOUND, "M_NOT_FOUND", "no such device")
}

/// The name a PUT leaves on a device: absent keeps `unchanged`, and an
/// explicit null clears it.
fn display_name_after(
    named: Option<&Value>,
    unchanged: Option<String>,
) -> Result<Option<String>, MatrixError> {
    match named {
        None => Ok(unchanged),
        Some(Value::Null) => Ok(None),
        Some(Value::String(name)) => Ok(Some(name.clone())),
        Some(_) => Err(MatrixError::bad_json("display_name must be a string")),
    }
}

/// What a PUT did. The handler tells peers of a new device only.
#[derive(Debug, PartialEq, Eq)]
enum DevicePut {
    Renamed,
    Created,
}

/// Rename a device, or create it when the caller `may_create` (MSC4190).
/// For any other caller a device that does not exist is a 404.
fn rename_or_create<S: Store>(
    accounts: &Accounts<'_, S>,
    localpart: &str,
    device_id: &str,
    named: Option<&Value>,
    may_create: bool,
) -> Result<DevicePut, MatrixError> {
    let existing = accounts
        .device(localpart, device_id)
        .map_err(|error| internal(&error))?;
    let (put, unchanged) = match existing {
        Some(device) => (DevicePut::Renamed, device.display_name),
        None if may_create => (DevicePut::Created, None),
        None => return Err(no_such_device()),
    };
    let display_name = display_name_after(named, unchanged)?;
    accounts
        .put_device(localpart, device_id, display_name)
        .map_err(|error| internal(&error))?;
    Ok(put)
}

/// `GET /_matrix/client/v3/devices`
async fn list_devices(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
) -> Result<Json<Value>, MatrixError> {
    let accounts = Accounts::new(state.store.as_ref(), &state.config.server.name);
    device_list(&accounts, &localpart_of(&identity.user_id)).map(Json)
}

/// `GET /_matrix/client/v3/devices/{deviceId}`
async fn get_device(
    State(state): State<AppState>,
    axum::extract::Path(device_id): axum::extract::Path<String>,
    Authenticated(identity): Authenticated,
) -> Result<Json<Value>, MatrixError> {
    let accounts = Accounts::new(state.store.as_ref(), &state.config.server.name);
    let device = find_device(&accounts, &localpart_of(&identity.user_id), &device_id)?;
    Ok(Json(device_body(&device)))
}

/// `PUT /_matrix/client/v3/devices/{deviceId}`
///
/// For everyone, this renames an existing device. For a service whose
/// registration declares MSC4190 device management, a PUT on a device
/// that does not exist *creates* it — the deviceless registration's way
/// of minting the device its encryption keys will hang off, with no
/// access token behind it because the `as_token` is the only credential.
async fn put_device(
    State(state): State<AppState>,
    axum::extract::Path(device_id): axum::extract::Path<String>,
    headers: axum::http::HeaderMap,
    Authenticated(identity): Authenticated,
    body: Option<Json<Value>>,
) -> Result<(StatusCode, Json<Value>), MatrixError> {
    let accounts = Accounts::new(state.store.as_ref(), &state.config.server.name);
    let localpart = localpart_of(&identity.user_id);
    let named = body
        .as_ref()
        .and_then(|Json(body)| body.get("display_name"));
    let may_create =
        appservice_of(&state, &headers).is_some_and(|registration| registration.device_management);
    if rename_or_create(&accounts, &localpart, &device_id, named, may_create)? == DevicePut::Renamed
    {
        return Ok((StatusCode::OK, Json(json!({}))));
    }
    let stream_write = state.rooms.reserve_stream_id();
    let seq = stream_write.id();
    state
        .devices
        .mark_device_list_changed(&identity.user_id, seq)
        .map_err(|error| MatrixError::internal(&error.to_string()))?;
    state.rooms.wake_sync_waiters();
    Ok((StatusCode::CREATED, Json(json!({}))))
}

/// `DELETE /_matrix/client/v3/devices/{deviceId}`
///
/// A person re-proves their password (single-stage UIA), or signs in again
/// at the upstream provider where passwords are off; a service with
/// MSC4190 device management deletes outright — its `as_token` outranks a
/// password that, for a ghost, nobody holds. Deletion takes the sessions
/// and the E2E material with it, and marks the device list changed so
/// peers stop encrypting to the dead device.
///
/// Under MSC3861 delegation there is no UIA either: a delegated user's
/// local password is unguessable by construction, so the challenge would
/// be one nobody can answer — and the caller's identity was proven
/// moments ago by the provider vouching for their live token, which is
/// a stronger statement than re-typing a password. Synapse makes the
/// same call in its delegated mode.
async fn delete_device(
    State(state): State<AppState>,
    axum::extract::Path(device_id): axum::extract::Path<String>,
    headers: axum::http::HeaderMap,
    Authenticated(identity): Authenticated,
    body: Option<Json<Value>>,
) -> Result<(StatusCode, Json<Value>), MatrixError> {
    let accounts = Accounts::new(state.store.as_ref(), &state.config.server.name);
    let localpart = localpart_of(&identity.user_id);
    find_device(&accounts, &localpart, &device_id)?;
    let auth = body
        .as_ref()
        .and_then(|Json(body)| body.get("auth").cloned());
    let operation = Operation::DeleteDevice(device_id.clone());
    if let Some(challenge) = reauth::uia(&state, &identity, &headers, auth.as_ref(), operation)? {
        return Ok((StatusCode::UNAUTHORIZED, challenge));
    }
    // Through the shared removal, so a delegated user's device stays ended
    // even while the provider still vouches for its session (#615).
    crate::mas::remove_device(
        &state,
        &accounts,
        &localpart,
        &device_id,
        crate::mas::EndedBy::Server,
    )?;
    let stream_write = state.rooms.reserve_stream_id();
    let seq = stream_write.id();
    state
        .devices
        .mark_device_list_changed(&identity.user_id, seq)
        .map_err(|error| MatrixError::internal(&error.to_string()))?;
    state.rooms.wake_sync_waiters();
    crate::e2ee_federation::announce_device_change(
        &state,
        &identity.user_id,
        &device_id,
        None,
        seq,
    );
    Ok((StatusCode::OK, Json(json!({}))))
}

#[derive(Debug, Default, Deserialize)]
struct DeleteDevicesRequest {
    #[serde(default)]
    devices: Vec<String>,
    auth: Option<Value>,
}

/// `POST /_matrix/client/v3/delete_devices`
///
/// The bulk form of `DELETE /devices/{deviceId}`, and it shares that
/// endpoint's UIA stage. A device that does not exist is not an error:
/// the request asks for it to be gone, and it is.
async fn delete_devices(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> Result<(StatusCode, Json<Value>), MatrixError> {
    let request: DeleteDevicesRequest = optional_body(&body)?;
    let localpart = localpart_of(&identity.user_id);
    let operation = Operation::DeleteDevices(request.devices.iter().cloned().collect());
    let auth = request.auth.as_ref();
    if let Some(challenge) = reauth::uia(&state, &identity, &headers, auth, operation)? {
        return Ok((StatusCode::UNAUTHORIZED, challenge));
    }

    let accounts = Accounts::new(state.store.as_ref(), &state.config.server.name);
    for device_id in &request.devices {
        crate::mas::remove_device(
            &state,
            &accounts,
            &localpart,
            device_id,
            crate::mas::EndedBy::Server,
        )?;
    }
    if !request.devices.is_empty() {
        let stream_write = state.rooms.reserve_stream_id();
        let seq = stream_write.id();
        state
            .devices
            .mark_device_list_changed(&identity.user_id, seq)
            .map_err(|error| MatrixError::internal(&error.to_string()))?;
        state.rooms.wake_sync_waiters();
        for device_id in &request.devices {
            crate::e2ee_federation::announce_device_change(
                &state,
                &identity.user_id,
                device_id,
                None,
                seq,
            );
        }
    }
    Ok((StatusCode::OK, Json(json!({}))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use spindle_store::FjallStore;

    /// Runs `test` over an empty account store: no `AppState`, no router.
    fn with_accounts(test: impl FnOnce(&Accounts<'_, FjallStore>)) {
        let dir = tempfile::tempdir().unwrap();
        let store = FjallStore::open(dir.path()).unwrap();
        test(&Accounts::new(&store, "example.org"));
    }

    #[test]
    fn a_device_listing_is_the_users_own_and_omits_an_absent_name() {
        with_accounts(|accounts| {
            accounts
                .put_device("alice", "A", Some("laptop".to_owned()))
                .unwrap();
            accounts.put_device("alice", "B", None).unwrap();
            accounts.put_device("bob", "C", None).unwrap();
            assert_eq!(
                device_list(accounts, "alice").unwrap(),
                json!({ "devices": [
                    { "device_id": "A", "display_name": "laptop" },
                    { "device_id": "B" },
                ] })
            );
        });
    }

    #[test]
    fn another_users_device_is_not_found() {
        with_accounts(|accounts| {
            accounts.put_device("bob", "A", None).unwrap();
            assert_eq!(find_device(accounts, "bob", "A").unwrap().device_id, "A");
            let error = find_device(accounts, "alice", "A").unwrap_err();
            assert_eq!(error.status, StatusCode::NOT_FOUND);
            assert_eq!(error.errcode, "M_NOT_FOUND");
        });
    }

    #[test]
    fn a_rename_keeps_clears_or_replaces_the_name() {
        with_accounts(|accounts| {
            accounts
                .put_device("alice", "A", Some("laptop".to_owned()))
                .unwrap();
            let rename = |named: Option<Value>| {
                let put = rename_or_create(accounts, "alice", "A", named.as_ref(), false)?;
                assert_eq!(put, DevicePut::Renamed);
                find_device(accounts, "alice", "A").map(|device| device.display_name)
            };
            assert_eq!(rename(None).unwrap().as_deref(), Some("laptop"));
            assert_eq!(
                rename(Some(json!("desk"))).unwrap().as_deref(),
                Some("desk")
            );
            let error = rename(Some(json!(7))).unwrap_err();
            assert_eq!(error.status, StatusCode::BAD_REQUEST);
            assert_eq!(error.errcode, "M_BAD_JSON");
            // The refused name wrote nothing.
            assert_eq!(rename(None).unwrap().as_deref(), Some("desk"));
            assert_eq!(rename(Some(Value::Null)).unwrap(), None);
        });
    }

    #[test]
    fn only_a_caller_that_may_create_gets_a_new_device() {
        with_accounts(|accounts| {
            let name = json!("bridge bot");
            let error = rename_or_create(accounts, "alice", "A", Some(&name), false).unwrap_err();
            assert_eq!(error.status, StatusCode::NOT_FOUND);
            assert!(accounts.device("alice", "A").unwrap().is_none());

            let put = rename_or_create(accounts, "alice", "A", Some(&name), true).unwrap();
            assert_eq!(put, DevicePut::Created);
            let device = find_device(accounts, "alice", "A").unwrap();
            assert_eq!(device.display_name.as_deref(), Some("bridge bot"));
        });
    }
}

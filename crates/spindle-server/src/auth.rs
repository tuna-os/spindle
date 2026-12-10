//! Turning a bearer token into an identity.

use axum::extract::FromRequestParts;
use axum::http::header::AUTHORIZATION;
use axum::http::request::Parts;

use crate::AppState;
use crate::accounts::{Accounts, Identity};
use crate::errors::MatrixError;

/// An authenticated caller.
///
/// Implemented as an extractor so an endpoint that needs authentication cannot
/// forget to check: the handler either takes this and is authenticated, or does
/// not and never sees a token at all. There is no third state where a handler
/// meant to check and did not.
pub struct Authenticated(pub Identity);

impl FromRequestParts<AppState> for Authenticated {
    type Rejection = MatrixError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        identify(parts, state, false).await.map(Self)
    }
}

/// Account identity for `/whoami`, which can describe an admin session without
/// a device. Device operations continue to require [`Authenticated`].
pub struct AccountAuthenticated(pub Identity);

impl FromRequestParts<AppState> for AccountAuthenticated {
    type Rejection = MatrixError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        identify(parts, state, true).await.map(Self)
    }
}

async fn identify(
    parts: &mut Parts,
    state: &AppState,
    account_only: bool,
) -> Result<Identity, MatrixError> {
    let token = bearer(parts).ok_or_else(MatrixError::missing_token)?;
    let accounts = Accounts::new(state.store.as_ref(), &state.config.server.name);
    match accounts.identify(&token) {
        Ok(Some(identity)) => {
            refuse_if_locked_or_suspended(parts, &accounts, &identity)?;
            Ok(identity)
        }
        // Not a local session: an appservice's skeleton key, or —
        // under MSC3861 delegation — a token only the provider can
        // vouch for. The order is cheapest-check-first.
        Ok(None) if state.appservices.by_token(&token).is_some() => {
            let identity = appservice_identity(parts, state, &token)?;
            // A ghost user can be locked or suspended like any other (#832).
            refuse_if_locked_or_suspended(parts, &accounts, &identity)?;
            Ok(identity)
        }
        Ok(None) => match &state.delegated {
            Some(delegated) => {
                let identity = if account_only {
                    delegated
                        .identify_account(state.store.as_ref(), &state.config.server.name, &token)
                        .await?
                } else {
                    delegated
                        .identify(state.store.as_ref(), &state.config.server.name, &token)
                        .await?
                };
                // Every delegated request, not only the account-level ones:
                // the provider vouches for the token, and the hold is this
                // server's own flag, which the provider does not know about
                // (#832). Checked on the device path too, so a locked user's
                // session cannot read or write through `/sync` and `/send`.
                refuse_if_locked_or_suspended(parts, &accounts, &identity)?;
                Ok(identity)
            }
            None if accounts.is_expired(&token).unwrap_or(false) => {
                Err(MatrixError::expired_token())
            }
            None => Err(MatrixError::unknown_token()),
        },
        Err(error) => Err(MatrixError::internal(&error.to_string())),
    }
}

/// Resolve an appservice's token into the identity it is acting as.
///
/// An appservice is a client with a skeleton key over its namespaces: the
/// token names the *service*, and `?user_id=` names who it speaks as this
/// request — its own sender user when absent. The authorization check is
/// namespace membership, not "is an appservice"; outside its namespaces
/// the service is a stranger and the spec's `M_EXCLUSIVE` says so.
///
/// Virtual users are provisioned on first use. A bridge's users exist
/// because the bridge speaks as them — demanding a registration round-trip
/// first would only make every bridge implement one, badly, with a forged
/// login. The account is created with an unguessable password nobody
/// holds, because these accounts are entered through this door only.
fn appservice_identity(
    parts: &Parts,
    state: &AppState,
    token: &str,
) -> Result<Identity, MatrixError> {
    let Some(registration) = state.appservices.by_token(token) else {
        return Err(MatrixError::unknown_token());
    };
    let server_name = &state.config.server.name;
    let user_id = parts
        .uri
        .query()
        .and_then(|query| {
            form_urlencoded::parse(query.as_bytes())
                .find(|(key, _)| key == "user_id")
                .map(|(_, value)| value.into_owned())
        })
        .unwrap_or_else(|| registration.sender_user(server_name));
    if !registration.may_masquerade_as(&user_id, server_name) {
        return Err(MatrixError::new(
            axum::http::StatusCode::FORBIDDEN,
            "M_EXCLUSIVE",
            format!(
                "{user_id} is outside the {} appservice's namespaces",
                registration.id
            ),
        ));
    }
    let Some(localpart) = user_id
        .strip_prefix('@')
        .and_then(|rest| rest.split_once(':'))
        .filter(|(_, domain)| domain == server_name)
        .map(|(localpart, _)| localpart)
    else {
        return Err(MatrixError::forbidden(
            "an appservice may only act as users of this server",
        ));
    };
    // MSC4326 device masquerading (spec v1.17): `?device_id=` names which
    // of the masqueraded user's devices this request acts as, which is what
    // lets a bridge upload E2E keys for a ghost's device through the
    // ordinary `/keys/upload`. MSC3202's `org.matrix.msc3202.device_id` is
    // the unstable spelling and stays accepted; the stable one wins when a
    // request carries both. Absent, the stable synthetic ID stands.
    let query: Vec<(String, String)> = parts
        .uri
        .query()
        .map(|query| {
            form_urlencoded::parse(query.as_bytes())
                .map(|(key, value)| (key.into_owned(), value.into_owned()))
                .collect()
        })
        .unwrap_or_default();
    let lookup = |name: &str| {
        query
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.clone())
    };
    let (asserted, unknown_device_code) = match lookup("device_id") {
        Some(device) => (Some(device), "M_UNKNOWN_DEVICE"),
        None => (
            lookup("org.matrix.msc3202.device_id"),
            "ORG.MATRIX.MSC4326.M_UNKNOWN_DEVICE",
        ),
    };
    let accounts = Accounts::new(state.store.as_ref(), server_name);
    let existing = accounts
        .account(localpart)
        .map_err(|error| MatrixError::internal(&error.to_string()))?;
    match existing {
        None => {
            accounts
                .register_service(localpart)
                .map_err(|error| crate::routes::internal(&error))?;
        }
        // The sender is the service's own identity. An account already
        // under that name that the service did not create may have a user's
        // password on it, so the service is refused rather than handed it.
        // Other namespace users stay adoptable: non-exclusive namespaces
        // overlap real users on purpose.
        Some(account)
            if !account.service_owned
                && registration
                    .sender_localpart
                    .eq_ignore_ascii_case(localpart) =>
        {
            return Err(MatrixError::new(
                axum::http::StatusCode::FORBIDDEN,
                "M_FORBIDDEN",
                format!(
                    "{user_id} already exists and was not created by the {} appservice; \
                     it cannot be used as the service's sender",
                    registration.id
                ),
            ));
        }
        Some(_) => {}
    }
    // A device that the user does not have is refused rather than acted
    // as: keys uploaded under an invented ID would sit beside no device.
    // The check follows provisioning, so a ghost's first request that
    // names a device reports the device missing, not the user.
    if let Some(device) = &asserted
        && accounts
            .device(localpart, device)
            .map_err(|error| MatrixError::internal(&error.to_string()))?
            .is_none()
    {
        return Err(MatrixError::new(
            axum::http::StatusCode::BAD_REQUEST,
            unknown_device_code,
            format!("{user_id} has no device {device}"),
        ));
    }
    Ok(Identity {
        user_id,
        // Without an asserted device, a stable synthetic ID keeps
        // everything keyed by device (transaction replay, to-device)
        // coherent.
        device_id: asserted.unwrap_or_else(|| format!("appservice_{}", registration.id)),
    })
}

/// A caller who may or may not have presented a token.
///
/// A separate type rather than `Option<Authenticated>`, so that "this endpoint
/// works both ways" is a decision written into its signature. The distinction
/// matters most where it is easiest to get wrong: MSC3266's room summary is
/// meant to be readable by a client previewing a room it has not joined, and
/// an endpoint that accidentally required a token could never serve that.
///
/// A token that is *present and wrong* is still an error. Falling back to
/// anonymous there would quietly downgrade a caller whose session had expired,
/// showing them a stranger's view of a room they are actually in.
pub struct MaybeAuthenticated(pub Option<Identity>);

impl FromRequestParts<AppState> for MaybeAuthenticated {
    type Rejection = MatrixError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let Some(token) = bearer(parts) else {
            return Ok(Self(None));
        };
        let accounts = Accounts::new(state.store.as_ref(), &state.config.server.name);
        match accounts.identify(&token) {
            Ok(Some(identity)) => {
                // A local session here is a session: the holds apply as
                // they do to `Authenticated`, or a locked account's token
                // would still be good on the routes that take this
                // extractor.
                refuse_if_locked_or_suspended(parts, &accounts, &identity)?;
                Ok(Self(Some(identity)))
            }
            Ok(None) => appservice_identity(parts, state, &token).map(|id| Self(Some(id))),
            Err(error) => Err(MatrixError::internal(&error.to_string())),
        }
    }
}

/// The `Authorization: Bearer` header.
///
/// The `?access_token=` query parameter is the deprecated alternative and is
/// deliberately not read: it lands in access logs, proxy logs and browser
/// history, which is exactly what a bearer credential must not do.
pub(crate) fn bearer(parts: &Parts) -> Option<String> {
    let value = parts.headers.get(AUTHORIZATION)?.to_str().ok()?;
    value
        .strip_prefix("Bearer ")
        .map(|token| token.trim().to_owned())
        .filter(|token| !token.is_empty())
}

/// The two administrative holds of spec v1.18, checked on every local
/// session, every delegated one and every appservice identity. A locked account is refused everything, with `soft_logout` so
/// the client keeps its session for when the lock lifts. A suspended
/// account keeps reading -- `/sync`, `/messages`, its own profile -- and
/// may log out, and every other write is refused: the spec's shape, so a
/// suspended user can still see what is said about them and leave.
fn refuse_if_locked_or_suspended(
    parts: &Parts,
    accounts: &Accounts<'_, spindle_store::FjallStore>,
    identity: &crate::accounts::Identity,
) -> Result<(), MatrixError> {
    let localpart = identity
        .user_id
        .strip_prefix('@')
        .and_then(|rest| rest.split_once(':'))
        .map(|(localpart, _)| localpart)
        .unwrap_or_default();
    let Some(account) = accounts
        .account(localpart)
        .map_err(|error| MatrixError::internal(&error.to_string()))?
    else {
        return Ok(());
    };
    if account.locked {
        return Err(MatrixError::user_locked());
    }
    if account.suspended
        && parts.method != axum::http::Method::GET
        && !parts.uri.path().starts_with("/_matrix/client/v3/logout")
    {
        return Err(MatrixError::new(
            axum::http::StatusCode::FORBIDDEN,
            "M_USER_SUSPENDED",
            "this account is suspended",
        ));
    }
    Ok(())
}

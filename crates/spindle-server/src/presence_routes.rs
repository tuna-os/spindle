//! Presence status endpoints — `/_matrix/client/v3/presence/{user_id}/status`.
//!
//! User presence is a continuous signal about when a person is at their computer.
//! A user can see their own presence or that of other users they share a room with.

use std::sync::Arc;

use axum::extract::{FromRef, Path, State};
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::AppState;
use crate::auth::Authenticated;
use crate::errors::MatrixError;
use crate::federation::Federation;
use crate::presence::{Peers, Presence};
use crate::rooms::Rooms;

/// The part of [`AppState`] the presence handlers use.
///
/// The router still carries the whole `AppState`; axum hands each handler
/// this slice of it through [`FromRef`]. A test can build these three and
/// call a handler without the rest of the server.
#[derive(Clone)]
pub struct PresenceState {
    pub presence: Arc<Presence>,
    /// Where the "do they share a room" check and the peer fan-out look.
    pub rooms: Arc<Rooms>,
    /// The outbox a presence change reaches remote peers through.
    pub federation: Arc<Federation>,
}

impl FromRef<AppState> for PresenceState {
    fn from_ref(state: &AppState) -> Self {
        Self {
            presence: Arc::clone(&state.presence),
            rooms: Arc::clone(&state.rooms),
            federation: Arc::clone(&state.federation),
        }
    }
}

#[derive(Deserialize)]
struct PresenceRequest {
    presence: String,
    #[serde(default)]
    status_msg: Option<String>,
}

/// `PUT /_matrix/client/v3/presence/{user_id}/status`
///
/// Only your own. The spec is explicit that this sets *the caller's*
/// presence, and a server that let one user mark another offline would be
/// handing out a small denial-of-service against every client that renders
/// an online indicator.
async fn put_presence(
    State(state): State<PresenceState>,
    Authenticated(identity): Authenticated,
    Path(user_id): Path<String>,
    Json(request): Json<PresenceRequest>,
) -> Result<Json<Value>, MatrixError> {
    if user_id != identity.user_id {
        return Err(MatrixError::forbidden(
            "you cannot set another user's presence",
        ));
    }
    let presence = crate::presence::State::parse(&request.presence).ok_or_else(|| {
        MatrixError::bad_json(format!(
            "presence must be 'online', 'offline' or 'unavailable', not {:?}",
            request.presence
        ))
    })?;
    // Peers sharing a room with the caller hear about it as an `m.presence`
    // EDU on the next transaction out, as typing does.
    state
        .presence
        .set(
            Peers {
                rooms: &state.rooms,
                federation: &state.federation,
            },
            &identity.user_id,
            presence,
            request.status_msg.as_deref(),
        )
        .map_err(|error| MatrixError::internal(&error.to_string()))?;
    Ok(Json(json!({})))
}

/// `GET /_matrix/client/v3/presence/{user_id}/status`
///
/// Your own, or someone you share a room with. The spec defines a 403 here
/// for exactly this, and it is worth having rather than serving presence to
/// anyone who asks: presence is a continuous signal about when a person is
/// at their computer, and an unauthenticated-in-practice one would let any
/// account on this server watch any other.
async fn get_presence(
    State(state): State<PresenceState>,
    Authenticated(identity): Authenticated,
    Path(user_id): Path<String>,
) -> Result<Json<Value>, MatrixError> {
    if user_id != identity.user_id && !shares_a_room(&state.rooms, &identity.user_id, &user_id)? {
        return Err(MatrixError::forbidden(
            "you are not allowed to see this user's presence status",
        ));
    }
    let status = state
        .presence
        .get(&user_id)
        .map_err(|error| MatrixError::internal(&error.to_string()))?;
    Ok(Json(status.content()))
}

/// Whether two users are in a room together.
///
/// Asked of the *smaller* side's room list first -- the caller's -- because
/// the answer is symmetric and the caller is the one whose membership this
/// server is certain to hold.
fn shares_a_room(rooms: &Rooms, asker: &str, about: &str) -> Result<bool, MatrixError> {
    let joined = rooms
        .joined(asker)
        .map_err(|error| MatrixError::internal(&error.to_string()))?;
    for room in joined {
        if rooms
            .is_joined(about, &room)
            .map_err(|error| MatrixError::internal(&error.to_string()))?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The presence routes, merged into the main router.
pub fn routes() -> Router<AppState> {
    Router::new().route(
        "/_matrix/client/v3/presence/{user_id}/status",
        get(get_presence).put(put_presence),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::accounts::Identity;
    use crate::signing::ServerKey;
    use spindle_store::FjallStore;

    /// Only the presence slice, with no `AppState`, config or router.
    fn presence_state(directory: &tempfile::TempDir) -> PresenceState {
        let store = Arc::new(FjallStore::open(directory.path()).unwrap());
        let key = Arc::new(ServerKey::load_or_create(store.as_ref()).unwrap());
        PresenceState {
            presence: Arc::new(Presence::new(Arc::clone(&store), true, "example.org")),
            rooms: Arc::new(Rooms::new(Arc::clone(&store), "example.org")),
            federation: Arc::new(Federation::new(store, "example.org", key, false, &[]).unwrap()),
        }
    }

    fn caller(user_id: &str) -> Authenticated {
        Authenticated(Identity {
            user_id: user_id.to_owned(),
            device_id: "DEVICE".to_owned(),
        })
    }

    #[tokio::test]
    async fn a_user_sets_and_reads_their_own_presence() {
        let directory = tempfile::TempDir::new().unwrap();
        let state = presence_state(&directory);
        let request = PresenceRequest {
            presence: "unavailable".to_owned(),
            status_msg: Some("lunch".to_owned()),
        };
        let Json(body) = put_presence(
            State(state.clone()),
            caller("@alice:example.org"),
            Path("@alice:example.org".to_owned()),
            Json(request),
        )
        .await
        .unwrap();
        assert_eq!(body, json!({}));
        let Json(status) = get_presence(
            State(state),
            caller("@alice:example.org"),
            Path("@alice:example.org".to_owned()),
        )
        .await
        .unwrap();
        assert_eq!(status["presence"], "unavailable");
        assert_eq!(status["status_msg"], "lunch");
    }

    #[tokio::test]
    async fn a_stranger_cannot_set_or_read_presence() {
        let directory = tempfile::TempDir::new().unwrap();
        let state = presence_state(&directory);
        let request = PresenceRequest {
            presence: "offline".to_owned(),
            status_msg: None,
        };
        let refused = put_presence(
            State(state.clone()),
            caller("@mallory:example.org"),
            Path("@alice:example.org".to_owned()),
            Json(request),
        )
        .await
        .unwrap_err();
        assert_eq!(refused.errcode, "M_FORBIDDEN");
        let refused = get_presence(
            State(state),
            caller("@mallory:example.org"),
            Path("@alice:example.org".to_owned()),
        )
        .await
        .unwrap_err();
        assert_eq!(refused.errcode, "M_FORBIDDEN");
    }
}

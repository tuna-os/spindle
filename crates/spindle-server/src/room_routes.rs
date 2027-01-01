//! Room lifecycle: creating a room, getting in and out of it, its members,
//! its state, and its place in a space.

use crate::AppState;
use crate::auth::Authenticated;
use crate::compress;
use crate::errors::MatrixError;
use crate::inbound::{
    MembershipAsked, join_candidates, merge_returned_signatures, sign_membership_template,
};
use crate::ratelimit::{Budget, limit_write, limit_write_on};
use crate::remote_space::{RemoteRoom, fetch_level, via_of};
use crate::routes::{
    DelayQuery, chunk_of, delay_error, directory_error, may_read_room, optional_body, room_error,
    space_children,
};
use crate::staggered::Staggered;
use axum::{Json, Router, extract::State, http::StatusCode, routing::get, routing::post};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;

/// Creating a room, getting in and out of one, and who else is there.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/_matrix/client/v1/mutual_rooms", get(mutual_rooms))
        .route("/_matrix/client/v3/joined_rooms", get(joined_rooms))
        .route("/_matrix/client/v3/createRoom", post(create_room))
        .route(
            "/_matrix/client/v3/rooms/{room_id}/invite",
            post(invite_to_room),
        )
        .route("/_matrix/client/v3/rooms/{room_id}/join", post(join_room))
        .route("/_matrix/client/v3/rooms/{room_id}/leave", post(leave_room))
        .route(
            "/_matrix/client/v3/rooms/{room_id}/kick",
            post(kick_from_room),
        )
        .route(
            "/_matrix/client/v3/rooms/{room_id}/ban",
            post(ban_from_room),
        )
        .route(
            "/_matrix/client/v3/rooms/{room_id}/unban",
            post(unban_from_room),
        )
        .route(
            "/_matrix/client/v3/rooms/{room_id}/forget",
            post(forget_room),
        )
        .route(
            "/_matrix/client/v3/rooms/{room_id}/joined_members",
            compress::large_answers(get(room_joined_members)),
        )
        .route(
            "/_matrix/client/v3/rooms/{room_id}/members",
            compress::large_answers(get(room_members)),
        )
        .route(
            "/_matrix/client/v3/join/{room_id_or_alias}",
            post(join_room_by_id_or_alias),
        )
        .route(
            "/_matrix/client/v3/knock/{room_id_or_alias}",
            post(knock_room),
        )
        .route(
            "/_matrix/client/v1/rooms/{room_id}/hierarchy",
            get(room_hierarchy),
        )
        // Two paths for one endpoint. MSC3266 shipped under the unstable
        // prefix long enough that clients still ask for it there, and it
        // became `/v1/room_summary` in Matrix 1.15. Serving both costs one
        // route and spares every client a version probe.
        .route(
            "/_matrix/client/v1/room_summary/{room_id_or_alias}",
            get(room_summary),
        )
        .route(
            "/_matrix/client/unstable/im.nheko.summary/rooms/{room_id_or_alias}/summary",
            get(room_summary),
        )
        .route(
            "/_matrix/client/v3/rooms/{room_id}/typing/{user_id}",
            axum::routing::put(set_typing),
        )
        .route(
            "/_matrix/client/v3/rooms/{room_id}/upgrade",
            post(upgrade_room),
        )
        .route(
            "/_matrix/client/v3/rooms/{room_id}/state",
            compress::large_answers(get(room_state)),
        )
        // Two routes, because the spec has two forms and a router cannot
        // match an empty trailing segment: `/state/m.room.topic` means the
        // same as `/state/m.room.topic/""`, and a client may send either.
        .route(
            "/_matrix/client/v3/rooms/{room_id}/state/{event_type}",
            get(room_state_event_default).put(set_room_state_default),
        )
        .route(
            "/_matrix/client/v3/rooms/{room_id}/state/{event_type}/{state_key}",
            get(room_state_event).put(set_room_state),
        )
        // …and the trailing-slash spelling: matrix-bot-sdk — hookshot
        // and most Node bots — writes the empty state key as an empty
        // final segment, which axum matches to neither pattern above.
        .route(
            "/_matrix/client/v3/rooms/{room_id}/state/{event_type}/",
            get(room_state_event_default).put(set_room_state_default),
        )
}

#[derive(Debug, Default, Deserialize)]
struct CreateRoomRequest {
    name: Option<String>,
    topic: Option<String>,
    preset: Option<String>,
    #[serde(default)]
    invite: Vec<String>,
    /// The invites carry `is_direct: true`, which is how the invitee's
    /// client knows to file the room under direct chats (and, by the
    /// spec, to write its own `m.direct`). Not a room property here: the
    /// server keeps no notion of a DM beyond what the member events say.
    #[serde(default)]
    is_direct: bool,
    #[serde(default)]
    initial_state: Vec<InitialStateEvent>,
    room_alias_name: Option<String>,
    room_version: Option<String>,
    /// `"public"` publishes the new room in this server's directory.
    ///
    /// Defaults to private, which is what the spec asks for and also the
    /// safer way round: a client that forgets the field gets an unlisted
    /// room rather than an advertised one.
    visibility: Option<String>,
    /// Extra `m.room.create` content -- `type: "m.space"`, `m.federate`.
    ///
    /// The server keeps `room_version` and `creator` for itself; see
    /// [`crate::rooms::Rooms::create`].
    creation_content: Option<serde_json::Map<String, Value>>,
    /// Applied on top of the default `m.room.power_levels` content.
    ///
    /// The field every Element client uses to make a room one where a
    /// call can happen: `events` naming the call membership type at 0.
    /// See `power_levels_content` in the rooms module for the rules.
    power_level_content_override: Option<serde_json::Map<String, Value>>,
}

#[derive(Debug, Deserialize)]
struct InitialStateEvent {
    #[serde(rename = "type")]
    event_type: String,
    #[serde(default)]
    state_key: String,
    content: Value,
}

/// `POST /_matrix/client/v3/createRoom`
async fn create_room(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    Json(request): Json<CreateRoomRequest>,
) -> Result<Json<Value>, MatrixError> {
    limit_write(&state, Budget::RoomCreation, &identity.user_id)?;
    // Every invite the request makes spends what `POST /invite` spends,
    // before the room exists, so a refusal leaves no room behind. A member
    // event in `initial_state` invites its state key like a name in
    // `invite` does, and it is held to the invitee's block here because it
    // does not pass through `invite_user`.
    let state_invites = request
        .initial_state
        .iter()
        .filter(|event| is_invite(&event.event_type, &event.content))
        .map(|event| event.state_key.as_str());
    for target in request
        .invite
        .iter()
        .map(String::as_str)
        .chain(state_invites.clone())
    {
        spend_invite(&state, &identity.user_id, target)?;
    }
    for target in state_invites {
        if invite_is_blocked(&state, target) {
            return Err(MatrixError::invite_blocked());
        }
    }
    let initial_state: Vec<(String, String, Value)> = request
        .initial_state
        .into_iter()
        .map(|event| (event.event_type, event.state_key, event.content))
        .collect();
    let preset = preset_for(request.preset.as_deref(), request.visibility.as_deref());
    let room_id = state
        .rooms
        .create(
            &identity.user_id,
            state.key.pair(),
            request.name.as_deref(),
            request.topic.as_deref(),
            Some(preset),
            &request.invite,
            &initial_state,
            // The version asked for, refused with M_UNSUPPORTED_ROOM_VERSION
            // when this server does not serve it. This used to substitute
            // v11 for any unlisted version, which let Complement's v7 knock
            // and v8 restricted-join tests pass on a room of the wrong
            // version; with those versions served there is nothing left
            // that the substitution kept working, and the spec asks for
            // the refusal.
            request.room_version.as_deref(),
            request.creation_content.as_ref(),
            request.power_level_content_override.as_ref(),
            &member_profile(&state, &identity.user_id),
        )
        .map_err(room_error)?;
    // Invites after the room stands, refused invites failing the create the
    // way the spec asks (the room still exists; the error names why).
    // They share their disk syncs, rather than wait for one each.
    for targets in request.invite.chunks(crate::rooms::WRITES_A_SYNC) {
        let inviting = async {
            for target in targets {
                invite_user(
                    &state,
                    &identity.user_id,
                    &room_id,
                    target,
                    None,
                    request.is_direct,
                )
                .await?;
            }
            Ok::<_, MatrixError>(())
        };
        state
            .rooms
            .share_sync(Box::pin(inviting))
            .await
            .map_err(room_error)??;
    }
    if request.visibility.as_deref() == Some("public") {
        // The creator is joined by construction, so `may_advertise` would pass;
        // calling it anyway would be a round-trip to re-learn that.
        state
            .directory
            .publish(&room_id, &identity.user_id)
            .map_err(|error| directory_error(&error))?;
    }
    if let Some(localpart) = request.room_alias_name.as_deref() {
        let alias = format!("#{localpart}:{}", state.config.server.name);
        crate::directory_routes::alias_is_free_to(&state, &alias, &identity.user_id)?;
        state
            .directory
            .create(&alias, &room_id, &identity.user_id)
            .map_err(|error| directory_error(&error))?;
        // The spec has the server write `m.room.canonical_alias` for a
        // room created with an alias, unless the client set one itself in
        // `initial_state`. Claiming an alias later through the directory
        // writes nothing (`aliases.rs`); this is the one place the server
        // speaks for the room, and only because the spec says it does.
        if !sets_canonical_alias(&initial_state) {
            state
                .rooms
                .set_state_checked(
                    &room_id,
                    &identity.user_id,
                    state.key.pair(),
                    "m.room.canonical_alias",
                    "",
                    &json!({ "alias": alias }),
                )
                .await
                .map_err(room_error)?;
        }
    }
    // A client's sync loop may already be long-polling while createRoom is
    // assembling the room. The room only becomes visible after `create`
    // installs its completed log, so wake once the whole operation (including
    // invites and aliases) is observable. Without this, Element Web leaves a
    // freshly-created DM on "We're creating a room" until its 30-second poll
    // happens to expire.
    state.rooms.wake_sync_waiters();
    Ok(Json(json!({ "room_id": room_id })))
}

/// The preset a new room is made with: the one asked for, or else the one
/// `visibility` picks. The spec has `public` mean `public_chat` and anything
/// else `private_chat`, and Synapse does the same. Without it a room created
/// with no preset had no history visibility or guest access of its own (#906).
fn preset_for<'a>(preset: Option<&'a str>, visibility: Option<&str>) -> &'a str {
    preset.unwrap_or(if visibility == Some("public") {
        "public_chat"
    } else {
        "private_chat"
    })
}

/// Whether the client's `initial_state` already names a canonical alias.
fn sets_canonical_alias(initial_state: &[(String, String, Value)]) -> bool {
    initial_state
        .iter()
        .any(|(event_type, _, _)| event_type == "m.room.canonical_alias")
}

/// `GET /_matrix/client/v3/joined_rooms`
async fn joined_rooms(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
) -> Result<Json<Value>, MatrixError> {
    let rooms = state
        .rooms
        .joined(&identity.user_id)
        .map_err(|error| MatrixError::internal(&error.to_string()))?;
    Ok(Json(json!({ "joined_rooms": rooms })))
}

/// The body every membership endpoint that names a target shares.
///
/// `/invite`, `/kick`, `/ban` and `/unban` differ only in the membership they
/// end up writing, so they differ only in the handler, not in the shape they
/// parse. `reason` is optional everywhere, including on `/invite`, where the
/// spec allows it even though few clients send one.
#[derive(Debug, Deserialize)]
struct TargetedMembershipRequest {
    user_id: String,
    reason: Option<String>,
}

/// The body of `/leave` and `/forget`, neither of which names a target.
#[derive(Debug, Default, Deserialize)]
struct SelfMembershipRequest {
    reason: Option<String>,
}

/// `POST /_matrix/client/v3/rooms/{room_id}/invite`
async fn invite_to_room(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path(room_id): axum::extract::Path<String>,
    Json(request): Json<TargetedMembershipRequest>,
) -> Result<Json<Value>, MatrixError> {
    spend_invite(&state, &identity.user_id, &request.user_id)?;
    invite_user(
        &state,
        &identity.user_id,
        &room_id,
        &request.user_id,
        request.reason.as_deref(),
        false,
    )
    .await?;
    Ok(Json(json!({})))
}

/// What an invite spends, whichever door it comes through: the sender's
/// budget, and the invitee's, which is what stops a handful of accounts
/// taking turns at one person. `POST /invite`, `createRoom` and a member
/// event written with `PUT /state` all put the same invite in front of the
/// same person, so a door that did not spend these was the way past them.
fn spend_invite(state: &AppState, sender: &str, target: &str) -> Result<(), MatrixError> {
    limit_write(state, Budget::Invite, sender)?;
    limit_write_on(state, Budget::Invited, sender, target)
}

/// Whether a state event is an invite: a member event whose content says
/// so. Its state key is the invitee.
fn is_invite(event_type: &str, content: &Value) -> bool {
    event_type == "m.room.member" && content["membership"] == "invite"
}

/// What an invite written as a state event owes: the invite budgets, and
/// the invitee's own block. The same for one scheduled as for one sent now.
pub(crate) fn judge_state_invite(
    state: &AppState,
    sender: &str,
    event_type: &str,
    state_key: &str,
    content: &Value,
) -> Result<(), MatrixError> {
    if is_invite(event_type, content) {
        spend_invite(state, sender, state_key)?;
        if invite_is_blocked(state, state_key) {
            return Err(MatrixError::invite_blocked());
        }
    }
    Ok(())
}

/// Whether `target` is a user of this server who has turned invites off
/// (MSC4380).
fn invite_is_blocked(state: &AppState, target: &str) -> bool {
    is_on(target, &state.config.server.name) && state.account_data.invites_blocked(target)
}

/// Whether a user ID is one of `server_name`'s. An ID with no `:` names no
/// server, so it is nobody's.
fn is_on(user_id: &str, server_name: &str) -> bool {
    user_id
        .split_once(':')
        .is_some_and(|(_, domain)| domain == server_name)
}

/// Invite one user, wherever their server is.
///
/// A local target is one membership event. A remote target is the spec's
/// invite handshake: build and sign the event here, hand it to the target's
/// server to co-sign over `v2/invite`, and only then append it — the
/// co-signed event is the one every other server in the room will accept as
/// proof the invitee's server was told. A refusal from that server fails
/// the invite, because an invite it never co-signed is one its user would
/// never see.
async fn invite_user(
    state: &AppState,
    sender: &str,
    room_id: &str,
    target: &str,
    reason: Option<&str>,
    is_direct: bool,
) -> Result<(), MatrixError> {
    let Some((_, domain)) = target.split_once(':') else {
        return Err(MatrixError::bad_json(format!("{target} is not a user ID")));
    };
    if domain == state.config.server.name {
        if state.account_data.invites_blocked(target) {
            return Err(MatrixError::invite_blocked());
        }
        // An invite is the event that most often names a ghost that does
        // not exist yet; the user query gives its service the chance to
        // provision before the membership is written. The verdict is
        // deliberately unchecked — inviting an unclaimed unknown user is
        // still legal Matrix, and only IDs a service claims cost a request.
        let _ = state
            .appservices
            .query_user(target, &state.config.server.name)
            .await;
        let mut extra = member_profile(state, target);
        if is_direct {
            extra.insert("is_direct".to_owned(), json!(true));
        }
        state
            .rooms
            .set_membership_with_checked(
                room_id,
                sender,
                target,
                "invite",
                reason,
                &extra,
                state.key.pair(),
            )
            .await
            .map_err(room_error)?;
        return Ok(());
    }

    let (event_id, event) = state
        .rooms
        .build_invite_event_checked(room_id, sender, target, reason, is_direct, state.key.pair())
        .await
        .map_err(room_error)?;
    let stripped = state
        .rooms
        .stripped_state(room_id, target)
        .map_err(room_error)?;
    // The room's version, not this build's default: the invitee hashes
    // the event under what this names.
    let version = state.rooms.room_version(room_id).map_err(room_error)?;
    let create = state
        .rooms
        .state_event_full(room_id, "m.room.create", "")
        .map_err(room_error)?;
    let invite_state = invite_room_state(stripped, target, &event, create, &version);
    let body = json!({
        "event": event,
        "invite_room_state": invite_state,
        "room_version": version.as_str(),
    });
    let response = state
        .federation
        .remote_invite(domain, room_id, &event_id, &body)
        .await
        .map_err(|error| {
            MatrixError::new(
                StatusCode::BAD_GATEWAY,
                "M_UNKNOWN",
                format!("{domain} did not accept the invite: {error}"),
            )
        })?;

    let mut cosigned = response["event"].clone();
    if !same_invite(&cosigned, &event, &event_id, &version) {
        return Err(MatrixError::new(
            StatusCode::BAD_GATEWAY,
            "M_UNKNOWN",
            format!("{domain} returned a different event than it was asked to sign"),
        ));
    }
    // The peer may return only its own signature; keep our approved proof.
    merge_returned_signatures(&mut cosigned, &event);
    state
        .rooms
        .commit_cosigned(room_id, &event_id, &cosigned)
        .map_err(room_error)?;
    state.rooms.wake_sync_waiters();
    Ok(())
}

/// The `invite_room_state` sent to the invitee's server: the room's stripped
/// state, which the invited user renders the invite from, then the invite
/// itself, which is not yet state anywhere and is exactly the line "who asked
/// you in" a client shows first.
///
/// MSC4311: over federation the create event goes first and as the full PDU,
/// so the invitee's server can check the room ID against it (in v12 the ID is
/// its hash). The other entries stay stripped; the MSC would have them all as
/// PDUs, but the create event is the one a check depends on.
fn invite_room_state(
    mut stripped: Vec<Value>,
    target: &str,
    event: &Value,
    mut create: Value,
    version: &ruma::RoomVersionId,
) -> Vec<Value> {
    stripped.push(json!({
        "type": "m.room.member",
        "state_key": target,
        "sender": event["sender"],
        "content": event["content"],
    }));
    // The read stamps an `event_id` a v3+ PDU does not carry: the ID is
    // the hash of the rest.
    if spindle_core::version::names_events_by_hash(version) {
        create.as_object_mut().map(|o| o.remove("event_id"));
    }
    stripped.retain(|entry| entry["type"] != "m.room.create");
    stripped.insert(0, create);
    stripped
}

/// Whether what the invitee's server returned is the event it was sent,
/// co-signature aside. The reference hash proves it, because signatures are
/// outside the hash. (A v1/v2 ID is not the hash, so the hash is compared to
/// the hash of what was sent, and the ID to the ID.)
fn same_invite(
    cosigned: &Value,
    sent: &Value,
    event_id: &str,
    version: &ruma::RoomVersionId,
) -> bool {
    let object = |value: &Value| match ruma::CanonicalJsonValue::try_from(value.clone()) {
        Ok(ruma::CanonicalJsonValue::Object(object)) => Some(object),
        _ => None,
    };
    match (object(cosigned), object(sent)) {
        (Some(theirs), Some(ours)) => {
            spindle_core::version::same_event(&theirs, &ours, version)
                && spindle_core::version::event_id(&ours, version).is_ok_and(|id| id == event_id)
        }
        _ => false,
    }
}

/// `POST /_matrix/client/v3/rooms/{room_id}/kick`
///
/// A kick is a `leave` the target did not send, which is why it needs no
/// membership of its own: the spec's auth rules read the sender against the
/// target and decide whether the power levels allow it. That check is ruma's
/// (`docs/divergence.md` §3), so a member without kick power gets `M_FORBIDDEN`
/// from the same code path that refuses any other unauthorized state event.
async fn kick_from_room(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path(room_id): axum::extract::Path<String>,
    Json(request): Json<TargetedMembershipRequest>,
) -> Result<Json<Value>, MatrixError> {
    targeted_membership(&state, &identity.user_id, &room_id, &request, "leave").await
}

/// `POST /_matrix/client/v3/rooms/{room_id}/ban`
///
/// Ban is its own membership rather than a leave with a flag, because it has
/// to survive the target trying to rejoin: the auth rules refuse a join whose
/// current membership is `ban`, and they can only do that if the state says
/// `ban`.
async fn ban_from_room(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path(room_id): axum::extract::Path<String>,
    Json(request): Json<TargetedMembershipRequest>,
) -> Result<Json<Value>, MatrixError> {
    targeted_membership(&state, &identity.user_id, &room_id, &request, "ban").await
}

/// `POST /_matrix/client/v3/rooms/{room_id}/unban`
///
/// Unbanning writes `leave`, not "no membership": the room has no way to spell
/// "never here", and `leave` is the state a user who is not banned and not in
/// the room is in.
async fn unban_from_room(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path(room_id): axum::extract::Path<String>,
    Json(request): Json<TargetedMembershipRequest>,
) -> Result<Json<Value>, MatrixError> {
    targeted_membership(&state, &identity.user_id, &room_id, &request, "leave").await
}

async fn targeted_membership(
    state: &AppState,
    sender: &str,
    room_id: &str,
    request: &TargetedMembershipRequest,
    membership: &str,
) -> Result<Json<Value>, MatrixError> {
    state
        .rooms
        .set_membership_checked(
            room_id,
            sender,
            &request.user_id,
            membership,
            request.reason.as_deref(),
            state.key.pair(),
        )
        .await
        .map_err(room_error)?;
    // The spec's response is an empty object, not the event ID. A client that
    // wanted the event reads it from the timeline.
    Ok(Json(json!({})))
}

/// `POST /_matrix/client/v3/rooms/{room_id}/join`
async fn join_room(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path(room_id): axum::extract::Path<String>,
    axum::extract::RawQuery(query): axum::extract::RawQuery,
) -> Result<Json<Value>, MatrixError> {
    join(
        &state,
        &identity.user_id,
        &room_id,
        &server_name_params(query.as_deref()),
    )
    .await
}

/// The repeatable `server_name` query parameters a join may carry.
fn server_name_params(query: Option<&str>) -> Vec<String> {
    form_urlencoded::parse(query.unwrap_or_default().as_bytes())
        .filter(|(key, _)| key == "server_name" || key == "via")
        .map(|(_, value)| value.into_owned())
        .collect()
}

/// `POST /_matrix/client/v3/knock/{roomIdOrAlias}`
///
/// Asking to be let into a room that will not simply admit you. For a room
/// this server holds, `m.room.member` with `membership: knock` goes through
/// the same append as any other membership, and the authorization rules
/// refuse it unless the join rule is `knock` or `knock_restricted` -- which
/// is why knocking on an invite-only room comes back 403 without a line
/// here saying so. For a room somewhere else, the knock is carried there
/// over `make_knock`/`send_knock` by [`knock_remote`].
///
/// Re-knocking is deliberately not special-cased. The rules allow
/// knock -> knock, so a user who knocks twice gets a second event and a
/// second chance to be noticed, which is what the spec's "may knock again"
/// amounts to.
async fn knock_room(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path(room_id_or_alias): axum::extract::Path<String>,
    axum::extract::RawQuery(query): axum::extract::RawQuery,
    body: axum::body::Bytes,
) -> Result<Json<Value>, MatrixError> {
    let request: SelfMembershipRequest = optional_body(&body)?;
    let mut servers = server_name_params(query.as_deref());
    let room_id = resolve_room_target(&state, &room_id_or_alias, &mut servers).await?;
    // A knock is a request to join and costs what a join costs: one event
    // here, or a `make_knock`/`send_knock` handshake with another server.
    limit_write(&state, Budget::JoinLocal, &identity.user_id)?;
    match state
        .rooms
        .set_membership_with_checked(
            &room_id,
            &identity.user_id,
            &identity.user_id,
            "knock",
            request.reason.as_deref(),
            &member_profile(&state, &identity.user_id),
            state.key.pair(),
        )
        .await
    {
        Ok(_) => {
            state.rooms.wake_sync_waiters();
            Ok(Json(json!({ "room_id": room_id })))
        }
        // A room this server does not hold is knocked on through a server
        // that does.
        Err(crate::rooms::RoomError::UnknownRoom(_)) => {
            limit_write(&state, Budget::JoinRemote, &identity.user_id)?;
            knock_remote(
                &state,
                &identity.user_id,
                &room_id,
                request.reason.as_deref(),
                &servers,
            )
            .await
        }
        Err(error) => Err(room_error(error)),
    }
}

/// Walk the `make_knock`/`send_knock` handshake as the knocking server.
///
/// Deliberately not a smaller [`join_remote`]. A join ends with this server
/// holding the room: `send_join` hands back the state and the auth chain to
/// seed it from. A knock ends with this server holding *nothing* -- the
/// knocker is not a member, so no peer will send us the room's events, and
/// `send_knock` hands back only the stripped view the knocker may render
/// while they wait. What is recorded is therefore a side row, not a log.
///
/// The federated half of knocking was written once before (#224) and lost:
/// it merged into the branch it was stacked on after that branch had
/// already merged, so `main` never carried it, and every federated knock
/// subtest in Complement failed on the 404 this route used to answer with
/// (#231). This is that slice, on today's code.
async fn knock_remote(
    state: &AppState,
    user_id: &str,
    room_id: &str,
    reason: Option<&str>,
    servers: &[String],
) -> Result<Json<Value>, MatrixError> {
    let candidates = join_candidates(
        &state.config.server.name,
        room_id,
        servers,
        knock_origin(state, user_id, room_id).as_deref(),
    );
    if candidates.is_empty() {
        return Err(MatrixError::new(
            StatusCode::NOT_FOUND,
            "M_NOT_FOUND",
            format!("{room_id} is not on this server and no server_name was given"),
        ));
    }

    let mut last_refusal = String::new();
    // A status a resident *chose* outranks anything a later candidate does,
    // because it is the room's own answer. Without this, a room that says
    // "no" and a network that says nothing reach the client identically,
    // and only one of them is worth retrying.
    let mut answered: Option<MatrixError> = None;
    let mut templates = ask_for_templates(state, candidates, room_id, user_id, Template::Knock);
    while let Some((server, made)) = templates.next().await {
        let (mut template, version) = match made {
            Ok(body) => {
                let named = body["room_version"].as_str().unwrap_or_default();
                match ruma::RoomVersionId::try_from(named) {
                    Ok(version) if crate::surface::supports_room_version(named) => {
                        (body["event"].clone(), version)
                    }
                    _ => {
                        last_refusal =
                            format!("{server}: the room is version {named}, which we do not speak");
                        continue;
                    }
                }
            }
            Err(crate::federation::FederationError::Answered { status, body }) => {
                answered.get_or_insert_with(|| relayed_refusal(status, &body));
                last_refusal = format!("{server} refused make_knock: {status} {body}");
                continue;
            }
            Err(error) => {
                last_refusal = error.to_string();
                continue;
            }
        };

        let asked = MembershipAsked::new(room_id, user_id, "knock");
        // Asked before the template is written to: only a template with
        // an object for its content can take the fields below.
        if let Err(error) = asked.admits(&template) {
            last_refusal = format!("{server}: {error}");
            continue;
        }

        // The reason and the profile are the knocker's, so they go on after
        // the template. A resident server has no way to know either, and a
        // template that came back already carrying a reason would be the
        // resident putting words in the knocker's mouth.
        for (field, value) in member_profile(state, user_id) {
            template["content"][field] = value;
        }
        if let Some(reason) = reason {
            template["content"]["reason"] = json!(reason);
        }

        let (knock_id, knock) = match sign_membership_template(state, &template, &version, &asked) {
            Ok(signed) => signed,
            Err(error) => {
                last_refusal = format!("{server}: {error}");
                continue;
            }
        };

        let response = match state
            .federation
            .remote_send_knock(&server, room_id, &knock_id, &knock)
            .await
        {
            Ok(body) => body,
            Err(crate::federation::FederationError::Answered { status, body }) => {
                answered.get_or_insert_with(|| relayed_refusal(status, &body));
                last_refusal = format!("{server} refused send_knock: {status} {body}");
                continue;
            }
            Err(error) => {
                last_refusal = error.to_string();
                continue;
            }
        };

        let knock_state = response["knock_room_state"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        state
            .rooms
            .record_pending_knock(user_id, room_id, &server, &knock_state)
            .map_err(room_error)?;
        state.rooms.wake_sync_waiters();
        return Ok(Json(json!({ "room_id": room_id })));
    }

    Err(answered.unwrap_or_else(|| {
        MatrixError::new(
            StatusCode::BAD_GATEWAY,
            "M_UNKNOWN",
            format!("no server admitted the knock: {last_refusal}"),
        )
    }))
}

/// A resident server's refusal, relayed to the client as its own.
///
/// The brokering server has nothing to add: it asked on the user's behalf
/// and the room said no. Re-coding that as a 502 would tell the client to
/// retry something that will be refused every time (#231).
fn relayed_refusal(status: u16, body: &Value) -> MatrixError {
    // `errcode` is a `&'static str` precisely so a code cannot be invented,
    // and a peer's string is not static -- so it is matched against the
    // codes this path can produce rather than passed through. Anything else
    // becomes M_FORBIDDEN, which is what a refusal without a recognised code
    // amounts to: the room said no and would not say why in a way we speak.
    const RELAYED: &[&str] = &[
        "M_FORBIDDEN",
        "M_NOT_FOUND",
        "M_UNSUPPORTED_ROOM_VERSION",
        "M_INCOMPATIBLE_ROOM_VERSION",
        "M_BAD_JSON",
        "M_UNKNOWN",
    ];
    let theirs = body["errcode"].as_str().unwrap_or_default();
    let errcode = RELAYED
        .iter()
        .find(|known| **known == theirs)
        .copied()
        .unwrap_or("M_FORBIDDEN");
    MatrixError::new(
        StatusCode::from_u16(status).unwrap_or(StatusCode::FORBIDDEN),
        errcode,
        body["error"]
            .as_str()
            .unwrap_or("the room refused the request")
            .to_owned(),
    )
}

/// The server a standing knock was brokered through, if one stands: the
/// knock's twin of [`invite_origin`], and the one server that certainly
/// holds the room when the user knocks again or withdraws.
fn knock_origin(state: &AppState, user_id: &str, room_id: &str) -> Option<String> {
    state
        .rooms
        .pending_knock(user_id, room_id)
        .ok()
        .flatten()
        .and_then(|record| record["origin"].as_str().map(ToOwned::to_owned))
}

/// A room ID, or the room an alias names -- appending every server the
/// resolution turns up to `servers`.
///
/// A remote alias is the owning server's to resolve, exactly as on the join
/// path, and the servers it names are the ones that can broker the request:
/// without them a knock on `#room:elsewhere` would resolve and then have
/// nowhere to send the knock.
async fn resolve_room_target(
    state: &AppState,
    room_id_or_alias: &str,
    servers: &mut Vec<String>,
) -> Result<String, MatrixError> {
    if !room_id_or_alias.starts_with('#') {
        return Ok(room_id_or_alias.to_owned());
    }
    if let Some(record) = state
        .directory
        .resolve(room_id_or_alias)
        .map_err(|error| directory_error(&error))?
    {
        return Ok(record.room_id);
    }
    if let Some((_, domain)) = room_id_or_alias.split_once(':')
        && domain != state.config.server.name
        && let Ok(answer) = state
            .federation
            .remote_query_directory(domain, room_id_or_alias)
            .await
        && let Some(room_id) = answer["room_id"].as_str()
    {
        add_named_servers(servers, &answer);
        return Ok(room_id.to_owned());
    }
    Err(MatrixError::new(
        StatusCode::NOT_FOUND,
        "M_NOT_FOUND",
        format!("no room is called {room_id_or_alias}"),
    ))
}

/// Add the servers a directory answer names to the candidates, each once.
fn add_named_servers(servers: &mut Vec<String>, answer: &Value) {
    for named in answer["servers"].as_array().into_iter().flatten() {
        if let Some(named) = named.as_str()
            && !servers.iter().any(|server| server == named)
        {
            servers.push(named.to_owned());
        }
    }
}

/// `POST /_matrix/client/v3/join/{room_id_or_alias}`
///
/// Takes either form. An alias is resolved through the directory first; a room
/// ID is used as it stands.
///
/// The two are told apart by their sigil rather than by trying one and falling
/// back to the other. A fallback would turn "this alias points nowhere" into
/// "no such room", which is a different fault with a different fix: one is a
/// directory that needs an entry, the other is a room that does not exist.
async fn join_room_by_id_or_alias(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path(room_id_or_alias): axum::extract::Path<String>,
    axum::extract::RawQuery(query): axum::extract::RawQuery,
) -> Result<Json<Value>, MatrixError> {
    let mut servers = server_name_params(query.as_deref());
    let room_id = if room_id_or_alias.starts_with('#') {
        let local = state
            .directory
            .resolve(&room_id_or_alias)
            .map_err(|error| directory_error(&error))?;
        // An alias another server owns is that server's to resolve: ask its
        // directory over federation, and remember the servers it names —
        // they are the ones that can vouch for the room.
        let alias_domain = room_id_or_alias
            .split_once(':')
            .map(|(_, domain)| domain.to_owned());
        let resolved = match (local, alias_domain) {
            (Some(record), _) => Some(record.room_id),
            (None, Some(domain)) if domain != state.config.server.name => {
                match state
                    .federation
                    .remote_query_directory(&domain, &room_id_or_alias)
                    .await
                {
                    Ok(answer) => {
                        add_named_servers(&mut servers, &answer);
                        answer["room_id"].as_str().map(str::to_owned)
                    }
                    Err(error) => {
                        tracing::debug!("remote alias resolution failed: {error}");
                        None
                    }
                }
            }
            (None, _) => None,
        };
        resolved.ok_or_else(|| {
            MatrixError::new(
                StatusCode::NOT_FOUND,
                "M_NOT_FOUND",
                format!("no room is called {room_id_or_alias}"),
            )
        })?
    } else {
        room_id_or_alias
    };
    join(&state, &identity.user_id, &room_id, &servers).await
}

async fn join(
    state: &AppState,
    user_id: &str,
    room_id: &str,
    servers: &[String],
) -> Result<Json<Value>, MatrixError> {
    // #342: a server with no joined member in a room is not a resident of
    // it, even when it still holds a copy because everyone local left. The
    // copy's state is one no resident will defend (peers fan out only to
    // servers with a joined or invited member), so answering the join from
    // it authorizes against stale rules. A known-but-unresident room goes
    // remote like an unknown one; an unknown room reads back no members
    // and takes the same path. A pending invite is the exception: it is a
    // live grant from a resident, so the local path that honors it stays.
    // A locally blocked room is answered locally too: the block is this
    // server's own administrative state, which no resident across
    // federation knows or enforces, so asking one could let a blocked
    // user back in wherever the resident admits.
    let resident = state
        .rooms
        .joined_member_ids(room_id)
        .map(|ids| ids.iter().any(|id| is_on(id, &state.config.server.name)))
        .unwrap_or(false);
    // Either record counts: the pending index feeds `/sync`, while the
    // room's own member event is what authorization reads, and the two
    // can disagree mid-flight. One disagreement is not mid-flight but
    // standing: a room this server holds, whose own state does not
    // invite the user, with a record that arrived out of band. There
    // the record is the inviter's claim against this server's
    // authoritative state — a user it still shows as banned would be
    // refused by the local path on the strength of a grant the state
    // never gave. The resident who sent the invite holds the state
    // that honors it, so that join goes remote and is judged there.
    let invited_by_state = state
        .rooms
        .state_event_full(room_id, "m.room.member", user_id)
        .map(|event| event["content"]["membership"] == "invite")
        .unwrap_or(false);
    let held = state.rooms.summary(room_id).is_ok();
    let invited = invited_by_state
        || (!held
            && state
                .rooms
                .pending_invite(user_id, room_id)
                .map(|invite| invite.is_some())
                .unwrap_or(false));
    let blocked = state
        .rooms
        .room_block(room_id)
        .map(|record| record.is_some())
        .unwrap_or(false);
    if join_goes_remote(resident, invited, blocked) {
        limit_write(state, Budget::JoinRemote, user_id)?;
        return join_remote(state, user_id, room_id, servers).await;
    }
    limit_write(state, Budget::JoinLocal, user_id)?;
    match state
        .rooms
        .set_membership_with_checked(
            room_id,
            user_id,
            user_id,
            "join",
            None,
            &member_profile(state, user_id),
            state.key.pair(),
        )
        .await
    {
        Ok(_) => Ok(Json(json!({ "room_id": room_id }))),
        // A room this server has never held may still be joinable: through
        // the servers the client named, or the one in the room ID itself.
        Err(crate::rooms::RoomError::UnknownRoom(_)) => {
            limit_write(state, Budget::JoinRemote, user_id)?;
            join_remote(state, user_id, room_id, servers).await
        }
        Err(error) => Err(room_error(error)),
    }
}

/// Whether a join is asked of another server rather than written here: this
/// server has no joined member in the room, the user holds no invite to it,
/// and this server has not blocked it.
fn join_goes_remote(resident: bool, invited: bool, blocked: bool) -> bool {
    !resident && !invited && !blocked
}

/// The server a pending invite for `user_id` to `room_id` came from, if
/// there is one: the one server certain to hold the room.
fn invite_origin(state: &AppState, user_id: &str, room_id: &str) -> Option<String> {
    state
        .rooms
        .pending_invite(user_id, room_id)
        .ok()
        .flatten()
        .and_then(|record| record["origin"].as_str().map(ToOwned::to_owned))
}

/// The membership a template is asked for.
#[derive(Clone, Copy)]
enum Template {
    Join,
    Knock,
    Leave,
}

/// Ask `candidates` for a template to enter or leave `room_id` with. A
/// candidate that is silent does not hold up the next: see [`Staggered`].
/// The templates change nothing on the servers asked, so more than one may
/// be asked at once; what is signed from one is sent only where it came from.
fn ask_for_templates(
    state: &AppState,
    candidates: Vec<String>,
    room_id: &str,
    user_id: &str,
    template: Template,
) -> Staggered<Result<Value, crate::federation::FederationError>> {
    let federation = Arc::clone(&state.federation);
    let (room_id, user_id) = (room_id.to_owned(), user_id.to_owned());
    Staggered::new(candidates, move |server| {
        let federation = Arc::clone(&federation);
        let (room_id, user_id) = (room_id.clone(), user_id.clone());
        async move {
            match template {
                Template::Join => {
                    federation
                        .remote_make_join(&server, &room_id, &user_id)
                        .await
                }
                Template::Knock => {
                    federation
                        .remote_make_knock(&server, &room_id, &user_id)
                        .await
                }
                Template::Leave => {
                    federation
                        .remote_make_leave(&server, &room_id, &user_id)
                        .await
                }
            }
        }
    })
}

/// Walk the `make_join`/`send_join` handshake as the joining server.
async fn join_remote(
    state: &AppState,
    user_id: &str,
    room_id: &str,
    servers: &[String],
) -> Result<Json<Value>, MatrixError> {
    let candidates = join_candidates(
        &state.config.server.name,
        room_id,
        servers,
        invite_origin(state, user_id, room_id).as_deref(),
    );
    if candidates.is_empty() {
        return Err(MatrixError::new(
            StatusCode::NOT_FOUND,
            "M_NOT_FOUND",
            format!("{room_id} is not on this server and no server_name was given"),
        ));
    }

    let mut last_refusal = String::new();
    // A refusal a resident *chose* is the room's own answer -- the join rule
    // refused this user -- and outranks whatever a later candidate does. See
    // `knock_remote`, which has the same loop for the same reason.
    let mut answered: Option<MatrixError> = None;
    let mut templates = ask_for_templates(state, candidates, room_id, user_id, Template::Join);
    while let Some((server, made)) = templates.next().await {
        let (template, version) = match made {
            Ok(body) => {
                // The resident names the room's version, and this server
                // asked only for versions it speaks -- but a peer is not
                // obliged to answer with one of them, and signing under a
                // version we cannot parse would mint an unnameable event.
                let named = body["room_version"].as_str().unwrap_or_default();
                match ruma::RoomVersionId::try_from(named) {
                    Ok(version) if crate::surface::supports_room_version(named) => {
                        (body["event"].clone(), version)
                    }
                    _ => {
                        last_refusal =
                            format!("{server}: the room is version {named}, which we do not speak");
                        continue;
                    }
                }
            }
            Err(crate::federation::FederationError::Answered { status, body }) => {
                answered.get_or_insert_with(|| relayed_refusal(status, &body));
                last_refusal = format!("{server} refused make_join: {status} {body}");
                continue;
            }
            Err(error) => {
                last_refusal = error.to_string();
                continue;
            }
        };

        // Finish the template: timestamp, content hash, our signature —
        // exactly what a resident server's send_join will verify.
        let asked = MembershipAsked::new(room_id, user_id, "join");
        let (join_id, join) = match sign_membership_template(state, &template, &version, &asked) {
            Ok(signed) => signed,
            Err(error) => {
                last_refusal = format!("{server}: {error}");
                continue;
            }
        };

        let response = match state
            .federation
            .remote_send_join(&server, room_id, &join_id, &join, true)
            .await
        {
            Ok(body) => body,
            Err(crate::federation::FederationError::Answered { status, body }) => {
                answered.get_or_insert_with(|| relayed_refusal(status, &body));
                last_refusal = format!("{server} refused send_join: {status} {body}");
                continue;
            }
            Err(error) => {
                last_refusal = error.to_string();
                continue;
            }
        };

        return finish_join(
            state, &server, room_id, user_id, &version, &response, join, &join_id,
        )
        .await;
    }

    Err(answered.unwrap_or_else(|| {
        MatrixError::new(
            StatusCode::BAD_GATEWAY,
            "M_UNKNOWN",
            format!("no server admitted the join: {last_refusal}"),
        )
    }))
}

/// Finish a join the resident accepted: record it into a room this
/// server already holds, or seed a fresh room from the answer.
///
/// #342: the room may already be held here with a stale copy, which is
/// exactly how an unresident join reaches this path. The seeder only
/// takes fresh rooms, while the resident has already made the decision,
/// so a held room records the resident's own event on the state the
/// resident answered with instead.
#[allow(clippy::too_many_arguments, reason = "one hand-off, named at the call")]
async fn finish_join(
    state: &AppState,
    server: &str,
    room_id: &str,
    user_id: &str,
    version: &ruma::RoomVersionId,
    response: &Value,
    join: Value,
    join_id: &str,
) -> Result<Json<Value>, MatrixError> {
    let mut join = join;
    merge_returned_signatures(&mut join, &response["event"]);
    if let Some(answer) =
        record_held_join(state, user_id, room_id, server, response, &join, join_id).await
    {
        return answer;
    }
    let (seed_state, seed_rest) = join_seeds(response);
    // The answering server is one the client can name, and the room starts
    // here from what it says: nothing of it is taken unchecked.
    let seed = crate::inbound::verify_seed(state, room_id, version, seed_state, seed_rest, &join)
        .await
        .map_err(|why| {
            tracing::warn!(room = room_id, server, "a join answer was refused: {why}");
            MatrixError::new(
                StatusCode::BAD_GATEWAY,
                "M_UNKNOWN",
                format!("{server} answered the join with a room that does not verify: {why}"),
            )
        })?;
    let partial = partial_join(server, room_id, join_id, version, response);
    // The room's whole state is written here, seconds of it for a large
    // room, so the worker's other tasks move to another thread.
    crate::blocking::section(
        &state.metrics,
        crate::metrics::BlockingTask::ColdLoad,
        || {
            state.rooms.join_remote(
                room_id,
                &seed.state,
                &seed.rest,
                &join,
                join_id,
                partial.as_ref(),
            )
        },
    )
    .map_err(room_error)?;
    record_join_history(state, room_id, &join, join_id, server);
    state.rooms.wake_sync_waiters();
    Ok(Json(json!({ "room_id": room_id })))
}

/// The events a `send_join` answer seeds the room from: what becomes its
/// state, and the rest.
fn join_seeds(response: &Value) -> (Vec<Value>, Vec<Value>) {
    let arrays =
        |key: &str| -> Vec<Value> { response[key].as_array().cloned().unwrap_or_default() };
    // A stock room answers with `state` and `auth_chain`; a state-DAG
    // room (MSC4242) with `state_dag` and `timeline`. Both are the
    // events to seed from, and the seeding tells them apart by the
    // room's version.
    let mut seed_state = arrays("state");
    seed_state.extend(arrays("state_dag"));
    let mut seed_rest = arrays("auth_chain");
    seed_rest.extend(arrays("timeline"));
    // MSC4354: a Spindle resident adds the room's unexpired sticky
    // events, which a joiner that backfills nothing could not
    // otherwise hold -- their predecessors are history it never sees.
    seed_rest.extend(arrays("msc4354_sticky"));
    (seed_state, seed_rest)
}

/// The partial-state record of a join the resident answered with
/// `members_omitted` (MSC3706), or `None` for a full answer.
///
/// A state-DAG room (MSC4242) is never taken as partial: its answer is the
/// whole state DAG, and Synapse does not offer partial joins there either.
/// `servers_in_room` is the resident's to give; whatever it names that is
/// not a server name is dropped, and the resident itself is always kept,
/// because it is the one server certain to hold the room.
fn partial_join(
    via: &str,
    room_id: &str,
    join_id: &str,
    version: &ruma::RoomVersionId,
    response: &Value,
) -> Option<crate::rooms::PartialState> {
    if response["members_omitted"] != json!(true) || spindle_core::is_state_dag(version) {
        return None;
    }
    let mut servers: Vec<String> = response["servers_in_room"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter(|server| ruma::ServerName::parse(server).is_ok())
        .map(str::to_owned)
        .collect();
    if !servers.iter().any(|server| server == via) {
        servers.insert(0, via.to_owned());
    }
    Some(crate::rooms::PartialState {
        room_id: room_id.to_owned(),
        join_event_id: join_id.to_owned(),
        via: via.to_owned(),
        servers_in_room: servers,
    })
}

/// `send_join` brings state, not history. Record the history before the
/// join as a federation gap, which the backfill loop fills in the
/// background (#461). The join stands whether or not this works.
fn record_join_history(state: &AppState, room_id: &str, join: &Value, join_id: &str, server: &str) {
    match state.rooms.record_join_gap(room_id, join, join_id, server) {
        Ok(true) => state.backfill.poke(room_id),
        Ok(false) => {}
        Err(error) => {
            tracing::warn!(%error, %room_id, %server, "cannot record the history a join left out");
        }
    }
}

/// #342: record a resident-accepted remote join when this server
/// already holds the room. The resident judged the join event itself,
/// so the event is recorded on the state the resident answered with
/// ([`Rooms::record_resident_join`]): re-judging a fresh local join
/// against this server's copy refuses the join wherever the copy is
/// stale, which is the very case that brought the join here. Where the
/// resident's answer cannot be recorded that way (a state-DAG room, an
/// answer with no state), the local path below is the fallback, and its
/// answer stands. `None` means the room is not held here and the
/// caller should seed it fresh from the resident's answer.
async fn record_held_join(
    state: &AppState,
    user_id: &str,
    room_id: &str,
    server: &str,
    response: &Value,
    join: &Value,
    join_id: &str,
) -> Option<Result<Json<Value>, MatrixError>> {
    if state.rooms.joined_member_ids(room_id).is_err() {
        return None;
    }
    if let Some((state_events, auth_events)) =
        verified_answer(state, room_id, server, response).await
        && state
            .rooms
            .record_resident_join(room_id, join_id, join, &state_events, &auth_events, server)
            .is_ok()
    {
        state.rooms.wake_sync_waiters();
        return Some(Ok(Json(json!({ "room_id": room_id }))));
    }
    Some(
        match state
            .rooms
            .set_membership_with_checked(
                room_id,
                user_id,
                user_id,
                "join",
                None,
                &member_profile(state, user_id),
                state.key.pair(),
            )
            .await
        {
            Ok(_) => {
                state.rooms.wake_sync_waiters();
                Ok(Json(json!({ "room_id": room_id })))
            }
            Err(error) => Err(room_error(error)),
        },
    )
}

/// The `state` and `auth_chain` of a `send_join` answer for a room this
/// server holds, with every event's signatures checked, or `None` when
/// one does not verify.
///
/// The room has history here, and the answering server is one the
/// client named. An unchecked answer is that server's word alone on who
/// is in the room and who may join it, so it could put a stranger into
/// a private room this server still holds. The room's version is read
/// from this server's copy, not from the answer.
async fn verified_answer(
    state: &AppState,
    room_id: &str,
    server: &str,
    response: &Value,
) -> Option<(Vec<Value>, Vec<Value>)> {
    let version = state.rooms.room_version(room_id).ok()?;
    let mut events = response["state"].as_array().cloned().unwrap_or_default();
    let state_len = events.len();
    events.extend(
        response["auth_chain"]
            .as_array()
            .into_iter()
            .flatten()
            .cloned(),
    );
    match crate::inbound::verify_join_answer(state, room_id, &version, &events).await {
        Ok(mut verified) => {
            let auth_events = verified.split_off(state_len);
            Some((verified, auth_events))
        }
        Err(error) => {
            tracing::warn!(%error, %room_id, %server, "a send_join answer did not verify");
            None
        }
    }
}

/// `POST /_matrix/client/v3/rooms/{room_id}/leave`
async fn leave_room(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path(room_id): axum::extract::Path<String>,
    body: axum::body::Bytes,
) -> Result<Json<Value>, MatrixError> {
    let request: SelfMembershipRequest = optional_body(&body)?;
    // Whether what stands for the caller is only an out-of-band invite:
    // a pending record, no invite in the room's own state, and no join.
    // The reads are of the caller's own rows, keyed by their own ID, and
    // they gate clearing the caller's own record; nothing of the room
    // is read for anyone else, and nothing is shown to anyone.
    let has_pending_invite = state
        .rooms
        .pending_invite(&identity.user_id, &room_id)
        .ok()
        .flatten()
        .is_some();
    // nosemgrep: room-read-without-authorization
    let invited_by_room_state = state
        .rooms
        .room_state_invites(&room_id, &identity.user_id)
        .unwrap_or(false);
    let already_joined = state
        .rooms
        .is_joined(&identity.user_id, &room_id)
        .unwrap_or(true);
    let only_an_out_of_band_invite =
        only_an_out_of_band_invite(has_pending_invite, invited_by_room_state, already_joined);
    match state
        .rooms
        .set_membership_checked(
            &room_id,
            &identity.user_id,
            &identity.user_id,
            "leave",
            request.reason.as_deref(),
            state.key.pair(),
        )
        .await
    {
        Ok(_) => Ok(Json(json!({}))),
        // A room this server holds no log for can still be left in the one
        // way that matters here: rejecting the pending invite that named it.
        Err(crate::rooms::RoomError::UnknownRoom(_))
            if state
                .rooms
                .pending_invite(&identity.user_id, &room_id)
                .ok()
                .flatten()
                .is_some() =>
        {
            leave_remote(
                &state,
                &identity.user_id,
                &room_id,
                invite_origin(&state, &identity.user_id, &room_id).as_deref(),
            )
            .await;
            state
                .rooms
                .clear_pending_invite(&identity.user_id, &room_id)
                .map_err(room_error)?;
            Ok(Json(json!({})))
        }
        // Or withdrawing a knock made through another server: the same
        // handshake, against the server that took the knock.
        Err(crate::rooms::RoomError::UnknownRoom(_))
            if state
                .rooms
                .pending_knock(&identity.user_id, &room_id)
                .ok()
                .flatten()
                .is_some() =>
        {
            leave_remote(
                &state,
                &identity.user_id,
                &room_id,
                knock_origin(&state, &identity.user_id, &room_id).as_deref(),
            )
            .await;
            state
                .rooms
                .clear_pending_knock(&identity.user_id, &room_id)
                .map_err(room_error)?;
            Ok(Json(json!({})))
        }
        // The room is held here and its rules refuse the leave, but what
        // stands for the user is an out-of-band invite the room's own
        // state never held. Leaving is how the invitee declines it, and
        // it clears the record as the unknown-room path above does.
        Err(_) if only_an_out_of_band_invite => {
            leave_remote(
                &state,
                &identity.user_id,
                &room_id,
                invite_origin(&state, &identity.user_id, &room_id).as_deref(),
            )
            .await;
            state
                .rooms
                .clear_pending_invite(&identity.user_id, &room_id)
                .map_err(room_error)?;
            Ok(Json(json!({})))
        }
        Err(error) => Err(room_error(error)),
    }
}

/// Whether all that stands for a user is an out-of-band invite: a pending
/// record, with no invite in the room's own state and no join.
fn only_an_out_of_band_invite(
    has_pending_invite: bool,
    invited_by_room_state: bool,
    already_joined: bool,
) -> bool {
    has_pending_invite && !invited_by_room_state && !already_joined
}

/// Walk `make_leave`/`send_leave` against whoever holds the room, `origin`
/// first: the server that sent the invite or took the knock being left.
///
/// Best-effort by design, which is Synapse's behavior too: the user must be
/// able to clear an invite even when the inviting server is gone, so a
/// handshake that fails on every candidate is logged and the local record
/// is cleared anyway. The room's own state ends up stale on the resident
/// side only in the case where the resident is unreachable — the one case
/// where it cannot be helped.
async fn leave_remote(state: &AppState, user_id: &str, room_id: &str, origin: Option<&str>) {
    let candidates = join_candidates(&state.config.server.name, room_id, &[], origin);
    let mut templates = ask_for_templates(state, candidates, room_id, user_id, Template::Leave);
    while let Some((server, made)) = templates.next().await {
        let (template, version) = match made {
            Ok(body) => {
                let named = body["room_version"].as_str().unwrap_or_default();
                match ruma::RoomVersionId::try_from(named) {
                    Ok(version) if crate::surface::supports_room_version(named) => {
                        (body["event"].clone(), version)
                    }
                    _ => {
                        tracing::debug!("make_leave via {server}: room version {named}");
                        continue;
                    }
                }
            }
            Err(error) => {
                tracing::debug!("make_leave via {server}: {error}");
                continue;
            }
        };
        let asked = MembershipAsked::new(room_id, user_id, "leave");
        let (event_id, leave) = match sign_membership_template(state, &template, &version, &asked) {
            Ok(signed) => signed,
            Err(error) => {
                tracing::debug!("leave template via {server}: {error}");
                continue;
            }
        };
        match state
            .federation
            .remote_send_leave(&server, room_id, &event_id, &leave)
            .await
        {
            Ok(()) => return,
            Err(error) => tracing::debug!("send_leave via {server}: {error}"),
        }
    }
    tracing::debug!("no server accepted the rejection of {room_id}; clearing locally");
}

#[derive(Debug, Deserialize)]
struct MembersQuery {
    membership: Option<String>,
    not_membership: Option<String>,
    /// A sync token: the roster as it stood when that token was issued,
    /// rather than the room's present. The two differ whenever someone
    /// joined after the client's last sync, and an E2EE client that shares
    /// a room key with the present roster then encrypts for a device its
    /// sync never told it about.
    at: Option<String>,
}

/// `GET /_matrix/client/v3/rooms/{room_id}/members`
///
/// The room's member events, whole, optionally filtered by membership.
/// Read through [`crate::rooms::Rooms::read_scope`]: a member sees the roster as it is, a former
/// member of a `shared`-visibility room sees it as it stood when they left
/// (#268), and a stranger sees nothing -- this is the membership oracle
/// `/joined_members` guards against, one route over.
async fn room_members(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path(room_id): axum::extract::Path<String>,
    axum::extract::Query(query): axum::extract::Query<MembersQuery>,
) -> Result<axum::response::Response, MatrixError> {
    // A Synapse stream token kept across the migration (Element Web keeps
    // its sync accumulator's tokens) asks about a point this server cannot
    // place; the members as they are now is the honest nearest answer, and
    // a 400 would leave the room's member list empty (#568).
    let at = crate::tokens::Sync::resume(query.at.as_deref())
        .map_err(|error| {
            MatrixError::new(
                StatusCode::BAD_REQUEST,
                "M_INVALID_PARAM",
                error.to_string(),
            )
        })?
        .position();
    // Refuses at once. The read settles it again in its turn. Bound to a
    // name because that is the form the authorization rule knows.
    let _reader = state
        .rooms
        .reader(&identity.user_id, &room_id)
        .map_err(room_error)?;
    // A partial-state room (MSC3706) knows few of its members until its
    // resync lands, and an E2EE client encrypts for the roster it is given:
    // the roster waits, as Synapse's does (`rooms::partial`).
    state.rooms.await_full_state(&room_id).await;
    let reads = state.reads.of(&identity.user_id);
    reads
        .answer(move || {
            let reader = state
                .rooms
                .reader(&identity.user_id, &room_id)
                .map_err(room_error)?;
            let events = match at {
                Some(position) => reader.members_at(position),
                None => reader.members(),
            }
            .map_err(room_error)?;
            let chunk: Vec<Value> = events
                .into_iter()
                .filter(|event| {
                    member_matches(
                        event,
                        query.membership.as_deref(),
                        query.not_membership.as_deref(),
                    )
                })
                .collect();
            Ok(json!({ "chunk": chunk }))
        })
        .await
}

/// Whether `/members` lists this member event: its membership is the one
/// asked for, if one was, and not the one asked to be left out, if one was.
fn member_matches(event: &Value, wanted: Option<&str>, unwanted: Option<&str>) -> bool {
    let membership = event["content"]["membership"].as_str().unwrap_or_default();
    wanted.is_none_or(|wanted| wanted == membership)
        && unwanted.is_none_or(|unwanted| unwanted != membership)
}

/// `GET /_matrix/client/v3/rooms/{room_id}/joined_members`
///
/// Restricted to those who may read the room: its members, and anybody
/// at all when the room is world-readable. The roster is the room's
/// state, and the spec lets a world-readable room's state be read by
/// anyone; a preview of such a room (matrix-rust-sdk's `RoomPreview`)
/// reads `/state` and this together, and a 403 here made the whole
/// preview fail. Handing the roster to a non-member of any other room
/// would leak who is in a room they cannot see, which `may_read` refuses.
async fn room_joined_members(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path(room_id): axum::extract::Path<String>,
) -> Result<axum::response::Response, MatrixError> {
    may_read_room(&state, &identity.user_id, &room_id)?;
    // As `/members`: the roster of a partial-state room waits for its
    // resync.
    state.rooms.await_full_state(&room_id).await;
    let reads = state.reads.of(&identity.user_id);
    reads
        .answer(move || {
            // Settled again: the wait for a turn can be long.
            may_read_room(&state, &identity.user_id, &room_id)?;
            let members = state.rooms.joined_members(&room_id).map_err(room_error)?;
            Ok(json!({ "joined": members }))
        })
        .await
}

/// `POST /_matrix/client/v3/rooms/{room_id}/forget`
///
/// Nothing is appended: forgetting is one user's bookkeeping, so the room's
/// log is untouched and every other member's view of it is unchanged. The
/// spec's own wording is that the room is removed from the user's view, not
/// from the server.
async fn forget_room(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path(room_id): axum::extract::Path<String>,
) -> Result<Json<Value>, MatrixError> {
    state
        .rooms
        .forget(&identity.user_id, &room_id)
        .map_err(room_error)?;
    Ok(Json(json!({})))
}

#[derive(Debug, Deserialize)]
struct TypingRequest {
    typing: bool,
    /// Milliseconds. Absent means the server's default; the spec makes it
    /// optional and clients frequently omit it when stopping.
    timeout: Option<u64>,
}

/// `PUT /_matrix/client/v3/rooms/{room_id}/typing/{user_id}`
///
/// Nothing is appended. Typing has no linear index and never enters the log:
/// it is the clearest case in the API of state that is not an event, and
/// writing it down would mean a restart could restore a claim about the
/// present that is no longer true.
async fn set_typing(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path((room_id, user_id)): axum::extract::Path<(String, String)>,
    Json(request): Json<TypingRequest>,
) -> Result<Json<Value>, MatrixError> {
    typing_about_self(&identity.user_id, &user_id)?;
    let joined = state.rooms.joined(&identity.user_id).map_err(room_error)?;
    typing_in_joined_room(&joined, &room_id, &user_id)?;
    let timeout = typing_timeout(request.timeout);
    state
        .typing
        .set(&room_id, &user_id, request.typing, timeout);
    // The room's remote members hear about it as an m.typing EDU on the
    // next transaction out — and a start or stop with no event traffic
    // still goes, because the drain sends EDU-only transactions. The caller
    // was checked against the joined list above, which is stricter than
    // `may_read_room`: typing needs membership now, not history.
    // nosemgrep: room-read-without-authorization
    if let Ok(domains) = state.rooms.remote_domains(&room_id) {
        for destination in domains {
            state.federation.queue_edu(
                &destination,
                json!({
                    "edu_type": "m.typing",
                    "content": {
                        "room_id": room_id,
                        "user_id": user_id,
                        "typing": request.typing,
                    },
                }),
            );
        }
    }
    Ok(Json(json!({})))
}

/// Only about yourself. The path carries a user ID because the endpoint's
/// shape allows an application service to type as a user it owns; for anyone
/// else it can only ever be their own.
fn typing_about_self(caller: &str, user_id: &str) -> Result<(), MatrixError> {
    if caller != user_id {
        return Err(MatrixError::forbidden(
            "you can only say that you are typing",
        ));
    }
    Ok(())
}

/// Typing is said only in a room the user has joined.
fn typing_in_joined_room(
    joined: &[String],
    room_id: &str,
    user_id: &str,
) -> Result<(), MatrixError> {
    if !joined.iter().any(|room| room == room_id) {
        return Err(MatrixError::forbidden(format!(
            "{user_id} is not in {room_id}"
        )));
    }
    Ok(())
}

/// How long the notice stands: the milliseconds asked for, or the default.
fn typing_timeout(asked: Option<u64>) -> std::time::Duration {
    asked.map_or(
        crate::typing::DEFAULT_TIMEOUT,
        std::time::Duration::from_millis,
    )
}

/// `GET /_matrix/client/v1/room_summary/{room_id_or_alias}` (MSC3266)
///
/// Optionally authenticated, which is the whole point: a client showing a
/// preview of a room it has not joined has no membership to offer, and a
/// summary that required one could never be used for a preview.
///
/// Who may see it is decided by the room, not by the caller: a room is
/// summarisable if its join rules invite strangers to look (`public` or
/// `knock`) or its history is `world_readable`. A member may always see their
/// own room's summary whatever the rules say -- they can read the state
/// directly anyway, so refusing here would protect nothing.
async fn room_summary(
    State(state): State<AppState>,
    crate::auth::MaybeAuthenticated(viewer): crate::auth::MaybeAuthenticated,
    source: crate::routes::ClientAddr,
    axum::extract::Path(room_id_or_alias): axum::extract::Path<String>,
    axum::extract::RawQuery(query): axum::extract::RawQuery,
) -> Result<Json<Value>, MatrixError> {
    // Summaries that need a peer spend the same per-source budget as a
    // directory lookup; a room held locally is answered below for free.
    let charge = || {
        state
            .limiter
            .check(
                &format!("room-summary:source:{source}"),
                crate::ratelimit::REMOTE_SUMMARY_PER_SOURCE,
            )
            .map_err(|retry| MatrixError::limit_exceeded(retry.as_millis()))
    };
    let mut servers = server_name_params(query.as_deref());
    let room_id = if room_id_or_alias.starts_with('#') {
        let local = state
            .directory
            .resolve(&room_id_or_alias)
            .map_err(|error| directory_error(&error))?;
        if let Some(record) = local {
            record.room_id
        } else {
            charge()?;
            resolve_remote_alias(&state, &room_id_or_alias, &mut servers).await?
        }
    } else {
        room_id_or_alias
    };

    let summary = match state.rooms.summary(&room_id) {
        Ok(summary) => summary,
        Err(error) => {
            charge()?;
            let viewer_id = viewer.as_ref().map(|identity| identity.user_id.as_str());
            return match remote_summary(&state, &room_id, &servers, viewer_id).await {
                Some(body) => Ok(Json(body)),
                None => Err(room_error(error)),
            };
        }
    };
    let membership = match viewer {
        Some(identity) => {
            let joined = state.rooms.joined(&identity.user_id).map_err(room_error)?;
            joined
                .iter()
                .any(|room| room == &room_id)
                .then(|| "join".to_owned())
        }
        None => None,
    };

    if !open_to_strangers(&summary) && membership.is_none() {
        // The same answer as a room this server does not hold, as Synapse
        // gives it ("Room not found or is not accessible"). A 403 here and
        // a 404 there told anyone, without a token, which room IDs exist.
        return Err(room_error(crate::rooms::RoomError::UnknownRoom(room_id)));
    }

    Ok(Json(summary_body(summary, membership)))
}

/// Whether a room says it expects to be found by strangers: it is
/// world-readable, public or knockable. Anyone may be shown the summary of
/// such a room; any other room is shown only to those already in it.
fn open_to_strangers(summary: &crate::rooms::RoomSummary) -> bool {
    summary.world_readable || matches!(summary.join_rule.as_deref(), Some("public" | "knock"))
}

/// The MSC3266 answer for a room this server holds. Unlike [`chunk_of`], it
/// also carries the room's `encryption` and the viewer's own `membership`.
fn summary_body(summary: crate::rooms::RoomSummary, membership: Option<String>) -> Value {
    let mut body = serde_json::Map::new();
    body.insert("room_id".to_owned(), json!(summary.room_id));
    body.insert(
        "num_joined_members".to_owned(),
        json!(summary.num_joined_members),
    );
    body.insert("world_readable".to_owned(), json!(summary.world_readable));
    body.insert("guest_can_join".to_owned(), json!(summary.guest_can_join));
    // Absent rather than null for everything the room never set: MSC3266's
    // fields are optional, and a client distinguishing "no topic" from "an
    // empty topic" needs the key to be missing rather than null.
    for (field, value) in [
        ("name", summary.name),
        ("topic", summary.topic),
        ("avatar_url", summary.avatar_url),
        ("canonical_alias", summary.canonical_alias),
        ("join_rule", summary.join_rule),
        ("room_type", summary.room_type),
        ("encryption", summary.encryption),
        ("membership", membership),
    ] {
        if let Some(value) = value {
            body.insert(field.to_owned(), json!(value));
        }
    }
    Value::Object(body)
}

/// Resolve an alias this server's directory does not hold by asking the
/// server the alias names, remembering the servers it says can vouch for the
/// room. The answer is only an ID and a list of servers: nothing is shown to
/// the caller until the room itself has been asked about.
async fn resolve_remote_alias(
    state: &AppState,
    alias: &str,
    servers: &mut Vec<String>,
) -> Result<String, MatrixError> {
    let not_found = || {
        MatrixError::new(
            StatusCode::NOT_FOUND,
            "M_NOT_FOUND",
            format!("no room is called {alias}"),
        )
    };
    let domain = alias
        .split_once(':')
        .map(|(_, domain)| domain)
        .filter(|domain| *domain != state.config.server.name)
        .ok_or_else(not_found)?;
    let answer = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        state.federation.remote_query_directory(domain, alias),
    )
    .await
    .map_err(|_| not_found())?
    .map_err(|error| {
        tracing::debug!("remote alias resolution failed: {error}");
        not_found()
    })?;
    add_candidates(servers, &answer, domain);
    answered_room_id(&answer).ok_or_else(not_found)
}

/// Add the servers a directory answer names to the candidates, each once,
/// and then `domain`, the server that gave the answer.
fn add_candidates(servers: &mut Vec<String>, answer: &Value, domain: &str) {
    add_named_servers(servers, answer);
    // The alias's own server is a candidate too: it answered for the alias.
    if !servers.iter().any(|server| server == domain) {
        servers.push(domain.to_owned());
    }
}

/// The room a directory answer names, if what it names is a room ID.
fn answered_room_id(answer: &Value) -> Option<String> {
    answer["room_id"]
        .as_str()
        .filter(|id| id.starts_with('!'))
        .map(str::to_owned)
}

/// The MSC3266 summary of a room this server does not hold, from the `room`
/// object of the owning server's federation hierarchy answer (as Synapse
/// does). Shown only if the room is open to this viewer by the same rule the
/// hierarchy applies; `None` when it is not, or nobody answers, so the caller
/// reports the same error as for an unknown room.
async fn remote_summary(
    state: &AppState,
    room_id: &str,
    servers: &[String],
    viewer: Option<&str>,
) -> Option<Value> {
    let mut budget = crate::remote_space::MAX_REMOTE_FETCHES;
    let level = fetch_level(state, room_id, servers, false, &mut budget).await?;
    if !level.room.visible_to(state, viewer) {
        return None;
    }
    Some(Value::Object(level.room.chunk))
}

/// `GET /_matrix/client/v3/rooms/{room_id}/state`
async fn room_state(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path(room_id): axum::extract::Path<String>,
) -> Result<axum::response::Response, MatrixError> {
    let reads = state.reads.of(&identity.user_id);
    let body = reads
        .run(move || {
            state
                .rooms
                .reader(&identity.user_id, &room_id)
                .and_then(|reader| reader.state_serialized())
                .map_err(room_error)
        })
        .await?;
    Ok(crate::blocking::json_answer(body))
}

/// `GET /_matrix/client/v3/rooms/{room_id}/state/{event_type}/{state_key}`
///
/// Returns the event's *content*, not the event — which is what the spec says
/// and what surprises people, so it is worth stating here rather than leaving
/// to the reader.
async fn room_state_event(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path((room_id, event_type, state_key)): axum::extract::Path<(
        String,
        String,
        String,
    )>,
) -> Result<Json<Value>, MatrixError> {
    // Also a membership oracle without this: `…/state/m.room.member/@someone`
    // answers whether a named user is in a named room, to anyone who asks.
    let content = state
        .rooms
        .reader(&identity.user_id, &room_id)
        .and_then(|reader| reader.state_event(&event_type, &state_key))
        .map_err(room_error)?;
    Ok(Json(content))
}

/// `PUT /_matrix/client/v3/rooms/{room_id}/state/{event_type}/{state_key}`
///
/// Also the MSC4140 entry point that Matrix RTC actually uses: a call
/// participant's *departure* is a state event, and delaying one is how a
/// client arranges to be removed from a call it can no longer say it has
/// left.
async fn set_room_state(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path((room_id, event_type, state_key)): axum::extract::Path<(
        String,
        String,
        String,
    )>,
    axum::extract::Query(query): axum::extract::Query<DelayQuery>,
    Json(content): Json<Value>,
) -> Result<Json<Value>, MatrixError> {
    limit_write(&state, Budget::Message, &identity.user_id)?;
    // An invite written as a bare state event is an invite all the same.
    judge_state_invite(&state, &identity.user_id, &event_type, &state_key, &content)?;
    if let Some(delay_ms) = query.delay {
        if !state
            .rooms
            .is_joined(&identity.user_id, &room_id)
            .unwrap_or(false)
        {
            return Err(MatrixError::forbidden(format!(
                "{} is not in {room_id}",
                identity.user_id
            )));
        }
        let delay_id = state
            .delayed
            .schedule(
                &room_id,
                &identity.user_id,
                &event_type,
                Some(&state_key),
                &content,
                delay_ms,
                query.sticky,
            )
            .map_err(delay_error)?;
        return Ok(Json(json!({ "delay_id": delay_id })));
    }
    if query.sticky.is_none()
        && let Some(event_id) = unchanged_state(
            &state,
            &identity,
            &room_id,
            &event_type,
            &state_key,
            &content,
        )
    {
        return Ok(Json(json!({ "event_id": event_id })));
    }
    // A new `org.spindle.msc3995.hub` in a room that has a hub is a handoff (#22).
    #[cfg(feature = "hub-mode")]
    if query.sticky.is_none()
        && event_type == crate::rooms::HUB_EVENT_TYPE
        && state_key.is_empty()
        && let Some(event_id) = Box::pin(crate::hub::try_handoff(
            &state,
            &identity.user_id,
            &room_id,
            &content,
        ))
        .await?
    {
        return Ok(Json(json!({ "event_id": event_id })));
    }
    #[cfg(feature = "hub-mode")]
    if query.sticky.is_none()
        && let Some(event_id) = Box::pin(crate::hub::try_send(
            &state,
            &identity.user_id,
            &room_id,
            &event_type,
            Some(&state_key),
            &content,
            None,
        ))
        .await?
    {
        return Ok(Json(json!({ "event_id": event_id })));
    }
    let event_id = state
        .rooms
        .set_state_sticky_checked(
            &room_id,
            &identity.user_id,
            state.key.pair(),
            &event_type,
            &state_key,
            &content,
            query.sticky,
        )
        .await
        .map_err(room_error)?;
    #[cfg(feature = "hub-mode")]
    crate::hub::after_local_send(&state, &room_id);
    Ok(Json(json!({ "event_id": event_id })))
}

/// The current event of a state key, when a write of `content` by the
/// asker would change nothing: the asker sent it, with this same content.
///
/// Synapse answers such a write with the current event and appends
/// nothing (its `deduplicate_state_event`), and Complement counts on it:
/// with `createRoom`'s preset now writing `m.room.history_visibility`,
/// a client restating `shared` appended a second, identical event (#906).
/// A member event is left alone: a join can mean more than its content.
fn unchanged_state(
    state: &AppState,
    identity: &crate::accounts::Identity,
    room_id: &str,
    event_type: &str,
    state_key: &str,
    content: &Value,
) -> Option<String> {
    if event_type == "m.room.member"
        || !state
            .rooms
            .is_joined(&identity.user_id, room_id)
            .unwrap_or(false)
    {
        return None;
    }
    let current = state
        .rooms
        .state_event_full(room_id, event_type, state_key)
        .ok()?;
    restated_event(&current, &identity.user_id, content)
}

/// The ID of `current` if `sender` sent it with this same `content`, so
/// that writing it again would say nothing new.
fn restated_event(current: &Value, sender: &str, content: &Value) -> Option<String> {
    (current["sender"] == sender && current["content"] == *content)
        .then(|| current["event_id"].as_str().map(str::to_owned))
        .flatten()
}

/// `GET /_matrix/client/v3/rooms/{room_id}/state/{event_type}`
///
/// The state key is empty, which is what the two-segment form means.
async fn room_state_event_default(
    state: State<AppState>,
    identity: Authenticated,
    axum::extract::Path((room_id, event_type)): axum::extract::Path<(String, String)>,
) -> Result<Json<Value>, MatrixError> {
    room_state_event(
        state,
        identity,
        axum::extract::Path((room_id, event_type, String::new())),
    )
    .await
}

/// `PUT /_matrix/client/v3/rooms/{room_id}/state/{event_type}`
async fn set_room_state_default(
    state: State<AppState>,
    identity: Authenticated,
    axum::extract::Path((room_id, event_type)): axum::extract::Path<(String, String)>,
    query: axum::extract::Query<DelayQuery>,
    content: Json<Value>,
) -> Result<Json<Value>, MatrixError> {
    set_room_state(
        state,
        identity,
        axum::extract::Path((room_id, event_type, String::new())),
        query,
        content,
    )
    .await
}

/// The fields of `user_id`'s profile that a join or an invite carries in
/// its member event: `displayname` and `avatar_url`, each only if set
/// (#317). A client shows the roster from member events, so a joiner
/// without them is shown by ID until they next change their profile.
fn member_profile(state: &AppState, user_id: &str) -> serde_json::Map<String, Value> {
    let mut fields = serde_json::Map::new();
    let Ok(profile) = state.profiles.get(user_id) else {
        return fields;
    };
    if let Some(name) = profile.displayname {
        fields.insert("displayname".to_owned(), Value::String(name));
    }
    if let Some(url) = profile.avatar_url {
        fields.insert("avatar_url".to_owned(), Value::String(url));
    }
    fields
}

#[derive(Debug, Default, Deserialize)]
struct HierarchyQuery {
    from: Option<String>,
    limit: Option<usize>,
    max_depth: Option<usize>,
    #[serde(default)]
    suggested_only: bool,
}

/// How many rooms one hierarchy page returns, and the ceiling on a walk.
///
/// `max_depth` has no default in the spec, and an uncapped recursive walk over
/// a graph strangers can extend is a denial of service against your own
/// server: one request, arbitrarily many room-state reads. So the cap is the
/// server's, not the client's, and a client asking for more gets this.
const HIERARCHY_PAGE: usize = 50;

const HIERARCHY_PAGE_MAX: usize = 100;

const HIERARCHY_DEPTH_MAX: usize = 8;

/// How many rooms a page holds when the client asks for `asked`. Never none:
/// an empty page would carry a token for the same place.
fn hierarchy_limit(asked: Option<usize>) -> usize {
    asked.unwrap_or(HIERARCHY_PAGE).clamp(1, HIERARCHY_PAGE_MAX)
}

/// How deep the walk goes when the client asks for `asked`.
fn hierarchy_depth(asked: Option<usize>) -> usize {
    asked
        .unwrap_or(HIERARCHY_DEPTH_MAX)
        .min(HIERARCHY_DEPTH_MAX)
}

/// May `user` see this room in a hierarchy at all?
///
/// The same shape as the directory's rule and for the same reason: a
/// hierarchy is a list handed to somebody who may be in none of these rooms,
/// so it must not become a way to enumerate private ones. A room is included
/// when the user is joined -- they can already see it -- or when it is
/// world-readable, public or knockable, which are the ways a room says it
/// expects to be found by strangers.
///
/// A room this server holds no log for is *not* an error: over federation the
/// tree crosses servers, and the honest answer is to leave out what we cannot
/// speak for rather than to fail the page.
fn hierarchy_visible(
    state: &AppState,
    user: &str,
    room_id: &str,
) -> Option<crate::rooms::RoomSummary> {
    let summary = state.rooms.summary(room_id).ok()?;
    if state.rooms.is_joined(user, room_id).unwrap_or(false) {
        return Some(summary);
    }
    open_to_strangers(&summary).then_some(summary)
}

/// The state a room upgrade carries across.
///
/// Everything here is a room-level *setting* rather than a record of who
/// did what: the new room is the same room continued, so it should look and
/// behave the same the moment it opens. Deliberately absent:
///
/// - `m.room.member` — the whole point of an upgrade is that members rejoin
///   through the tombstone, which is what re-runs the join rules against
///   the new version's own rules rather than trusting the old room's.
/// - `m.room.create` — the new room has its own, carrying `predecessor`.
/// - `m.room.tombstone` — the old room gets one; a new room born with one
///   would be dead on arrival.
/// - Anything not listed: an unknown state event is room content whose
///   meaning this server does not know, and copying it blind could carry a
///   stale reference to the old room across.
const UPGRADE_CARRIES: &[&str] = &[
    "m.room.name",
    "m.room.topic",
    "m.room.avatar",
    "m.room.join_rules",
    "m.room.guest_access",
    "m.room.history_visibility",
    "m.room.encryption",
    "m.room.server_acl",
    "m.space.parent",
];

/// The initial state of an upgraded room: what [`UPGRADE_CARRIES`] lists of
/// the old room's state, as type, state key and content.
fn carried_state(old_state: &[Value]) -> Vec<(String, String, Value)> {
    old_state
        .iter()
        .filter_map(|event| {
            let event_type = event["type"].as_str()?;
            if !UPGRADE_CARRIES.contains(&event_type) {
                return None;
            }
            Some((
                event_type.to_owned(),
                event["state_key"].as_str().unwrap_or_default().to_owned(),
                event["content"].clone(),
            ))
        })
        .collect()
}

/// The old room's power levels, if it had any. They are not part of
/// [`carried_state`], because they are applied after it.
fn old_power_levels(old_state: &[Value]) -> Option<Value> {
    old_state
        .iter()
        .find(|event| event["type"] == "m.room.power_levels")
        .map(|event| event["content"].clone())
}

/// The creation content of the room that replaces `room_id`.
fn succeeding(room_id: &str) -> serde_json::Map<String, Value> {
    let mut content = serde_json::Map::new();
    content.insert("predecessor".to_owned(), json!({ "room_id": room_id }));
    content
}

/// The tombstone content that sends a room's members to `replacement`.
fn tombstone_content(replacement: &str) -> Value {
    json!({
        "body": "this room has been replaced",
        "replacement_room": replacement,
    })
}

#[derive(Debug, Deserialize)]
struct UpgradeRequest {
    new_version: String,
}

/// `POST /_matrix/client/v3/rooms/{room_id}/upgrade`
///
/// The room continues at a new version. This is the path that matters for
/// #178's v12 work: a room created at 11 has no other way to reach 12, and
/// v12 exists because the old state-resolution behaviour was exploitable.
///
/// The order is deliberate and is the part worth getting right. The new
/// room is built *first*, and the tombstone in the old room is written
/// last, because the tombstone is what tells clients where to go. A
/// tombstone written before the replacement exists points at nothing, and
/// there is no way to withdraw it -- every client in the room would follow
/// it into a room that is not there.
async fn upgrade_room(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path(room_id): axum::extract::Path<String>,
    Json(request): Json<UpgradeRequest>,
) -> Result<Json<Value>, MatrixError> {
    // An upgrade makes a room, and the caller is its creator and can
    // upgrade that one too: without the budget `createRoom` spends, a
    // chain of upgrades is room creation with no limit.
    limit_write(&state, Budget::RoomCreation, &identity.user_id)?;
    if !crate::surface::supports_room_version(&request.new_version) {
        return Err(MatrixError::new(
            StatusCode::BAD_REQUEST,
            "M_UNSUPPORTED_ROOM_VERSION",
            format!(
                "this server does not support room version {}",
                request.new_version
            ),
        ));
    }
    let reader = state
        .rooms
        .reader(&identity.user_id, &room_id)
        .map_err(room_error)?;
    let old_state = reader.state().map_err(room_error)?;

    // Whether this user may end the room, asked of the old room before
    // anything is built. The tombstone is a real state event and faces the
    // real power-level check when it is sent; asking first means a refusal
    // does not leave an orphaned replacement room behind. The replacement
    // has no ID yet, and no authorization rule reads it.
    state
        .rooms
        .check_state(
            &room_id,
            &identity.user_id,
            state.key.pair(),
            "m.room.tombstone",
            "",
            &tombstone_content(""),
        )
        .map_err(room_error)?;

    let carried = carried_state(&old_state);

    // The old room's power levels come across too, but only after the
    // creator has been able to write the rest: a copied ruleset that
    // already forbids the creator from sending would freeze the new room
    // half-built. So it is applied as the last state write, not carried in
    // the initial state.
    let power_levels = old_power_levels(&old_state);

    let creation_content = succeeding(&room_id);
    let replacement = state
        .rooms
        .create(
            &identity.user_id,
            state.key.pair(),
            None,
            None,
            None,
            &[],
            &carried,
            Some(&request.new_version),
            Some(&creation_content),
            None,
            &member_profile(&state, &identity.user_id),
        )
        .map_err(room_error)?;

    if let Some(levels) = power_levels {
        // Best effort, and said so: a ruleset the new room refuses is a
        // ruleset the old room should not have had either, and failing the
        // whole upgrade over it would strand the user in a room they have
        // already been told is being replaced.
        if let Err(error) = state
            .rooms
            .set_state_checked(
                &replacement,
                &identity.user_id,
                state.key.pair(),
                "m.room.power_levels",
                "",
                &levels,
            )
            .await
        {
            tracing::warn!(
                %room_id, %replacement,
                "the upgraded room kept default power levels: {error}"
            );
        }
    }

    // Last, and the reason for the whole ordering above.
    state
        .rooms
        .set_state_checked(
            &room_id,
            &identity.user_id,
            state.key.pair(),
            "m.room.tombstone",
            "",
            &tombstone_content(&replacement),
        )
        .await
        .map_err(room_error)?;

    Ok(Json(json!({ "replacement_room": replacement })))
}

/// `GET /_matrix/client/v1/rooms/{room_id}/hierarchy`
///
/// A breadth-first walk of `m.space.child`, which is a *graph* and not a tree:
/// a space may contain itself, directly or through a cycle, and nothing stops
/// two spaces containing each other. The visited set is therefore not an
/// optimisation -- without it this endpoint never returns.
async fn room_hierarchy(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path(room_id): axum::extract::Path<String>,
    axum::extract::Query(query): axum::extract::Query<HierarchyQuery>,
) -> Result<axum::response::Response, MatrixError> {
    let limit = hierarchy_limit(query.limit);
    let max_depth = hierarchy_depth(query.max_depth);
    let (snapshot_id, offset) = match query.from.as_deref() {
        Some(token) => crate::remote_space::parse_token(token).ok_or_else(|| {
            MatrixError::bad_json("from is not a hierarchy token this server issued")
        })?,
        None => (None, 0),
    };
    let scope = format!(
        "{}|{room_id}|{max_depth}|{}",
        identity.user_id, query.suggested_only
    );

    let reads = state.reads.of(&identity.user_id);
    let mut walk =
        HierarchyWalk::from_root(&identity.user_id, &room_id, max_depth, query.suggested_only);
    let start = HierarchyStart {
        user: identity.user_id,
        room_id,
        snapshot_id: snapshot_id.clone(),
        scope: scope.clone(),
    };
    // Reading the rooms this server holds takes turns on the blocking pool;
    // asking a peer about the others happens between them, in no turn.
    let first = state.clone();
    let (kept, mut ask);
    (kept, walk, ask) = reads
        .run(move || {
            let kept = start.kept(&first)?;
            let ask = match kept {
                Some(_) => None,
                None => walk.advance(&first),
            };
            Ok((kept, walk, ask))
        })
        .await?;

    let mut budget = crate::remote_space::MAX_REMOTE_FETCHES;
    while let Some(pending) = ask {
        let level = fetch_level(
            &state,
            &pending.room_id,
            &pending.via,
            query.suggested_only,
            &mut budget,
        )
        .await;
        let next = state.clone();
        (walk, ask) = reads
            .run(move || {
                if let Some(level) = level {
                    walk.add_remote(&next, pending.depth, level.room, level.children);
                }
                let ask = walk.advance(&next);
                Ok((walk, ask))
            })
            .await?;
    }
    let used_remote = budget < crate::remote_space::MAX_REMOTE_FETCHES;

    reads
        .answer(move || {
            let (ordered, snapshot_id) = if let Some(kept) = kept {
                (kept, snapshot_id)
            } else {
                let ordered = walk.ordered;
                if ordered.is_empty() {
                    return Err(hierarchy_denied());
                }
                let id = (used_remote && offset + limit < ordered.len())
                    .then(|| crate::remote_space::keep(&scope, &ordered));
                (ordered, id)
            };
            Ok(hierarchy_page(
                ordered,
                offset,
                limit,
                snapshot_id.as_deref(),
            ))
        })
        .await
}

fn hierarchy_denied() -> MatrixError {
    MatrixError::forbidden("you are not allowed to view this room's hierarchy")
}

/// What a hierarchy request asks for, for the check it begins with.
struct HierarchyStart {
    user: String,
    room_id: String,
    snapshot_id: Option<String>,
    scope: String,
}

impl HierarchyStart {
    /// Refuse a root the caller may not see, and give the list an earlier
    /// page was cut from, if this is a later page of one.
    fn kept(&self, state: &AppState) -> Result<Option<Vec<HierarchyEntry>>, MatrixError> {
        // The root itself has to be visible, and a root nobody may see is a 403
        // rather than an empty page: an empty page would say "this space is
        // empty", which is a different and false claim. A root this server does
        // not hold is asked of its own server; when nobody shows it the answer is
        // the same 403 as for a room the caller may not see, so the status is no
        // oracle for whether the room exists. A root this server does hold is
        // judged by its own state only: a peer's claim never widens it.
        // `held` only says whether this server has the room: nothing from the room
        // is read or returned. A held room is checked against the caller on the
        // next line, and a room this server does not hold takes the remote path
        // and ends in the same 403 as a room the caller may not see.
        // nosemgrep: room-read-without-authorization
        let held = state.rooms.summary(&self.room_id).is_ok();
        if held && hierarchy_visible(state, &self.user, &self.room_id).is_none() {
            return Err(hierarchy_denied());
        }

        // A later page continues the list its first page was cut from, so a
        // remote room that answers in between cannot shift the pages.
        Ok(self
            .snapshot_id
            .as_deref()
            .and_then(|id| crate::remote_space::snapshot(id, &self.scope)))
    }
}

/// The page of at most `limit` rooms that starts at `offset`. `next_batch`
/// is there only when rooms remain after it, and names the kept list the
/// pages are cut from, if there is one.
fn hierarchy_page(
    ordered: Vec<HierarchyEntry>,
    offset: usize,
    limit: usize,
    snapshot_id: Option<&str>,
) -> Value {
    let total = ordered.len();
    let mut rooms = Vec::new();
    for (mut entry, children) in ordered.into_iter().skip(offset).take(limit) {
        entry.insert("children_state".to_owned(), Value::Array(children));
        rooms.push(Value::Object(entry));
    }

    let mut body = serde_json::Map::new();
    body.insert("rooms".to_owned(), Value::Array(rooms));
    if offset + limit < total {
        body.insert(
            "next_batch".to_owned(),
            json!(crate::remote_space::token(snapshot_id, offset + limit)),
        );
    }
    Value::Object(body)
}

/// A visible room's summary chunk and its `children_state`.
pub(crate) type HierarchyEntry = (serde_json::Map<String, Value>, Vec<Value>);

/// One room in a walk waiting to be visited.
struct Pending {
    room_id: String,
    depth: usize,
    /// Servers the parent's `m.space.child` says can describe the room.
    via: Vec<String>,
    /// The room as its parent's remote server already described it.
    prefetched: Option<RemoteRoom>,
}

/// Breadth-first walk of the space graph from a root, gathering each visible
/// room's summary and `children_state`.
///
/// Visibility is decided ONCE, as a room enters the list. Filtering again at
/// render time would look like belt and braces and is actually a bug: `total`
/// -- and therefore `next_batch` -- would be computed from a number that does
/// not match what is returned, and `take(limit)` would hand back a SHORT page
/// whenever an invisible room fell inside it. So nothing invisible is ever put
/// in the list, and an invisible room is not descended into either.
///
/// A room this server holds is judged by its own state. A room it does not
/// hold is asked of the servers in the `via` of its `m.space.child`, and
/// judged by the same rule applied to what they say; if none answers it is
/// left out, like any room the caller may not see.
///
/// Only the asking waits for the network, so that is left to the caller:
/// [`Self::advance`] does all the work up to the next room to ask about.
struct HierarchyWalk {
    user: String,
    max_depth: usize,
    suggested_only: bool,
    visited: std::collections::HashSet<String>,
    ordered: Vec<HierarchyEntry>,
    frontier: std::collections::VecDeque<Pending>,
}

impl HierarchyWalk {
    fn from_root(user: &str, root: &str, max_depth: usize, suggested_only: bool) -> Self {
        Self {
            user: user.to_owned(),
            max_depth,
            suggested_only,
            visited: std::iter::once(root.to_owned()).collect(),
            ordered: Vec::new(),
            frontier: std::iter::once(Pending {
                room_id: root.to_owned(),
                depth: 0,
                via: Vec::new(),
                prefetched: None,
            })
            .collect(),
        }
    }

    /// Visit rooms until the walk is over, which is `None`, or comes to a
    /// room that has to be asked of its servers, which is that room. The
    /// caller hands the answer to [`Self::add_remote`], or nothing if there
    /// is none, and calls this again.
    fn advance(&mut self, state: &AppState) -> Option<Pending> {
        while let Some(mut pending) = self.frontier.pop_front() {
            if state.rooms.summary(&pending.room_id).is_ok() {
                let Some(summary) = hierarchy_visible(state, &self.user, &pending.room_id) else {
                    continue;
                };
                let Value::Object(chunk) = chunk_of(&summary) else {
                    continue;
                };
                let children = space_children(state, &pending.room_id, self.suggested_only);
                self.add(pending.depth, chunk, children, HashMap::new());
            } else if let Some(remote) = pending.prefetched.take() {
                self.add_remote(state, pending.depth, remote, HashMap::new());
            } else {
                return Some(pending);
            }
        }
        None
    }

    /// Add a room a peer described, if the caller may see it. `described`
    /// is what the peer said about its children.
    fn add_remote(
        &mut self,
        state: &AppState,
        depth: usize,
        remote: RemoteRoom,
        described: HashMap<String, RemoteRoom>,
    ) {
        if remote.visible_to(state, Some(&self.user)) {
            self.add(depth, remote.chunk, remote.children_state, described);
        }
    }

    /// Put a visible room in the list and its children in the queue.
    fn add(
        &mut self,
        depth: usize,
        chunk: serde_json::Map<String, Value>,
        children: Vec<Value>,
        mut described: HashMap<String, RemoteRoom>,
    ) {
        if depth < self.max_depth {
            for child in &children {
                let Some(child_id) = child["state_key"].as_str() else {
                    continue;
                };
                if !self.visited.insert(child_id.to_owned()) {
                    continue;
                }
                self.frontier.push_back(Pending {
                    room_id: child_id.to_owned(),
                    depth: depth + 1,
                    via: via_of(child),
                    prefetched: described.remove(child_id),
                });
            }
        }
        self.ordered.push((chunk, children));
    }
}

#[derive(Debug, Deserialize)]
struct MutualRoomsQuery {
    user_id: String,
    /// Accepted for the shape of the spec: every answer fits one page.
    #[allow(dead_code)]
    from: Option<String>,
}

/// `GET /_matrix/client/v1/mutual_rooms?user_id=` (MSC2666)
///
/// The rooms both the caller and `user_id` are joined to. Nothing the
/// caller could not learn from their own rooms' member lists, one query
/// instead of many.
async fn mutual_rooms(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Query(query): axum::extract::Query<MutualRoomsQuery>,
) -> Result<Json<Value>, MatrixError> {
    if query.user_id == identity.user_id {
        return Err(MatrixError::new(
            StatusCode::BAD_REQUEST,
            "M_INVALID_PARAM",
            "mutual rooms are with someone else",
        ));
    }
    let mine = state.rooms.joined(&identity.user_id).map_err(room_error)?;
    let joined: Vec<String> = mine
        .into_iter()
        .filter(|room_id| {
            state
                .rooms
                .is_joined(&query.user_id, room_id)
                .unwrap_or(false)
        })
        .collect();
    Ok(Json(json!({ "joined": joined, "count": joined.len() })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rooms::RoomSummary;

    const ROOM: &str = "!room:example.org";

    /// A room that has set nothing.
    fn bare() -> RoomSummary {
        RoomSummary {
            room_id: ROOM.to_owned(),
            name: None,
            topic: None,
            avatar_url: None,
            canonical_alias: None,
            num_joined_members: 0,
            world_readable: false,
            guest_can_join: false,
            join_rule: None,
            room_type: None,
            encryption: None,
        }
    }

    fn ruled(join_rule: &str) -> RoomSummary {
        RoomSummary {
            join_rule: Some(join_rule.to_owned()),
            ..bare()
        }
    }

    #[test]
    fn a_summary_carries_every_field_the_room_set() {
        let summary = RoomSummary {
            room_id: ROOM.to_owned(),
            name: Some("Name".to_owned()),
            topic: Some(String::new()),
            avatar_url: Some("mxc://example.org/a".to_owned()),
            canonical_alias: Some("#room:example.org".to_owned()),
            num_joined_members: 3,
            world_readable: true,
            guest_can_join: true,
            join_rule: Some("public".to_owned()),
            room_type: Some("m.space".to_owned()),
            encryption: Some("m.megolm.v1.aes-sha2".to_owned()),
        };
        assert_eq!(
            summary_body(summary, Some("join".to_owned())),
            json!({
                "room_id": ROOM,
                "name": "Name",
                // Set and empty is not the same as unset.
                "topic": "",
                "avatar_url": "mxc://example.org/a",
                "canonical_alias": "#room:example.org",
                "num_joined_members": 3,
                "world_readable": true,
                "guest_can_join": true,
                "join_rule": "public",
                "room_type": "m.space",
                "encryption": "m.megolm.v1.aes-sha2",
                "membership": "join",
            })
        );
    }

    #[test]
    fn a_summary_leaves_out_what_the_room_never_set() {
        // Equality also refuses a key that is present and null.
        assert_eq!(
            summary_body(bare(), None),
            json!({
                "room_id": ROOM,
                "num_joined_members": 0,
                "world_readable": false,
                "guest_can_join": false,
            })
        );
    }

    #[test]
    fn public_knockable_and_world_readable_rooms_are_open() {
        assert!(open_to_strangers(&ruled("public")));
        assert!(open_to_strangers(&ruled("knock")));
        assert!(open_to_strangers(&RoomSummary {
            world_readable: true,
            ..ruled("invite")
        }));
        assert!(open_to_strangers(&RoomSummary {
            world_readable: true,
            ..bare()
        }));
    }

    #[test]
    fn other_join_rules_and_none_are_not_open() {
        assert!(!open_to_strangers(&ruled("invite")));
        assert!(!open_to_strangers(&ruled("restricted")));
        assert!(!open_to_strangers(&bare()));
    }

    #[test]
    fn a_directory_answer_adds_each_server_once_and_its_own_last() {
        let mut servers = vec!["asked.example".to_owned()];
        let answer = json!({
            "servers": ["one.example", "asked.example", 7, "one.example", "two.example"],
        });
        add_candidates(&mut servers, &answer, "alias.example");
        assert_eq!(
            servers,
            [
                "asked.example",
                "one.example",
                "two.example",
                "alias.example"
            ]
        );
    }

    #[test]
    fn the_answering_server_is_a_candidate_once() {
        let mut servers = Vec::new();
        add_candidates(&mut servers, &json!({}), "alias.example");
        assert_eq!(servers, ["alias.example"]);

        let answer = json!({ "servers": ["alias.example", "one.example"] });
        let mut servers = Vec::new();
        add_candidates(&mut servers, &answer, "alias.example");
        assert_eq!(servers, ["alias.example", "one.example"]);
    }

    #[test]
    fn a_directory_answer_must_name_a_room_id() {
        assert_eq!(
            answered_room_id(&json!({ "room_id": ROOM })).as_deref(),
            Some(ROOM)
        );
        for answer in [
            json!({ "room_id": "room:example.org" }),
            json!({ "room_id": "#room:example.org" }),
            json!({ "room_id": 7 }),
            json!({}),
        ] {
            assert_eq!(answered_room_id(&answer), None, "{answer}");
        }
    }

    #[test]
    fn members_are_filtered_by_either_parameter_or_both() {
        let event = |membership: &str| json!({ "content": { "membership": membership } });
        let listed = |wanted, unwanted| -> Vec<&str> {
            ["join", "leave", "invite"]
                .into_iter()
                .filter(|membership| member_matches(&event(membership), wanted, unwanted))
                .collect()
        };
        assert_eq!(listed(None, None), ["join", "leave", "invite"]);
        assert_eq!(listed(Some("join"), None), ["join"]);
        assert_eq!(listed(None, Some("leave")), ["join", "invite"]);
        assert_eq!(listed(Some("join"), Some("leave")), ["join"]);
        assert!(listed(Some("join"), Some("join")).is_empty());
    }

    #[test]
    fn an_event_without_a_membership_matches_no_wanted_one() {
        let event = json!({ "content": {} });
        assert!(member_matches(&event, None, None));
        assert!(!member_matches(&event, Some("join"), None));
        assert!(member_matches(&event, None, Some("join")));
    }

    #[test]
    fn only_the_same_sender_and_content_restate_an_event() {
        let current = json!({
            "event_id": "$event",
            "sender": "@alice:example.org",
            "content": { "name": "Name" },
        });
        let same = json!({ "name": "Name" });
        assert_eq!(
            restated_event(&current, "@alice:example.org", &same).as_deref(),
            Some("$event")
        );
        assert_eq!(restated_event(&current, "@bob:example.org", &same), None);
        assert_eq!(
            restated_event(&current, "@alice:example.org", &json!({ "name": "Other" })),
            None
        );
    }

    #[test]
    fn a_hierarchy_page_size_is_kept_in_bounds() {
        assert_eq!(hierarchy_limit(None), 50);
        assert_eq!(hierarchy_limit(Some(0)), 1);
        assert_eq!(hierarchy_limit(Some(7)), 7);
        assert_eq!(hierarchy_limit(Some(100)), 100);
        assert_eq!(hierarchy_limit(Some(101)), 100);
    }

    #[test]
    fn a_hierarchy_depth_is_capped_and_may_be_zero() {
        assert_eq!(hierarchy_depth(None), 8);
        assert_eq!(hierarchy_depth(Some(0)), 0);
        assert_eq!(hierarchy_depth(Some(3)), 3);
        assert_eq!(hierarchy_depth(Some(9)), 8);
    }

    /// Five rooms, `!0` to `!4`, each with one child event.
    fn walked() -> Vec<HierarchyEntry> {
        (0..5)
            .map(|n| {
                let mut chunk = serde_json::Map::new();
                chunk.insert("room_id".to_owned(), json!(format!("!{n}")));
                (chunk, vec![json!({ "state_key": format!("!child{n}") })])
            })
            .collect()
    }

    fn page_rooms(page: &Value) -> Vec<&str> {
        page["rooms"]
            .as_array()
            .unwrap()
            .iter()
            .map(|room| room["room_id"].as_str().unwrap())
            .collect()
    }

    #[test]
    fn hierarchy_pages_continue_until_the_last() {
        let first = hierarchy_page(walked(), 0, 2, None);
        assert_eq!(
            first,
            json!({
                "rooms": [
                    { "room_id": "!0", "children_state": [{ "state_key": "!child0" }] },
                    { "room_id": "!1", "children_state": [{ "state_key": "!child1" }] },
                ],
                "next_batch": "2",
            })
        );

        let middle = hierarchy_page(walked(), 2, 2, None);
        assert_eq!(page_rooms(&middle), ["!2", "!3"]);
        assert_eq!(middle["next_batch"], "4");

        let last = hierarchy_page(walked(), 4, 2, None);
        assert_eq!(page_rooms(&last), ["!4"]);
        assert!(last.get("next_batch").is_none());
    }

    #[test]
    fn a_page_that_ends_with_the_list_has_no_next() {
        let page = hierarchy_page(walked(), 3, 2, Some("kept"));
        assert_eq!(page_rooms(&page), ["!3", "!4"]);
        assert!(page.get("next_batch").is_none());
    }

    #[test]
    fn a_hierarchy_page_past_the_end_is_empty() {
        assert_eq!(hierarchy_page(walked(), 9, 2, None), json!({ "rooms": [] }));
    }

    #[test]
    fn a_hierarchy_token_names_the_kept_list() {
        let page = hierarchy_page(walked(), 0, 2, Some("kept"));
        assert_eq!(page["next_batch"], "kept.2");
    }

    #[test]
    fn an_upgrade_carries_the_listed_settings_only() {
        let event = |event_type: &str, state_key: &str| {
            json!({
                "type": event_type,
                "state_key": state_key,
                "sender": "@alice:example.org",
                "content": { "of": event_type },
            })
        };
        let mut old_state = vec![
            event("m.room.create", ""),
            event("m.room.member", "@alice:example.org"),
            event("m.room.power_levels", ""),
            event("m.room.tombstone", ""),
            event("org.example.unknown", ""),
            json!({ "content": {} }),
        ];
        assert!(carried_state(&old_state).is_empty());

        old_state.insert(1, event("m.room.name", ""));
        old_state.push(event("m.space.parent", "!space:example.org"));
        assert_eq!(
            carried_state(&old_state),
            [
                (
                    "m.room.name".to_owned(),
                    String::new(),
                    json!({ "of": "m.room.name" })
                ),
                (
                    "m.space.parent".to_owned(),
                    "!space:example.org".to_owned(),
                    json!({ "of": "m.space.parent" })
                ),
            ]
        );
    }

    #[test]
    fn every_listed_setting_is_carried() {
        for event_type in [
            "m.room.name",
            "m.room.topic",
            "m.room.avatar",
            "m.room.join_rules",
            "m.room.guest_access",
            "m.room.history_visibility",
            "m.room.encryption",
            "m.room.server_acl",
            "m.space.parent",
        ] {
            let old_state = [json!({ "type": event_type, "state_key": "", "content": {} })];
            assert_eq!(carried_state(&old_state).len(), 1, "{event_type}");
        }
    }

    #[test]
    fn the_old_power_levels_are_read_apart() {
        let name = json!({ "type": "m.room.name", "content": { "name": "Name" } });
        let levels = json!({ "type": "m.room.power_levels", "content": { "ban": 60 } });
        assert_eq!(
            old_power_levels(&[name.clone(), levels]),
            Some(json!({ "ban": 60 }))
        );
        assert_eq!(old_power_levels(&[name]), None);
    }

    #[test]
    fn an_upgrade_links_the_two_rooms_to_each_other() {
        assert_eq!(
            Value::Object(succeeding(ROOM)),
            json!({ "predecessor": { "room_id": ROOM } })
        );
        assert_eq!(
            tombstone_content("!new:example.org"),
            json!({
                "body": "this room has been replaced",
                "replacement_room": "!new:example.org",
            })
        );
    }

    #[test]
    fn a_named_preset_wins_and_visibility_picks_one_otherwise() {
        assert_eq!(
            preset_for(Some("trusted_private_chat"), Some("public")),
            "trusted_private_chat"
        );
        assert_eq!(preset_for(None, Some("public")), "public_chat");
        assert_eq!(preset_for(None, Some("private")), "private_chat");
        assert_eq!(preset_for(None, None), "private_chat");
    }

    #[test]
    fn a_canonical_alias_in_initial_state_is_seen() {
        let set = |event_type: &str| (event_type.to_owned(), String::new(), json!({}));
        assert!(!sets_canonical_alias(&[set("m.room.name")]));
        assert!(sets_canonical_alias(&[
            set("m.room.name"),
            set("m.room.canonical_alias")
        ]));
    }

    #[test]
    fn a_user_is_on_the_server_after_the_first_colon() {
        assert!(is_on("@alice:example.org", "example.org"));
        assert!(is_on("@alice:example.org:8448", "example.org:8448"));
        assert!(!is_on("@alice:elsewhere.org", "example.org"));
        assert!(!is_on("@alice:x:example.org", "example.org"));
        assert!(!is_on("example.org", "example.org"));
    }

    #[test]
    fn invite_state_leads_with_the_full_create_and_ends_with_the_invite() {
        let stripped = vec![
            json!({ "type": "m.room.name" }),
            json!({ "type": "m.room.create", "content": {} }),
        ];
        let event = json!({
            "sender": "@alice:example.org",
            "content": { "membership": "invite" },
            "depth": 4,
        });
        let create = json!({ "type": "m.room.create", "event_id": "$create:example.org" });
        let invite = json!({
            "type": "m.room.member",
            "state_key": "@bob:elsewhere.org",
            "sender": "@alice:example.org",
            "content": { "membership": "invite" },
        });
        for (version, full_create) in [
            (ruma::RoomVersionId::V1, create.clone()),
            (ruma::RoomVersionId::V11, json!({ "type": "m.room.create" })),
        ] {
            assert_eq!(
                invite_room_state(
                    stripped.clone(),
                    "@bob:elsewhere.org",
                    &event,
                    create.clone(),
                    &version,
                ),
                [
                    full_create,
                    json!({ "type": "m.room.name" }),
                    invite.clone()
                ]
            );
        }
    }

    #[test]
    fn only_the_event_that_was_sent_counts_as_co_signed() {
        let version = ruma::RoomVersionId::V11;
        let sent = json!({
            "type": "m.room.member",
            "room_id": ROOM,
            "sender": "@alice:example.org",
            "state_key": "@bob:elsewhere.org",
            "content": { "membership": "invite" },
        });
        let Ok(ruma::CanonicalJsonValue::Object(object)) = sent.clone().try_into() else {
            panic!("the event is canonical JSON");
        };
        let event_id = spindle_core::version::event_id(&object, &version).unwrap();

        let mut signed = sent.clone();
        signed["signatures"] = json!({ "elsewhere.org": { "ed25519:1": "sig" } });
        assert!(same_invite(&signed, &sent, &event_id, &version));
        assert!(!same_invite(&signed, &sent, "$another", &version));

        let mut changed = sent.clone();
        changed["sender"] = json!("@mallory:example.org");
        assert!(!same_invite(&changed, &sent, &event_id, &version));
        assert!(!same_invite(&Value::Null, &sent, &event_id, &version));
    }

    #[test]
    fn a_directory_answer_adds_only_the_servers_it_names() {
        let mut servers = vec!["a.org".to_owned()];
        add_named_servers(
            &mut servers,
            &json!({ "servers": ["b.org", "a.org", 7, "b.org"] }),
        );
        assert_eq!(servers, ["a.org", "b.org"]);
        add_named_servers(&mut servers, &json!({}));
        assert_eq!(servers, ["a.org", "b.org"]);
    }

    #[test]
    fn a_join_goes_remote_only_with_no_local_ground() {
        assert!(join_goes_remote(false, false, false));
        assert!(!join_goes_remote(true, false, false));
        assert!(!join_goes_remote(false, true, false));
        assert!(!join_goes_remote(false, false, true));
    }

    #[test]
    fn an_out_of_band_invite_is_pending_and_nothing_else() {
        assert!(only_an_out_of_band_invite(true, false, false));
        assert!(!only_an_out_of_band_invite(false, false, false));
        assert!(!only_an_out_of_band_invite(true, true, false));
        assert!(!only_an_out_of_band_invite(true, false, true));
    }

    #[test]
    fn a_user_says_only_that_they_are_typing() {
        assert!(typing_about_self("@alice:example.org", "@alice:example.org").is_ok());
        let refusal = typing_about_self("@alice:example.org", "@bob:example.org").unwrap_err();
        assert_eq!(
            format!("{refusal:?}"),
            format!(
                "{:?}",
                MatrixError::forbidden("you can only say that you are typing")
            )
        );
    }

    #[test]
    fn typing_needs_the_room_joined() {
        let joined = [ROOM.to_owned()];
        assert!(typing_in_joined_room(&joined, ROOM, "@alice:example.org").is_ok());
        let refusal =
            typing_in_joined_room(&joined, "!other:example.org", "@alice:example.org").unwrap_err();
        assert_eq!(
            format!("{refusal:?}"),
            format!(
                "{:?}",
                MatrixError::forbidden("@alice:example.org is not in !other:example.org")
            )
        );
    }

    #[test]
    fn typing_lasts_as_asked_or_the_default() {
        assert_eq!(
            typing_timeout(Some(1500)),
            std::time::Duration::from_millis(1500)
        );
        assert_eq!(typing_timeout(None), crate::typing::DEFAULT_TIMEOUT);
    }
}

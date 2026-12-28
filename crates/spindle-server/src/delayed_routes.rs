//! MSC4140 delayed events: scheduling, lookup and management.

use crate::AppState;
use crate::accounts::Accounts;
use crate::auth::Authenticated;
use crate::delayed::{Action, DelayError, Delayed, DelayedEvent};
use crate::errors::MatrixError;
use crate::routes::{DelayQuery, delay_error, delay_error_as, room_error};
use axum::{Json, Router, extract::State, http::StatusCode, routing::get, routing::post};
use serde::Deserialize;
use serde_json::{Value, json};
use spindle_store::{FjallStore, ReadView, Store};

/// MSC4140's delayed events: scheduling, lookup and management, under the
/// stable paths the merged MSC names and the unstable ones shipping clients
/// call.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/_matrix/client/unstable/org.matrix.msc4140/delayed_events",
            get(delayed_events),
        )
        .route(
            "/_matrix/client/unstable/org.matrix.msc4140/delayed_events/{delay_id}",
            post(delayed_event_action).get(delayed_event_lookup),
        )
        // MSC4140 as merged: scheduling through an endpoint of its own, and
        // the stable management and lookup paths, beside the unstable ones
        // shipping clients call.
        .route(
            "/_matrix/client/unstable/org.matrix.msc4140/rooms/{room_id}/delayed_event/{event_type}/{txn_id}",
            axum::routing::put(delayed_event_put_unstable),
        )
        .route(
            "/_matrix/client/v3/rooms/{room_id}/delayed_event/{event_type}/{txn_id}",
            axum::routing::put(delayed_event_put_stable),
        )
        .route(
            "/_matrix/client/v1/delayed_events/{delay_id}",
            get(delayed_event_lookup),
        )
        .route(
            "/_matrix/client/v1/delayed_events/{delay_id}/{action}",
            post(delayed_event_action_stable),
        )
        // The current MSC4140 shape: the action in the path and no access
        // token, so a delegate (lk-jwt-service) can keep a leave event
        // pending, or send it, for a client that has gone away.
        .route(
            "/_matrix/client/unstable/org.matrix.msc4140/delayed_events/{delay_id}/{action}",
            post(delayed_event_action_by_id),
        )
}

/// One delay as MSC4140's lookup reports it, pending or finished.
fn delay_info(event: &DelayedEvent) -> Value {
    let mut entry = serde_json::Map::new();
    entry.insert("delay_id".to_owned(), json!(event.delay_id));
    entry.insert("room_id".to_owned(), json!(event.room_id));
    entry.insert("type".to_owned(), json!(event.event_type));
    if let Some(state_key) = &event.state_key {
        entry.insert("state_key".to_owned(), json!(state_key));
    }
    let since = event.fire_at_ms.saturating_sub(event.delay_ms);
    entry.insert("delay_ms".to_owned(), json!(event.delay_ms));
    entry.insert("delayed_since_ts".to_owned(), json!(since));
    // The names the list endpoint has always used, kept beside the merged
    // ones: they are what Synapse sends and what shipping clients read.
    entry.insert("delay".to_owned(), json!(event.delay_ms));
    entry.insert("running_since".to_owned(), json!(since));
    entry.insert("content".to_owned(), event.content.clone());
    Value::Object(entry)
}

/// The same for a delay that has finished, with how it finished.
fn finalised_info(record: &crate::delayed::FinalisedDelay) -> Value {
    let mut entry = serde_json::Map::new();
    entry.insert("delay_id".to_owned(), json!(record.delay_id));
    entry.insert("room_id".to_owned(), json!(record.room_id));
    entry.insert("type".to_owned(), json!(record.event_type));
    if let Some(state_key) = &record.state_key {
        entry.insert("state_key".to_owned(), json!(state_key));
    }
    entry.insert("delay_ms".to_owned(), json!(record.delay_ms));
    entry.insert(
        "delayed_since_ts".to_owned(),
        json!(record.delayed_since_ts),
    );
    entry.insert("content".to_owned(), record.content.clone());
    let mut finalised = serde_json::Map::new();
    if let Some(event_id) = &record.event_id {
        finalised.insert("event_id".to_owned(), json!(event_id));
    }
    if let Some(error) = &record.error {
        finalised.insert(
            "error".to_owned(),
            json!({
                "errcode": record.errcode.as_deref().unwrap_or("M_UNKNOWN"),
                "error": error,
            }),
        );
    }
    finalised.insert("finalised_ts".to_owned(), json!(record.finalised_ts));
    entry.insert("finalised".to_owned(), Value::Object(finalised));
    Value::Object(entry)
}

/// `GET /_matrix/client/unstable/org.matrix.msc4140/delayed_events`
///
/// What this caller is still waiting on. Scoped to the caller: a delay is a
/// pending action taken in their name, and whose it is is the only sensible
/// unit here. Not in MSC4140 as merged (MSC4486 takes it on), and kept
/// because Synapse serves it and clients call it.
async fn delayed_events(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
) -> Result<Json<Value>, MatrixError> {
    let pending = state.delayed.list(&identity.user_id).map_err(delay_error)?;
    let chunk: Vec<Value> = pending.iter().map(delay_info).collect();
    Ok(Json(json!({ "delayed_events": chunk })))
}

/// `GET /_matrix/client/v1/delayed_events/{delay_id}`, and its unstable
/// alias.
///
/// One delay of the caller's, pending or finished: MSC4140's way for a
/// client that was away to learn whether its delay was sent, cancelled or
/// refused, and why. Another user's delay is not found, exactly as one that
/// never existed.
async fn delayed_event_lookup(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path(delay_id): axum::extract::Path<String>,
) -> Result<Json<Value>, MatrixError> {
    find_delay(&state.delayed, &delay_id, &identity.user_id).map(Json)
}

/// What `user_id` may see of `delay_id`: the pending delay, or how it
/// finished. Someone else's is refused exactly as an unknown one is.
fn find_delay(delayed: &Delayed, delay_id: &str, user_id: &str) -> Result<Value, MatrixError> {
    match delayed.get(delay_id, user_id) {
        Ok(event) => Ok(delay_info(&event)),
        Err(DelayError::NotFound) => match delayed.outcome(delay_id).map_err(delay_error)? {
            Some((owner, record)) if owner == user_id => Ok(finalised_info(&record)),
            _ => Err(delay_error(DelayError::NotFound)),
        },
        Err(error) => Err(delay_error(error)),
    }
}

#[derive(Debug, Deserialize)]
struct DelayActionRequest {
    action: String,
}

/// `POST /_matrix/client/unstable/org.matrix.msc4140/delayed_events/{delay_id}`
///
/// The earliest shape of the management endpoint, with the action in the
/// body; matrix-js-sdk still falls back to it. `restart` is the one that
/// matters: it is the heartbeat a live client sends to say "not yet", and
/// it re-applies the *original* delay rather than what remained.
async fn delayed_event_action(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path(delay_id): axum::extract::Path<String>,
    Json(request): Json<DelayActionRequest>,
) -> Result<Json<Value>, MatrixError> {
    let action = Action::parse(&request.action).ok_or_else(|| {
        MatrixError::bad_json(format!(
            "action must be 'send', 'cancel' or 'restart', not {:?}",
            request.action
        ))
    })?;
    act_on_delay(&state, &delay_id, Some(&identity.user_id), action, false).await
}

/// The action a management endpoint names in its path.
fn path_action(action: &str) -> Result<Action, MatrixError> {
    Action::parse(action).ok_or_else(|| {
        MatrixError::new(
            StatusCode::NOT_FOUND,
            "M_UNRECOGNIZED",
            format!("no delayed-event action {action:?}"),
        )
    })
}

/// Apply `action` to a delay and do what follows from it: send the event
/// for `send`, record the outcome for `cancel`.
async fn act_on_delay(
    state: &AppState,
    delay_id: &str,
    owner: Option<&str>,
    action: Action,
    stable: bool,
) -> Result<Json<Value>, MatrixError> {
    match apply_action(&state.delayed, delay_id, owner, action, stable)? {
        AfterAction::Send(event) => send_delayed_now(state, &event).await?,
        AfterAction::RecordCancel(event) => {
            record_cancel(&state.delayed, state.rooms.stream_position(), &event);
        }
        AfterAction::Nothing => {}
    }
    Ok(Json(json!({})))
}

/// What is left to do once an action has been applied to a delay.
#[derive(Debug)]
enum AfterAction {
    Send(DelayedEvent),
    RecordCancel(DelayedEvent),
    Nothing,
}

/// Apply `action` to a delay -- the caller's when `owner` names them, the
/// holder of the id's otherwise -- and say what must follow.
///
/// `stable` picks how an action that contradicts a finished delay is
/// refused. MSC4140 as merged says 409, and the stable endpoint says so.
/// The unstable endpoints keep the 404 they have always given, because the
/// clients calling them were built against it: matrix-js-sdk before October
/// 2026 treats a 409 on `restart` or `cancel` as unrecoverable and ends the
/// call, and lk-jwt-service before 0.7 retries a 409 until its deadline
/// where a 404 tells it the delay is gone. Synapse answers 404 there too.
fn apply_action(
    delayed: &Delayed,
    delay_id: &str,
    owner: Option<&str>,
    action: Action,
    stable: bool,
) -> Result<AfterAction, MatrixError> {
    // Read before acting: a cancel erases the row its outcome is made from.
    let pending = delayed
        .pending(delay_id)
        .filter(|event| owner.is_none_or(|owner| event.sender == owner));
    let acted = match owner {
        Some(owner) => delayed.act(delay_id, owner, action),
        None => delayed.act_by_id(delay_id, action),
    }
    .map_err(|error| match error {
        DelayError::Conflict if !stable => delay_error(DelayError::NotFound),
        other => delay_error(other),
    })?;
    Ok(match (acted, pending) {
        (Some(event), _) => AfterAction::Send(event),
        // A cancel is kept as an outcome like any other, so a lookup can
        // report it and a repeated cancel is the success it should be. Not
        // when the delay had already finished: that cancel changed nothing.
        (None, Some(event)) if action == Action::Cancel => AfterAction::RecordCancel(event),
        _ => AfterAction::Nothing,
    })
}

/// Keep a cancellation as the delay's outcome, at stream `position`.
fn record_cancel(delayed: &Delayed, position: u64, event: &DelayedEvent) {
    let record = crate::delayed::FinalisedDelay::cancelled(event);
    if let Err(error) = delayed.finalise(&event.sender, position, &record) {
        tracing::warn!(
            delay_id = %event.delay_id,
            "a delayed event was cancelled but its outcome was not recorded: {error}"
        );
    }
}

/// Why `sender` may not write now, if an administrator's hold or a
/// deactivation says so.
fn sender_refusal(
    accounts: &Accounts<'_, FjallStore>,
    sender: &str,
) -> Result<Option<MatrixError>, MatrixError> {
    let localpart = sender
        .strip_prefix('@')
        .and_then(|rest| rest.split_once(':'))
        .map(|(localpart, _)| localpart);
    let Some(localpart) = localpart else {
        return Ok(None);
    };
    accounts
        .write_refusal(localpart)
        .map_err(|error| MatrixError::internal(&error.to_string()))
}

/// Send a delayed event now, on its owner's behalf, and record the outcome
/// for MSC4309 -- the `send` action, from either route.
///
/// Sticky if it was scheduled sticky: `MatrixRTC` 2.0's leave is a sticky
/// delayed event, and a delegate that sends it early (lk-jwt-service, when
/// the participant drops off the SFU) must deliver the same event the fire
/// loop would have, or clients that track membership through the sticky
/// map never see the participant go.
///
/// A send that is refused leaves the delay scheduled and answers with the
/// refusal, as MSC4140 asks: whatever refused it may have changed by its
/// deadline, and the client may retry until then.
pub(crate) async fn send_delayed_now(
    state: &AppState,
    event: &DelayedEvent,
) -> Result<(), MatrixError> {
    // The send is a write in the sender's name, and the route that calls
    // this may carry no token at all: a hold placed after the delay was
    // scheduled — a lock, a suspension, a deactivation — refuses it here,
    // as it refuses the sender's own requests.
    let accounts = Accounts::new(state.store.as_ref(), &state.config.server.name);
    if let Some(refusal) = sender_refusal(&accounts, &event.sender)? {
        return Err(refusal);
    }
    let sent = match &event.state_key {
        Some(state_key) => {
            state
                .rooms
                .set_state_sticky_checked(
                    &event.room_id,
                    &event.sender,
                    state.key.pair(),
                    &event.event_type,
                    state_key,
                    &event.content,
                    event.sticky_ms,
                )
                .await
        }
        None => {
            state
                .rooms
                .send_sticky_checked(
                    &event.room_id,
                    &event.sender,
                    state.key.pair(),
                    &event.event_type,
                    &event.content,
                    event.sticky_ms,
                    None,
                )
                .await
        }
    };
    let event_id = match sent {
        Ok(event_id) => event_id,
        Err(error) => {
            if let Err(store) = state.delayed.reinstate(event) {
                tracing::warn!(
                    delay_id = %event.delay_id,
                    "a refused delayed send could not be put back: {store}"
                );
            }
            return Err(room_error(error));
        }
    };
    // MSC4309, for the same reason the fire loop records its outcome:
    // this device learns the result from the response, but the user's
    // *other* devices are exactly as uninformed as if the delay had
    // fired on its own. A failure to record must not fail the send that
    // already happened, so it is logged rather than returned.
    let record = crate::delayed::FinalisedDelay::of(event, Ok(event_id));
    if let Err(error) =
        state
            .delayed
            .finalise(&event.sender, state.rooms.stream_position(), &record)
    {
        tracing::warn!(
            delay_id = %event.delay_id,
            "a delayed event was sent but its outcome was not recorded: {error}"
        );
    }
    // The event's own wake came before the outcome was written.
    state.rooms.wake_sync_waiters();
    Ok(())
}

/// `POST /_matrix/client/unstable/org.matrix.msc4140/delayed_events/{delay_id}/{action}`
///
/// An access token is optional here. With one, the delay must be the
/// caller's, as on the stable endpoint -- which is how lk-jwt-service 0.8
/// calls it, as the user, through its application service. Without one the
/// delay ID is the capability (see [`crate::delayed::Delayed::act_by_id`]),
/// which is how earlier releases call it to restart a delegated leave while
/// the participant is still on the SFU and send it when they are not;
/// answering that 404 makes the service drop the delegation, and the leave
/// fires while the caller is still in the call.
async fn delayed_event_action_by_id(
    State(state): State<AppState>,
    crate::auth::MaybeAuthenticated(identity): crate::auth::MaybeAuthenticated,
    axum::extract::Path((delay_id, action)): axum::extract::Path<(String, String)>,
) -> Result<Json<Value>, MatrixError> {
    let action = path_action(&action)?;
    act_on_delay(
        &state,
        &delay_id,
        identity.as_ref().map(|identity| identity.user_id.as_str()),
        action,
        false,
    )
    .await
}

/// `POST /_matrix/client/v1/delayed_events/{delay_id}/{action}`
///
/// MSC4140 as merged: authenticated, and scoped to the delay's owner.
async fn delayed_event_action_stable(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path((delay_id, action)): axum::extract::Path<(String, String)>,
) -> Result<Json<Value>, MatrixError> {
    let action = path_action(&action)?;
    act_on_delay(&state, &delay_id, Some(&identity.user_id), action, true).await
}

/// The body of MSC4140's scheduling endpoint.
#[derive(Debug, Deserialize)]
struct DelayedEventBody {
    delay_ms: Value,
    content: Option<Value>,
    state_key: Option<Value>,
    /// MSC4354's sticky duration, accepted in the body as well as the query,
    /// as Synapse does until the MSCs settle on one.
    #[serde(rename = "org.matrix.msc4354.sticky_duration_ms")]
    sticky: Option<u64>,
    /// The same as spec v1.20 names it.
    sticky_duration_ms: Option<u64>,
}

/// A scheduling request that passed [`check_schedule`].
#[derive(Debug)]
struct ScheduleRequest {
    delay_ms: u64,
    content: Value,
    state_key: Option<String>,
    sticky: Option<u64>,
}

/// Check what a scheduling request says, before anything is looked up.
fn check_schedule(
    query: &DelayQuery,
    body: DelayedEventBody,
) -> Result<ScheduleRequest, MatrixError> {
    let delay_ms = body
        .delay_ms
        .as_u64()
        .filter(|delay| *delay > 0)
        .ok_or_else(|| {
            MatrixError::new(
                StatusCode::BAD_REQUEST,
                "M_INVALID_PARAM",
                "delay_ms must be a whole number of milliseconds greater than zero",
            )
        })?;
    let content = match body.content {
        Some(Value::Object(content)) => Value::Object(content),
        Some(_) => {
            return Err(MatrixError::new(
                StatusCode::BAD_REQUEST,
                "M_INVALID_PARAM",
                "content must be an object",
            ));
        }
        None => return Err(MatrixError::missing_param("content is required")),
    };
    let state_key = match body.state_key {
        None => None,
        Some(Value::String(state_key)) => Some(state_key),
        Some(_) => {
            return Err(MatrixError::new(
                StatusCode::BAD_REQUEST,
                "M_INVALID_PARAM",
                "state_key must be a string",
            ));
        }
    };
    let stable_sticky = crate::routes::positive_sticky(body.sticky_duration_ms)?;
    if stable_sticky.is_some() && state_key.is_some() {
        return Err(MatrixError::new(
            StatusCode::BAD_REQUEST,
            "M_INVALID_PARAM",
            "state_key and sticky_duration_ms cannot be given together",
        ));
    }
    let sticky = match (query.sticky, stable_sticky.or(body.sticky)) {
        (Some(query), Some(body)) if query != body => {
            return Err(MatrixError::new(
                StatusCode::BAD_REQUEST,
                "M_INVALID_PARAM",
                "conflicting values given for sticky_duration_ms",
            ));
        }
        (query, body) => query.or(body),
    };
    Ok(ScheduleRequest {
        delay_ms,
        content,
        state_key,
        sticky,
    })
}

/// The delay a transaction made the first time, if `key` remembers one. A
/// row that cannot be read is no answer, and the request schedules afresh.
fn remembered_delay(store: &FjallStore, key: &[u8]) -> Option<String> {
    let stored = store.get(key).ok()??;
    String::from_utf8(stored).ok()
}

/// `PUT /_matrix/client/v3/rooms/{room_id}/delayed_event/{event_type}/{txn_id}`,
/// and its unstable alias under `org.matrix.msc4140`.
///
/// MSC4140 as merged schedules through an endpoint of its own, with the
/// delay, the content and (for a state event) the state key in the body,
/// rather than through a query parameter on `/send` and `/state` -- which
/// stay served, because that is what shipping clients call. It is a
/// transaction like `/send`: a retried request returns the delay it made
/// the first time, rather than scheduling a second one, which for a
/// participant's leave would be a second leave nobody restarts.
fn schedule_delayed_event(
    state: &AppState,
    identity: &crate::accounts::Identity,
    (room_id, event_type, txn_id): (String, String, String),
    query: &DelayQuery,
    body: DelayedEventBody,
    stable: bool,
) -> Result<Json<Value>, MatrixError> {
    let ScheduleRequest {
        delay_ms,
        content,
        state_key,
        sticky,
    } = check_schedule(query, body)?;
    let key = delayed_transaction_key(identity, &txn_id);
    if let Some(delay_id) = remembered_delay(state.store.as_ref(), &key) {
        return Ok(Json(json!({ "delay_id": delay_id })));
    }
    // After the transaction answer, so a retry spends nothing, and before
    // anything is scheduled: a delayed send spends what a send now does.
    crate::timeline_routes::spend_send(state, identity, &event_type)?;
    if let Some(target) = &state_key {
        crate::room_routes::judge_state_invite(
            state,
            &identity.user_id,
            &event_type,
            target,
            &content,
        )?;
    }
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
            state_key.as_deref(),
            &content,
            delay_ms,
            sticky,
        )
        .map_err(|error| delay_error_as(error, stable))?;
    state
        .store
        .put(&key, delay_id.as_bytes())
        .map_err(|error| MatrixError::internal(&error.to_string()))?;
    Ok(Json(json!({ "delay_id": delay_id })))
}

/// Where a scheduling transaction is remembered: the device's transaction
/// row, in a namespace of its own. The spec scopes a transaction ID to one
/// device and one endpoint, so the same ID on `/send` is a different
/// transaction and must not answer with a delay.
fn delayed_transaction_key(identity: &crate::accounts::Identity, txn_id: &str) -> Vec<u8> {
    spindle_core::keys::transaction(
        &identity.user_id,
        &identity.device_id,
        &format!("\u{0}msc4140/{txn_id}"),
    )
}

async fn delayed_event_put_unstable(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path(path): axum::extract::Path<(String, String, String)>,
    axum::extract::Query(query): axum::extract::Query<DelayQuery>,
    Json(body): Json<DelayedEventBody>,
) -> Result<Json<Value>, MatrixError> {
    schedule_delayed_event(&state, &identity, path, &query, body, false)
}

async fn delayed_event_put_stable(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path(path): axum::extract::Path<(String, String, String)>,
    axum::extract::Query(query): axum::extract::Query<DelayQuery>,
    Json(body): Json<DelayedEventBody>,
) -> Result<Json<Value>, MatrixError> {
    schedule_delayed_event(&state, &identity, path, &query, body, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::delayed::FinalisedDelay;
    use std::sync::Arc;

    const ALICE: &str = "@alice:example.org";
    const BOB: &str = "@bob:example.org";
    const ROOM: &str = "!room:example.org";
    const STICKY: &str = "org.matrix.msc4354.sticky_duration_ms";

    /// Runs `test` over an empty store: no `AppState`, no router.
    fn with_delayed(test: impl FnOnce(&Delayed)) {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(FjallStore::open(dir.path()).unwrap());
        test(&Delayed::new(store));
    }

    /// Schedule a delay of `sender`'s and return its ID.
    fn schedule(delayed: &Delayed, sender: &str) -> String {
        delayed
            .schedule(
                ROOM,
                sender,
                "m.room.message",
                None,
                &json!({ "body": "hi" }),
                60_000,
                None,
            )
            .unwrap()
    }

    /// Schedule a delay of `sender`'s, cancel it and record the outcome.
    fn schedule_cancelled(delayed: &Delayed, sender: &str) -> String {
        let delay_id = schedule(delayed, sender);
        let AfterAction::RecordCancel(event) =
            apply_action(delayed, &delay_id, Some(sender), Action::Cancel, true).unwrap()
        else {
            panic!("a first cancel is recorded");
        };
        record_cancel(delayed, 1, &event);
        delay_id
    }

    #[track_caller]
    fn assert_refused<T: std::fmt::Debug>(
        result: Result<T, MatrixError>,
        status: StatusCode,
        errcode: &str,
        message: &str,
    ) {
        let error = result.unwrap_err();
        assert_eq!(error.status, status);
        assert_eq!(error.errcode, errcode);
        assert_eq!(error.error, message);
    }

    #[track_caller]
    fn assert_not_found<T: std::fmt::Debug>(result: Result<T, MatrixError>) {
        assert_refused(
            result,
            StatusCode::NOT_FOUND,
            "M_NOT_FOUND",
            "no such delayed event",
        );
    }

    fn check(query: Value, body: Value) -> Result<ScheduleRequest, MatrixError> {
        check_schedule(
            &serde_json::from_value(query).unwrap(),
            serde_json::from_value(body).unwrap(),
        )
    }

    /// A valid body with `extra` laid over it.
    fn body(extra: &Value) -> Value {
        let mut body = json!({ "delay_ms": 1000, "content": { "body": "hi" } });
        for (key, value) in extra.as_object().unwrap() {
            body[key] = value.clone();
        }
        body
    }

    fn pending_event() -> DelayedEvent {
        DelayedEvent {
            delay_id: "d1".to_owned(),
            room_id: ROOM.to_owned(),
            sender: ALICE.to_owned(),
            event_type: "org.example.type".to_owned(),
            state_key: None,
            content: json!({ "a": 1 }),
            delay_ms: 1000,
            fire_at_ms: 5000,
            sticky_ms: None,
        }
    }

    #[test]
    fn a_valid_schedule_request_is_taken_as_given() {
        let request = check(json!({}), body(&json!({}))).unwrap();
        assert_eq!(request.delay_ms, 1000);
        assert_eq!(request.content, json!({ "body": "hi" }));
        assert_eq!(request.state_key, None);
        assert_eq!(request.sticky, None);

        let request = check(json!({}), body(&json!({ "state_key": "" }))).unwrap();
        assert_eq!(request.state_key.as_deref(), Some(""));
    }

    #[test]
    fn a_malformed_schedule_request_is_refused() {
        let delay = "delay_ms must be a whole number of milliseconds greater than zero";
        let together = "state_key and sticky_duration_ms cannot be given together";
        for (extra, message) in [
            (json!({ "delay_ms": 0 }), delay),
            (json!({ "delay_ms": -1 }), delay),
            (json!({ "delay_ms": 1.5 }), delay),
            (json!({ "delay_ms": "1000" }), delay),
            (json!({ "delay_ms": null }), delay),
            (json!({ "content": "hi" }), "content must be an object"),
            (json!({ "content": [] }), "content must be an object"),
            (json!({ "state_key": 7 }), "state_key must be a string"),
            (
                json!({ "sticky_duration_ms": 0 }),
                "sticky_duration_ms must be greater than zero",
            ),
            (
                json!({ "state_key": "", "sticky_duration_ms": 5 }),
                together,
            ),
        ] {
            assert_refused(
                check(json!({}), body(&extra)),
                StatusCode::BAD_REQUEST,
                "M_INVALID_PARAM",
                message,
            );
        }
        assert_refused(
            check(json!({}), json!({ "delay_ms": 1000 })),
            StatusCode::BAD_REQUEST,
            "M_MISSING_PARAM",
            "content is required",
        );
    }

    #[test]
    fn the_first_fault_in_a_schedule_request_is_the_one_reported() {
        // Each step repairs the fault the step before it reported.
        let mut request = json!({
            "delay_ms": 0, "content": 1, "state_key": 1, "sticky_duration_ms": 0,
        });
        for (key, repaired, message) in [
            (
                "delay_ms",
                json!(1),
                "delay_ms must be a whole number of milliseconds greater than zero",
            ),
            ("content", json!({}), "content must be an object"),
            ("state_key", json!("k"), "state_key must be a string"),
            (
                "sticky_duration_ms",
                json!(5),
                "sticky_duration_ms must be greater than zero",
            ),
            (
                "state_key",
                Value::Null,
                "state_key and sticky_duration_ms cannot be given together",
            ),
        ] {
            let error = check(json!({ STICKY: 7 }), request.clone());
            assert_refused(error, StatusCode::BAD_REQUEST, "M_INVALID_PARAM", message);
            request[key] = repaired;
        }
        assert_refused(
            check(json!({ STICKY: 7 }), request),
            StatusCode::BAD_REQUEST,
            "M_INVALID_PARAM",
            "conflicting values given for sticky_duration_ms",
        );
    }

    #[test]
    fn the_query_then_the_stable_body_then_the_unstable_body_gives_the_sticky_duration() {
        let sticky =
            |query: Value, extra: Value| check(query, body(&extra)).map(|request| request.sticky);
        let query = || json!({ STICKY: 7 });
        assert_eq!(sticky(query(), json!({})).unwrap(), Some(7));
        assert_eq!(sticky(query(), json!({ STICKY: 7 })).unwrap(), Some(7));
        assert_eq!(sticky(json!({}), json!({ STICKY: 8 })).unwrap(), Some(8));
        assert_eq!(
            sticky(json!({}), json!({ "sticky_duration_ms": 9, STICKY: 8 })).unwrap(),
            Some(9)
        );
        // The unstable name is not refused beside a state key.
        assert_eq!(
            sticky(json!({}), json!({ "state_key": "", STICKY: 8 })).unwrap(),
            Some(8)
        );
        for conflicting in [
            json!({ STICKY: 8 }),
            json!({ "sticky_duration_ms": 8 }),
            // The stable value is the body's, so the unstable one agreeing
            // with the query does not settle it.
            json!({ "sticky_duration_ms": 8, STICKY: 7 }),
        ] {
            assert_refused(
                sticky(query(), conflicting),
                StatusCode::BAD_REQUEST,
                "M_INVALID_PARAM",
                "conflicting values given for sticky_duration_ms",
            );
        }
    }

    #[test]
    fn only_a_known_transaction_answers_with_its_delay() {
        let dir = tempfile::tempdir().unwrap();
        let store = FjallStore::open(dir.path()).unwrap();
        let identity = |device: &str| crate::accounts::Identity {
            user_id: ALICE.to_owned(),
            device_id: device.to_owned(),
        };
        let key = delayed_transaction_key(&identity("A"), "txn");
        assert_eq!(remembered_delay(&store, &key), None);
        store.put(&key, b"d1").unwrap();
        assert_eq!(remembered_delay(&store, &key).as_deref(), Some("d1"));
        for other in [
            delayed_transaction_key(&identity("A"), "other"),
            delayed_transaction_key(&identity("B"), "txn"),
        ] {
            assert_eq!(remembered_delay(&store, &other), None);
        }
        // A row that is not a delay ID schedules afresh rather than failing.
        store.put(&key, &[0xff]).unwrap();
        assert_eq!(remembered_delay(&store, &key), None);
    }

    #[test]
    fn a_lookup_finds_the_callers_pending_and_finished_delays() {
        with_delayed(|delayed| {
            let pending = schedule(delayed, ALICE);
            let view = find_delay(delayed, &pending, ALICE).unwrap();
            assert_eq!(view["delay_id"], json!(pending));
            assert!(view.get("finalised").is_none());

            let finished = schedule_cancelled(delayed, ALICE);
            let view = find_delay(delayed, &finished, ALICE).unwrap();
            assert_eq!(view["delay_id"], json!(finished));
            assert!(view["finalised"]["finalised_ts"].is_u64());
        });
    }

    #[test]
    fn another_users_delay_looks_like_an_unknown_one() {
        with_delayed(|delayed| {
            let pending = schedule(delayed, ALICE);
            let finished = schedule_cancelled(delayed, ALICE);
            for delay_id in [pending.as_str(), &finished, "unknown"] {
                assert_not_found(find_delay(delayed, delay_id, BOB));
            }
        });
    }

    #[test]
    fn the_owner_or_the_holder_of_the_id_can_act_on_a_delay() {
        with_delayed(|delayed| {
            for owner in [Some(ALICE), None] {
                let delay_id = schedule(delayed, ALICE);
                let act = |action| apply_action(delayed, &delay_id, owner, action, false).unwrap();
                assert!(matches!(act(Action::Restart), AfterAction::Nothing));
                assert!(delayed.pending(&delay_id).is_some());
                let AfterAction::Send(event) = act(Action::Send) else {
                    panic!("a send hands the event back to be sent");
                };
                assert_eq!(event.delay_id, delay_id);
                assert!(delayed.pending(&delay_id).is_none());

                let delay_id = schedule(delayed, ALICE);
                let AfterAction::RecordCancel(event) =
                    apply_action(delayed, &delay_id, owner, Action::Cancel, false).unwrap()
                else {
                    panic!("a first cancel is recorded");
                };
                assert_eq!(event.delay_id, delay_id);
                assert_eq!(event.sender, ALICE);
            }
        });
    }

    #[test]
    fn another_user_cannot_act_on_a_delay() {
        with_delayed(|delayed| {
            let pending = schedule(delayed, ALICE);
            let finished = schedule_cancelled(delayed, ALICE);
            for delay_id in [pending.as_str(), &finished, "unknown"] {
                for action in [Action::Send, Action::Cancel, Action::Restart] {
                    for stable in [true, false] {
                        assert_not_found(apply_action(
                            delayed,
                            delay_id,
                            Some(BOB),
                            action,
                            stable,
                        ));
                    }
                }
            }
            assert!(delayed.pending(&pending).is_some());
        });
    }

    #[test]
    fn a_contradicting_action_is_a_conflict_only_on_the_stable_endpoint() {
        with_delayed(|delayed| {
            let delay_id = schedule_cancelled(delayed, ALICE);
            for owner in [Some(ALICE), None] {
                for action in [Action::Send, Action::Restart] {
                    let stable = apply_action(delayed, &delay_id, owner, action, true);
                    assert_eq!(stable.unwrap_err().status, StatusCode::CONFLICT);
                    assert_not_found(apply_action(delayed, &delay_id, owner, action, false));
                }
            }
        });
    }

    #[test]
    fn a_cancel_is_recorded_once() {
        with_delayed(|delayed| {
            let delay_id = schedule_cancelled(delayed, ALICE);
            let (owner, record) = delayed.outcome(&delay_id).unwrap().unwrap();
            assert_eq!(owner, ALICE);
            assert!(record.cancelled);
            for owner in [Some(ALICE), None] {
                for stable in [true, false] {
                    assert!(matches!(
                        apply_action(delayed, &delay_id, owner, Action::Cancel, stable).unwrap(),
                        AfterAction::Nothing
                    ));
                }
            }
        });
    }

    #[test]
    fn a_hold_on_the_sender_refuses_the_send() {
        let dir = tempfile::tempdir().unwrap();
        let store = FjallStore::open(dir.path()).unwrap();
        let accounts = Accounts::new(&store, "example.org");
        for localpart in ["active", "locked", "suspended", "deactivated"] {
            accounts.register_service(localpart).unwrap();
        }
        accounts.set_locked("locked", true).unwrap();
        accounts.set_suspended("suspended", true).unwrap();
        accounts.set_deactivated("deactivated", true).unwrap();
        let refusal = |sender: &str| {
            sender_refusal(&accounts, sender)
                .unwrap()
                .map(|error| (error.status, error.errcode))
        };
        assert_eq!(refusal("@active:example.org"), None);
        assert_eq!(
            refusal("@locked:example.org"),
            Some((StatusCode::UNAUTHORIZED, "M_USER_LOCKED"))
        );
        assert_eq!(
            refusal("@suspended:example.org"),
            Some((StatusCode::FORBIDDEN, "M_USER_SUSPENDED"))
        );
        assert_eq!(
            refusal("@deactivated:example.org"),
            Some((StatusCode::FORBIDDEN, "M_FORBIDDEN"))
        );
        assert_eq!(refusal("@nobody:example.org"), None);
    }

    #[test]
    fn an_unknown_action_in_the_path_is_unrecognized() {
        assert_eq!(path_action("send").unwrap(), Action::Send);
        assert_eq!(path_action("cancel").unwrap(), Action::Cancel);
        assert_eq!(path_action("restart").unwrap(), Action::Restart);
        assert_refused(
            path_action("explode"),
            StatusCode::NOT_FOUND,
            "M_UNRECOGNIZED",
            "no delayed-event action \"explode\"",
        );
    }

    #[test]
    fn a_pending_delay_is_reported_with_its_state_key_only_if_it_has_one() {
        let mut event = pending_event();
        let mut expected = json!({
            "delay_id": "d1",
            "room_id": ROOM,
            "type": "org.example.type",
            "delay_ms": 1000,
            "delayed_since_ts": 4000,
            "delay": 1000,
            "running_since": 4000,
            "content": { "a": 1 },
        });
        assert_eq!(delay_info(&event), expected);
        event.state_key = Some(String::new());
        expected["state_key"] = json!("");
        assert_eq!(delay_info(&event), expected);
    }

    #[test]
    fn a_finished_delay_is_reported_with_how_it_finished() {
        let view = |event: &DelayedEvent, finalised: Value| {
            let mut view = json!({
                "delay_id": "d1",
                "room_id": ROOM,
                "type": "org.example.type",
                "delay_ms": 1000,
                "delayed_since_ts": 4000,
                "content": { "a": 1 },
                "finalised": finalised,
            });
            if let Some(state_key) = &event.state_key {
                view["state_key"] = json!(state_key);
            }
            view
        };
        let mut event = pending_event();
        for state_key in [None, Some("k".to_owned())] {
            event.state_key = state_key;

            let mut sent = FinalisedDelay::of(&event, Ok("$event".to_owned()));
            sent.finalised_ts = 6000;
            assert_eq!(
                finalised_info(&sent),
                view(
                    &event,
                    json!({ "event_id": "$event", "finalised_ts": 6000 })
                )
            );

            let refused = ("M_FORBIDDEN".to_owned(), "not in the room".to_owned());
            let mut refused = FinalisedDelay::of(&event, Err(refused));
            refused.finalised_ts = 6000;
            let error = |errcode: &str| {
                json!({
                    "error": { "errcode": errcode, "error": "not in the room" },
                    "finalised_ts": 6000,
                })
            };
            assert_eq!(finalised_info(&refused), view(&event, error("M_FORBIDDEN")));
            // Rows written before the code was kept have only the message.
            refused.errcode = None;
            assert_eq!(finalised_info(&refused), view(&event, error("M_UNKNOWN")));

            let mut cancelled = FinalisedDelay::cancelled(&event);
            cancelled.finalised_ts = 6000;
            assert_eq!(
                finalised_info(&cancelled),
                view(&event, json!({ "finalised_ts": 6000 }))
            );
        }
    }
}

//! Push: pushers, push rules, and the notifications list.

use crate::AppState;
use crate::auth::Authenticated;
use crate::errors::MatrixError;
use crate::push::Gateway;
use crate::pushers::Pushers;
use crate::routes::{
    RoomRuleContext, RoomStreamOrder, SEARCH_LIMIT_MAX, SearchHit, account_data_error,
    limit_exceeded, origin_server_ts, page_by_stream, parse_stream_cursor, room_error, ruleset_of,
    shed_beyond_page, stream_cursor,
};
use axum::{Json, Router, extract::State, http::StatusCode, routing::get, routing::post};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// Push: where a user's devices are told, and by which rules.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/_matrix/client/v3/pushers", get(get_pushers))
        .route("/_matrix/client/v3/pushers/set", post(set_pusher))
        // Four arities of the same path, because the spec has four and each
        // reads or writes a different slice of one ruleset.
        .route("/_matrix/client/v3/pushrules/", get(get_push_rules))
        .route(
            "/_matrix/client/v3/pushrules/global/",
            get(get_global_push_rules),
        )
        .route(
            "/_matrix/client/v3/pushrules/{scope}/{kind}/{rule_id}",
            get(get_push_rule)
                .put(set_push_rule)
                .delete(delete_push_rule),
        )
        .route(
            "/_matrix/client/v3/pushrules/{scope}/{kind}/{rule_id}/enabled",
            get(get_push_rule_enabled).put(set_push_rule_enabled),
        )
        .route(
            "/_matrix/client/v3/pushrules/{scope}/{kind}/{rule_id}/actions",
            get(get_push_rule_actions).put(set_push_rule_actions),
        )
        .route("/_matrix/client/v3/notifications", get(notifications))
}

/// `GET /_matrix/client/v3/pushers`
async fn get_pushers(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
) -> Result<Json<Value>, MatrixError> {
    let pushers = state
        .pushers
        .list(&identity.user_id)
        .map_err(|error| MatrixError::internal(&error.to_string()))?;
    Ok(Json(json!({ "pushers": pushers })))
}

#[derive(Debug, Deserialize)]
struct SetPusherRequest {
    pushkey: String,
    /// `http`, `email`, or `null` to remove the pusher.
    kind: Option<String>,
    app_id: String,
    #[serde(default)]
    app_display_name: String,
    #[serde(default)]
    device_display_name: String,
    #[serde(default)]
    profile_tag: Option<String>,
    #[serde(default)]
    lang: String,
    #[serde(default)]
    data: Value,
    /// The spec's `append` governs pushers of the *same* pushkey held by
    /// *other* users; this server keys pushers per user, so it has nothing
    /// to remove either way and the flag is accepted for the wire shape.
    #[serde(default)]
    #[allow(dead_code)]
    append: bool,
    /// MSC3881: whether this pusher receives anything. Absent is on.
    #[serde(default, alias = "org.matrix.msc3881.enabled")]
    enabled: Option<bool>,
}

/// `POST /_matrix/client/v3/pushers/set`
///
/// Register, replace or (with `kind: null`) remove one of the caller's
/// pushers. An http pusher's URL is what `push::deliver_loop` will fetch
/// for as long as the registration stands, so it is vetted here the way
/// the loop vets it: the spec's path, http or https, and not a literal
/// address inside this server's network -- a hostname is judged by what it
/// resolves to, at every delivery.
async fn set_pusher(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    Json(request): Json<SetPusherRequest>,
) -> Result<Json<Value>, MatrixError> {
    let internal = |error: spindle_store::StoreError| MatrixError::internal(&error.to_string());
    let Some(kind) = request.kind.as_deref() else {
        state
            .pushers
            .remove(&identity.user_id, &request.app_id, &request.pushkey)
            .map_err(internal)?;
        return Ok(Json(json!({})));
    };
    check_pusher_kind(&state.push, kind, &request.data)?;
    check_pusher_cap(
        &state.pushers,
        &identity.user_id,
        &request.app_id,
        &request.pushkey,
        state.config.limits.pushers_per_user,
    )?;
    state
        .pushers
        .set(
            &identity.user_id,
            &request.app_id,
            &request.pushkey,
            &stored_pusher(&request, kind, &identity.device_id),
        )
        .map_err(internal)?;
    Ok(Json(json!({})))
}

/// Refuse a pusher this server would never deliver to.
fn check_pusher_kind(gateway: &Gateway, kind: &str, data: &Value) -> Result<(), MatrixError> {
    let invalid = |why: String| MatrixError::new(StatusCode::BAD_REQUEST, "M_INVALID_PARAM", why);
    match kind {
        "http" => {
            let Some(url) = data["url"].as_str() else {
                return Err(MatrixError::missing_param("an http pusher needs data.url"));
            };
            gateway.vet_url(url).map_err(invalid)
        }
        // Refused, not stored: the delivery loop sends to http pushers only,
        // so accepting an email pusher told the client its notifications
        // would be mailed and then mailed nothing (#824). The server's
        // outgoing mail is account mail (confirmation and reset), not a
        // missed-notification digest.
        "email" => Err(invalid(
            "this server does not send email notifications; register an http pusher".to_owned(),
        )),
        other => Err(invalid(format!(
            "unknown pusher kind {other:?}; expected http or null"
        ))),
    }
}

/// Refuse a new pusher for a user who already holds `cap`.
///
/// Replacing a registration does not count against the cap: a client
/// that re-registers the same device forever stays where it is.
fn check_pusher_cap(
    pushers: &Pushers,
    user_id: &str,
    app_id: &str,
    pushkey: &str,
    cap: usize,
) -> Result<(), MatrixError> {
    let internal = |error: spindle_store::StoreError| MatrixError::internal(&error.to_string());
    if !pushers.holds(user_id, app_id, pushkey).map_err(internal)?
        && pushers.count(user_id).map_err(internal)? >= cap
    {
        return Err(limit_exceeded("pushers", cap));
    }
    Ok(())
}

/// The pusher as it is stored, and as `GET /pushers` returns it.
fn stored_pusher(request: &SetPusherRequest, kind: &str, device_id: &str) -> Value {
    let enabled = request.enabled.unwrap_or(true);
    json!({
        "pushkey": request.pushkey,
        "kind": kind,
        "app_id": request.app_id,
        "app_display_name": request.app_display_name,
        "device_display_name": request.device_display_name,
        "profile_tag": request.profile_tag,
        "lang": request.lang,
        "data": request.data,
        // MSC3881, under both spellings until the stable one is
        // in a spec this server claims: the device that owns the
        // pusher, so another client can name it, and the switch.
        "enabled": enabled,
        "org.matrix.msc3881.enabled": enabled,
        "device_id": device_id,
        "org.matrix.msc3881.device_id": device_id,
    })
}

/// Store the caller's changed ruleset and wake their syncs.
///
/// Called once every check has passed: a stream ID is reserved here, and the
/// reservation is held across the put.
fn save_ruleset(state: &AppState, user_id: &str, ruleset: &Value) -> Result<(), MatrixError> {
    let stream_write = state.rooms.reserve_stream_id();
    let position = stream_write.id();
    state
        .account_data
        .put(user_id, "", crate::push_rules::TYPE, ruleset, position)
        .map_err(|error| account_data_error(&error))?;
    state.rooms.wake_sync_waiters();
    // What was scored under the old rules says nothing under the new.
    state.rooms.forget_scores(user_id);
    Ok(())
}

/// Reject a scope the spec does not define.
///
/// Only `global` exists today. `device` was in older drafts and clients still
/// occasionally ask for it, so answering `M_NOT_FOUND` rather than treating it
/// as `global` keeps a client from believing it stored a per-device rule that
/// silently applied everywhere.
fn check_scope(scope: &str) -> Result<(), MatrixError> {
    if scope == "global" {
        return Ok(());
    }
    Err(MatrixError::new(
        StatusCode::NOT_FOUND,
        "M_NOT_FOUND",
        format!("no such push rule scope: {scope}"),
    ))
}

fn check_kind(kind: &str) -> Result<(), MatrixError> {
    if crate::push_rules::KINDS.contains(&kind) {
        return Ok(());
    }
    Err(MatrixError::new(
        StatusCode::BAD_REQUEST,
        "M_INVALID_PARAM",
        format!("no such push rule kind: {kind}"),
    ))
}

/// Both checks on a rule's path, which need no ruleset and so come before
/// one is read.
fn check_scope_and_kind(scope: &str, kind: &str) -> Result<(), MatrixError> {
    check_scope(scope)?;
    check_kind(kind)
}

fn rule_not_found(kind: &str, rule_id: &str) -> MatrixError {
    MatrixError::new(
        StatusCode::NOT_FOUND,
        "M_NOT_FOUND",
        format!("no {kind} rule {rule_id}"),
    )
}

/// The rule to store for a client's `PUT` of `body` under `rule_id`.
fn client_rule(rule_id: &str, body: Value) -> Result<Value, MatrixError> {
    // A dotted ID means a rule the *server* defined. A client may enable,
    // disable and re-action one, but minting a new one would let it claim a
    // meaning the server assigns -- and then a later spec version defining
    // that ID would collide with the client's.
    if crate::push_rules::is_server_default(rule_id) {
        return Err(MatrixError::new(
            StatusCode::BAD_REQUEST,
            "M_INVALID_PARAM",
            "rule IDs beginning with a dot belong to the server",
        ));
    }
    let mut rule = body;
    if !rule["actions"].is_array() {
        return Err(MatrixError::new(
            StatusCode::BAD_REQUEST,
            "M_BAD_JSON",
            "a push rule needs an `actions` array",
        ));
    }
    // A rule a client wrote is enabled unless it says otherwise, and is never
    // a default however the body is decorated: `default` is the server's word
    // for "this rule came with the server", and a client cannot make it true.
    if rule.get("enabled").is_none() {
        rule["enabled"] = Value::Bool(true);
    }
    rule["default"] = Value::Bool(false);
    Ok(rule)
}

/// One rule of a ruleset, or the 404 when it is absent.
fn find_rule<'a>(ruleset: &'a Value, kind: &str, rule_id: &str) -> Result<&'a Value, MatrixError> {
    crate::push_rules::position(ruleset, kind, rule_id)
        .map(|index| &ruleset[kind][index])
        .ok_or_else(|| rule_not_found(kind, rule_id))
}

/// Change one rule in place, or the 404 when it is absent.
///
/// In place: `enabled` and `actions` are edits to an existing rule, so the
/// rule keeps its position. Moving it would re-prioritise a ruleset the client
/// did not ask to reorder -- and for a default rule, would move it out of the
/// order the spec fixes.
fn edit_rule(
    ruleset: &mut Value,
    kind: &str,
    rule_id: &str,
    change: impl FnOnce(&mut Value),
) -> Result<(), MatrixError> {
    let index = crate::push_rules::position(ruleset, kind, rule_id)
        .ok_or_else(|| rule_not_found(kind, rule_id))?;
    change(&mut ruleset[kind][index]);
    Ok(())
}

/// Remove one rule, or the 404 when it is absent.
fn delete_rule(ruleset: &mut Value, kind: &str, rule_id: &str) -> Result<(), MatrixError> {
    if crate::push_rules::remove(ruleset, kind, rule_id) {
        return Ok(());
    }
    Err(rule_not_found(kind, rule_id))
}

/// `GET /_matrix/client/v3/pushrules/`
async fn get_push_rules(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
) -> Result<Json<Value>, MatrixError> {
    let ruleset = ruleset_of(&state, &identity.user_id)?;
    Ok(Json(json!({ "global": *ruleset })))
}

/// `GET /_matrix/client/v3/pushrules/global/`: the ruleset on its own,
/// without the `global` key the route above wraps it in.
async fn get_global_push_rules(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
) -> Result<Json<Value>, MatrixError> {
    let ruleset = ruleset_of(&state, &identity.user_id)?;
    Ok(Json(json!(*ruleset)))
}

/// `GET /_matrix/client/v3/pushrules/{scope}/{kind}/{rule_id}`
async fn get_push_rule(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path((scope, kind, rule_id)): axum::extract::Path<(String, String, String)>,
) -> Result<Json<Value>, MatrixError> {
    check_scope_and_kind(&scope, &kind)?;
    let ruleset = ruleset_of(&state, &identity.user_id)?;
    let rule = find_rule(&ruleset, &kind, &rule_id)?;
    Ok(Json(rule.clone()))
}

/// `PUT /_matrix/client/v3/pushrules/{scope}/{kind}/{rule_id}`
async fn set_push_rule(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path((scope, kind, rule_id)): axum::extract::Path<(String, String, String)>,
    Json(body): Json<Value>,
) -> Result<Json<Value>, MatrixError> {
    check_scope_and_kind(&scope, &kind)?;
    let rule = client_rule(&rule_id, body)?;
    let mut ruleset = std::sync::Arc::unwrap_or_clone(ruleset_of(&state, &identity.user_id)?);
    crate::push_rules::upsert(&mut ruleset, &kind, &rule_id, rule);
    save_ruleset(&state, &identity.user_id, &ruleset)?;
    Ok(Json(json!({})))
}

/// `DELETE /_matrix/client/v3/pushrules/{scope}/{kind}/{rule_id}`
async fn delete_push_rule(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path((scope, kind, rule_id)): axum::extract::Path<(String, String, String)>,
) -> Result<Json<Value>, MatrixError> {
    check_scope_and_kind(&scope, &kind)?;
    let mut ruleset = std::sync::Arc::unwrap_or_clone(ruleset_of(&state, &identity.user_id)?);
    delete_rule(&mut ruleset, &kind, &rule_id)?;
    save_ruleset(&state, &identity.user_id, &ruleset)?;
    Ok(Json(json!({})))
}

/// `GET /_matrix/client/v3/pushrules/{scope}/{kind}/{rule_id}/enabled`
async fn get_push_rule_enabled(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path((scope, kind, rule_id)): axum::extract::Path<(String, String, String)>,
) -> Result<Json<Value>, MatrixError> {
    check_scope_and_kind(&scope, &kind)?;
    let ruleset = ruleset_of(&state, &identity.user_id)?;
    let rule = find_rule(&ruleset, &kind, &rule_id)?;
    Ok(Json(json!({ "enabled": rule["enabled"] })))
}

/// `GET /_matrix/client/v3/pushrules/{scope}/{kind}/{rule_id}/actions`
async fn get_push_rule_actions(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path((scope, kind, rule_id)): axum::extract::Path<(String, String, String)>,
) -> Result<Json<Value>, MatrixError> {
    check_scope_and_kind(&scope, &kind)?;
    let ruleset = ruleset_of(&state, &identity.user_id)?;
    let rule = find_rule(&ruleset, &kind, &rule_id)?;
    Ok(Json(json!({ "actions": rule["actions"] })))
}

#[derive(Debug, Deserialize)]
struct EnabledRequest {
    enabled: bool,
}

/// `PUT /_matrix/client/v3/pushrules/{scope}/{kind}/{rule_id}/enabled`
///
/// Works on a server default as well as a user's own rule: silencing
/// `.m.rule.message` is exactly what this endpoint is for.
async fn set_push_rule_enabled(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path((scope, kind, rule_id)): axum::extract::Path<(String, String, String)>,
    Json(request): Json<EnabledRequest>,
) -> Result<Json<Value>, MatrixError> {
    check_scope_and_kind(&scope, &kind)?;
    let mut ruleset = std::sync::Arc::unwrap_or_clone(ruleset_of(&state, &identity.user_id)?);
    edit_rule(&mut ruleset, &kind, &rule_id, |rule| {
        rule["enabled"] = Value::Bool(request.enabled);
    })?;
    save_ruleset(&state, &identity.user_id, &ruleset)?;
    Ok(Json(json!({})))
}

#[derive(Debug, Deserialize)]
struct ActionsRequest {
    actions: Vec<Value>,
}

/// `PUT /_matrix/client/v3/pushrules/{scope}/{kind}/{rule_id}/actions`
async fn set_push_rule_actions(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path((scope, kind, rule_id)): axum::extract::Path<(String, String, String)>,
    Json(request): Json<ActionsRequest>,
) -> Result<Json<Value>, MatrixError> {
    check_scope_and_kind(&scope, &kind)?;
    let mut ruleset = std::sync::Arc::unwrap_or_clone(ruleset_of(&state, &identity.user_id)?);
    edit_rule(&mut ruleset, &kind, &rule_id, |rule| {
        rule["actions"] = Value::Array(request.actions);
    })?;
    save_ruleset(&state, &identity.user_id, &ruleset)?;
    Ok(Json(json!({})))
}

#[derive(Deserialize)]
struct NotificationsQuery {
    from: Option<String>,
    limit: Option<usize>,
    only: Option<String>,
}

/// The default number of notifications one page returns.
const NOTIFICATIONS_LIMIT: usize = 50;

/// `GET /_matrix/client/v3/notifications`
///
/// The events in the caller's joined rooms that their push rules say to
/// notify about, newest first, with whether each is read. The same walk
/// as `/search` -- there is no notification table; the rules are put to
/// every event the walk passes, which is what the rules are for -- and the
/// same per-room cursor in `next_token`. "Newest" is the server-wide
/// stream order, not `origin_server_ts`: see [`page_by_stream`] for why.
/// A reader's own events never notify,
/// whatever the rules say: the spec's one rule the ruleset does not
/// spell out. `only=highlight` keeps the hits whose actions carry the
/// highlight tweak.
async fn notifications(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Query(query): axum::extract::Query<NotificationsQuery>,
) -> Result<axum::response::Response, MatrixError> {
    let reads = state.reads.of(&identity.user_id);
    reads
        .answer(move || notifications_page(&state, &identity, &query))
        .await
}

/// The body of [`notifications`].
fn notifications_page(
    state: &AppState,
    identity: &crate::accounts::Identity,
    query: &NotificationsQuery,
) -> Result<Value, MatrixError> {
    let limit = query
        .limit
        .unwrap_or(NOTIFICATIONS_LIMIT)
        .clamp(1, SEARCH_LIMIT_MAX);
    let highlights_only = match query.only.as_deref() {
        None => false,
        Some("highlight") => true,
        Some(other) => {
            return Err(MatrixError::bad_json(format!(
                "only must be highlight, not {other}"
            )));
        }
    };
    let (snapshot, mut cursor) = match query.from.as_deref() {
        Some(token) => parse_stream_cursor(token, "from")?,
        None => (None, BTreeMap::new()),
    };
    // A token from before the snapshot existed resumes against the stream
    // as it stands now; the token handed back carries that position.
    let snapshot = snapshot.unwrap_or_else(|| state.rooms.stream_position());
    let ruleset = ruleset_of(state, &identity.user_id)?;
    let ignored = state.account_data.ignored_users(&identity.user_id);
    let profile = state
        .profiles
        .get(&identity.user_id)
        .map_err(|error| MatrixError::internal(&error.to_string()))?;
    let display_name = profile.displayname.as_deref();

    let mut rooms: BTreeMap<String, RoomRuleContext> = BTreeMap::new();
    let mut hits: Vec<(u64, SearchHit)> = Vec::new();
    let mut more = false;
    for room_id in state.rooms.joined(&identity.user_id).map_err(room_error)? {
        let Ok(scope) = state.rooms.read_scope(&identity.user_id, &room_id) else {
            continue;
        };
        let room = RoomRuleContext::of(state, &room_id)?;
        let context = room.for_reader(&identity.user_id, display_name, &room_id);
        let notifies = |event: &Value| {
            event["sender"] != identity.user_id.as_str()
                && !ignored.hides(event)
                && crate::push_rules::evaluate(&ruleset, event, &context).is_some_and(|actions| {
                    !highlights_only || crate::push_rules::is_highlight(&actions)
                })
        };
        let order = RoomStreamOrder::new(state.rooms.stream_rows(&room_id).map_err(room_error)?);
        let from = order.start(cursor.get(&room_id).copied(), snapshot);
        let (found, next) = state
            .rooms
            .reader_with(&identity.user_id, &room_id, scope.clone())
            .search(from, limit, &notifies)
            .map_err(room_error)?;
        more |= next.is_some();
        hits.extend(found.into_iter().map(|event| {
            let key = order.key(event.li);
            (
                key,
                SearchHit {
                    room_id: room_id.clone(),
                    event,
                },
            )
        }));
        more |= shed_beyond_page(&mut hits, limit);
        rooms.insert(room_id, room);
    }
    more |= page_by_stream(&mut hits, limit, &mut cursor);
    let hits: Vec<SearchHit> = hits.into_iter().map(|(_, hit)| hit).collect();

    let notifications = render_notifications(
        state,
        &identity.user_id,
        display_name,
        &ruleset,
        &rooms,
        &hits,
    )?;
    let mut body = serde_json::Map::new();
    body.insert("notifications".to_owned(), Value::Array(notifications));
    if more {
        body.insert(
            "next_token".to_owned(),
            json!(stream_cursor(snapshot, &cursor)),
        );
    }
    Ok(Value::Object(body))
}

/// One `/notifications` entry per hit: the rule's actions, the event with
/// its IDs, and whether the caller's `m.read` receipt is at or past it.
fn render_notifications(
    state: &AppState,
    user_id: &str,
    display_name: Option<&str>,
    ruleset: &Value,
    rooms: &BTreeMap<String, RoomRuleContext>,
    hits: &[SearchHit],
) -> Result<Vec<Value>, MatrixError> {
    let mut notifications = Vec::with_capacity(hits.len());
    for hit in hits {
        let room = &rooms[&hit.room_id];
        let actions = crate::push_rules::evaluate(
            ruleset,
            &hit.event.json,
            &room.for_reader(user_id, display_name, &hit.room_id),
        )
        .unwrap_or_default();
        let read = state
            .rooms
            .receipt(&hit.room_id, user_id, "m.read")
            .map_err(room_error)?
            .is_some_and(|receipt| hit.event.li <= receipt.li);
        let mut event = hit.event.json.clone();
        if let Some(object) = event.as_object_mut() {
            object.insert("event_id".to_owned(), json!(hit.event.event_id));
            object.insert("room_id".to_owned(), json!(hit.room_id));
        }
        notifications.push(json!({
            "actions": actions,
            "event": event,
            "read": read,
            "room_id": hit.room_id,
            "ts": origin_server_ts(hit),
        }));
    }
    Ok(notifications)
}

#[cfg(test)]
mod tests {
    use super::*;
    use spindle_store::FjallStore;
    use std::sync::Arc;

    const ALICE: &str = "@alice:example.org";
    const BOB: &str = "@bob:example.org";
    const APP: &str = "org.example.app";

    /// Runs `test` over an empty store: no `AppState`, no router.
    fn with_pushers(test: impl FnOnce(&Pushers)) {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(FjallStore::open(dir.path()).unwrap());
        test(&Pushers::new(store));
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
        assert!(error.error.contains(message), "{}", error.error);
    }

    fn request(extra: &Value) -> SetPusherRequest {
        let mut body = json!({
            "pushkey": "key",
            "kind": "http",
            "app_id": APP,
            "app_display_name": "App",
            "device_display_name": "Phone",
            "profile_tag": "tag",
            "lang": "en",
            "data": { "url": "https://push.example.org/_matrix/push/v1/notify" },
        });
        for (key, value) in extra.as_object().unwrap() {
            body[key] = value.clone();
        }
        serde_json::from_value(body).unwrap()
    }

    /// Three rules of one kind, so that a moved rule shows.
    fn three_rules() -> Value {
        let rule = |id: &str| json!({ "rule_id": id, "enabled": true, "actions": ["notify"] });
        json!({ "content": [rule("a"), rule("b"), rule("c")], "room": [] })
    }

    fn ids(ruleset: &Value) -> Vec<&str> {
        ruleset["content"]
            .as_array()
            .unwrap()
            .iter()
            .map(|rule| rule["rule_id"].as_str().unwrap())
            .collect()
    }

    #[test]
    fn an_http_pusher_needs_a_url_this_server_delivers_to() {
        let gateway = Gateway::new(&[]).unwrap();
        let url = |url: &str| json!({ "url": url });
        check_pusher_kind(
            &gateway,
            "http",
            &url("https://push.example.org/_matrix/push/v1/notify"),
        )
        .unwrap();

        for data in [Value::Null, json!({}), json!({ "url": 7 })] {
            assert_refused(
                check_pusher_kind(&gateway, "http", &data),
                StatusCode::BAD_REQUEST,
                "M_MISSING_PARAM",
                "data.url",
            );
        }
        for (refused, why) in [
            ("https://push.example.org/elsewhere", "path must be"),
            (
                "ftp://push.example.org/_matrix/push/v1/notify",
                "http or https",
            ),
            (
                "http://127.0.0.1/_matrix/push/v1/notify",
                "not one this server delivers",
            ),
        ] {
            assert_refused(
                check_pusher_kind(&gateway, "http", &url(refused)),
                StatusCode::BAD_REQUEST,
                "M_INVALID_PARAM",
                why,
            );
        }
    }

    #[test]
    fn email_and_unknown_pusher_kinds_are_refused() {
        let gateway = Gateway::new(&[]).unwrap();
        // A URL that would pass: the kind alone is what is refused.
        let data = json!({ "url": "https://push.example.org/_matrix/push/v1/notify" });
        for (kind, why) in [
            ("email", "does not send email"),
            ("pigeon", "unknown pusher kind \"pigeon\""),
        ] {
            assert_refused(
                check_pusher_kind(&gateway, kind, &data),
                StatusCode::BAD_REQUEST,
                "M_INVALID_PARAM",
                why,
            );
        }
    }

    #[test]
    fn at_the_cap_only_a_replacement_is_allowed() {
        with_pushers(|pushers| {
            check_pusher_cap(pushers, ALICE, APP, "one", 1).unwrap();
            pushers.set(ALICE, APP, "one", &json!({})).unwrap();

            check_pusher_cap(pushers, ALICE, APP, "one", 1).unwrap();
            // Another pushkey or another app is another pusher.
            for (app_id, pushkey) in [(APP, "two"), ("org.example.other", "one")] {
                let expected = limit_exceeded("pushers", 1);
                assert_refused(
                    check_pusher_cap(pushers, ALICE, app_id, pushkey, 1),
                    expected.status,
                    expected.errcode,
                    &expected.error,
                );
            }
            check_pusher_cap(pushers, BOB, APP, "two", 1).unwrap();
        });
    }

    #[test]
    fn a_stored_pusher_is_on_by_default_and_names_its_device() {
        assert_eq!(
            stored_pusher(&request(&json!({})), "http", "PHONE"),
            json!({
                "pushkey": "key",
                "kind": "http",
                "app_id": APP,
                "app_display_name": "App",
                "device_display_name": "Phone",
                "profile_tag": "tag",
                "lang": "en",
                "data": { "url": "https://push.example.org/_matrix/push/v1/notify" },
                "enabled": true,
                "org.matrix.msc3881.enabled": true,
                "device_id": "PHONE",
                "org.matrix.msc3881.device_id": "PHONE",
            })
        );
    }

    #[test]
    fn a_pusher_can_be_switched_off_under_either_spelling() {
        for spelling in ["enabled", "org.matrix.msc3881.enabled"] {
            let pusher = stored_pusher(&request(&json!({ spelling: false })), "http", "PHONE");
            assert_eq!(pusher["enabled"], false, "{spelling}");
            assert_eq!(pusher["org.matrix.msc3881.enabled"], false, "{spelling}");
        }
    }

    #[test]
    fn a_client_rule_needs_its_own_id_and_an_actions_array() {
        // The ID is judged first, so a bad body does not change the answer.
        for body in [json!({ "actions": [] }), json!({})] {
            assert_refused(
                client_rule(".m.rule.mine", body),
                StatusCode::BAD_REQUEST,
                "M_INVALID_PARAM",
                "belong to the server",
            );
        }
        for body in [json!({}), json!({ "actions": "notify" }), json!([])] {
            assert_refused(
                client_rule("mine", body),
                StatusCode::BAD_REQUEST,
                "M_BAD_JSON",
                "`actions` array",
            );
        }
    }

    #[test]
    fn a_client_rule_is_enabled_unless_it_says_otherwise_and_never_a_default() {
        assert_eq!(
            client_rule(
                "mine",
                json!({ "actions": ["notify"], "pattern": "cat", "default": true })
            )
            .unwrap(),
            json!({ "actions": ["notify"], "pattern": "cat", "default": false, "enabled": true })
        );
        assert_eq!(
            client_rule("mine", json!({ "actions": [], "enabled": false })).unwrap(),
            json!({ "actions": [], "default": false, "enabled": false })
        );
    }

    #[test]
    fn an_unknown_scope_or_kind_is_refused() {
        for kind in crate::push_rules::KINDS {
            check_scope_and_kind("global", kind).unwrap();
        }
        // The scope is judged first.
        for kind in ["content", "nope"] {
            assert_refused(
                check_scope_and_kind("device", kind),
                StatusCode::NOT_FOUND,
                "M_NOT_FOUND",
                "no such push rule scope: device",
            );
        }
        assert_refused(
            check_scope_and_kind("global", "nope"),
            StatusCode::BAD_REQUEST,
            "M_INVALID_PARAM",
            "no such push rule kind: nope",
        );
    }

    #[test]
    fn a_rule_is_found_only_under_its_own_kind() {
        let ruleset = three_rules();
        assert_eq!(
            find_rule(&ruleset, "content", "b").unwrap(),
            &ruleset["content"][1]
        );
        for (kind, rule_id) in [("content", "z"), ("room", "b")] {
            assert_refused(
                find_rule(&ruleset, kind, rule_id),
                StatusCode::NOT_FOUND,
                "M_NOT_FOUND",
                &format!("no {kind} rule {rule_id}"),
            );
        }
    }

    #[test]
    fn an_edit_changes_one_rule_and_keeps_its_position() {
        let mut ruleset = three_rules();
        edit_rule(&mut ruleset, "content", "b", |rule| {
            rule["enabled"] = json!(false);
        })
        .unwrap();

        let mut expected = three_rules();
        expected["content"][1]["enabled"] = json!(false);
        assert_eq!(ruleset, expected);
    }

    #[test]
    fn a_delete_removes_one_rule_and_keeps_the_order_of_the_rest() {
        let mut ruleset = three_rules();
        delete_rule(&mut ruleset, "content", "b").unwrap();
        assert_eq!(ids(&ruleset), ["a", "c"]);
    }

    #[test]
    fn editing_or_deleting_an_absent_rule_is_not_found() {
        let mut ruleset = three_rules();
        assert_refused(
            edit_rule(&mut ruleset, "content", "z", |_| {
                panic!("there is no rule to change")
            }),
            StatusCode::NOT_FOUND,
            "M_NOT_FOUND",
            "no content rule z",
        );
        assert_refused(
            delete_rule(&mut ruleset, "content", "z"),
            StatusCode::NOT_FOUND,
            "M_NOT_FOUND",
            "no content rule z",
        );
        assert_eq!(ruleset, three_rules());
    }
}

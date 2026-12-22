//! The room directory, room aliases, the user directory and server-side
//! search.

use crate::AppState;
use crate::auth::Authenticated;
use crate::errors::MatrixError;
use crate::rooms::{ReadScope, SearchPlan};
use crate::routes::{
    ClientAddr, PublicRoomsQuery, PublicRoomsRequest, RoomStreamOrder, SEARCH_LIMIT_MAX, SearchHit,
    as_seen_by, directory_error, directory_page, page_by_stream, parse_stream_cursor, room_error,
    stream_cursor,
};
use axum::{Json, Router, extract::State, http::StatusCode, routing::get, routing::post};
use serde::Deserialize;
use serde_json::{Value, json};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

/// The directories and search.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/_matrix/client/v3/directory/room/{room_alias}",
            get(resolve_alias).put(create_alias).delete(delete_alias),
        )
        .route(
            "/_matrix/client/v3/rooms/{room_id}/aliases",
            get(room_aliases),
        )
        .route(
            "/_matrix/client/v3/directory/list/room/{room_id}",
            get(get_room_visibility).put(set_room_visibility),
        )
        .route(
            "/_matrix/client/v3/publicRooms",
            get(public_rooms).post(public_rooms_filtered),
        )
        .route(
            "/_matrix/client/v3/user_directory/search",
            post(user_directory_search),
        )
        .route("/_matrix/client/v3/search", post(search))
}

/// `GET /_matrix/client/v3/directory/room/{room_alias}`
///
/// Unauthenticated, as the spec requires: resolving a name is how a client
/// finds a room it has not joined, and requiring an account to look one up
/// would make published aliases useless to anyone not already signed in.
///
/// `servers` is this server alone until federation lands. Naming ourselves is
/// honest -- we are the only server known to hold the room -- where an empty
/// list would tell a client there is nowhere to join through.
async fn resolve_alias(
    State(state): State<AppState>,
    source: ClientAddr,
    axum::extract::Path(room_alias): axum::extract::Path<String>,
) -> Result<Json<Value>, MatrixError> {
    if let Some(record) = state
        .directory
        .resolve(&room_alias)
        .map_err(|error| directory_error(&error))?
    {
        return Ok(Json(json!({
            "room_id": record.room_id,
            "servers": [state.config.server.name.clone()],
        })));
    }
    // Both ways onward from here make someone else work: an appservice
    // query, or a signed directory query to the alias's home server. A
    // stranger naming aliases in a loop gets the local table for free
    // and a budget for everything past it.
    if let Err(retry) = state.limiter.check(
        &format!("directory:source:{source}"),
        crate::ratelimit::DIRECTORY_LOOKUP_PER_SOURCE,
    ) {
        return Err(MatrixError::limit_exceeded(retry.as_millis()));
    }
    // The classic appservice room query: an alias inside a service's
    // namespace may spring into being when asked — the service creates
    // the room and maps the alias before answering 200, so the second
    // resolution finds what the first could not.
    if state.appservices.query_alias(&room_alias).await
        && let Some(record) = state
            .directory
            .resolve(&room_alias)
            .map_err(|error| directory_error(&error))?
    {
        return Ok(Json(json!({
            "room_id": record.room_id,
            "servers": [state.config.server.name.clone()],
        })));
    }
    // An alias another server owns is that server's to answer: the same
    // federated directory query the join path uses, relayed to the client
    // with the servers the owner names.
    if let Some((_, domain)) = room_alias.split_once(':')
        && domain != state.config.server.name
        && let Ok(answer) = state
            .federation
            .remote_query_directory(domain, &room_alias)
            .await
        && answer["room_id"].is_string()
    {
        return Ok(Json(json!({
            "room_id": answer["room_id"],
            "servers": answer["servers"].as_array().cloned().unwrap_or_default(),
        })));
    }
    Err(MatrixError::new(
        StatusCode::NOT_FOUND,
        "M_NOT_FOUND",
        format!("no room is called {room_alias}"),
    ))
}

#[derive(Debug, Deserialize)]
struct CreateAliasRequest {
    room_id: String,
}

/// Refuse an alias inside an appservice's exclusive namespace to everyone
/// but the users that appservice speaks for. The stored alias answers before
/// the service is asked, so a squatted one takes a bridge's joiners.
pub(crate) fn alias_is_free_to(
    state: &AppState,
    alias: &str,
    user_id: &str,
) -> Result<(), MatrixError> {
    if state
        .appservices
        .alias_reserved_from(alias, user_id, &state.config.server.name)
    {
        return Err(MatrixError::new(
            StatusCode::BAD_REQUEST,
            "M_EXCLUSIVE",
            "that alias is reserved by an application service",
        ));
    }
    Ok(())
}

/// `PUT /_matrix/client/v3/directory/room/{room_alias}`
///
/// The room must exist. Letting an alias point at nothing would put a name in
/// the directory that resolves to a 404 on join -- a broken link the server
/// handed out itself. And the caller must be in it, or a server admin: see
/// [`may_advertise`]. Existence is checked first, so that "no such room" does
/// not come back as a refusal, which would tell a stranger the room exists
/// and they simply are not in it.
async fn create_alias(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path(room_alias): axum::extract::Path<String>,
    Json(request): Json<CreateAliasRequest>,
) -> Result<Json<Value>, MatrixError> {
    alias_is_free_to(&state, &room_alias, &identity.user_id)?;
    state.rooms.exists(&request.room_id).map_err(room_error)?;
    may_advertise(
        &state,
        &identity.user_id,
        &request.room_id,
        "give it an alias",
    )?;
    state
        .directory
        .create(&room_alias, &request.room_id, &identity.user_id)
        .map_err(|error| directory_error(&error))?;
    Ok(Json(json!({})))
}

/// `DELETE /_matrix/client/v3/directory/room/{room_alias}`
///
/// Claiming an alias writes no room state -- the room's own opinion about
/// what it is called is the room's to give. Removing one is different: a
/// canonical alias that names an alias the directory no longer resolves
/// is a broken name the server left behind, and the public directory
/// still matches searches against it. So, as Synapse does, the alias is
/// taken out of `m.room.canonical_alias` on the remover's behalf, best
/// effort: a remover the room does not let edit that event keeps the
/// stale name, which is the room's decision rather than an error here.
async fn delete_alias(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path(room_alias): axum::extract::Path<String>,
) -> Result<Json<Value>, MatrixError> {
    let room_id = state
        .directory
        .delete(&room_alias, &identity.user_id)
        .map_err(|error| directory_error(&error))?;
    if let Ok(event) = state
        .rooms
        .state_event_full(&room_id, "m.room.canonical_alias", "")
        && let Some(without) = without_alias(&event["content"], &room_alias)
    {
        let _ = state
            .rooms
            .set_state_checked(
                &room_id,
                &identity.user_id,
                state.key.pair(),
                "m.room.canonical_alias",
                "",
                &without,
            )
            .await;
    }
    Ok(Json(json!({})))
}

/// `content` with `alias` gone from `alias` and `alt_aliases`, or `None` if
/// it named it nowhere and there is nothing to write.
fn without_alias(content: &Value, alias: &str) -> Option<Value> {
    let names_it = content["alias"] == json!(alias)
        || content["alt_aliases"]
            .as_array()
            .is_some_and(|alts| alts.iter().any(|alt| alt == alias));
    if !names_it {
        return None;
    }
    let mut without = content.clone();
    if without["alias"] == json!(alias) {
        without.as_object_mut()?.remove("alias");
    }
    if let Some(alts) = without["alt_aliases"].as_array_mut() {
        alts.retain(|alt| alt != alias);
    }
    Some(without)
}

/// `GET /_matrix/client/v3/rooms/{room_id}/aliases`
///
/// Members only. The directory answers alias-to-room for anyone, because that
/// is a name someone published; room-to-alias is the transpose and enumerates
/// what a room is reachable by, which is the room's business.
async fn room_aliases(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path(room_id): axum::extract::Path<String>,
) -> Result<Json<Value>, MatrixError> {
    let joined = state.rooms.joined(&identity.user_id).map_err(room_error)?;
    if !joined.iter().any(|room| room == &room_id) {
        return Err(MatrixError::forbidden(format!(
            "{} is not in {room_id}",
            identity.user_id
        )));
    }
    let aliases = state
        .directory
        .for_room(&room_id)
        .map_err(|error| directory_error(&error))?;
    Ok(Json(json!({ "aliases": aliases })))
}

/// May `user_id` attach this server's name to `room_id` -- by listing it in
/// the directory, or by giving it an alias?
///
/// The rule: **a joined member may; a server admin may for any room.** One
/// rule for both, because both are the same act: a name this server hands to
/// strangers that resolves to the room. An earlier version of this comment
/// argued that an alias was different -- "a name somebody has to already
/// know" -- and let any account claim any free alias for any room. That was
/// backwards: `/join/#name:server` is precisely how strangers find rooms, so
/// an alias is the more published of the two, and it let anyone who had
/// learnt a room ID hang `#official:example.org` on it from outside. #268
/// named the disagreement; requiring membership for both makes the person
/// answerable for the room they are naming, and matches what Sytest expects
/// of a regular user, who joins before claiming.
///
/// The spec explicitly leaves this to the server ("servers may choose to
/// impose additional restrictions"), so this is a policy choice rather than a
/// reading of the spec, and it is written here so it can be argued with.
/// `action` names the act in the refusal, so a client learns what was refused
/// without learning anything about the room.
fn may_advertise(
    state: &AppState,
    user_id: &str,
    room_id: &str,
    action: &str,
) -> Result<(), MatrixError> {
    if state
        .rooms
        .is_joined(user_id, room_id)
        .map_err(|error| MatrixError::internal(&error.to_string()))?
    {
        return Ok(());
    }
    let admin = crate::admin::is_server_admin(state, user_id)
        .map_err(|error| MatrixError::internal(&error.to_string()))?;
    if admin {
        return Ok(());
    }
    Err(MatrixError::forbidden(format!(
        "only a member of the room, or a server admin, may {action}"
    )))
}

#[derive(Debug, Deserialize)]
struct VisibilityRequest {
    visibility: String,
}

/// `PUT /_matrix/client/v3/directory/list/room/{room_id}`
async fn set_room_visibility(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path(room_id): axum::extract::Path<String>,
    Json(request): Json<VisibilityRequest>,
) -> Result<Json<Value>, MatrixError> {
    // A room that does not exist cannot be advertised. Checked before the
    // permission test so that "no such room" does not come back as a refusal,
    // which would tell a stranger the room exists and they simply are not in
    // it.
    state.rooms.exists(&room_id).map_err(room_error)?;
    may_advertise(
        &state,
        &identity.user_id,
        &room_id,
        "change its directory visibility",
    )?;

    match request.visibility.as_str() {
        "public" => state
            .directory
            .publish(&room_id, &identity.user_id)
            .map_err(|error| directory_error(&error))?,
        "private" => state
            .directory
            .unpublish(&room_id)
            .map_err(|error| directory_error(&error))?,
        other => {
            return Err(MatrixError::bad_json(format!(
                "visibility must be \"public\" or \"private\", not {other:?}"
            )));
        }
    }
    Ok(Json(json!({})))
}

/// `GET /_matrix/client/v3/directory/list/room/{room_id}`
///
/// Unauthenticated, as the spec has it: the directory is public, so whether a
/// room is in it is public too.
async fn get_room_visibility(
    State(state): State<AppState>,
    axum::extract::Path(room_id): axum::extract::Path<String>,
) -> Result<Json<Value>, MatrixError> {
    let published = state
        .directory
        .is_published(&room_id)
        .map_err(|error| directory_error(&error))?;
    Ok(Json(json!({
        "visibility": if published { "public" } else { "private" },
    })))
}

/// Another server's directory is that server's to serve.
///
/// Refused rather than silently answered from our own list, which would show
/// a client our rooms under someone else's name. The federated read is a
/// follow-up.
fn refuse_remote_directory(server: Option<&String>, ours: &str) -> Result<(), MatrixError> {
    match server {
        Some(name) if name != ours => Err(MatrixError::new(
            StatusCode::NOT_IMPLEMENTED,
            "M_UNRECOGNIZED",
            "this server does not proxy another server's room directory yet",
        )),
        _ => Ok(()),
    }
}

/// `GET /_matrix/client/v3/publicRooms`
async fn public_rooms(
    State(state): State<AppState>,
    axum::extract::Query(query): axum::extract::Query<PublicRoomsQuery>,
) -> Result<Json<Value>, MatrixError> {
    refuse_remote_directory(query.server.as_ref(), &state.config.server.name)?;
    directory_page(&state, query.limit, query.since.as_deref(), None, &[])
}

/// `POST /_matrix/client/v3/publicRooms`
///
/// Authenticated, unlike the GET form: the spec has it that way, and the
/// filter is the reason -- a search term is a thing a user types, so it is
/// attributable.
async fn public_rooms_filtered(
    State(state): State<AppState>,
    Authenticated(_identity): Authenticated,
    Json(request): Json<PublicRoomsRequest>,
) -> Result<Json<Value>, MatrixError> {
    refuse_remote_directory(request.server.as_ref(), &state.config.server.name)?;
    directory_page(
        &state,
        request.limit,
        request.since.as_deref(),
        request.filter.generic_search_term.as_deref(),
        &request.filter.room_types,
    )
}

#[derive(Debug, Deserialize)]
struct UserSearchRequest {
    search_term: String,
    limit: Option<usize>,
}

/// The default and maximum number of users one search returns.
const USER_SEARCH_LIMIT: usize = 10;

const USER_SEARCH_LIMIT_MAX: usize = 50;

/// Everyone `searcher` is allowed to find.
///
/// The spec sets a *floor* rather than a rule -- results "should at least"
/// cover users you share a room with and users in public rooms -- and
/// explicitly leaves the rest to the server. Spindle serves exactly that floor
/// and nothing wider:
///
/// - **someone you share a joined room with**, because you can already see
///   their name and avatar in that room's member list, so the directory
///   reveals nothing new; and
/// - **someone joined to a published room**, because they chose to be in a
///   room this server advertises to strangers.
///
/// The rejected alternative is "every account on the server", which several
/// homeservers offer behind a config flag. It turns the directory into a user
/// enumeration endpoint: an attacker with one account learns every localpart,
/// and a user who joined no public rooms never consented to that. Making it
/// opt-in would push the decision onto operators who mostly will not read it.
///
/// The cost is proportional to the searcher's rooms plus the published ones,
/// not to the number of accounts -- which is the right shape, but it is still
/// a scan per request, and it is the thing to replace with a maintained index
/// if the directory ever gets hot.
fn visible_users(
    state: &AppState,
    searcher: &str,
) -> Result<std::collections::BTreeSet<String>, MatrixError> {
    let mut visible = std::collections::BTreeSet::new();
    let mut rooms = state
        .rooms
        .joined(searcher)
        .map_err(|error| MatrixError::internal(&error.to_string()))?;
    rooms.extend(
        state
            .directory
            .published()
            .map_err(|error| directory_error(&error))?,
    );
    rooms.sort();
    rooms.dedup();

    for room_id in rooms {
        // A room in the index that cannot be read is skipped, not fatal: one
        // stale pointer must not make search stop working.
        let Ok(members) = state.rooms.joined_member_ids(&room_id) else {
            continue;
        };
        visible.extend(members.iter().cloned());
    }
    visible.remove(searcher);
    Ok(visible)
}

/// Does `term` match this user?
///
/// Matched against the localpart and the display name, case-insensitively.
/// Not against the full user ID, because every local ID ends in the server
/// name -- searching for it would return the whole directory, which reads as
/// a bug rather than a feature.
fn user_matches(term: &str, user_id: &str, displayname: Option<&str>) -> bool {
    let needle = term.trim().to_lowercase();
    if needle.is_empty() {
        return true;
    }
    let localpart = user_id
        .strip_prefix('@')
        .and_then(|rest| rest.split_once(':').map(|(local, _)| local))
        .unwrap_or(user_id);
    localpart.to_lowercase().contains(&needle)
        || displayname.is_some_and(|name| name.to_lowercase().contains(&needle))
}

/// `POST /_matrix/client/v3/search`, the body.
#[derive(Deserialize)]
struct SearchRequest {
    search_categories: SearchCategories,
}

#[derive(Deserialize)]
struct SearchCategories {
    room_events: Option<RoomEventsCriteria>,
}

#[derive(Deserialize)]
struct RoomEventsCriteria {
    search_term: String,
    #[serde(default)]
    keys: Vec<String>,
    #[serde(default)]
    filter: SearchFilter,
    order_by: Option<String>,
    event_context: Option<SearchContext>,
    #[serde(default)]
    include_state: bool,
}

/// The spec's `RoomEventFilter`, the parts a search can honour.
#[derive(Default, Deserialize)]
struct SearchFilter {
    limit: Option<usize>,
    rooms: Option<Vec<String>>,
    #[serde(default)]
    not_rooms: Vec<String>,
    senders: Option<Vec<String>>,
    #[serde(default)]
    not_senders: Vec<String>,
    types: Option<Vec<String>>,
    #[serde(default)]
    not_types: Vec<String>,
}

#[derive(Deserialize)]
struct SearchContext {
    before_limit: Option<usize>,
    after_limit: Option<usize>,
    #[serde(default)]
    include_profile: bool,
}

#[derive(Deserialize)]
struct SearchQuery {
    next_batch: Option<String>,
}

/// The default and maximum number of results one search page returns.
const SEARCH_LIMIT: usize = 10;

/// The spec's default for each side of a result's context.
const SEARCH_CONTEXT_EACH_SIDE: usize = 5;

/// The most events on each side of a result's context. A page has many
/// results, and each reads its own: without a cap one search reads a whole
/// room once for every hit in it.
const SEARCH_CONTEXT_MAX: usize = 20;

/// The value at a dotted path into an event (`content.body`), if it is text.
fn text_at<'a>(event: &'a Value, path: &str) -> Option<&'a str> {
    path.split('.')
        .try_fold(event, |node, part| node.get(part))
        .and_then(Value::as_str)
}

/// Does `event` pass the search's filter and carry the term under one of
/// its keys? Case-insensitive containment, which is what "search basics"
/// means here: no stemming. The optional word index (`[search] index`)
/// only narrows which events are tested.
fn search_matches(event: &Value, needle: &str, keys: &[String], filter: &SearchFilter) -> bool {
    let sender = event["sender"].as_str().unwrap_or_default();
    let event_type = event["type"].as_str().unwrap_or_default();
    if filter
        .senders
        .as_ref()
        .is_some_and(|senders| !senders.iter().any(|wanted| wanted == sender))
        || filter.not_senders.iter().any(|unwanted| unwanted == sender)
        || filter
            .types
            .as_ref()
            .is_some_and(|types| !types.iter().any(|wanted| wanted == event_type))
        || filter
            .not_types
            .iter()
            .any(|unwanted| unwanted == event_type)
    {
        return false;
    }
    keys.iter()
        .any(|key| text_at(event, key).is_some_and(|text| text.to_lowercase().contains(needle)))
}

/// The score `order_by: rank` sorts by: how many times the search's
/// words occur in the event's searched texts, counted as the plain
/// case-insensitive substrings the match itself tests, each distinct
/// word once however often the needle repeats it. A hit contains the
/// term by construction, so its score is at least one. Nothing more is
/// claimed for the number: it is a count, fixed for a given event and
/// term, which is what paging by (rank, position) needs to resume
/// exactly.
fn search_score(event: &Value, needle: &str, keys: &[String]) -> u64 {
    let words: BTreeSet<&str> = needle.split_whitespace().collect();
    keys.iter()
        .filter_map(|key| text_at(event, key))
        .map(|text| {
            let text = text.to_lowercase();
            words
                .iter()
                .map(|word| text.matches(word).count() as u64)
                .sum::<u64>()
        })
        .sum()
}

/// What one walk of the rooms produced: the page's hits, the scope each
/// searched room was read under, and whether there is a page after this.
struct SearchPage {
    hits: Vec<SearchHit>,
    scopes: BTreeMap<String, ReadScope>,
    more: bool,
}

/// `POST /_matrix/client/v3/search`
///
/// Room-event search over the rooms the caller may read: by default the
/// rooms they are joined to, or the `filter.rooms` they name, each under
/// its own [`crate::rooms::Rooms::read_scope`] so a former member searches only the stretch
/// they may read and a room the caller may not see contributes nothing
/// rather than refusing the whole search. `order_by: recent` serves the
/// newest first in the server-wide stream order, the order events
/// reached this server, not `origin_server_ts` (see [`page_by_stream`]
/// for why). `order_by: rank` scores every hit up to the snapshot and
/// serves the best first (see [`search_rooms_ranked`]).
///
/// `count` is the number on this page. The spec calls the field an
/// approximation of the total, and a true total would mean walking every
/// room to its end on every search, which is the one cost the `recent`
/// walk declines: a page costs the rooms it walks to fill itself, and
/// no more. The ranked walk pays it on purpose; that is its recorded
/// trade (#830).
async fn search(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Query(query): axum::extract::Query<SearchQuery>,
    Json(request): Json<SearchRequest>,
) -> Result<Json<Value>, MatrixError> {
    let Some(criteria) = request.search_categories.room_events else {
        return Ok(Json(json!({ "search_categories": {} })));
    };
    let needle = criteria.search_term.trim().to_lowercase();
    if needle.is_empty() {
        return Err(MatrixError::bad_json("search_term is empty"));
    }
    if let Some(order) = criteria.order_by.as_deref()
        && order != "recent"
        && order != "rank"
    {
        return Err(MatrixError::bad_json(format!(
            "order_by must be recent or rank, not {order}"
        )));
    }
    let keys = if criteria.keys.is_empty() {
        vec!["content.body".to_owned()]
    } else {
        criteria.keys.clone()
    };
    let limit = criteria
        .filter
        .limit
        .unwrap_or(SEARCH_LIMIT)
        .clamp(1, SEARCH_LIMIT_MAX);
    let ignored = state.account_data.ignored_users(&identity.user_id);
    let matches = |event: &Value| {
        !ignored.hides(event) && search_matches(event, &needle, &keys, &criteria.filter)
    };
    // The index covers `content.body` and nothing else.
    let indexed_needle = (keys == ["content.body"]).then_some(needle.as_str());
    let plan = SearchPlan {
        needle: indexed_needle,
        matches: &matches,
    };

    let SearchOutcome {
        hits,
        scopes,
        next_token,
    } = search_page(
        &state,
        &identity.user_id,
        &criteria,
        &query,
        &plan,
        &|event| search_score(event, &needle, &keys),
        limit,
    )?;

    let hit_rooms: Vec<&str> = hits.iter().map(|(hit, _)| hit.room_id.as_str()).collect();
    let results: Vec<Value> = hits
        .iter()
        .map(|(hit, rank)| {
            let mut event = hit.event.json.clone();
            if let Some(object) = event.as_object_mut() {
                object.insert("event_id".to_owned(), json!(hit.event.event_id));
                object.insert("room_id".to_owned(), json!(hit.room_id));
            }
            let event = as_seen_by(&state, &hit.room_id, &identity, event);
            let mut result = json!({ "rank": rank, "result": event });
            if let Some(wanted) = &criteria.event_context
                && let Some(scope) = scopes.get(&hit.room_id)
            {
                result["context"] = search_context(&state, &identity.user_id, hit, wanted, scope);
            }
            result
        })
        .collect();

    let mut room_events = serde_json::Map::new();
    room_events.insert("count".to_owned(), json!(results.len()));
    room_events.insert(
        "highlights".to_owned(),
        json!(needle.split_whitespace().collect::<Vec<_>>()),
    );
    room_events.insert("results".to_owned(), Value::Array(results));
    if let Some(token) = next_token {
        room_events.insert("next_batch".to_owned(), json!(token));
    }
    if criteria.include_state {
        room_events.insert(
            "state".to_owned(),
            Value::Object(search_state(
                &state,
                &identity.user_id,
                &hit_rooms,
                &scopes,
            )?),
        );
    }
    Ok(Json(json!({
        "search_categories": { "room_events": Value::Object(room_events) }
    })))
}

/// What one page of a search produced, whichever order cut it: the
/// hits with their ranks, the scope each searched room was read under,
/// and the `next_batch` token if a further page exists.
struct SearchOutcome {
    hits: Vec<(SearchHit, f64)>,
    scopes: BTreeMap<String, ReadScope>,
    next_token: Option<String>,
}

/// One page of a search, in the order the criteria ask for. The two
/// orders share the rooms and the scopes and differ in how a page is
/// cut and resumed: `recent` pages by stream position, `rank` by
/// (rank, position) (see [`search_rooms_ranked`]).
fn search_page(
    state: &AppState,
    user_id: &str,
    criteria: &RoomEventsCriteria,
    query: &SearchQuery,
    plan: &SearchPlan<'_>,
    score_of: &(dyn Fn(&Value) -> u64 + Sync),
    limit: usize,
) -> Result<SearchOutcome, MatrixError> {
    if criteria.order_by.as_deref() == Some("rank") {
        let (snapshot, cut) = match query.next_batch.as_deref() {
            Some(token) => {
                let (snapshot, cut) = parse_rank_cursor(token, "next_batch")?;
                (Some(snapshot), Some(cut))
            }
            None => (None, None),
        };
        let snapshot = snapshot.unwrap_or_else(|| state.rooms.stream_position());
        let page = search_rooms_ranked(
            state,
            user_id,
            criteria.filter.rooms.as_deref(),
            &criteria.filter.not_rooms,
            plan,
            score_of,
            limit,
            snapshot,
            cut.as_ref(),
        )?;
        let token = match (page.more, &page.cut) {
            (true, Some(cut)) => Some(rank_cursor(snapshot, cut)),
            _ => None,
        };
        Ok(SearchOutcome {
            hits: page.hits,
            scopes: page.scopes,
            next_token: token,
        })
    } else {
        let (snapshot, mut cursor) = match query.next_batch.as_deref() {
            Some(token) => parse_stream_cursor(token, "next_batch")?,
            None => (None, BTreeMap::new()),
        };
        // A token from before the snapshot existed resumes against the
        // stream as it stands now; the token handed back carries that
        // position.
        let snapshot = snapshot.unwrap_or_else(|| state.rooms.stream_position());
        let page = search_rooms(
            state,
            user_id,
            criteria.filter.rooms.as_deref(),
            &criteria.filter.not_rooms,
            plan,
            limit,
            (snapshot, &mut cursor),
        )?;
        let token = page.more.then(|| stream_cursor(snapshot, &cursor));
        let hits = page.hits.into_iter().map(|hit| (hit, 1.0)).collect();
        Ok(SearchOutcome {
            hits,
            scopes: page.scopes,
            next_token: token,
        })
    }
}

/// Walk every room the search covers and gather what `matches` accepts:
/// the caller's joined rooms, or the `rooms` named, less `not_rooms`, each
/// under its own [`crate::rooms::Rooms::read_scope`], resumed from the
/// cursor and cut to what had reached the snapshot's stream position.
/// Returns the hits newest first and cut to `limit`, the scope of each
/// room that was searched (the context needs it again), and whether a
/// further page exists; the cursor is advanced to where that page starts.
fn search_rooms(
    state: &AppState,
    user_id: &str,
    rooms: Option<&[String]>,
    not_rooms: &[String],
    plan: &SearchPlan<'_>,
    limit: usize,
    (snapshot, cursor): (u64, &mut BTreeMap<String, i64>),
) -> Result<SearchPage, MatrixError> {
    let rooms = match rooms {
        Some(rooms) => rooms.to_vec(),
        None => state.rooms.joined(user_id).map_err(room_error)?,
    };
    let mut scopes: BTreeMap<String, ReadScope> = BTreeMap::new();
    let mut hits: Vec<(u64, SearchHit)> = Vec::new();
    let mut more = false;
    for room_id in rooms {
        if not_rooms.contains(&room_id) {
            continue;
        }
        // A room the caller may not read contributes nothing, rather than
        // refusing the search: naming it must not tell them it exists.
        let Ok(scope) = state.rooms.read_scope(user_id, &room_id) else {
            continue;
        };
        let order = RoomStreamOrder::new(state.rooms.stream_rows(&room_id).map_err(room_error)?);
        let from = order.start(cursor.get(&room_id).copied(), snapshot);
        let (found, next) = state
            .rooms
            .reader_with(user_id, &room_id, scope.clone())
            .search_planned(from, limit, plan)
            .map_err(room_error)?;
        more |= next.is_some();
        hits.extend(found.into_iter().map(|event| {
            (
                order.key(event.li),
                SearchHit {
                    room_id: room_id.clone(),
                    event,
                },
            )
        }));
        scopes.insert(room_id, scope);
    }
    more |= page_by_stream(&mut hits, limit, cursor);
    let hits = hits.into_iter().map(|(_, hit)| hit).collect();
    Ok(SearchPage { hits, scopes, more })
}

/// One hit of a ranked walk, with its score and its stream key.
struct RankedHit {
    score: u64,
    key: u64,
    hit: SearchHit,
}

/// Where a ranked walk resumes: the sort key of the last hit a page
/// served. Rank interleaves the rooms' positions, so no per-room cursor
/// can say what was served; the cut can. A later page re-scores the
/// walk up to the same snapshot and drops everything at or before the
/// cut, which the snapshot keeps exact: the walk cannot change under
/// it, so nothing is served twice and nothing is skipped.
struct RankCut {
    score: u64,
    key: u64,
    room_id: String,
    li: i64,
}

/// The sort key of one ranked hit: score first, then the stream order
/// [`page_by_stream`] merges by, so equal scores keep the recent order
/// and the order over all hits is total.
fn rank_key(
    score: u64,
    key: u64,
    room_id: &str,
    li: i64,
) -> (Reverse<u64>, Reverse<u64>, &str, Reverse<i64>) {
    (Reverse(score), Reverse(key), room_id, Reverse(li))
}

/// The token a ranked search hands back: `R<snapshot>;` and the cut,
/// score and stream key plain, then the position first in its pair
/// because a room ID has colons of its own, as in [`stream_cursor`].
/// The `R` keeps it out of the stream cursor's grammar entirely: each
/// order refuses the other's tokens as malformed.
fn rank_cursor(snapshot: u64, cut: &RankCut) -> String {
    format!(
        "R{snapshot};{};{};{}:{}",
        cut.score, cut.key, cut.li, cut.room_id
    )
}

/// A ranked `next_batch`, parsed: the snapshot the walk is cut to and
/// the cut it resumes after. [`rank_cursor`] is the only writer, so the
/// shape is fixed; anything else is malformed. `param` names the query
/// parameter in the error, as in [`parse_stream_cursor`].
fn parse_rank_cursor(token: &str, param: &str) -> Result<(u64, RankCut), MatrixError> {
    let malformed = || MatrixError::bad_json(format!("{param} is not a pagination token"));
    let rest = token.strip_prefix('R').ok_or_else(malformed)?;
    let mut parts = rest.split(';');
    let number = |parts: &mut std::str::Split<'_, char>| {
        parts
            .next()
            .and_then(|part| part.parse::<u64>().ok())
            .ok_or_else(malformed)
    };
    let snapshot = number(&mut parts)?;
    let score = number(&mut parts)?;
    let key = number(&mut parts)?;
    let pair = parts.next().ok_or_else(malformed)?;
    if parts.next().is_some() {
        return Err(malformed());
    }
    let (li, room_id) = pair.split_once(':').ok_or_else(malformed)?;
    let li = li.parse::<i64>().map_err(|_| malformed())?;
    Ok((
        snapshot,
        RankCut {
            score,
            key,
            room_id: room_id.to_owned(),
            li,
        },
    ))
}

/// What one ranked walk produced: the page's hits with their scores,
/// the scope each searched room was read under, whether there is a page
/// after this, and where that page resumes.
struct RankedPage {
    hits: Vec<(SearchHit, f64)>,
    scopes: BTreeMap<String, ReadScope>,
    more: bool,
    cut: Option<RankCut>,
}

/// The walk behind `order_by: rank` (#830): every hit in every room the
/// search covers, scored, sorted globally and cut to a page by (rank,
/// position) — the option the issue records as A. Each room is walked
/// to the snapshot bound with no page limit, because a hit's rank is
/// only known against all the others; each page then re-walks and
/// re-scores, so a ranked search reads every candidate on every page.
/// That is the trade A accepts, and the word index is what narrows the
/// candidates it reads. `recent` keeps the cheap walk in
/// [`search_rooms`].
#[allow(clippy::too_many_arguments)]
fn search_rooms_ranked(
    state: &AppState,
    user_id: &str,
    rooms: Option<&[String]>,
    not_rooms: &[String],
    plan: &SearchPlan<'_>,
    score_of: &(dyn Fn(&Value) -> u64 + Sync),
    limit: usize,
    snapshot: u64,
    cut: Option<&RankCut>,
) -> Result<RankedPage, MatrixError> {
    let rooms = match rooms {
        Some(rooms) => rooms.to_vec(),
        None => state.rooms.joined(user_id).map_err(room_error)?,
    };
    let mut scopes: BTreeMap<String, ReadScope> = BTreeMap::new();
    let mut hits: Vec<RankedHit> = Vec::new();
    for room_id in rooms {
        if not_rooms.contains(&room_id) {
            continue;
        }
        // As in `search_rooms`: a room the caller may not read
        // contributes nothing, rather than refusing the search.
        let Ok(scope) = state.rooms.read_scope(user_id, &room_id) else {
            continue;
        };
        let order = RoomStreamOrder::new(state.rooms.stream_rows(&room_id).map_err(room_error)?);
        let from = order.start(None, snapshot);
        let (found, _) = state
            .rooms
            .reader_with(user_id, &room_id, scope.clone())
            .search_planned(from, usize::MAX, plan)
            .map_err(room_error)?;
        hits.extend(found.into_iter().map(|event| RankedHit {
            score: score_of(&event.json),
            key: order.key(event.li),
            hit: SearchHit {
                room_id: room_id.clone(),
                event,
            },
        }));
        scopes.insert(room_id, scope);
    }
    let (hits, more, cut) = page_by_rank(&mut hits, limit, cut);
    Ok(RankedPage {
        hits,
        scopes,
        more,
        cut,
    })
}

/// Cut a scored walk to one page: sort by [`rank_key`], drop what the
/// walk's earlier pages served (everything at or before `cut`), take
/// `limit`. Returns the page with its scores as the spec's floats,
/// whether a further page exists, and the cut it resumes from.
#[allow(clippy::cast_precision_loss)] // A word count in one event is far below 2^52.
fn page_by_rank(
    hits: &mut Vec<RankedHit>,
    limit: usize,
    cut: Option<&RankCut>,
) -> (Vec<(SearchHit, f64)>, bool, Option<RankCut>) {
    hits.sort_by(|a, b| {
        rank_key(a.score, a.key, &a.hit.room_id, a.hit.event.li).cmp(&rank_key(
            b.score,
            b.key,
            &b.hit.room_id,
            b.hit.event.li,
        ))
    });
    if let Some(cut) = cut {
        let at = rank_key(cut.score, cut.key, &cut.room_id, cut.li);
        hits.retain(|hit| rank_key(hit.score, hit.key, &hit.hit.room_id, hit.hit.event.li) > at);
    }
    let more = hits.len() > limit;
    hits.truncate(limit);
    let next = hits.last().map(|hit| RankCut {
        score: hit.score,
        key: hit.key,
        room_id: hit.hit.room_id.clone(),
        li: hit.hit.event.li,
    });
    let page = hits
        .drain(..)
        .map(|hit| (hit.hit, hit.score as f64))
        .collect();
    (page, more, next)
}

/// The current state of each room with a hit, for `include_state`: the
/// present for a member, the room as it stood at the bound for a former
/// one, exactly as `/state` answers.
fn search_state(
    state: &AppState,
    user_id: &str,
    hit_rooms: &[&str],
    scopes: &BTreeMap<String, ReadScope>,
) -> Result<serde_json::Map<String, Value>, MatrixError> {
    let mut states = serde_json::Map::new();
    for room_id in hit_rooms {
        if states.contains_key(*room_id) {
            continue;
        }
        let Some(scope) = scopes.get(*room_id) else {
            continue;
        };
        // The gate already ran once per room to build `scopes`; the reader
        // carries that answer rather than asking again.
        let rendered = state
            .rooms
            .reader_with(user_id, room_id, scope.clone())
            .state_serialized()
            .map_err(room_error)?;
        let room_state = serde_json::from_str::<Value>(&rendered)
            .map_err(|error| MatrixError::internal(&error.to_string()))?;
        states.insert((*room_id).to_owned(), room_state);
    }
    Ok(states)
}

/// The events around one hit, as `/context` would show them, trimmed to
/// what the search asked for on each side. A hit whose context cannot be
/// read is a hit without context rather than a failed search.
fn search_context(
    state: &AppState,
    user_id: &str,
    hit: &SearchHit,
    wanted: &SearchContext,
    scope: &ReadScope,
) -> Value {
    let each_side = |asked: Option<usize>| {
        asked
            .unwrap_or(SEARCH_CONTEXT_EACH_SIDE)
            .min(SEARCH_CONTEXT_MAX)
    };
    let (before_limit, after_limit) = (
        each_side(wanted.before_limit),
        each_side(wanted.after_limit),
    );
    let Ok(context) = state
        .rooms
        .reader_with(user_id, &hit.room_id, scope.clone())
        .context(&hit.event.event_id, before_limit, after_limit)
    else {
        return Value::Null;
    };
    let events_before = context.events_before;
    let events_after = context.events_after;
    let mut out = json!({
        "events_before": events_before,
        "events_after": events_after,
        "start": crate::tokens::Pagination(context.start).to_string(),
        "end": crate::tokens::Pagination(context.end).to_string(),
    });
    if wanted.include_profile {
        // The profile each sender had at the hit, from the state the
        // context already carries.
        let mut profiles = serde_json::Map::new();
        let senders = std::iter::once(&hit.event.json)
            .chain(out["events_before"].as_array().into_iter().flatten())
            .chain(out["events_after"].as_array().into_iter().flatten())
            .filter_map(|event| event["sender"].as_str().map(str::to_owned))
            .collect::<std::collections::BTreeSet<_>>();
        for sender in senders {
            let member = context.state.iter().find(|event| {
                event["type"] == "m.room.member" && event["state_key"] == sender.as_str()
            });
            let mut profile = serde_json::Map::new();
            if let Some(name) = member.and_then(|event| event["content"]["displayname"].as_str()) {
                profile.insert("displayname".to_owned(), json!(name));
            }
            if let Some(url) = member.and_then(|event| event["content"]["avatar_url"].as_str()) {
                profile.insert("avatar_url".to_owned(), json!(url));
            }
            profiles.insert(sender, Value::Object(profile));
        }
        out["profile_info"] = Value::Object(profiles);
    }
    out
}

/// `POST /_matrix/client/v3/user_directory/search`
async fn user_directory_search(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    Json(request): Json<UserSearchRequest>,
) -> Result<Json<Value>, MatrixError> {
    let limit = request
        .limit
        .unwrap_or(USER_SEARCH_LIMIT)
        .clamp(1, USER_SEARCH_LIMIT_MAX);

    let mut results = Vec::new();
    let mut limited = false;
    for user_id in visible_users(&state, &identity.user_id)? {
        let profile = state.profiles.get(&user_id).unwrap_or_default();
        if !user_matches(
            &request.search_term,
            &user_id,
            profile.displayname.as_deref(),
        ) {
            continue;
        }
        // One past the limit is how `limited` is known: the spec asks whether
        // results were cut, which cannot be answered by stopping exactly at
        // the limit.
        if results.len() == limit {
            limited = true;
            break;
        }
        let mut entry = serde_json::Map::new();
        entry.insert("user_id".to_owned(), json!(user_id));
        if let Some(name) = profile.displayname {
            entry.insert("display_name".to_owned(), json!(name));
        }
        if let Some(avatar) = profile.avatar_url {
            entry.insert("avatar_url".to_owned(), json!(avatar));
        }
        results.push(Value::Object(entry));
    }

    Ok(Json(json!({ "results": results, "limited": limited })))
}

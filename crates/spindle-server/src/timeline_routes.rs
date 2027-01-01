//! Reading and writing a room's timeline: sending, history, context,
//! receipts, relations, threads and redaction.

use crate::AppState;
use crate::account_data::IgnoredUsers;
use crate::auth::Authenticated;
use crate::compress;
use crate::errors::MatrixError;
use crate::ratelimit::{Budget, limit_write};
use crate::rooms::{ClientTransaction, Direction, SynapseGap, TimelineEvent};
use crate::routes::{
    DelayQuery, TimestampToEventQuery, as_seen_by, delay_error, may_read_room, optional_body,
    room_error, timestamp_lookup, with_transaction_id,
};
use crate::tokens::Pagination;
use axum::{Json, Router, extract::State, http::StatusCode, routing::get, routing::post};
use serde::Deserialize;
use serde_json::{Value, json};

/// Everything that reads or writes a room's log, and its state.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/_matrix/client/v3/rooms/{room_id}/send/{event_type}/{txn_id}",
            axum::routing::put(send_event),
        )
        .route(
            "/_matrix/client/v3/rooms/{room_id}/messages",
            compress::large_answers(get(room_messages)),
        )
        .route(
            "/_matrix/client/v3/rooms/{room_id}/initialSync",
            get(room_initial_sync),
        )
        .route(
            "/_matrix/client/v3/rooms/{room_id}/receipt/{receipt_type}/{event_id}",
            post(set_receipt),
        )
        .route(
            "/_matrix/client/v3/rooms/{room_id}/read_markers",
            post(read_markers),
        )
        .route(
            "/_matrix/client/v3/rooms/{room_id}/redact/{event_id}/{txn_id}",
            axum::routing::put(redact_event),
        )
        // Three arities, because the spec has three and a client may use any.
        // `/v1` rather than `/v3`: relations arrived on the versioned path
        // (MSC2675) and that is where clients look for them.
        .route(
            "/_matrix/client/v1/rooms/{room_id}/relations/{event_id}",
            get(relations_all),
        )
        .route(
            "/_matrix/client/v1/rooms/{room_id}/relations/{event_id}/{rel_type}",
            get(relations_by_type),
        )
        .route(
            "/_matrix/client/v1/rooms/{room_id}/relations/{event_id}/{rel_type}/{event_type}",
            get(relations_by_event_type),
        )
        .route(
            "/_matrix/client/v1/rooms/{room_id}/threads",
            get(room_threads),
        )
        .route(
            "/_matrix/client/v1/rooms/{room_id}/timestamp_to_event",
            get(room_timestamp_to_event),
        )
        .route(
            "/_matrix/client/v3/rooms/{room_id}/event/{event_id}",
            get(room_event),
        )
        .route(
            "/_matrix/client/v3/rooms/{room_id}/context/{event_id}",
            get(room_context),
        )
}

/// `POST /_matrix/client/v3/rooms/{room_id}/receipt/{receipt_type}/{event_id}`
///
/// The body may name a thread (MSC3771, spec v1.4): `main` for the main
/// timeline or a thread root's event ID. A receipt with no thread is
/// unthreaded and covers everything.
async fn set_receipt(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path((room_id, receipt_type, event_id)): axum::extract::Path<(
        String,
        String,
        String,
    )>,
    body: axum::body::Bytes,
) -> Result<Json<Value>, MatrixError> {
    let request: ReceiptRequest = optional_body(&body)?;
    state
        .rooms
        .set_receipt(
            &room_id,
            &identity.user_id,
            &receipt_type,
            &event_id,
            request.thread_id.as_deref(),
        )
        .map_err(room_error)?;
    // The room's other servers hear about a public receipt in their next
    // transaction (#624); a private one never leaves.
    crate::receipts::federate(
        &state,
        &room_id,
        &identity.user_id,
        &receipt_type,
        &event_id,
        request.thread_id.as_deref(),
    );
    Ok(Json(json!({})))
}

#[derive(Debug, Default, Deserialize)]
struct ReceiptRequest {
    thread_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ReadMarkers {
    #[serde(rename = "m.fully_read")]
    fully_read: Option<String>,
    #[serde(rename = "m.read")]
    read: Option<String>,
}

/// `POST /_matrix/client/v3/rooms/{room_id}/read_markers`
///
/// Two markers with different jobs: `m.fully_read` is private and is where the
/// client puts its "jump to first unread" line, while `m.read` is public and
/// is what other people see and what the unread count is measured from. A
/// client may set either or both, so neither is required.
async fn read_markers(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path(room_id): axum::extract::Path<String>,
    Json(markers): Json<ReadMarkers>,
) -> Result<Json<Value>, MatrixError> {
    for (receipt_type, event_id) in [
        ("m.fully_read", markers.fully_read.as_deref()),
        ("m.read", markers.read.as_deref()),
    ] {
        if let Some(event_id) = event_id {
            state
                .rooms
                .set_receipt(&room_id, &identity.user_id, receipt_type, event_id, None)
                .map_err(room_error)?;
            // `m.read` federates; `m.fully_read` is the reader's own.
            crate::receipts::federate(
                &state,
                &room_id,
                &identity.user_id,
                receipt_type,
                event_id,
                None,
            );
        }
    }
    Ok(Json(json!({})))
}

#[derive(Debug, Deserialize)]
struct RedactRequest {
    reason: Option<String>,
}

/// `PUT /_matrix/client/v3/rooms/{room_id}/redact/{event_id}/{txn_id}`
///
/// Replayed like `/send`. A duplicated redaction is the mildest duplicate --
/// it redacts an already-redacted event -- but it still mints a second
/// event into the log, and the log is forever.
async fn redact_event(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path((room_id, event_id, txn_id)): axum::extract::Path<(String, String, String)>,
    Json(request): Json<RedactRequest>,
) -> Result<Json<Value>, MatrixError> {
    let transaction = ClientTransaction {
        user_id: &identity.user_id,
        device_id: &identity.device_id,
        txn_id: &txn_id,
    };
    with_transaction(&state, &transaction, || async {
        // Inside the mint, so a replayed transaction spends nothing.
        limit_write(&state, Budget::Message, &identity.user_id)?;
        state
            .rooms
            .redact_checked(
                &room_id,
                &identity.user_id,
                state.key.pair(),
                &event_id,
                request.reason.as_deref(),
                Some(&transaction),
            )
            .await
            .map_err(room_error)
    })
    .await
}

/// Which way a page walks: `dir`, or backward, the newest first.
fn page_direction(dir: Option<&str>) -> Result<Direction, MatrixError> {
    match dir {
        Some("f") => Ok(Direction::Forward),
        Some("b") | None => Ok(Direction::Backward),
        Some(other) => Err(MatrixError::new(
            StatusCode::BAD_REQUEST,
            "M_INVALID_PARAM",
            format!("dir must be 'f' or 'b', not {other:?}"),
        )),
    }
}

/// How many events a page holds: what was asked for, or `default`, and
/// always from 1 to 100.
fn page_limit(asked: Option<usize>, default: usize) -> usize {
    asked.unwrap_or(default).clamp(1, 100)
}

/// The body `/relations` and `/threads` answer with.
fn batch_body(chunk: Vec<Value>, next: Option<i64>, prev: Option<i64>) -> Value {
    let mut body = serde_json::Map::new();
    body.insert("chunk".to_owned(), Value::Array(chunk));
    // Absent when there is nothing more, which is how a client stops.
    if let Some(next) = next {
        body.insert("next_batch".to_owned(), json!(Pagination(next).to_string()));
    }
    // Where this page began, for a client that wants to walk back from it.
    if let Some(prev) = prev {
        body.insert("prev_batch".to_owned(), json!(Pagination(prev).to_string()));
    }
    Value::Object(body)
}

#[derive(Debug, Deserialize)]
struct RelationsQuery {
    from: Option<String>,
    to: Option<String>,
    dir: Option<String>,
    limit: Option<usize>,
}

async fn relations_all(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path((room_id, event_id)): axum::extract::Path<(String, String)>,
    axum::extract::Query(query): axum::extract::Query<RelationsQuery>,
) -> Result<axum::response::Response, MatrixError> {
    let reads = state.reads.of(&identity.user_id);
    reads
        .answer(move || {
            relations(
                &state,
                &identity.user_id,
                &room_id,
                &event_id,
                None,
                None,
                &query,
            )
        })
        .await
}

async fn relations_by_type(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path((room_id, event_id, rel_type)): axum::extract::Path<(
        String,
        String,
        String,
    )>,
    axum::extract::Query(query): axum::extract::Query<RelationsQuery>,
) -> Result<axum::response::Response, MatrixError> {
    let reads = state.reads.of(&identity.user_id);
    reads
        .answer(move || {
            relations(
                &state,
                &identity.user_id,
                &room_id,
                &event_id,
                Some(&rel_type),
                None,
                &query,
            )
        })
        .await
}

async fn relations_by_event_type(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path((room_id, event_id, rel_type, event_type)): axum::extract::Path<(
        String,
        String,
        String,
        String,
    )>,
    axum::extract::Query(query): axum::extract::Query<RelationsQuery>,
) -> Result<axum::response::Response, MatrixError> {
    let reads = state.reads.of(&identity.user_id);
    reads
        .answer(move || {
            relations(
                &state,
                &identity.user_id,
                &room_id,
                &event_id,
                Some(&rel_type),
                Some(&event_type),
                &query,
            )
        })
        .await
}

/// `GET /_matrix/client/v1/rooms/{room_id}/relations/{event_id}[/{rel_type}[/{event_type}]]`
fn relations(
    state: &AppState,
    user_id: &str,
    room_id: &str,
    event_id: &str,
    rel_type: Option<&str>,
    event_type: Option<&str>,
    query: &RelationsQuery,
) -> Result<Value, MatrixError> {
    // Every edit, reply, reaction and thread reply hanging off an event --
    // and an `m.replace` carries the replacement's whole new body, so this
    // reads as much of a private room as `/messages` does.
    let reader = state.rooms.reader(user_id, room_id).map_err(room_error)?;
    // The same pagination tokens `/messages` takes (MSC4492), because they are the
    // same thing: a position in this room's linear index. A Synapse token
    // this room cannot place starts again from the newest (#568).
    let from = match query.from.as_deref() {
        Some(token) => room_page_token(state, room_id, token)?,
        None => None,
    };
    let to = match query.to.as_deref() {
        Some(token) => room_page_token(state, room_id, token)?,
        None => None,
    };
    let limit = page_limit(query.limit, 20);
    let direction = page_direction(query.dir.as_deref())?;

    let crate::rooms::RelationsPage { chunk, next, first } = state
        .rooms
        .relations(
            room_id, event_id, rel_type, event_type, from, to, direction, limit,
        )
        .map_err(room_error)?;
    // Relations are gathered by parent, not by position, so the reader's
    // scope is applied to each: under `joined` visibility a reply sent
    // before the caller joined is not theirs.
    let chunk = reader.retain_visible(chunk).map_err(room_error)?;

    let mut chunk = state
        .rooms
        .prune_erased_events(user_id, room_id, chunk)
        .map_err(room_error)?;
    state.account_data.ignored_users(user_id).strip(&mut chunk);
    state
        .rooms
        .mark_sticky_events(room_id, &mut chunk)
        .map_err(room_error)?;
    Ok(batch_body(chunk, next, first))
}

#[derive(Debug, Deserialize)]
struct ThreadsQuery {
    from: Option<String>,
    limit: Option<usize>,
    include: Option<String>,
}

/// `GET /_matrix/client/v1/rooms/{room_id}/timestamp_to_event`
///
/// Jump-to-date: the client has a calendar date and wants somewhere in the
/// timeline to start paginating from. It asks for the event nearest a
/// timestamp on one side, then pages from there with `/messages`.
///
/// `dir` is required and has no default. `f` and `b` are opposite answers to
/// the same question, and a client that omitted it by mistake would get a
/// plausible event from the wrong side of the date and page away from what it
/// was looking for -- a silently wrong answer, which is worse than a 400.
///
/// The room is subject to the same read rule as every other room read.
async fn room_timestamp_to_event(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path(room_id): axum::extract::Path<String>,
    axum::extract::Query(query): axum::extract::Query<TimestampToEventQuery>,
) -> Result<Json<Value>, MatrixError> {
    may_read_room(&state, &identity.user_id, &room_id)?;
    timestamp_lookup(&state, &room_id, &query)
}

/// Whether `include` asks for only the threads the caller took part in.
///
/// `include` is `all` or `participated`; anything else is a 400 rather than a
/// silent fallback to `all`, because the two answers differ and a client that
/// misspells the value would otherwise be shown other people's threads and
/// never learn why.
fn participated_only(include: Option<&str>) -> Result<bool, MatrixError> {
    match include {
        None | Some("all") => Ok(false),
        Some("participated") => Ok(true),
        Some(other) => Err(MatrixError::bad_json(format!(
            "include must be 'all' or 'participated', not {other:?}"
        ))),
    }
}

/// Whether `token` is one of Synapse's `/threads` tokens, which are
/// `{depth}_{stream}`.
fn is_synapse_threads_token(token: &str) -> bool {
    token.split_once('_').is_some_and(|(depth, stream)| {
        [depth, stream]
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
    })
}

/// `GET /_matrix/client/v1/rooms/{room_id}/threads`
///
/// The chunk is thread *roots*, each carrying the `m.thread` aggregate in
/// `unsigned.m.relations` — so a client renders the list, with each thread's
/// reply count and latest reply, from this one response.
async fn room_threads(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path(room_id): axum::extract::Path<String>,
    axum::extract::Query(query): axum::extract::Query<ThreadsQuery>,
) -> Result<axum::response::Response, MatrixError> {
    // Refuses at once. The read settles it again in its turn.
    state
        .rooms
        .reader(&identity.user_id, &room_id)
        .map_err(room_error)?;
    let reads = state.reads.of(&identity.user_id);
    reads
        .answer(move || threads_page(&state, &identity, &room_id, &query))
        .await
}

/// The body of [`room_threads`].
fn threads_page(
    state: &AppState,
    identity: &crate::accounts::Identity,
    room_id: &str,
    query: &ThreadsQuery,
) -> Result<Value, MatrixError> {
    // `threads` already takes the viewer, which is what made this one look
    // guarded. It is not: the viewer decides the `participated` filter, and
    // the only access check underneath is that the room exists.
    let reader = state
        .rooms
        .reader(&identity.user_id, room_id)
        .map_err(room_error)?;
    let participated_only = participated_only(query.include.as_deref())?;
    // The same `t`-tagged token the rest of the room's pagination uses: this
    // is a position in the same linear index. A Synapse `/threads`
    // token kept across the migration starts the list again from the newest
    // thread rather than failing (#568).
    let from = match query.from.as_deref() {
        Some(token) if is_synapse_threads_token(token) => None,
        Some(token) => room_page_token(state, room_id, token)?,
        None => None,
    };
    let limit = page_limit(query.limit, 20);

    let (roots, next) = state
        .rooms
        .threads(room_id, &identity.user_id, participated_only, from, limit)
        .map_err(room_error)?;
    // As for relations: a thread root from before the caller's stint is
    // not theirs under `joined` visibility.
    let roots = reader.retain_visible(roots).map_err(room_error)?;

    let mut roots = state
        .rooms
        .prune_erased_events(&identity.user_id, room_id, roots)
        .map_err(room_error)?;
    state
        .rooms
        .mark_sticky_events(room_id, &mut roots)
        .map_err(room_error)?;
    let chunk: Vec<Value> = roots
        .into_iter()
        .map(|root| as_seen_by(state, room_id, identity, root))
        .collect();

    Ok(batch_body(chunk, next, None))
}

/// `GET /_matrix/client/v3/rooms/{room_id}/event/{event_id}`
async fn room_event(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path((room_id, event_id)): axum::extract::Path<(String, String)>,
) -> Result<Json<Value>, MatrixError> {
    let event = state
        .rooms
        .reader(&identity.user_id, &room_id)
        .and_then(|reader| reader.event(&event_id))
        .map_err(room_error)?
        .ok_or_else(|| MatrixError::new(StatusCode::NOT_FOUND, "M_NOT_FOUND", "no such event"))?;
    Ok(Json(as_seen_by(&state, &room_id, &identity, event)))
}

#[derive(Debug, Deserialize)]
struct ContextQuery {
    limit: Option<usize>,
    filter: Option<String>,
}

/// Whether a `/context` filter asks for lazy-loaded members.
///
/// The filter is a JSON `RoomEventFilter` in the query. Its other fields are
/// not applied here, and one that does not parse is no filter: this
/// endpoint has always answered both, and a refusal would break a permalink
/// that works.
fn wants_lazy_members(filter: Option<&str>) -> bool {
    filter
        .and_then(|raw| serde_json::from_str::<crate::filters::EventFilter>(raw).ok())
        .and_then(|filter| filter.lazy_load_members)
        == Some(true)
}

/// How many events `/context` shows before and after the one asked for.
///
/// The spec's limit is the total window. It is split the way Synapse
/// splits it -- the floor before, the rest after -- because that is the
/// split clients have learned: matrix-rust-sdk's permalink timeline asks
/// for one context event and lays out a window of two, and an extra
/// neighbour on the earlier side shifted every item it then indexed.
/// Zero is a real ask, the event alone with tokens to page out from.
fn context_window(asked: Option<usize>) -> (usize, usize) {
    let limit = asked.unwrap_or(10).min(100);
    let before = limit / 2;
    (before, limit - before)
}

/// `GET /_matrix/client/v3/rooms/{room_id}/context/{event_id}`
///
/// What a permalink resolves to: the event, a symmetric window either side of
/// it, and the room's state as it stood there. A client that lazy-loads
/// members gets the membership of the events' senders and not the roster,
/// which in a large room is nearly all of the answer.
async fn room_context(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path((room_id, event_id)): axum::extract::Path<(String, String)>,
    axum::extract::Query(query): axum::extract::Query<ContextQuery>,
) -> Result<axum::response::Response, MatrixError> {
    // Refuses at once. The read settles it again in its turn.
    state
        .rooms
        .reader(&identity.user_id, &room_id)
        .map_err(room_error)?;
    let reads = state.reads.of(&identity.user_id);
    reads
        .answer(move || context_answer(&state, &identity, &room_id, &event_id, &query))
        .await
}

/// The body of [`room_context`].
fn context_answer(
    state: &AppState,
    identity: &crate::accounts::Identity,
    room_id: &str,
    event_id: &str,
    query: &ContextQuery,
) -> Result<Value, MatrixError> {
    let (before, after) = context_window(query.limit);
    let lazy_members = wants_lazy_members(query.filter.as_deref());

    let mut context = state
        .rooms
        .reader(&identity.user_id, room_id)
        .map_err(room_error)?
        .context_with(event_id, before, after, lazy_members)
        .map_err(room_error)?;
    // The event itself was asked for by name, so it is answered whoever
    // sent it. Its neighbours were not.
    let ignored = state.account_data.ignored_users(&identity.user_id);
    ignored.strip(&mut context.events_before);
    ignored.strip(&mut context.events_after);

    Ok(json!({
        "event": as_seen_by(state, room_id, identity, context.event),
        "events_before": context
            .events_before
            .into_iter()
            .map(|event| with_transaction_id(state, identity, event))
            .collect::<Vec<_>>(),
        "events_after": context
            .events_after
            .into_iter()
            .map(|event| with_transaction_id(state, identity, event))
            .collect::<Vec<_>>(),
        "state": context.state,
        // The same `t`-tagged tokens `/messages` pages with, because they are
        // positions in the same index -- so a client can carry on paginating
        // outwards from either edge of the window.
        "start": Pagination(context.start).to_string(),
        "end": Pagination(context.end).to_string(),
    }))
}

/// `PUT /_matrix/client/v3/rooms/{room_id}/send/{event_type}/{txn_id}`
/// Replay a transaction if this device has already sent it, or run `mint`,
/// which records the transaction in its event's own batch.
///
/// The check-then-record is not atomic, and deliberately so: the race it
/// leaves open is two *concurrent* retries of the same transaction, which can
/// both mint. Closing it would mean a lock held across `append`. The failure
/// the spec's idempotency exists for is the sequential retry -- a client that
/// timed out, cannot know whether its send landed, and asks again -- and that
/// case a durable read-then-write handles completely, including across a
/// server restart, which an in-memory lock would not.
///
/// Only an event that landed is recorded. A refused send must stay
/// refusable: recording a failure would replay the *error* forever, and
/// recording nothing means the retry gets a fresh chance, which is what a
/// client expects of a 429 or an auth refusal that a later state change
/// resolves. A send whose event landed and whose response is still an
/// error -- a sync the full disk refused -- is replayed with its event,
/// not sent again (#779).
async fn with_transaction<F: Future<Output = Result<String, MatrixError>>>(
    state: &AppState,
    transaction: &ClientTransaction<'_>,
    mint: impl FnOnce() -> F,
) -> Result<Json<Value>, MatrixError> {
    let key = transaction.key();
    let _turn = state.transactions.enter(&key).await;
    if let Ok(Some(stored)) = spindle_store::ReadView::get(state.store.as_ref(), &key)
        && let Ok(event_id) = String::from_utf8(stored)
    {
        return Ok(Json(json!({ "event_id": event_id })));
    }
    let event_id = mint().await?;
    Ok(Json(json!({ "event_id": event_id })))
}

/// The budgets a `PUT /send` spends before anything else looks at it.
///
/// A ring has a budget of its own (#39): it is the one event that makes
/// every phone in the room sound, so it is counted per sender, delayed or
/// not. Counted on the attempt, so a sender the room refuses still spends
/// budget; the budget is against the trying. Every send, ring or not, also
/// spends the account's message budget (#741) -- except a retried
/// transaction, which is answered from what it recorded and mints nothing,
/// so a client retrying after a lost response is not refused for having
/// already succeeded.
fn limit_send(
    state: &AppState,
    identity: &crate::accounts::Identity,
    event_type: &str,
    txn_id: &str,
) -> Result<(), MatrixError> {
    spend_ring(state, identity, event_type)?;
    let key = spindle_core::keys::transaction(&identity.user_id, &identity.device_id, txn_id);
    if matches!(
        spindle_store::ReadView::get(state.store.as_ref(), &key),
        Ok(Some(_))
    ) {
        return Ok(());
    }
    limit_write(state, Budget::Message, &identity.user_id)
}

/// The ring limit of one send attempt, spent on the trying: a ring the
/// room then refuses has still made its attempt at every phone in it.
fn spend_ring(
    state: &AppState,
    identity: &crate::accounts::Identity,
    event_type: &str,
) -> Result<(), MatrixError> {
    if crate::push::is_ring(event_type) {
        let limit = crate::ratelimit::Limit::new(
            state.config.ratelimit.rings_per_minute,
            std::time::Duration::from_secs(60),
        );
        if let Err(retry) = state
            .limiter
            .check(&format!("ring:{}", identity.user_id), limit)
        {
            return Err(MatrixError::limit_exceeded(retry.as_millis()));
        }
    }
    Ok(())
}

/// The ring limit and the message budget of one send attempt, for a
/// route that keeps its own transaction record: the caller has already
/// answered a retried transaction from what it recorded, so nothing here
/// looks at one. The delayed-event route spends this, so that scheduling
/// an event costs what sending it now would — the budgets say "delayed
/// or not", and a delay is not a way around them.
pub(crate) fn spend_send(
    state: &AppState,
    identity: &crate::accounts::Identity,
    event_type: &str,
) -> Result<(), MatrixError> {
    spend_ring(state, identity, event_type)?;
    limit_write(state, Budget::Message, &identity.user_id)
}

/// What a redaction sent through `/send` redacts, and why (MSC4169): the
/// target is in `content.redacts`, whatever the room version.
fn redaction_target(content: &Value) -> Result<(&str, Option<&str>), MatrixError> {
    let target = content
        .get("redacts")
        .and_then(Value::as_str)
        .ok_or_else(|| MatrixError::missing_param("content.redacts must be an event ID"))?;
    let reason = content.get("reason").and_then(Value::as_str);
    Ok((target, reason))
}

async fn send_event(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path((room_id, event_type, txn_id)): axum::extract::Path<(
        String,
        String,
        String,
    )>,
    axum::extract::Query(query): axum::extract::Query<DelayQuery>,
    Json(content): Json<Value>,
) -> Result<Json<Value>, MatrixError> {
    let sticky = query.sticky_ms()?;
    limit_send(&state, &identity, &event_type, &txn_id)?;
    // MSC4140 rides the existing send rather than adding a parallel one: the
    // event, its authorization and its transaction handling are identical,
    // and only *when* it is appended changes. A separate endpoint would be a
    // second copy of all of that, drifting.
    if let Some(delay_ms) = query.delay {
        // The room is checked now, not when it fires: a client that cannot
        // send here should be told so while it is still listening, rather
        // than have its event silently refused an hour later.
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
                None,
                &content,
                delay_ms,
                sticky,
            )
            .map_err(delay_error)?;
        return Ok(Json(json!({ "delay_id": delay_id })));
    }
    // MSC3995 hub mode (#22): in a room another Spindle hubs, the event is
    // sequenced there first. `None` is "not a hub room here" or "the hub
    // could not be used before anything was built", and the ordinary path
    // below runs exactly as it would in a build without the feature.
    #[cfg(feature = "hub-mode")]
    if sticky.is_none()
        && let Some(response) = Box::pin(crate::hub::send_with_transaction(
            &state,
            &identity,
            &txn_id,
            &room_id,
            &event_type,
            None,
            &content,
        ))
        .await?
    {
        return Ok(response);
    }
    let transaction = ClientTransaction {
        user_id: &identity.user_id,
        device_id: &identity.device_id,
        txn_id: &txn_id,
    };
    // MSC4169: a redaction sent through `/send` names its target in
    // `content.redacts`, whatever the room version. It takes the same path as
    // `/redact`, which builds the event in the room's own shape and applies
    // the redaction; appending the raw content would store an event that
    // redacts nothing in a v1-v10 room.
    if event_type == "m.room.redaction" && sticky.is_none() {
        let (target, reason) = redaction_target(&content)?;
        return with_transaction(&state, &transaction, || async {
            state
                .rooms
                .redact_checked(
                    &room_id,
                    &identity.user_id,
                    state.key.pair(),
                    target,
                    reason,
                    Some(&transaction),
                )
                .await
                .map_err(room_error)
        })
        .await;
    }
    let response = with_transaction(&state, &transaction, || async {
        state
            .rooms
            .send_sticky_checked(
                &room_id,
                &identity.user_id,
                state.key.pair(),
                &event_type,
                &content,
                sticky,
                Some(&transaction),
            )
            .await
            .map_err(room_error)
    })
    .await?;
    #[cfg(feature = "hub-mode")]
    crate::hub::after_local_send(&state, &room_id);
    Ok(response)
}

/// The events of a page that `ignored` does not hide, each with its event ID.
fn unhidden_events<'a>(
    ignored: &'a IgnoredUsers,
    events: &'a [TimelineEvent],
) -> impl Iterator<Item = Value> + 'a {
    events
        .iter()
        .filter(|event| !ignored.hides(&event.json))
        .map(|event| {
            let mut json = event.json.clone();
            if let Some(object) = json.as_object_mut() {
                object.insert("event_id".to_owned(), json!(event.event_id));
            }
            json
        })
}

/// A page's events as its reader is shown them: less what an ignored user
/// sent, with the event ID and the reader's own transaction ID.
fn shown_events(
    state: &AppState,
    identity: &crate::accounts::Identity,
    room_id: &str,
    events: &[TimelineEvent],
) -> Vec<Value> {
    let ignored = state.account_data.ignored_users(&identity.user_id);
    unhidden_events(&ignored, events)
        .map(|event| as_seen_by(state, room_id, identity, event))
        .collect()
}

/// The gap a page began at, from its events in the order they were read.
///
/// Backward that is one past the newest event, and forward it is the oldest
/// event's own position. An empty page began at the room's beginning.
fn page_start(events: &[TimelineEvent], direction: Direction) -> i64 {
    events.first().map_or(0, |event| match direction {
        Direction::Backward => event.li.saturating_add(1),
        Direction::Forward => event.li,
    })
}

#[derive(Debug, Deserialize)]
struct InitialSyncQuery {
    limit: Option<usize>,
}

/// The `messages` member of an `initialSync` answer. `start` is absent when
/// there is nothing earlier.
fn initial_sync_messages(chunk: &[Value], end: i64, earlier: Option<i64>) -> Value {
    let mut messages = json!({
        "chunk": chunk,
        "end": Pagination(end).to_string(),
    });
    if let Some(earlier) = earlier {
        messages["start"] = json!(Pagination(earlier).to_string());
    }
    messages
}

/// The `initialSync` answer to `user_id`, whose membership is read out of
/// the room state it carries.
fn initial_sync_body(
    room_id: &str,
    user_id: &str,
    messages: &Value,
    current: &[Value],
    published: bool,
    account_data: &[Value],
) -> Value {
    let membership = current
        .iter()
        .find(|event| event["type"] == "m.room.member" && event["state_key"] == user_id)
        .map(|event| event["content"]["membership"].clone());
    let mut body = json!({
        "room_id": room_id,
        "messages": messages,
        "state": current,
        "visibility": if published { "public" } else { "private" },
        "account_data": account_data,
    });
    // Absent for a stranger who peeks: they have none.
    if let Some(membership) = membership {
        body["membership"] = membership;
    }
    body
}

/// `GET /_matrix/client/v3/rooms/{room_id}/initialSync`
///
/// A room at a glance, for a client that looks into one it has not joined.
/// Everything is read through the one [`crate::rooms::RoomReader`], so a
/// former member gets the state and the messages from when they left, and a
/// stranger gets a room only when it is world-readable.
async fn room_initial_sync(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path(room_id): axum::extract::Path<String>,
    axum::extract::Query(query): axum::extract::Query<InitialSyncQuery>,
) -> Result<axum::response::Response, MatrixError> {
    // Refuses at once. The read settles it again in its turn.
    state
        .rooms
        .reader(&identity.user_id, &room_id)
        .map_err(room_error)?;
    let reads = state.reads.of(&identity.user_id);
    reads
        .answer(move || initial_sync_answer(&state, &identity, &room_id, &query))
        .await
}

/// The body of [`room_initial_sync`].
fn initial_sync_answer(
    state: &AppState,
    identity: &crate::accounts::Identity,
    room_id: &str,
    query: &InitialSyncQuery,
) -> Result<Value, MatrixError> {
    let reader = state
        .rooms
        .reader(&identity.user_id, room_id)
        .map_err(room_error)?;
    let (mut events, earlier) = reader
        .page(
            crate::rooms::Page {
                from: None,
                to: None,
                direction: Direction::Backward,
            },
            page_limit(query.limit, 10),
        )
        .map_err(room_error)?;
    let end = page_start(&events, Direction::Backward);
    // The page is newest first. This answer reads in the room's order.
    events.reverse();
    let messages = initial_sync_messages(
        &shown_events(state, identity, room_id, &events),
        end,
        earlier,
    );

    let current = reader.state().map_err(room_error)?;
    let published = state
        .directory
        .is_published(room_id)
        .map_err(|error| MatrixError::internal(&error.to_string()))?;
    let account_data = state
        .account_data
        .all(&identity.user_id, room_id)
        .map_err(|error| crate::routes::account_data_error(&error))?;
    Ok(initial_sync_body(
        room_id,
        &identity.user_id,
        &messages,
        &current,
        published,
        &account_data,
    ))
}

#[derive(Debug, Deserialize)]
struct MessagesQuery {
    from: Option<String>,
    to: Option<String>,
    dir: Option<String>,
    limit: Option<usize>,
}

/// The position a recorded Synapse gap pages from: `i64::MIN` for a token
/// older than everything imported, because nothing lies below it.
fn synapse_gap_position(gap: Option<SynapseGap>) -> Option<i64> {
    match gap {
        Some(SynapseGap::At(gap)) => Some(gap),
        Some(SynapseGap::BeforeAll) => Some(i64::MIN),
        None => None,
    }
}

/// What a room-pagination token names, as a gap in `room_id`'s linear
/// index: ours directly, a Synapse one through the positions the importer
/// recorded (#568).
///
/// `Ok(None)` is a Synapse token this room has no positions for -- a room
/// that was not imported, or one imported before positions were kept. The
/// caller decides what that falls back to; it is not a 400, because the
/// client kept the token honestly, and refusing it leaves the client unable
/// to scroll past what it had cached, every time it tries.
fn room_page_token(
    state: &AppState,
    room_id: &str,
    token: &str,
) -> Result<Option<i64>, MatrixError> {
    match Pagination::resume(token).map_err(|error| MatrixError::bad_json(error.to_string()))? {
        crate::tokens::PageFrom::Ours(position) => Ok(Some(position)),
        // MSC4492: a `/sync` token names a position in the global stream;
        // the room's own stream rows say where that is in its index.
        crate::tokens::PageFrom::Stream(position) => state
            .rooms
            .stream_gap(room_id, position)
            .map(Some)
            .map_err(room_error),
        crate::tokens::PageFrom::Synapse(position) => state
            .rooms
            .synapse_gap(room_id, position)
            .map(synapse_gap_position)
            .map_err(room_error),
    }
}

/// Where `/messages` pages from when `from` is a Synapse token this room has
/// no recorded position for.
///
/// Going back, page from the head: the client is handed events it may
/// already hold, drops them, and carries on with our `end` from there -- a
/// longer scroll, never a lost one. Going forward, there is no telling where
/// it was, so the page is empty and says it has reached the live end, which
/// a forward walk then follows from `/sync`.
fn unplaced_from(direction: Direction) -> Option<i64> {
    match direction {
        Direction::Backward => None,
        Direction::Forward => Some(i64::MAX),
    }
}

/// Where a `/messages` chunk began, as its `start` token.
///
/// Without a `from` that is the room's head, which is one past the newest
/// event -- not the literal string "end", which is what this sent before and
/// which no client could page from. Forward, it is the room's beginning.
/// With a `from`, it is that token as the client sent it, which the spec
/// asks for and which keeps a Synapse token the client's own.
fn start_token(from: Option<String>, events: &[TimelineEvent], direction: Direction) -> String {
    from.unwrap_or_else(|| Pagination(page_start(events, direction)).to_string())
}

/// The body `/messages` answers with.
fn messages_body(chunk: Vec<Value>, start: String, next: Option<i64>) -> Value {
    let mut body = serde_json::Map::new();
    body.insert("chunk".to_owned(), Value::Array(chunk));
    body.insert("start".to_owned(), Value::String(start));
    // Absent when there is nothing more, which is how a client knows to stop.
    if let Some(next) = next {
        body.insert("end".to_owned(), json!(Pagination(next).to_string()));
    }
    Value::Object(body)
}

/// `GET /_matrix/client/v3/rooms/{room_id}/messages`
///
/// The pagination token is the linear index, which is what SPEC 10.2's
/// "tokens are opaque to clients" buys: the ordering already exists, so there
/// is nothing to sort at read time and nothing to maintain alongside.
///
/// A token is a gap: `t{p}` sits just below the entry at `p`. `dir=b` pages
/// down from it and `dir=f` up from it, so `/context`'s `end` and a forward
/// page's `end` are where the next forward page starts, and the two
/// directions agree on what one token means. Forward paging is what a
/// client does from a permalink, a reply, a search hit or a notification:
/// Element X's focused timeline is `/context` and then `dir=f` (#568).
async fn room_messages(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path(room_id): axum::extract::Path<String>,
    axum::extract::Query(query): axum::extract::Query<MessagesQuery>,
) -> Result<axum::response::Response, MatrixError> {
    // Refuses at once. The read settles it again in its turn.
    state
        .rooms
        .reader(&identity.user_id, &room_id)
        .map_err(room_error)?;
    let reads = state.reads.of(&identity.user_id);
    reads
        .answer(move || messages_page(&state, &identity, &room_id, query))
        .await
}

/// The body of [`room_messages`].
fn messages_page(
    state: &AppState,
    identity: &crate::accounts::Identity,
    room_id: &str,
    query: MessagesQuery,
) -> Result<Value, MatrixError> {
    let reader = state
        .rooms
        .reader(&identity.user_id, room_id)
        .map_err(room_error)?;
    // The spec requires `dir`; a request without one is still read as
    // backward, which is what every caller that left it out meant.
    let direction = page_direction(query.dir.as_deref())?;
    let from = match query.from.as_deref() {
        Some(token) => room_page_token(state, room_id, token)?.or_else(|| unplaced_from(direction)),
        None => None,
    };
    // `to` bounds the page; one this room cannot place bounds nothing.
    let to = match query.to.as_deref() {
        Some(token) => room_page_token(state, room_id, token)?,
        None => None,
    };
    let limit = page_limit(query.limit, 10);
    // Paging back into a room whose history has a gap still being filled:
    // put that room first in the backfill loop's queue (#619). The page
    // itself is served from what is held now; it does not wait.
    if matches!(direction, Direction::Backward)
        && state.rooms.has_open_gap(room_id).unwrap_or(false)
    {
        state.backfill.poke(room_id);
    }

    let (events, next) = reader
        .page(
            crate::rooms::Page {
                from,
                to,
                direction,
            },
            limit,
        )
        .map_err(room_error)?;

    let chunk = shown_events(state, identity, room_id, &events);

    let start = start_token(query.from, &events, direction);
    Ok(messages_body(chunk, start, next))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account_data::{AccountData, IGNORED_USER_LIST};
    use spindle_store::FjallStore;
    use std::sync::Arc;

    const ALICE: &str = "@alice:example.org";
    const BOB: &str = "@bob:example.org";

    #[track_caller]
    fn assert_refused<T>(result: Result<T, MatrixError>, errcode: &str, message: &str) {
        let Err(error) = result else {
            panic!("accepted, and should be refused with {message:?}");
        };
        assert_eq!(error.status, StatusCode::BAD_REQUEST);
        assert_eq!(error.errcode, errcode);
        assert_eq!(error.error, message);
    }

    fn event(li: i64, json: Value) -> TimelineEvent {
        TimelineEvent {
            event_id: format!("${li}"),
            li,
            json,
        }
    }

    fn page(positions: &[i64]) -> Vec<TimelineEvent> {
        positions.iter().map(|&li| event(li, json!({}))).collect()
    }

    /// The list as Alice's account data gives it.
    fn ignoring(users: &[&str]) -> IgnoredUsers {
        let dir = tempfile::tempdir().unwrap();
        let account_data = AccountData::new(Arc::new(FjallStore::open(dir.path()).unwrap()));
        let users: serde_json::Map<String, Value> = users
            .iter()
            .map(|&user| (user.to_owned(), json!({})))
            .collect();
        account_data
            .put(
                ALICE,
                "",
                IGNORED_USER_LIST,
                &json!({ "ignored_users": users }),
                1,
            )
            .unwrap();
        account_data.ignored_users(ALICE)
    }

    #[test]
    fn dir_is_forward_or_backward_and_backward_when_absent() {
        assert!(matches!(page_direction(Some("f")), Ok(Direction::Forward)));
        assert!(matches!(page_direction(Some("b")), Ok(Direction::Backward)));
        assert!(matches!(page_direction(None), Ok(Direction::Backward)));
        assert_refused(
            page_direction(Some("F")),
            "M_INVALID_PARAM",
            "dir must be 'f' or 'b', not \"F\"",
        );
        assert_refused(
            page_direction(Some("")),
            "M_INVALID_PARAM",
            "dir must be 'f' or 'b', not \"\"",
        );
    }

    #[test]
    fn a_page_limit_is_from_one_to_a_hundred() {
        assert_eq!(page_limit(None, 20), 20);
        assert_eq!(page_limit(None, 10), 10);
        for (asked, given) in [(0, 1), (1, 1), (2, 2), (99, 99), (100, 100), (101, 100)] {
            assert_eq!(page_limit(Some(asked), 20), given, "limit={asked}");
        }
        assert_eq!(page_limit(Some(usize::MAX), 10), 100);
    }

    #[test]
    fn a_context_filter_is_read_for_lazy_members_alone() {
        assert!(wants_lazy_members(Some(r#"{"lazy_load_members":true}"#)));
        // What matrix-rust-sdk sends beside it.
        assert!(wants_lazy_members(Some(
            r#"{"lazy_load_members":true,"include_redundant_members":true}"#
        )));
        assert!(!wants_lazy_members(Some(r#"{"lazy_load_members":false}"#)));
        assert!(!wants_lazy_members(Some(r#"{"types":["m.room.message"]}"#)));
        assert!(!wants_lazy_members(Some("not json")));
        assert!(!wants_lazy_members(None));
    }

    #[test]
    fn a_context_window_puts_the_odd_event_after() {
        assert_eq!(context_window(None), (5, 5));
        assert_eq!(context_window(Some(0)), (0, 0));
        assert_eq!(context_window(Some(1)), (0, 1));
        assert_eq!(context_window(Some(2)), (1, 1));
        assert_eq!(context_window(Some(7)), (3, 4));
        assert_eq!(context_window(Some(99)), (49, 50));
        assert_eq!(context_window(Some(100)), (50, 50));
        assert_eq!(context_window(Some(101)), (50, 50));
    }

    #[test]
    fn include_is_all_or_participated() {
        assert!(!participated_only(None).unwrap());
        assert!(!participated_only(Some("all")).unwrap());
        assert!(participated_only(Some("participated")).unwrap());
        for (include, message) in [
            (
                "Participated",
                "include must be 'all' or 'participated', not \"Participated\"",
            ),
            ("", "include must be 'all' or 'participated', not \"\""),
        ] {
            assert_refused(participated_only(Some(include)), "M_BAD_JSON", message);
        }
    }

    #[test]
    fn a_synapse_threads_token_is_two_numbers() {
        for token in ["12_345", "0_0"] {
            assert!(is_synapse_threads_token(token), "{token}");
        }
        for token in [
            "", "_", "12", "12_", "_345", "t12", "t12-345", "s12_345", "12_345_6", "-1_2", "12_3a",
        ] {
            assert!(!is_synapse_threads_token(token), "{token}");
        }
    }

    #[test]
    fn a_synapse_gap_maps_to_a_position() {
        assert_eq!(synapse_gap_position(Some(SynapseGap::At(7))), Some(7));
        assert_eq!(
            synapse_gap_position(Some(SynapseGap::BeforeAll)),
            Some(i64::MIN)
        );
        assert_eq!(synapse_gap_position(None), None);
    }

    #[test]
    fn an_unplaced_token_pages_back_from_the_head_or_forward_from_the_end() {
        assert_eq!(unplaced_from(Direction::Backward), None);
        assert_eq!(unplaced_from(Direction::Forward), Some(i64::MAX));
    }

    #[test]
    fn a_page_starts_above_its_newest_event_or_at_its_oldest() {
        assert_eq!(page_start(&page(&[9, 8, 7]), Direction::Backward), 10);
        assert_eq!(page_start(&page(&[7, 8, 9]), Direction::Forward), 7);
        assert_eq!(page_start(&page(&[-3]), Direction::Backward), -2);
        assert_eq!(
            page_start(&page(&[i64::MAX]), Direction::Backward),
            i64::MAX
        );
        assert_eq!(page_start(&[], Direction::Backward), 0);
        assert_eq!(page_start(&[], Direction::Forward), 0);
    }

    #[test]
    fn start_is_the_clients_own_token_or_the_pages() {
        let events = page(&[9, 8]);
        for token in ["t4", "s12_3_4", "t12-345_6"] {
            for direction in [Direction::Backward, Direction::Forward] {
                assert_eq!(
                    start_token(Some(token.to_owned()), &events, direction),
                    token
                );
            }
        }
        assert_eq!(start_token(None, &events, Direction::Backward), "t10");
        assert_eq!(start_token(None, &events, Direction::Forward), "t9");
        assert_eq!(start_token(None, &[], Direction::Backward), "t0");
        assert_eq!(start_token(None, &[], Direction::Forward), "t0");
    }

    #[test]
    fn a_batch_body_leaves_out_the_tokens_it_has_not() {
        assert_eq!(batch_body(vec![], None, None), json!({"chunk": []}));
        assert_eq!(
            batch_body(vec![json!({"a": 1})], Some(3), None),
            json!({"chunk": [{"a": 1}], "next_batch": "t3"})
        );
        assert_eq!(
            batch_body(vec![], None, Some(9)),
            json!({"chunk": [], "prev_batch": "t9"})
        );
        assert_eq!(
            batch_body(vec![], Some(3), Some(9)),
            json!({"chunk": [], "next_batch": "t3", "prev_batch": "t9"})
        );
    }

    #[test]
    fn a_messages_body_has_an_end_only_when_there_is_more() {
        assert_eq!(
            messages_body(vec![], "t0".to_owned(), None),
            json!({"chunk": [], "start": "t0"})
        );
        assert_eq!(
            messages_body(vec![json!({"a": 1})], "t10".to_owned(), Some(8)),
            json!({"chunk": [{"a": 1}], "start": "t10", "end": "t8"})
        );
    }

    #[test]
    fn initial_sync_messages_have_a_start_only_when_there_is_earlier() {
        assert_eq!(
            initial_sync_messages(&[], 0, None),
            json!({"chunk": [], "end": "t0"})
        );
        assert_eq!(
            initial_sync_messages(&[json!({"a": 1})], 10, Some(8)),
            json!({"chunk": [{"a": 1}], "end": "t10", "start": "t8"})
        );
    }

    #[test]
    fn an_initial_sync_names_the_callers_own_membership() {
        let state = vec![
            json!({"type": "org.example.note", "state_key": ALICE,
                "content": {"membership": "ban"}}),
            json!({"type": "m.room.member", "state_key": BOB,
                "content": {"membership": "join"}}),
            json!({"type": "m.room.member", "state_key": ALICE,
                "content": {"membership": "leave"}}),
        ];
        let messages = json!({"chunk": [], "end": "t0"});
        let account_data = vec![json!({"type": "m.tag", "content": {}})];
        assert_eq!(
            initial_sync_body(
                "!r:example.org",
                ALICE,
                &messages,
                &state,
                true,
                &account_data,
            ),
            json!({
                "room_id": "!r:example.org",
                "messages": messages,
                "state": state,
                "visibility": "public",
                "account_data": account_data,
                "membership": "leave",
            })
        );
        // A stranger's answer has no `membership`, which is not a null one.
        assert_eq!(
            initial_sync_body(
                "!r:example.org",
                "@carol:example.org",
                &messages,
                &state,
                false,
                &[],
            ),
            json!({
                "room_id": "!r:example.org",
                "messages": messages,
                "state": state,
                "visibility": "private",
                "account_data": [],
            })
        );
    }

    #[test]
    fn a_sent_redaction_names_its_target_and_maybe_a_reason() {
        assert_eq!(
            redaction_target(&json!({"redacts": "$e", "reason": "spam"})).unwrap(),
            ("$e", Some("spam"))
        );
        for content in [
            json!({"redacts": "$e"}),
            json!({"redacts": "$e", "reason": 5}),
        ] {
            assert_eq!(redaction_target(&content).unwrap(), ("$e", None));
        }
        for content in [
            json!({}),
            json!({"reason": "spam"}),
            json!({"redacts": 5}),
            json!({"redacts": null}),
            json!("$e"),
        ] {
            assert_refused(
                redaction_target(&content),
                "M_MISSING_PARAM",
                "content.redacts must be an event ID",
            );
        }
    }

    #[test]
    fn an_ignored_users_messages_are_dropped_and_their_state_is_shown() {
        let events = [
            event(3, json!({"sender": BOB, "type": "m.room.message"})),
            event(
                2,
                json!({"sender": BOB, "type": "m.room.name", "state_key": ""}),
            ),
            event(1, json!({"sender": ALICE, "type": "m.room.message"})),
        ];
        let name = json!({"sender": BOB, "type": "m.room.name", "state_key": "", "event_id": "$2"});
        let own = json!({"sender": ALICE, "type": "m.room.message", "event_id": "$1"});

        let shown: Vec<Value> = unhidden_events(&ignoring(&[BOB]), &events).collect();
        assert_eq!(shown, [name.clone(), own.clone()]);

        let shown: Vec<Value> = unhidden_events(&IgnoredUsers::default(), &events).collect();
        let theirs = json!({"sender": BOB, "type": "m.room.message", "event_id": "$3"});
        assert_eq!(shown, [theirs, name, own]);
    }
}

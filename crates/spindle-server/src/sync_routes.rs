//! `/sync` and the sliding sync entry point, and the assembly of their answers.

use crate::AppState;
use crate::auth::Authenticated;
use crate::compress;
use crate::errors::MatrixError;
use crate::routes::{
    DeviceListUpdates, RoomRuleContext, account_data_error, device_list_updates, raw, room_error,
    ruleset_of, with_transaction_id,
};
use axum::{
    Json, Router, extract::State, http::StatusCode, response::IntoResponse, routing::get,
    routing::post,
};
use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// `/sync` and sliding sync.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/_matrix/client/v3/sync",
            compress::large_answers(get(sync)),
        )
        // Element X speaks the unstable path; MSC4186 has no stable one yet.
        .route(
            "/_matrix/client/unstable/org.matrix.simplified_msc3575/sync",
            compress::large_answers(post(sliding_sync)),
        )
}

#[derive(Debug, Deserialize)]
struct SyncQuery {
    since: Option<String>,
    timeout: Option<u64>,
    #[serde(rename = "timeline_limit")]
    timeline_limit: Option<usize>,
    filter: Option<String>,
    /// Whether this sync speaks for its user's presence: `online` (the
    /// spec's default), `unavailable`, or `offline` for "it does not".
    set_presence: Option<String>,
    /// MSC4222. Accepted under the unstable name too, because the MSC shipped
    /// in clients before it was adopted and both spellings are in the wild.
    #[serde(rename = "use_state_after")]
    use_state_after: Option<bool>,
    #[serde(rename = "org.matrix.msc4222.use_state_after")]
    unstable_use_state_after: Option<bool>,
}

impl SyncQuery {
    /// Whether to send the state after the timeline (MSC4222).
    fn state_after(&self) -> bool {
        self.state_label() != "state"
    }

    /// The key the joined room's state block goes under.
    ///
    /// The response field is spelled the way the request flag was. A
    /// client that asked with the unstable flag reads only the unstable
    /// field: matrix-js-sdk, and so Element Web, sends
    /// `org.matrix.msc4222.use_state_after=true` on every sync and reads
    /// `org.matrix.msc4222.state_after`, falling back to `state`. Answering
    /// it with the stable `state_after` left it with no state at all: every
    /// room read as version 1, unnamed, and unencrypted, so its composer
    /// offered to send in plaintext into an encrypted room.
    fn state_label(&self) -> &'static str {
        if self.use_state_after == Some(true) {
            "state_after"
        } else if self.use_state_after.is_none() && self.unstable_use_state_after == Some(true) {
            "org.matrix.msc4222.state_after"
        } else {
            "state"
        }
    }
}

/// A room's badge for one reader: the unread events their push rules
/// notify for and the highlights among them, in total and split by
/// thread (MSC3773).
pub(crate) struct Badge {
    /// Everything after the unthreaded receipt, threads included.
    pub notification_count: usize,
    pub highlight_count: usize,
    /// The main timeline alone, after the later of the unthreaded and
    /// the `main` receipt.
    pub main: (usize, usize),
    /// Each thread root to its counts after the later of the unthreaded
    /// and that thread's receipt; threads with nothing unread are absent.
    pub threads: BTreeMap<String, (usize, usize)>,
}

impl Badge {
    const NONE: Self = Self {
        notification_count: 0,
        highlight_count: 0,
        main: (0, 0),
        threads: BTreeMap::new(),
    };
}

/// What decides whether an event of one room notifies one reader.
struct Judge {
    ruleset: std::sync::Arc<Value>,
    ignored: crate::account_data::IgnoredUsers,
    display_name: Option<String>,
    room: RoomRuleContext,
    /// Equal for two judges that score every event alike.
    digest: u64,
}

impl Judge {
    fn of(state: &AppState, user_id: &str, room_id: &str) -> Result<Self, MatrixError> {
        let mut judge = Self {
            ruleset: ruleset_of(state, user_id)?,
            ignored: state.account_data.ignored_users(user_id),
            display_name: state
                .profiles
                .get(user_id)
                .map_err(|error| MatrixError::internal(&error.to_string()))?
                .displayname,
            room: RoomRuleContext::of(state, room_id)?,
            digest: 0,
        };
        let mut hasher = std::hash::DefaultHasher::new();
        judge
            .context(user_id, room_id)
            .hash_facts(&judge.ruleset, &mut hasher);
        judge.ignored.hash_users(&mut hasher);
        judge.digest = std::hash::Hasher::finish(&hasher);
        Ok(judge)
    }

    fn context<'a>(&'a self, user_id: &'a str, room_id: &'a str) -> crate::push_rules::Context<'a> {
        self.room
            .for_reader(user_id, self.display_name.as_deref(), room_id)
    }

    fn score(
        &self,
        li: i64,
        event: &Value,
        context: &crate::push_rules::Context<'_>,
    ) -> crate::rooms::Scored {
        // A badge for a message the reader is never shown could not be
        // cleared by reading it.
        let actions = (!self.ignored.hides(event))
            .then(|| crate::push_rules::evaluate(&self.ruleset, event, context))
            .flatten();
        let relation = &event["content"]["m.relates_to"];
        let thread = (relation["rel_type"] == "m.thread")
            .then(|| relation["event_id"].as_str().map(str::to_owned))
            .flatten();
        crate::rooms::Scored {
            li,
            notifies: actions.is_some(),
            highlights: actions
                .as_deref()
                .is_some_and(crate::push_rules::is_highlight),
            thread,
        }
    }
}

/// The reader's badge in `room_id`.
///
/// Scored through the reader's tally ([`crate::rooms::Rooms::unscored`]):
/// only the bodies after the position last scored are put to the rules,
/// and the ruleset, profile and room context are read only when there is
/// something to score. Nothing unread (by the arithmetic count, which
/// never reads a body) means nothing to score, before any of that.
fn badge(
    state: &AppState,
    identity: &crate::accounts::Identity,
    room_id: &str,
    unread: &crate::rooms::Unread,
) -> Result<Badge, MatrixError> {
    let Some(boundary) = unread.boundary else {
        return Ok(Badge::NONE);
    };
    if unread.notification_count == 0 {
        return Ok(Badge::NONE);
    }
    // Read once, and only if there is something to score or to move.
    let mut judge = None;
    if state
        .rooms
        .scores_are_behind(room_id, &identity.user_id, boundary)
    {
        let judge = judge.insert(Judge::of(state, &identity.user_id, room_id)?);
        state
            .rooms
            .advance_scores(room_id, &identity.user_id, boundary, judge.digest);
    }
    // One batch at a time, so only that many bodies are held together.
    let mut scored = Vec::new();
    let mut carried = None;
    let mut rewrites = None;
    let mut news = false;
    let mut walk = None;
    let upto = loop {
        let pending = state
            .rooms
            .unscored(room_id, &identity.user_id, boundary, walk)
            .map_err(room_error)?;
        rewrites.get_or_insert(pending.rewrites);
        if !pending.scored.is_empty() {
            carried = Some(pending.judged_by);
        }
        scored.extend(pending.scored);
        if !pending.events.is_empty() {
            news = true;
            let judge = match &judge {
                Some(judge) => judge,
                None => judge.insert(Judge::of(state, &identity.user_id, room_id)?),
            };
            let context = judge.context(&identity.user_id, room_id);
            scored.extend(
                pending
                    .events
                    .iter()
                    .map(|(li, event)| judge.score(*li, event, &context)),
            );
        }
        walk = pending.next;
        if walk.is_none() {
            break pending.upto;
        }
    };
    if news && let Some(judge) = &judge {
        let judged_by = carried.unwrap_or(Some(judge.digest));
        state.rooms.record_scores(
            room_id,
            &identity.user_id,
            crate::rooms::ScoreTally {
                boundary,
                upto,
                scored: scored.clone(),
                judged_by: judged_by.filter(|digest| *digest == judge.digest),
                rewrites: rewrites.unwrap_or_default(),
            },
        );
    }
    let floors = state
        .rooms
        .thread_receipts(room_id, &identity.user_id)
        .map_err(room_error)?;
    let main_floor = floors.get("main").copied().unwrap_or(i64::MIN);
    let mut counts = Badge::NONE;
    for event in &scored {
        if !event.notifies {
            continue;
        }
        let highlight = usize::from(event.highlights);
        counts.notification_count += 1;
        counts.highlight_count += highlight;
        match &event.thread {
            None if event.li > main_floor => {
                counts.main.0 += 1;
                counts.main.1 += highlight;
            }
            Some(root) if event.li > floors.get(root).copied().unwrap_or(i64::MIN) => {
                let thread = counts.threads.entry(root.clone()).or_insert((0, 0));
                thread.0 += 1;
                thread.1 += highlight;
            }
            _ => {}
        }
    }
    Ok(counts)
}

/// The `unread_notifications` section of a room in `/sync`, and, when
/// the timeline filter asks (MSC3773), `unread_thread_notifications`:
/// then the badge is the main timeline alone and each thread has its
/// own; without it, one badge covers everything.
fn badge_sections(
    badge: &Badge,
    by_thread: bool,
) -> Result<Vec<(&'static str, Box<RawValue>)>, MatrixError> {
    let counts = |notifications: usize, highlights: usize| json!({ "notification_count": notifications, "highlight_count": highlights });
    if !by_thread {
        return Ok(vec![(
            "unread_notifications",
            raw(&counts(badge.notification_count, badge.highlight_count))?,
        )]);
    }
    let threads: serde_json::Map<String, Value> = badge
        .threads
        .iter()
        .map(|(root, (notifications, highlights))| {
            (root.clone(), counts(*notifications, *highlights))
        })
        .collect();
    Ok(vec![
        (
            "unread_notifications",
            raw(&counts(badge.main.0, badge.main.1))?,
        ),
        ("unread_thread_notifications", raw(&Value::Object(threads))?),
    ])
}

/// The filter a `/sync` request is asking for, in either of the two forms.
///
/// A client may send the JSON inline or the id of one it uploaded. Both end up
/// as the same parsed `Filter`, so a filter cannot mean one thing uploaded and
/// another inline.
///
/// An unknown id is an error rather than "no filter". Silently syncing
/// unfiltered would send a client on a slow connection everything it just
/// asked not to receive, which is the opposite of what it wanted and looks
/// like the server ignoring it.
fn requested_filter(
    state: &AppState,
    user_id: &str,
    raw: Option<&str>,
) -> Result<Option<crate::filters::Filter>, MatrixError> {
    let Some(raw) = raw else { return Ok(None) };
    if raw.starts_with('{') {
        return serde_json::from_str(raw)
            .map(Some)
            .map_err(|error| MatrixError::bad_json(error.to_string()));
    }
    state
        .filters
        .get(user_id, raw)
        .map_err(|error| MatrixError::internal(&error.to_string()))?
        .map(Some)
        .ok_or_else(|| {
            MatrixError::new(
                StatusCode::BAD_REQUEST,
                "M_INVALID_PARAM",
                format!("no filter {raw}"),
            )
        })
}

#[derive(Debug, Deserialize)]
struct SlidingQuery {
    pos: Option<String>,
    timeout: Option<u64>,
}

/// MSC4186's answer to a `pos` this server does not hold, which a client
/// handles by dropping it and starting the connection over: one the
/// connection retired or expired, one a crash lost, one issued to
/// another device or connection, and the one a client kept from the
/// homeserver this one replaced. Anything else -- a 400 `M_BAD_JSON` -- is
/// an error a client retries with the same `pos`, forever.
fn unknown_pos(identity: &crate::accounts::Identity, conn_id: &str) -> MatrixError {
    tracing::info!(
        user_id = %identity.user_id,
        conn_id,
        "sliding sync pos not held; answering M_UNKNOWN_POS"
    );
    MatrixError::new(
        StatusCode::BAD_REQUEST,
        "M_UNKNOWN_POS",
        "unknown position; start the connection over without `pos`",
    )
}

/// Where a `/sync` resumes from.
///
/// A token another homeserver minted (a client that synced against the
/// server this one replaced) is answered as an initial sync: every room in
/// full, timelines limited, so the client rebuilds rather than retrying a
/// position that no longer exists. See `tokens::Resume`.
fn sync_resume(
    identity: &crate::accounts::Identity,
    since: Option<&str>,
) -> Result<crate::tokens::Resume, MatrixError> {
    let resume = crate::tokens::Sync::resume(since)
        .map_err(|error| MatrixError::bad_json(error.to_string()))?;
    if resume == crate::tokens::Resume::Foreign {
        tracing::info!(
            user_id = %identity.user_id,
            "sync token from another server; answering as an initial sync"
        );
    }
    Ok(resume)
}

/// How long a sliding sync request may wait, in milliseconds: not at all
/// when it changed what it asks for, otherwise the body's timeout before
/// the query's, capped at a minute.
fn sliding_timeout_ms(reconfigured: bool, body: Option<u64>, query: Option<u64>) -> u64 {
    if reconfigured {
        0
    } else {
        body.or(query).unwrap_or(0).min(60_000)
    }
}

/// `POST /_matrix/client/unstable/org.matrix.simplified_msc3575/sync`
///
/// One request on a connection (`sliding.rs` explains them): `pos` names
/// what the connection held when it was answered, the request's parameters
/// merge over the ones it held, and the response sends each room the client
/// does not hold in full (`initial: true`) and each one it does as what
/// changed since the client last held it current.
async fn sliding_sync(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Query(query): axum::extract::Query<SlidingQuery>,
    Json(request): Json<crate::sliding::SlidingRequest>,
) -> Result<axum::response::Response, MatrixError> {
    let key = crate::sliding::ConnectionKey {
        user_id: identity.user_id.clone(),
        device_id: identity.device_id.clone(),
        conn_id: request.conn_id.clone().unwrap_or_default(),
    };
    let previous = match query.pos.as_deref().or(request.pos.as_deref()) {
        Some(pos) => Some(
            state
                .sliding
                .resume(&key, pos, std::time::Instant::now())
                .ok_or_else(|| unknown_pos(&identity, &key.conn_id))?,
        ),
        None => None,
    };
    let params = request
        .params(previous.as_ref().map(|held| &held.params))
        .map_err(MatrixError::bad_json)?;
    let since = previous.as_ref().map(|held| held.stream);

    // A request that changes what it asks for -- a window grown, a room
    // subscribed, a timeline lengthened -- wants the answer to that now, not
    // whenever the next event lands. MSC4186 says so for an expanded
    // timeline, and Element X grows its window one request after another.
    let reconfigured = previous.as_ref().is_some_and(|held| held.params != params);
    let timeout_ms = sliding_timeout_ms(reconfigured, request.timeout, query.timeout);
    // Timed apart from the rest (#625): a request that may wait its
    // timeout on purpose is not latency anybody should be paged about.
    let long_poll = since.is_some() && timeout_ms > 0;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);
    let typing_wakes = params.extensions.typing_config().0.on();
    let to_device_since = request.extensions.to_device.since;
    let msc4538_since = request.extensions.to_device_msc4538.since;
    let txn_id = request.txn_id;
    let identity = std::sync::Arc::new(identity);

    // Everything in an answer is synchronous room work -- for a cold room, a
    // load from the store -- so it runs on the blocking pool, not on one of
    // the handful of async workers the whole server shares (#614).
    //
    // An answer that will be sent, because it has news or because the client
    // is owed one whatever it says, is also written out as JSON there: a
    // window of large rooms is megabytes of it.
    let assemble = |position: u64, owed: bool| {
        let worker_state = state.clone();
        let identity = std::sync::Arc::clone(&identity);
        let previous = previous.clone();
        let params = params.clone();
        let to_device_since = to_device_since.clone();
        let msc4538_since = msc4538_since.clone();
        crate::blocking::offload(
            std::sync::Arc::clone(&state.metrics),
            crate::metrics::BlockingTask::SlidingSync,
            move || {
                let (body, connection, news) = sliding_answer(
                    &worker_state,
                    &identity,
                    SlidingInputs {
                        previous: previous.as_deref(),
                        params,
                        position,
                        to_device_since: to_device_since.as_deref(),
                        msc4538_since: msc4538_since.as_deref(),
                    },
                )?;
                let written = (owed || news)
                    .then(|| serde_json::to_vec(&body))
                    .transpose()
                    .map_err(|error| MatrixError::internal(&error.to_string()))?;
                Ok(written.map(|written| (written, connection)))
            },
        )
    };

    // Long-poll before answering, not after assembling, and until there is
    // news for this connection rather than until the stream moves. The
    // stream is server-global: it moves for another user's to-device
    // message or an event in a room this user is not in, and answering each
    // move hands the client an empty response. matrix-rust-sdk then sleeps a
    // second before its next request, and a room key sent in that second
    // waits it out -- what #781 fixed for classic `/sync` (#705).
    //
    // Before the position: what lands after this and is not in the answer
    // is still there for the wait to find.
    let mut ears = Listening::from_now(&state);
    let mut position = state.rooms.stream_position();
    // Typing moves no position, so a typist who stopped (or whose notice
    // ran out) between the previous answer and this request is not seen by
    // the stream check below. Without this the long poll slept out its
    // timeout while the client still showed the typist (#902).
    let mut typing_moved = typing_wakes
        && previous
            .as_deref()
            .is_some_and(|held| typing_differs(&state.typing, held));
    let (body, connection) = loop {
        // Nothing at all since the connection's position, so there is no
        // answer to assemble to find that out -- unless typing may have
        // changed, which moves no position.
        let quiet = since == Some(position) && !typing_moved;
        let expired = tokio::time::Instant::now() >= deadline;
        if !long_poll || expired || !quiet {
            // The typing extension says whether its rooms changed from what
            // the connection holds, so a typing wake in a room outside its
            // scope answers nothing and the wait goes on.
            if let Some(answer) = assemble(position, !long_poll || expired).await? {
                break answer;
            }
        }
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        let typing = if typing_wakes {
            TypingWakes::ChangesAndExpiry
        } else {
            TypingWakes::Off
        };
        typing_moved = ears.wait(&state, &identity.user_id, typing, left).await;
        position = state.rooms.stream_position();
    };

    let pos = state.sliding.record(
        key,
        connection,
        previous.is_none(),
        std::time::Instant::now(),
    );
    let mut last = json!({ "pos": pos });
    if let Some(txn_id) = txn_id {
        last["txn_id"] = json!(txn_id);
    }
    Ok(mark_long_poll(
        crate::blocking::json_answer(with_members(body, &last)),
        long_poll,
    ))
}

/// The JSON object `object`, written out already, with the members of `more`
/// after its own. `pos` is known only once the connection is recorded, and
/// that waits until the client is known to be still there; reading the
/// written answer again to add it would cost what writing it off the worker
/// saved.
fn with_members(mut object: Vec<u8>, more: &Value) -> Vec<u8> {
    let more = more.to_string();
    // `}` goes, and `{` of the second object with it: a comma joins what is
    // left, unless the first object had nothing in it.
    object.pop();
    if object.len() > 1 {
        object.push(b',');
    }
    object.extend_from_slice(more.trim_start_matches('{').as_bytes());
    object
}

/// Which typing changes end a long poll's wait.
#[derive(Clone, Copy, Debug)]
enum TypingWakes {
    /// None: the client did not ask who is typing.
    Off,
    /// Somebody starts or stops.
    Changes,
    /// That, and a notice that runs out.
    ChangesAndExpiry,
}

/// How far a long poll has heard: what it takes before each read, and
/// waits from when the read found nothing.
struct Listening {
    rooms: crate::wakes::Cursor,
    typing: crate::wakes::Cursor,
}

impl Listening {
    fn from_now(state: &AppState) -> Self {
        Self {
            rooms: state.rooms.wake_cursor(),
            typing: state.typing.cursor(),
        }
    }

    /// Wait for what may be news to `user_id`, or `left`. Returns whether
    /// it was typing that ended the wait. The caller reads after this, and
    /// a further wait starts from here.
    async fn wait(
        &mut self,
        state: &AppState,
        user_id: &str,
        typing: TypingWakes,
        left: std::time::Duration,
    ) -> bool {
        let concerns = |room_id: &str| state.rooms.may_concern(user_id, room_id);
        let typed = async {
            match typing {
                TypingWakes::Off => std::future::pending().await,
                TypingWakes::Changes => state.typing.wait(self.typing, left, concerns).await,
                TypingWakes::ChangesAndExpiry => {
                    state
                        .typing
                        .wait_or_expiry(self.typing, left, concerns)
                        .await;
                }
            }
        };
        let typing_moved = tokio::select! {
            () = state.rooms.wait_for_news(user_id, self.rooms, left) => false,
            () = typed => true,
        };
        self.rooms = state.rooms.wake_cursor();
        // Kept when it was the stream that moved: that alone may be no
        // reason to assemble, and typing that changed meanwhile is.
        if typing_moved {
            self.typing = state.typing.cursor();
        }
        typing_moved
    }
}

/// Tag a sync response that was allowed to long-poll, so the request
/// middleware times it under its own series (#625).
fn mark_long_poll(
    mut response: axum::response::Response,
    long_poll: bool,
) -> axum::response::Response {
    if long_poll {
        response.extensions_mut().insert(crate::metrics::LongPoll);
    }
    response
}

/// How many cold rooms one sliding-sync request loads at once. Bounded:
/// a load is CPU and I/O on cores the rest of the server shares, and four
/// is past the two the production pod has.
const WINDOW_LOAD_PARALLELISM: usize = 4;

/// What [`sliding_answer`] needs beyond the state and the asker, decoded and
/// positioned by the handler.
struct SlidingInputs<'a> {
    /// What the connection held at the request's `pos`; `None` for a
    /// connection starting over.
    previous: Option<&'a crate::sliding::Connection>,
    params: crate::sliding::Params,
    position: u64,
    to_device_since: Option<&'a str>,
    msc4538_since: Option<&'a str>,
}

/// The body of a sliding-sync response, assembled synchronously, without
/// its `pos`; what the connection holds once the client has it; and whether
/// the answer tells the client anything it does not hold: a room, a list
/// count, or an extension's news. With the E2EE extension on and keys held,
/// an event in any of the user's rooms is news too. The one-time-key
/// list counts and one-time-key counts are in every answer, so being there
/// is not news: see [`sliding_extensions`].
#[allow(
    clippy::too_many_lines,
    reason = "one answer: what each part says and what the connection then holds"
)]
fn sliding_answer(
    state: &AppState,
    identity: &crate::accounts::Identity,
    inputs: SlidingInputs<'_>,
) -> Result<
    (
        serde_json::Map<String, Value>,
        crate::sliding::Connection,
        bool,
    ),
    MatrixError,
> {
    let SlidingInputs {
        previous,
        params,
        position,
        to_device_since,
        msc4538_since,
    } = inputs;
    state
        .rooms
        .checkpoint_stream_position(position)
        .map_err(room_error)?;

    // The sorted room list: every joined room, newest activity first. The
    // sort is recomputed per request because it is what the ranges index
    // into, and a stale order would make the client's window show the wrong
    // rooms — the exact bug sliding sync exists to avoid.
    let ordering = std::time::Instant::now();
    let order = sliding_room_order(state, identity, previous, position)?;
    let (ordered, invited, departed) = (&order.ordered, &order.invited, &order.departed);
    state
        .metrics
        .observe_sync_phase(crate::metrics::SyncPhase::SlidingOrder, ordering.elapsed());
    let assembling = std::time::Instant::now();

    // Every room this request may be answered with. A list window can only
    // produce rooms out of `ordered`, which came from the caller's own
    // memberships -- but a *subscription* is an arbitrary room id lifted
    // straight out of the request body, and nothing downstream of here looks
    // at who is asking: `sliding_room_entry` takes an identity and never
    // consults it. Without this set, any account on the server could name any
    // room and be sent its name, its state and its whole timeline.
    let visible: std::collections::HashSet<&str> = ordered
        .iter()
        .map(|(room_id, _)| room_id.as_str())
        .collect();
    let selection = crate::sliding::select(&params, ordered, &visible);
    let held_rooms = previous.map(|held| &held.rooms);
    let kinds = order.kinds();
    let plan = sliding_plan(state, identity, &selection, held_rooms, kinds, position)?;
    let rooms_out = sliding_rooms(state, identity, plan, kinds, previous, position)?;
    let lists_out: serde_json::Map<String, Value> = params
        .lists
        .keys()
        .map(|name| (name.clone(), json!({ "count": ordered.len() })))
        .collect();
    let (extensions, held_current, extension_news) = sliding_extensions(
        state,
        identity,
        &params.extensions,
        &rooms_out,
        ExtensionInputs {
            since: previous.map(|held| held.stream),
            position,
            to_device_since,
            msc4538_since,
            selection: &without_departed(&selection, departed),
            account_selection: &selection,
            invited,
            receipts: previous.map(|held| &held.receipts),
            account_data: previous.map(|held| &held.account_data),
            typing: previous.map(|held| &held.typing),
            known: crate::routes::KnownRooms {
                joined: &order.memberships.joined,
                departed: &order.memberships.departed,
            },
        },
    )?;
    state.metrics.observe_sync_phase(
        crate::metrics::SyncPhase::SlidingAssemble,
        assembling.elapsed(),
    );

    // What the client holds once it has this response. A room it can no
    // longer see is forgotten, so seeing it again -- a rejoin -- starts it
    // over in full; one merely out of view keeps the position it was last
    // current at, so its return is caught up from there.
    let mut rooms: std::collections::HashMap<String, crate::sliding::SentRoom> = held_rooms
        .into_iter()
        .flatten()
        .filter(|(room_id, _)| visible.contains(room_id.as_str()))
        .map(|(room_id, held)| (room_id.clone(), held.clone()))
        .collect();
    for (room_id, config) in &selection.wanted {
        let sent = crate::sliding::SentRoom {
            at: position,
            config: std::sync::Arc::clone(config),
            invite: invited.contains(room_id),
            departed: departed.contains_key(room_id),
        };
        rooms.insert(room_id.clone(), sent);
    }
    // A room the user can no longer see is forgotten here as above; the
    // empty string, the global account data, is no room and is kept.
    let carried = |held: Option<&std::collections::HashMap<String, u64>>, current: Vec<String>| {
        let mut out: std::collections::HashMap<String, u64> = held
            .into_iter()
            .flatten()
            .filter(|(room_id, _)| room_id.is_empty() || visible.contains(room_id.as_str()))
            .map(|(room_id, at)| (room_id.clone(), *at))
            .collect();
        out.extend(current.into_iter().map(|room_id| (room_id, position)));
        out
    };
    let receipts = carried(previous.map(|held| &held.receipts), held_current.receipts);
    let account_data = carried(
        previous.map(|held| &held.account_data),
        held_current.account_data,
    );

    let mut news = previous.is_none_or(|held| held.listed != ordered.len())
        || !rooms_out.is_empty()
        || extension_news.news;
    // Synapse counts its E2EE extension as data whenever the device holds
    // keys, so a wake from any of the user's rooms answers the connection
    // that carries it. matrix-rust-sdk depends on that: it uploads new room
    // keys to the backup after its encryption connection, which has no
    // rooms, processes an answer. Without these answers, a key for the
    // user's own message did not reach the backup before the client stopped
    // (its `test_pinned_events_are_decrypted_after_recovering_*` and
    // `test_permalink_timelines_redecrypt`).
    if let Some(held) = previous
        && !news
        && extension_news.rooms_wake
    {
        news = state
            .rooms
            .any_changed(order.joined(), held.stream, position)
            .map_err(room_error)?;
    }
    let mut body = serde_json::Map::new();
    body.insert("lists".to_owned(), Value::Object(lists_out));
    body.insert("rooms".to_owned(), Value::Object(rooms_out));
    body.insert("extensions".to_owned(), extensions);
    let connection = crate::sliding::Connection {
        stream: position,
        params,
        rooms,
        receipts,
        account_data,
        typing: held_typing(previous, &visible, held_current.typing),
        listed: ordered.len(),
    };
    Ok((body, connection, news))
}

/// Who the connection holds as typing once the client has an answer: what
/// it held, less the rooms it can no longer see, with the typing
/// extension's rooms as they are now. A room nobody is typing in is not
/// held, so the next typist there is news.
fn held_typing(
    previous: Option<&crate::sliding::Connection>,
    visible: &std::collections::HashSet<&str>,
    current: TypingCurrent,
) -> std::collections::HashMap<String, Vec<String>> {
    let mut typing: std::collections::HashMap<String, Vec<String>> = previous
        .map(|held| &held.typing)
        .into_iter()
        .flatten()
        .filter(|(room_id, _)| visible.contains(room_id.as_str()))
        .map(|(room_id, users)| (room_id.clone(), users.clone()))
        .collect();
    for (room_id, users) in current {
        if users.is_empty() {
            typing.remove(&room_id);
        } else {
            typing.insert(room_id, users);
        }
    }
    typing
}

/// Which rooms of the list are not joined ones, and render differently.
#[derive(Clone, Copy)]
struct RoomKinds<'a> {
    /// Invites: stripped state only.
    invited: &'a std::collections::HashSet<String>,
    /// Rooms the user is out of, and how they came to be.
    departed: &'a std::collections::HashMap<String, crate::rooms::Departure>,
}

/// `selection` without the rooms the user is out of, for the extensions:
/// who is typing in a room, or what its receipts say, is not the business
/// of somebody who left it.
fn without_departed(
    selection: &crate::sliding::Selection,
    departed: &std::collections::HashMap<String, crate::rooms::Departure>,
) -> crate::sliding::Selection {
    let kept = |room_id: &String| !departed.contains_key(room_id);
    crate::sliding::Selection {
        windows: selection
            .windows
            .iter()
            .map(|(name, rooms)| {
                (
                    name.clone(),
                    rooms.iter().filter(|room| kept(room)).cloned().collect(),
                )
            })
            .collect(),
        subscribed: selection
            .subscribed
            .iter()
            .filter(|room| kept(room))
            .cloned()
            .collect(),
        wanted: selection
            .wanted
            .iter()
            .filter(|(room_id, _)| kept(room_id))
            .map(|(room_id, config)| (room_id.clone(), std::sync::Arc::clone(config)))
            .collect(),
    }
}

/// One room of a response to render, and how.
type PlannedRoom = (
    String,
    std::sync::Arc<crate::sliding::RoomConfig>,
    crate::sliding::Need,
);

/// The rooms of `selection` this response speaks about. One the client does
/// not hold goes in full; one it does goes if it changed since the client
/// last held it current, or if the client now asks for more of it. Silence
/// about the rest *is* the answer.
///
/// Whether a held room changed is asked once per distinct position the
/// client holds rooms at, which is one question in the common case -- every
/// room in view was current at the previous response -- and only the rooms
/// coming back into view after an absence add more. The question is about
/// the rooms this response could mention and nothing else: asking the
/// server's whole stream would price a client's sliding sync at everyone
/// else's traffic.
fn sliding_plan(
    state: &AppState,
    identity: &crate::accounts::Identity,
    selection: &crate::sliding::Selection,
    held: Option<&std::collections::HashMap<String, crate::sliding::SentRoom>>,
    kinds: RoomKinds<'_>,
    position: u64,
) -> Result<Vec<PlannedRoom>, MatrixError> {
    let RoomKinds { invited, departed } = kinds;
    let needs: Vec<(
        &String,
        &std::sync::Arc<crate::sliding::RoomConfig>,
        crate::sliding::Need,
    )> = selection
        .wanted
        .iter()
        .map(|(room_id, config)| {
            let held = held.and_then(|held| held.get(room_id));
            // An invite the user refused is news about the invite the
            // client holds, not a room to replace it with: Synapse sends
            // the refusal without `initial`.
            let refused = departed.contains_key(room_id) && held.is_some_and(|held| held.invite);
            let mut need =
                crate::sliding::Need::of(held, config, invited.contains(room_id) || refused);
            // A room the client holds as one the user is out of, and that
            // they are back in: in full, from the present, so the rejoin
            // does not hand them what was said while they were out.
            if held.is_some_and(|held| held.departed) && !departed.contains_key(room_id) {
                need = crate::sliding::Need::Initial;
            }
            // A partial-state room whose resync landed after the client
            // last held it (MSC3706) goes again in full: its filled roster
            // was never a timeline event, so only an initial rendering of
            // its state carries it.
            if let crate::sliding::Need::Since { since, .. } = need
                && state.rooms.resynced_between(room_id, since, position)
            {
                need = crate::sliding::Need::Initial;
            }
            (room_id, config, need)
        })
        .collect();
    let mut by_since: std::collections::BTreeMap<u64, Vec<&str>> =
        std::collections::BTreeMap::new();
    for (room_id, _, need) in &needs {
        if let crate::sliding::Need::Since { since, .. } = need {
            by_since.entry(*since).or_default().push(room_id.as_str());
        }
    }
    let mut changed = std::collections::HashSet::new();
    for (since, rooms) in by_since {
        changed.extend(
            state
                .rooms
                .changed_rooms(rooms.iter().copied(), since, position)
                .map_err(room_error)?,
        );
        // A room the reader just read is one whose counts moved for them,
        // event or no event; silence about it would hand back the unread
        // numbers the receipt has just made wrong.
        changed.extend(state.rooms.rooms_read_since(
            &identity.user_id,
            rooms.iter().copied(),
            since,
            position,
        ));
    }
    // A room the user is out of says nothing after their departure, so it
    // changed for them only if the departure itself is news to the client.
    for (room_id, _, need) in &needs {
        if let (Some(departure), crate::sliding::Need::Since { since, .. }) =
            (departed.get(*room_id), need)
            && changed.contains(room_id.as_str())
            && !state
                .rooms
                .in_stream_range(room_id, departure.li, *since, position)
                .map_err(room_error)?
        {
            changed.remove(room_id.as_str());
        }
    }
    Ok(needs
        .into_iter()
        .filter(|(room_id, _, need)| need.forced() || changed.contains(room_id.as_str()))
        .map(|(room_id, config, need)| (room_id.clone(), std::sync::Arc::clone(config), need))
        .collect())
}

/// The `rooms` object: each planned room's entry. `previous` is what the
/// connection held, `None` for a connection starting over, and `position`
/// the stream position this response answers at.
fn sliding_rooms(
    state: &AppState,
    identity: &crate::accounts::Identity,
    plan: Vec<PlannedRoom>,
    kinds: RoomKinds<'_>,
    previous: Option<&crate::sliding::Connection>,
    position: u64,
) -> Result<serde_json::Map<String, Value>, MatrixError> {
    let from = previous.map(|held| held.stream);
    let RoomKinds { invited, departed } = kinds;
    // Every cold room about to be rendered is loaded first, several at once,
    // rather than one after another as the loop below reaches it: after a
    // restart a window of twenty cold rooms costs its slowest load, not the
    // sum of all twenty (#614). Rooms answered silently, and invites (which
    // have no log here to load), are left alone.
    let cold: Vec<String> = plan
        .iter()
        .map(|(room_id, ..)| room_id)
        .filter(|room_id| !invited.contains(*room_id) && !state.rooms.is_resident(room_id))
        .cloned()
        .collect();
    state.rooms.warm_all(&cold, WINDOW_LOAD_PARALLELISM);
    // MSC4186's `is_dm` is the user's `m.direct`, as Synapse reads it: the
    // `is_direct` of a member event is on the invitee's alone.
    let direct = if plan.is_empty() {
        std::collections::HashSet::new()
    } else {
        state
            .account_data
            .get(&identity.user_id, "", "m.direct")
            .map_err(|error| crate::routes::account_data_error(&error))?
            .map(|content| crate::sliding::direct_rooms(&content))
            .unwrap_or_default()
    };
    let mut rooms_out = serde_json::Map::new();
    for (room_id, config, need) in plan {
        let is_dm = direct.contains(&room_id);
        let render = RoomRender {
            room_id: &room_id,
            config: &config,
            need: &need,
            from,
            position,
            is_dm,
        };
        let entry = if invited.contains(&room_id) {
            sliding_invite_entry(state, identity, &room_id, is_dm)?
        } else if let Some(departure) = departed.get(&room_id) {
            sliding_departed_entry(state, identity, &render, departure)?
        } else {
            sliding_room_entry(state, identity, &render)?
        };
        rooms_out.insert(room_id, entry);
    }
    Ok(rooms_out)
}

/// What the extensions say about whether an answer is news.
#[derive(Clone, Copy, Default)]
struct ExtensionNews {
    /// An extension says something the client does not hold.
    news: bool,
    /// The E2EE extension reports one-time or fallback keys, which makes an
    /// event in any of the user's rooms news: see [`sliding_answer`].
    rooms_wake: bool,
}

/// What [`sliding_extensions`] answers from.
#[derive(Clone, Copy)]
struct ExtensionInputs<'a> {
    /// The stream position the connection's previous response answered at.
    since: Option<u64>,
    position: u64,
    /// The to-device extension's token, from the request itself.
    to_device_since: Option<&'a str>,
    /// The same, for MSC4538's extension.
    msc4538_since: Option<&'a str>,
    selection: &'a crate::sliding::Selection,
    /// `selection` with the rooms the user is out of kept in. Account data
    /// is the user's own whatever their membership (MSC4548), so unlike
    /// receipts and typing its extension is not narrowed to the rooms
    /// they are in.
    account_selection: &'a crate::sliding::Selection,
    /// The rooms the user is only invited to. Receipts and typing in them
    /// belong to the members; an invitee sees stripped state and no more.
    invited: &'a std::collections::HashSet<String>,
    /// The receipts the connection holds, by room.
    receipts: Option<&'a std::collections::HashMap<String, u64>>,
    /// The account data the connection holds, by room, `""` for global.
    account_data: Option<&'a std::collections::HashMap<String, u64>>,
    /// Who the connection holds as typing, by room.
    typing: Option<&'a std::collections::HashMap<String, Vec<String>>>,
    /// The user's rooms, as the room order read them.
    known: crate::routes::KnownRooms<'a>,
}

/// What the client holds as of the answer's position once it has it, by
/// extension: the rooms whose receipts it is current to, the rooms (`""`
/// for global) whose account data it is, and who it holds as typing in the
/// typing extension's rooms.
#[derive(Default)]
struct HeldCurrent {
    receipts: Vec<String>,
    account_data: Vec<String>,
    typing: TypingCurrent,
}

/// Who is typing in each room of the typing extension's scope, as the
/// client holds it once it has the answer.
type TypingCurrent = Vec<(String, Vec<String>)>;

/// The `extensions` object of a sliding-sync response, what the client
/// holds as current once it has it, and whether any extension has news
/// since the connection's previous response.
///
/// Each room extension speaks about its own scope (see
/// [`crate::sliding::RoomExtension::scope`]). Receipts and account data
/// bump the stream (`Rooms::mark_receipt`, and the account-data stream
/// marks), and their extensions are incremental: see [`receipts_extension`]
/// and [`account_data_extension`]. Typing has no stream position to ask
/// "since" from, so the connection holds who it last said was typing, and
/// the extension sends the rooms where that changed.
fn sliding_extensions(
    state: &AppState,
    identity: &crate::accounts::Identity,
    extensions: &crate::sliding::Extensions,
    rooms_out: &serde_json::Map<String, Value>,
    inputs: ExtensionInputs<'_>,
) -> Result<(Value, HeldCurrent, ExtensionNews), MatrixError> {
    let ExtensionInputs {
        since,
        position,
        to_device_since,
        msc4538_since,
        selection,
        account_selection,
        invited,
        receipts,
        account_data,
        typing,
        known,
    } = inputs;

    let mut out = serde_json::Map::new();
    let mut current = HeldCurrent::default();
    let mut news = ExtensionNews::default();
    if !extensions.any() {
        return Ok((Value::Object(out), current, news));
    }

    if extensions.to_device.on() {
        let (to_device, delivered) = to_device_extension(
            state,
            identity,
            to_device_since,
            extensions.to_device.limit,
            position,
        )?;
        news.news |= delivered;
        out.insert("to_device".to_owned(), to_device);
    }
    if extensions.to_device_msc4538.on() {
        let (to_device, delivered) = to_device_msc4538_extension(
            state,
            identity,
            msc4538_since,
            extensions.to_device_msc4538.limit.as_ref(),
            position,
        )?;
        news.news |= delivered;
        out.insert("org.matrix.msc4538.to_device".to_owned(), to_device);
    }
    if extensions.e2ee.on() {
        let (e2ee, changed, holds_keys) = e2ee_extension(state, identity, since, position, known)?;
        news.news |= changed;
        news.rooms_wake = holds_keys;
        out.insert("e2ee".to_owned(), e2ee);
    }
    if extensions.account_data.on() {
        let scope = extensions
            .account_data
            .scope(&account_selection.windows, &account_selection.subscribed);
        let (body, any) = account_data_extension(
            state,
            identity,
            &scope,
            account_data,
            position,
            known.joined.len(),
        )?;
        news.news |= any;
        out.insert("account_data".to_owned(), body);
        current.account_data = std::iter::once("")
            .chain(scope)
            .map(str::to_owned)
            .collect();
    }
    if extensions.receipts.on() || extensions.receipts_msc4551.on() {
        // MSC4551's key wins when both are on: one connection holds one
        // receipts position per room, so the two cannot differ in scope.
        let bare = extensions.receipts_msc4551.on();
        let config = if bare {
            &extensions.receipts_msc4551
        } else {
            &extensions.receipts
        };
        let scope = joined_only(
            config.scope(&selection.windows, &selection.subscribed),
            invited,
        );
        let (receipts, any) =
            receipts_extension(state, identity, &scope, receipts, position, rooms_out, bare)?;
        news.news |= any;
        let key = if bare {
            "org.matrix.msc4551.receipts"
        } else {
            "receipts"
        };
        out.insert(key.to_owned(), receipts);
        current.receipts = scope.into_iter().map(str::to_owned).collect();
    }
    if let Some((key, body, held, any)) =
        typing_extension_body(state, extensions, selection, invited, typing)
    {
        news.news |= any;
        current.typing = held;
        out.insert(key.to_owned(), body);
    }

    Ok((Value::Object(out), current, news))
}

/// The typing extension's body, the scope the client then holds, and
/// whether any room changed. A room goes out when who is typing in it
/// differs from what the connection holds, as Synapse sends it: so a
/// room whose last typist stopped goes out once with `user_ids: []`,
/// which is how a client learns to stop showing them (#902), and an
/// unchanged room is not sent again.
fn typing_extension_body(
    state: &AppState,
    extensions: &crate::sliding::Extensions,
    selection: &crate::sliding::Selection,
    invited: &std::collections::HashSet<String>,
    typing: Option<&std::collections::HashMap<String, Vec<String>>>,
) -> Option<(&'static str, Value, TypingCurrent, bool)> {
    let (typing_extension, msc4508) = extensions.typing_config();
    if !typing_extension.on() {
        return None;
    }
    let mut rooms = serde_json::Map::new();
    let mut held = TypingCurrent::new();
    for room_id in joined_only(
        typing_extension.scope(&selection.windows, &selection.subscribed),
        invited,
    ) {
        let users = state.typing.active(room_id);
        let was = typing
            .and_then(|held| held.get(room_id))
            .map_or(&[][..], Vec::as_slice);
        if users != was {
            // MSC4508 dropped the event wrapper: the value is the content.
            let value = if msc4508 {
                json!({ "user_ids": users })
            } else {
                json!({ "type": "m.typing", "content": { "user_ids": users } })
            };
            rooms.insert(room_id.to_owned(), value);
        }
        held.push((room_id.to_owned(), users));
    }
    let any = !rooms.is_empty();
    let key = if msc4508 {
        "org.matrix.msc4508.typing"
    } else {
        "typing"
    };
    Some((key, json!({ "rooms": rooms }), held, any))
}

/// Of an extension's scope, the rooms whose members' activity this user
/// may see: an invite is not a membership.
fn joined_only<'s>(
    scope: std::collections::BTreeSet<&'s str>,
    invited: &std::collections::HashSet<String>,
) -> std::collections::BTreeSet<&'s str> {
    scope
        .into_iter()
        .filter(|room_id| !invited.contains(*room_id))
        .collect()
}

/// Whether typing in a room the connection may speak about differs from
/// what it holds. A cheap, generous check, made before a long poll waits:
/// it looks at the rooms the connection holds rather than the typing
/// extension's exact scope, so it can say yes where the answer then finds
/// no news, but never says no where there is some.
fn typing_differs(typing: &crate::typing::Typing, held: &crate::sliding::Connection) -> bool {
    held.typing
        .iter()
        .any(|(room_id, users)| typing.active(room_id) != *users)
        || typing.rooms_active().into_iter().any(|(room_id, users)| {
            held.rooms.contains_key(&room_id) && held.typing.get(&room_id) != Some(&users)
        })
}

/// The to-device extension: what is pending for this device, acknowledged
/// by the extension's own token rather than by `pos`, and whether there is
/// any. A client that restarts its sliding sync from nothing must not lose
/// the to-device messages it has already decrypted, and one that lost its
/// E2EE state must be able to ask for them again.
fn to_device_extension(
    state: &AppState,
    identity: &crate::accounts::Identity,
    since: Option<&str>,
    limit: Option<usize>,
    position: u64,
) -> Result<(Value, bool), MatrixError> {
    // Another server's to-device token acknowledges nothing here: every
    // pending message is delivered, which is the side to err on.
    let acknowledged = crate::tokens::Sync::resume(since)
        .map_err(|error| MatrixError::bad_json(error.to_string()))?
        .position();
    let (events, delivered_until) = state
        .devices
        .take_pending_until(
            &identity.user_id,
            &identity.device_id,
            acknowledged,
            position,
            // The unprefixed extension never refused a zero `limit`.
            limit.map(|limit| limit.max(1)),
        )
        .map_err(|error| MatrixError::internal(&error.to_string()))?;
    let any = !events.is_empty();
    Ok((
        json!({
            "next_batch": crate::tokens::Sync(delivered_until).to_string(),
            "events": events,
        }),
        any,
    ))
}

/// MSC4538's to-device extension: the same queue and acknowledgement as
/// [`to_device_extension`], answered under `messages`, and strict where
/// that one is lenient. `limit` must be a positive integer, and a `since`
/// this server could not have issued is `M_INVALID_PARAM` rather than a
/// restart from the start of the queue.
fn to_device_msc4538_extension(
    state: &AppState,
    identity: &crate::accounts::Identity,
    since: Option<&str>,
    limit: Option<&Value>,
    position: u64,
) -> Result<(Value, bool), MatrixError> {
    let limit = match limit {
        None | Some(Value::Null) => None,
        Some(value) => match value.as_u64().and_then(|n| usize::try_from(n).ok()) {
            Some(n) if n > 0 => Some(n),
            _ => {
                return Err(MatrixError::bad_json(
                    "limit must be a positive integer".to_owned(),
                ));
            }
        },
    };
    let invalid = || {
        MatrixError::new(
            StatusCode::BAD_REQUEST,
            "M_INVALID_PARAM",
            "since is not a to-device token this server issued",
        )
    };
    let acknowledged = match crate::tokens::Sync::resume(since) {
        Ok(crate::tokens::Resume::Start) => None,
        Ok(crate::tokens::Resume::From(at)) if at <= position => Some(at),
        Ok(_) | Err(_) => return Err(invalid()),
    };
    let (messages, delivered_until) = state
        .devices
        .take_pending_until(
            &identity.user_id,
            &identity.device_id,
            acknowledged,
            position,
            Some(limit.unwrap_or(100)),
        )
        .map_err(|error| MatrixError::internal(&error.to_string()))?;
    let any = !messages.is_empty();
    Ok((
        json!({
            "next_batch": crate::tokens::Sync(delivered_until).to_string(),
            "messages": messages,
        }),
        any,
    ))
}

/// The E2EE extension: the same three things classic sync carries at the
/// top level, for the same reasons; whether a device list changed; and
/// whether the device holds one-time or fallback keys. The key counts are
/// in every answer, so they are not news on their own.
fn e2ee_extension(
    state: &AppState,
    identity: &crate::accounts::Identity,
    since: Option<u64>,
    position: u64,
    known: crate::routes::KnownRooms<'_>,
) -> Result<(Value, bool, bool), MatrixError> {
    let updates = match since {
        Some(since) => Some(device_list_updates(
            state,
            identity,
            since,
            position,
            Some(known),
        )?),
        None => None,
    };
    let key_counts = state
        .devices
        .one_time_key_counts(&identity.user_id, &identity.device_id)
        .map_err(|error| MatrixError::internal(&error.to_string()))?;
    let unused_fallback = state
        .devices
        .unused_fallback_algorithms(&identity.user_id, &identity.device_id)
        .map_err(|error| MatrixError::internal(&error.to_string()))?;
    let any = updates.as_ref().is_some_and(|updates| !updates.is_empty());
    let holds_keys = !unused_fallback.is_empty()
        || key_counts
            .values()
            .any(|count| count.as_u64().is_some_and(|count| count > 0));
    let mut body = json!({
        "device_one_time_keys_count": key_counts,
        "device_unused_fallback_key_types": unused_fallback,
    });
    // MSC4543: a response to a request without `pos` carries no
    // `device_lists`. The client has no earlier list to amend, and a window
    // from the start of the stream would only be a long superset to ignore.
    if let Some(updates) = updates {
        body["device_lists"] = json!({ "changed": updates.changed, "left": updates.left });
    }
    Ok((body, any, holds_keys))
}

/// How many of a user's account-data marks can be read in the time one room's
/// account data is asked for; a user has about one mark for each room, the
/// fully-read marker.
const ACCOUNT_DATA_MARKS_PER_SCAN: usize = 8;

/// The account-data extension, and whether it says anything: the global
/// events, and each room in scope that has any.
///
/// Incremental once the connection holds them, as Synapse sends it (#903):
/// sending every event in every answer cost bandwidth, and the client
/// processed its DMs and push rules again on each one. The global events,
/// or a room's, that the connection does not hold -- its first answer, or
/// the first time a room is in the extension's scope -- go in full: so a
/// room coming into view is not left without its tags, which is what
/// sending a scope's worth every time was for. After that, the types that
/// changed since the client was last current for them, which for a room
/// back in scope after an absence is further back than the previous answer.
fn account_data_extension(
    state: &AppState,
    identity: &crate::accounts::Identity,
    scope: &std::collections::BTreeSet<&str>,
    held: Option<&std::collections::HashMap<String, u64>>,
    position: u64,
    joined: usize,
) -> Result<(Value, bool), MatrixError> {
    let held_since = |room_id: &str| held.and_then(|held| held.get(room_id)).copied();
    let global = sync_account_data(state, identity, None, held_since(""), position)?;
    // A client that grows its window to the whole list asks about every
    // room it has, each of them a scan. The user's stream marks say in one
    // scan which rooms changed since the oldest position any of these is
    // held at. They are all the user's marks, so a window of a few rooms
    // in a large account is cheaper asked room by room.
    let held_at: Vec<u64> = scope.iter().filter_map(|room| held_since(room)).collect();
    let moved = match held_at.iter().min() {
        Some(&oldest) if held_at.len().saturating_mul(ACCOUNT_DATA_MARKS_PER_SCAN) >= joined => {
            Some(
                state
                    .account_data
                    .rooms_changed_between(&identity.user_id, oldest, position)
                    .map_err(|error| account_data_error(&error))?,
            )
        }
        _ => None,
    };
    let mut rooms = serde_json::Map::new();
    for &room_id in scope {
        if held_since(room_id).is_some()
            && moved.as_ref().is_some_and(|moved| !moved.contains(room_id))
        {
            continue;
        }
        let data = state
            .account_data
            .between(&identity.user_id, room_id, held_since(room_id), position)
            .map_err(|error| account_data_error(&error))?;
        if !data.is_empty() {
            rooms.insert(room_id.to_owned(), Value::Array(data));
        }
    }
    let any = !global.is_empty() || !rooms.is_empty();
    Ok((json!({ "global": global, "rooms": rooms }), any))
}

/// The receipts extension: one `m.receipt` event per room in scope that has
/// any, keyed by event then by type then by reader, as the spec shapes it.
/// A private receipt (and the `m.fully_read` marker) is shown to its owner
/// and nobody else. Receipts from other servers are in the same rows.
///
/// Incremental once the connection holds a room's receipts (#624): with
/// federated readers a large room holds a receipt per member, and resending
/// every one of them on every request priced each long-poll at the room's
/// size. A room whose receipts the connection does not hold -- the first
/// request, or the first time the room is in the extension's scope -- gets
/// the caller's own receipts and the newest
/// [`crate::receipts::MAX_INITIAL_RECEIPTS`] of everyone else's; after
/// that, the receipts of readers who moved since the client was last
/// current for that room, which for a room back in scope after an absence
/// is further back than the previous request.
///
/// MSC4551 changes the first answer: a room new to the scope gets the
/// caller's own receipts and everyone's on the events of the timeline this
/// response carries for it, and a room whose entry is `initial` or
/// `expanded_timeline` gets those timeline receipts on top of any change.
/// `bare` is that proposal's key: the room's value is the content map alone.
fn receipts_extension(
    state: &AppState,
    identity: &crate::accounts::Identity,
    scope: &std::collections::BTreeSet<&str>,
    held: Option<&std::collections::HashMap<String, u64>>,
    position: u64,
    rooms_out: &serde_json::Map<String, Value>,
    bare: bool,
) -> Result<(Value, bool), MatrixError> {
    let mut by_since: std::collections::BTreeMap<u64, Vec<&str>> =
        std::collections::BTreeMap::new();
    for &room_id in scope {
        if let Some(&since) = held.and_then(|held| held.get(room_id)) {
            by_since.entry(since).or_default().push(room_id);
        }
    }
    let mut moved = std::collections::HashMap::new();
    for (since, rooms) in by_since {
        moved.extend(state.rooms.receipt_readers_since(rooms, since, position));
    }
    let mut rooms = serde_json::Map::new();
    for &room_id in scope {
        let entry = rooms_out.get(room_id);
        let timeline: std::collections::HashSet<&str> = entry
            .and_then(|entry| entry.get("timeline"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|event| event.get("event_id").and_then(Value::as_str))
            .collect();
        let resent = entry.is_some_and(|entry| {
            ["initial", "expanded_timeline"]
                .iter()
                .any(|flag| entry.get(flag).and_then(Value::as_bool) == Some(true))
        });
        let rows = if held.is_some_and(|held| held.contains_key(room_id)) {
            let mut rows = match moved.get(room_id) {
                Some(readers) => readers_receipts(state, room_id, readers)?,
                None => Vec::new(),
            };
            if resent && !timeline.is_empty() {
                rows.extend(crate::receipts::only_on(
                    state.rooms.room_receipts(room_id).map_err(room_error)?,
                    &timeline,
                ));
            }
            rows
        } else {
            crate::receipts::on_timeline(
                state.rooms.room_receipts(room_id).map_err(room_error)?,
                &identity.user_id,
                &timeline,
            )
        };
        let content = crate::receipts::event_content(rows, &identity.user_id);
        if !content.is_empty() {
            let value = if bare {
                Value::Object(content)
            } else {
                json!({ "type": "m.receipt", "content": content })
            };
            rooms.insert(room_id.to_owned(), value);
        }
    }
    let any = !rooms.is_empty();
    Ok((json!({ "rooms": rooms }), any))
}

/// The sorted room list, and which of its rooms are not joined ones.
struct SlidingRoomOrder {
    /// Every room in the list, newest first, with its recency.
    ordered: Vec<(String, i64)>,
    /// The invites among them.
    invited: std::collections::HashSet<String>,
    /// The rooms among them the user is out of, and how they came to be.
    departed: std::collections::HashMap<String, crate::rooms::Departure>,
    /// Every room the user has a membership in, in the list or not: one
    /// read of the index for everything the answer asks of it.
    memberships: crate::rooms::Memberships,
}

impl SlidingRoomOrder {
    /// The rooms of the list the user is joined to.
    fn joined(&self) -> impl Iterator<Item = &str> {
        self.ordered
            .iter()
            .map(|(room_id, _)| room_id.as_str())
            .filter(|room_id| {
                !self.invited.contains(*room_id) && !self.departed.contains_key(*room_id)
            })
    }

    fn kinds(&self) -> RoomKinds<'_> {
        RoomKinds {
            invited: &self.invited,
            departed: &self.departed,
        }
    }
}

/// The sorted room list: every joined room, every invite and the rooms the
/// user is out of that MSC4186 lists, newest activity first. Recomputed per
/// request because it is what the ranges index into, and a stale order
/// would make the client's window show the wrong rooms -- the exact bug
/// sliding sync exists to avoid. Which rooms are invites and which the
/// user is out of comes back too: those entries render differently.
fn sliding_room_order(
    state: &AppState,
    identity: &crate::accounts::Identity,
    previous: Option<&crate::sliding::Connection>,
    position: u64,
) -> Result<SlidingRoomOrder, MatrixError> {
    let memberships = state
        .rooms
        .memberships(&identity.user_id)
        .map_err(room_error)?;
    // Invites are rooms in the list too (MSC4186), or a client has no way
    // to show one: there is no separate section, the way classic sync has.
    // The entry differs -- stripped state, no timeline -- so which rooms
    // are invites is remembered for the render below.
    let mut invited: std::collections::HashSet<String> =
        memberships.invited.iter().cloned().collect();
    // MSC4380: blocked invites are not served over MSC4186 either. Checked
    // only when there are invites, to keep the read budget flat.
    if !invited.is_empty() && state.account_data.invites_blocked(&identity.user_id) {
        invited.clear();
    }
    drop_ignored_invites(state, &identity.user_id, &mut invited);
    let mut ordered: Vec<(String, i64)> =
        Vec::with_capacity(memberships.joined.len() + invited.len());
    let activities = state
        .rooms
        .last_activities(&memberships.joined)
        .map_err(room_error)?;
    ordered.extend(memberships.joined.iter().cloned().zip(activities));
    for room_id in &invited {
        // A room this server holds has a newest event to date the invite
        // by. One it does not (a federated invite, no log here) is dated
        // now: the invite is the newest thing the invitee knows of it.
        let activity = state
            .rooms
            .last_activity(room_id)
            .unwrap_or_else(|_| now_ms());
        ordered.push((room_id.clone(), activity));
    }
    let departed = sliding_departed(state, identity, &memberships.departed, previous, position)?;
    for (room_id, departure) in &departed {
        // MSC4186 dates a room the user is out of by when they went, and
        // Synapse sorts it by that event's position.
        ordered.push((room_id.clone(), departure.ts));
    }
    ordered.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    Ok(SlidingRoomOrder {
        ordered,
        invited,
        departed,
        memberships,
    })
}

/// The rooms `identity` is out of that the list holds (MSC4186): one they
/// were kicked or banned from, which stays because they may not have seen
/// it happen; and one they left themselves (or an invite they refused),
/// only on a connection that holds it and only until it has been told of
/// the departure. Synapse does the same: a self-leave is listed when it is
/// newer than the connection's previous response. A room the user forgot
/// is never listed.
fn sliding_departed(
    state: &AppState,
    identity: &crate::accounts::Identity,
    rooms: &[String],
    previous: Option<&crate::sliding::Connection>,
    position: u64,
) -> Result<std::collections::HashMap<String, crate::rooms::Departure>, MatrixError> {
    let mut departed = std::collections::HashMap::new();
    for room_id in rooms {
        let Some(departure) = state
            .rooms
            .departure_of(&identity.user_id, room_id)
            .map_err(room_error)?
        else {
            continue;
        };
        let news = match previous {
            Some(held) if held.rooms.contains_key(room_id) => state
                .rooms
                .in_stream_range(room_id, departure.li, held.stream, position)
                .map_err(room_error)?,
            _ => false,
        };
        if !(news || departure.listed_for_good())
            || state
                .rooms
                .is_forgotten(&identity.user_id, room_id)
                .map_err(room_error)?
        {
            continue;
        }
        departed.insert(room_id.clone(), departure);
    }
    Ok(departed)
}

/// Milliseconds since the epoch, for dating what has no event to date it.
fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since_epoch| {
            i64::try_from(since_epoch.as_millis()).unwrap_or(i64::MAX)
        })
}

/// The `rooms` entry for a room the asker is invited to: the stripped state
/// an invite is rendered from, and nothing an invitee is not yet entitled
/// to -- no timeline, no counts. Always `initial`, since there is nothing
/// incremental about an invite; and the name and heroes come from the
/// stripped events themselves, which is all the client would have had.
fn sliding_invite_entry(
    state: &AppState,
    identity: &crate::accounts::Identity,
    room_id: &str,
    is_dm: bool,
) -> Result<Value, MatrixError> {
    let events = state
        .rooms
        .stripped_state(room_id, &identity.user_id)
        .map_err(room_error)?;
    let mut entry = serde_json::Map::new();
    let name = events
        .iter()
        .find(|event| event["type"] == "m.room.name")
        .and_then(|event| crate::sliding::room_name(&event["content"]));
    if let Some(name) = name {
        entry.insert("name".to_owned(), json!(name));
    } else {
        // Only a room with no name is named by its heroes (MSC4186).
        let heroes: Vec<Value> = events
            .iter()
            .filter(|event| {
                event["type"] == "m.room.member"
                    && event["state_key"] != json!(identity.user_id)
                    && event["content"]["membership"] == "join"
            })
            .filter_map(|event| {
                Some(crate::sliding::hero_entry(
                    event["state_key"].as_str()?,
                    event["content"]["displayname"].as_str(),
                    event["content"]["avatar_url"].as_str(),
                ))
            })
            .take(5)
            .collect();
        if !heroes.is_empty() {
            entry.insert("heroes".to_owned(), Value::Array(heroes));
        }
    }
    // The avatar a row shows for the invite, from the stripped state as the
    // name is: Synapse sends it, and a client otherwise has to dig it out of
    // `invite_state` itself.
    if let Some(avatar) = events
        .iter()
        .find(|event| event["type"] == "m.room.avatar")
        .and_then(|event| event["content"]["url"].as_str())
        .filter(|url| !url.is_empty())
    {
        entry.insert("avatar".to_owned(), json!(avatar));
    }
    if is_dm {
        entry.insert("is_dm".to_owned(), json!(true));
    }
    entry.insert("invite_state".to_owned(), Value::Array(events));
    entry.insert(
        "bump_stamp".to_owned(),
        json!(
            state
                .rooms
                .last_activity(room_id)
                .unwrap_or_else(|_| now_ms())
        ),
    );
    entry.insert("initial".to_owned(), json!(true));
    Ok(Value::Object(entry))
}

/// `required_state` with `$LAZY` (MSC4186's lazy-loaded members) made
/// concrete: the member events of whoever sent something in `window`,
/// which is what a client needs to render that timeline -- the sender
/// names and avatars -- and nothing more. Expanded before either state
/// path runs so neither need know about it. A window with no senders
/// wants no members.
fn lazy_members_expanded(
    required_state: &[(String, String)],
    window: &[Value],
) -> Vec<(String, String)> {
    let senders: std::collections::BTreeSet<&str> = window
        .iter()
        .filter_map(|event| event["sender"].as_str())
        .collect();
    required_state
        .iter()
        .flat_map(|(event_type, state_key)| {
            if state_key == "$LAZY" {
                senders
                    .iter()
                    .map(|sender| (event_type.clone(), (*sender).to_owned()))
                    .collect::<Vec<_>>()
            } else {
                vec![(event_type.clone(), state_key.clone())]
            }
        })
        .collect()
}

fn sliding_required_state(
    state: &AppState,
    identity: &crate::accounts::Identity,
    room_id: &str,
    required_state: &[(String, String)],
) -> Result<Vec<Value>, MatrixError> {
    // A wildcard has to be answered by looking at everything; a list of
    // named keys does not. Element X asks for a handful of concrete keys
    // and gets sent the whole room state to filter down — a stored-body
    // read and a JSON parse per state event, per room in the window, per
    // request, to return three of them.
    let concrete = !required_state.is_empty()
        && required_state
            .iter()
            .all(|(event_type, state_key)| event_type != "*" && state_key != "*");
    let state_events: Vec<Value> = if required_state.is_empty() {
        Vec::new()
    } else if concrete {
        // Deduplicated, because state is a map and the wildcard path reads
        // it as one: a client that names `m.room.name` twice must not be
        // sent the event twice merely because it asked twice.
        let mut seen = std::collections::HashSet::new();
        required_state
            .iter()
            .filter_map(|(event_type, state_key)| {
                let key = if state_key == "$ME" {
                    identity.user_id.as_str()
                } else {
                    state_key.as_str()
                };
                if !seen.insert((event_type.as_str(), key)) {
                    return None;
                }
                // Absent state is absent, not an error: a room with no
                // name simply has no m.room.name to send.
                state.rooms.state_event_full(room_id, event_type, key).ok()
            })
            .collect()
    } else {
        state
            .rooms
            .state(room_id)
            .map_err(room_error)?
            .into_iter()
            .filter(|event| {
                let event_type = event["type"].as_str().unwrap_or_default();
                let state_key = event["state_key"].as_str().unwrap_or_default();
                crate::sliding::wants_state(
                    required_state,
                    &identity.user_id,
                    event_type,
                    state_key,
                )
            })
            .collect()
    };
    // Unpruned for an erased sender, as Synapse serves room state.
    Ok(state_events)
}

/// One room entry to render: which room, with what config, how the client
/// holds it, the stream position of the connection's previous response
/// (`None` for a connection starting over), the one this response answers
/// at, and whether the user's `m.direct` names the room.
struct RoomRender<'a> {
    room_id: &'a str,
    config: &'a crate::sliding::RoomConfig,
    need: &'a crate::sliding::Need,
    from: Option<u64>,
    position: u64,
    is_dm: bool,
}

/// What a room's range since the client last held it current holds.
struct HeldRange {
    /// The ID of every event in the range -- what tells changed state from
    /// state the client already has.
    ids: std::collections::HashSet<String>,
    /// The range holds a membership event.
    members_changed: bool,
}

/// A room entry's timeline, and for a room the client holds, what happened
/// to the room since it last held it current.
fn sliding_timeline(
    state: &AppState,
    identity: &crate::accounts::Identity,
    render: &RoomRender<'_>,
) -> Result<(crate::sliding::Timeline, Option<HeldRange>), MatrixError> {
    let RoomRender {
        room_id,
        config,
        need,
        from,
        position,
        ..
    } = *render;
    let limit = config.timeline_limit.min(50);
    let tail = || {
        if limit == 0 {
            return Ok((Vec::new(), false, None));
        }
        // The tail is what the member may read: under `joined` or
        // `invited` visibility the newest events can predate their join.
        // A caller with no way in is sent no tail rather than an error.
        let scope = match state.rooms.read_scope(&identity.user_id, room_id) {
            Ok(scope) => scope,
            Err(crate::rooms::RoomError::Forbidden(_)) => {
                crate::rooms::ReadScope::Within(Vec::new())
            }
            Err(error) => return Err(room_error(error)),
        };
        state
            .rooms
            .timeline_tail_for_preview(room_id, limit, &scope)
            .map_err(room_error)
    };
    let mut expanded = false;
    let mut changed_ids = None;
    let (events, limited, prev_batch) = match need {
        crate::sliding::Need::Initial => tail()?,
        crate::sliding::Need::Since {
            since,
            expanded_timeline,
            ..
        } => {
            // An expanded timeline is the tail at the new limit, so the
            // range is read for its IDs alone, no bodies.
            let delta_limit = if *expanded_timeline { 0 } else { limit };
            let delta = state
                .rooms
                .room_delta(room_id, *since, position, delta_limit)
                .map_err(room_error)?;
            changed_ids = Some(HeldRange {
                ids: delta.event_ids,
                members_changed: delta.members_changed,
            });
            if *expanded_timeline {
                expanded = true;
                tail()?
            } else {
                (delta.events, delta.limited, delta.prev_batch)
            }
        }
    };
    let mut events = state
        .rooms
        .prune_erased_events(&identity.user_id, room_id, events)
        .map_err(room_error)?;
    if !events.is_empty() {
        state
            .account_data
            .ignored_users(&identity.user_id)
            .strip(&mut events);
    }
    state
        .rooms
        .mark_sticky_events(room_id, &mut events)
        .map_err(room_error)?;
    // MSC4186 `num_live`: the window's newest events that are new since the
    // connection's previous response. A client rings for a mention by it,
    // and cannot tell from `initial` alone: a room that moves into view
    // because of a mention arrives `initial` with older events around it.
    // Synapse counts none on a connection starting over, as nothing came
    // before it to be new since.
    let num_live = if limit == 0 {
        None
    } else {
        Some(match (from, need) {
            (None, _) => 0,
            // The window is the room's events since the client held it, and
            // it held it no earlier than the previous response: every one
            // of them is new.
            (
                Some(from),
                crate::sliding::Need::Since {
                    since,
                    expanded_timeline: false,
                    ..
                },
            ) if *since >= from => events.len(),
            (Some(from), _) => {
                let live = state
                    .rooms
                    .event_ids_between(room_id, from, position)
                    .map_err(room_error)?;
                crate::sliding::live_tail(&events, &live)
            }
        })
    };
    let timeline = crate::sliding::Timeline {
        events: events
            .into_iter()
            .map(|event| with_transaction_id(state, identity, event))
            .collect(),
        limited,
        prev_batch: prev_batch.map(|li| crate::tokens::Pagination(li).to_string()),
        expanded,
        num_live,
    };
    Ok((timeline, changed_ids))
}

/// The `required_state` of a room the client already holds: the state it
/// asks for whose event is among `changed_ids` (it changed since), the state
/// it asks for now and did not before (`widened`), and the members of the
/// window's senders (`$LAZY`) -- a sender new to this client may have
/// joined long before the window, so their member event is not "changed",
/// and a client rendering the window needs it all the same.
fn sliding_state_delta(
    state: &AppState,
    identity: &crate::accounts::Identity,
    room_id: &str,
    (config, widened): (&crate::sliding::RoomConfig, &[(String, String)]),
    window: &[Value],
    changed_ids: &std::collections::HashSet<String>,
) -> Result<Vec<Value>, MatrixError> {
    let (lazy, eager): (Vec<_>, Vec<_>) = config
        .required_state
        .iter()
        .cloned()
        .partition(|(_, state_key)| state_key == "$LAZY");
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut keep = |event: Value, out: &mut Vec<Value>| {
        if let Some(event_id) = event["event_id"].as_str()
            && seen.insert(event_id.to_owned())
        {
            out.push(event);
        }
    };
    if !changed_ids.is_empty() && !eager.is_empty() {
        for event in sliding_required_state(state, identity, room_id, &eager)? {
            if event["event_id"]
                .as_str()
                .is_some_and(|event_id| changed_ids.contains(event_id))
            {
                keep(event, &mut out);
            }
        }
    }
    let mut always = lazy;
    always.extend(widened.iter().cloned());
    let always = lazy_members_expanded(&always, window);
    if !always.is_empty() {
        for event in sliding_required_state(state, identity, room_id, &always)? {
            keep(event, &mut out);
        }
    }
    Ok(out)
}

/// The `required_state` of a room the user is out of, from `as_left`, its
/// state at the departure. A client that holds the room is sent what
/// changed since it last held it, up to the departure; one that does not,
/// all it asks for.
fn sliding_departed_state(
    state: &AppState,
    identity: &crate::accounts::Identity,
    room: &RoomRender<'_>,
    as_left: Vec<Value>,
    window: &[Value],
) -> Result<Vec<Value>, MatrixError> {
    let wanted = lazy_members_expanded(&room.config.required_state, window);
    let changed = match room.need {
        crate::sliding::Need::Since { since, widened, .. } if widened.is_empty() => Some(
            state
                .rooms
                .room_delta(room.room_id, *since, room.position, 0)
                .map_err(room_error)?
                .event_ids,
        ),
        _ => None,
    };
    Ok(as_left
        .into_iter()
        .filter(|event| {
            crate::sliding::wants_state(
                &wanted,
                &identity.user_id,
                event["type"].as_str().unwrap_or_default(),
                event["state_key"].as_str().unwrap_or_default(),
            )
        })
        .filter(|event| {
            changed.as_ref().is_none_or(|changed| {
                event["event_id"]
                    .as_str()
                    .is_some_and(|event_id| changed.contains(event_id))
            })
        })
        .collect())
}

/// The `rooms` entry for a room the user is out of: its timeline and state
/// as they stood at the departure, with the departure itself last in the
/// timeline. That event is what tells a client the user is out; without
/// it the room stayed joined in Element X for good (#898).
///
/// No heroes or member counts, as Synapse sends none for a room the user
/// is not in, and no unread counts to badge it with.
fn sliding_departed_entry(
    state: &AppState,
    identity: &crate::accounts::Identity,
    room: &RoomRender<'_>,
    departure: &crate::rooms::Departure,
) -> Result<Value, MatrixError> {
    let room_id = room.room_id;
    let (since, expanded) = match room.need {
        crate::sliding::Need::Since {
            since,
            expanded_timeline,
            ..
        } => ((!*expanded_timeline).then_some(*since), *expanded_timeline),
        crate::sliding::Need::Initial => (None, false),
    };
    let limit = room.config.timeline_limit.min(50);
    let (events, limited, prev_batch) = if limit == 0 {
        (Vec::new(), false, None)
    } else {
        state
            .rooms
            .departed_window(
                &identity.user_id,
                room_id,
                departure,
                since,
                room.position,
                limit,
            )
            .map_err(room_error)?
    };
    let mut events = state
        .rooms
        .prune_erased_events(&identity.user_id, room_id, events)
        .map_err(room_error)?;
    if !events.is_empty() {
        state
            .account_data
            .ignored_users(&identity.user_id)
            .strip(&mut events);
    }
    state
        .rooms
        .mark_sticky_events(room_id, &mut events)
        .map_err(room_error)?;
    let as_left = state
        .rooms
        .departed_state(&identity.user_id, room_id, departure)
        .map_err(room_error)?;
    let content = |event_type: &str| {
        as_left
            .iter()
            .find(|event| event["type"] == event_type && event["state_key"] == "")
            .map(|event| event["content"].clone())
    };
    let name =
        content("m.room.name").and_then(|content| content["name"].as_str().map(str::to_owned));
    let avatar =
        content("m.room.avatar").and_then(|content| content["url"].as_str().map(str::to_owned));
    let required_state = sliding_departed_state(state, identity, room, as_left, &events)?;
    let mut entry = crate::sliding::room_entry(
        crate::sliding::Summary {
            name,
            avatar,
            joined_count: Some(0),
            invited_count: Some(0),
            heroes: Vec::new(),
            bump_stamp: Some(departure.ts),
            is_dm: false,
        },
        required_state,
        crate::sliding::Timeline {
            events: events
                .into_iter()
                .map(|event| with_transaction_id(state, identity, event))
                .collect(),
            limited,
            prev_batch: prev_batch.map(|li| crate::tokens::Pagination(li).to_string()),
            expanded,
            // Left out, as for no timeline: a room the user is out of has no
            // live events for them.
            num_live: None,
        },
        crate::sliding::Counts {
            notification_count: 0,
            highlight_count: 0,
        },
        *room.need == crate::sliding::Need::Initial,
    );
    if let Value::Object(fields) = &mut entry {
        fields.remove("joined_count");
        fields.remove("invited_count");
    }
    Ok(entry)
}

fn sliding_room_entry(
    state: &AppState,
    identity: &crate::accounts::Identity,
    room: &RoomRender<'_>,
) -> Result<Value, MatrixError> {
    let room_id = room.room_id;
    let name = state
        .rooms
        .state_event_unscoped(room_id, "m.room.name", "")
        .ok()
        .and_then(|content| crate::sliding::room_name(&content));
    let (timeline, held_range) = sliding_timeline(state, identity, room)?;
    let state_events = if let (crate::sliding::Need::Since { widened, .. }, Some(range)) =
        (room.need, &held_range)
    {
        sliding_state_delta(
            state,
            identity,
            room_id,
            (room.config, widened),
            &timeline.events,
            &range.ids,
        )?
    } else {
        let required_state = lazy_members_expanded(&room.config.required_state, &timeline.events);
        sliding_required_state(state, identity, room_id, &required_state)?
    };
    let roster = state.rooms.roster(room_id).map_err(room_error)?;
    // A room the client holds is told only what changed in the range since
    // (Synapse does the same): a name or avatar whose event is in it, counts
    // after a membership event, heroes for an unnamed room after a
    // membership or name change, and a bump_stamp when an event is in it.
    // A room sent in full carries all of it.
    let changed = |event_type: &str| match &held_range {
        None => true,
        Some(range) => state
            .rooms
            .state_event_full(room_id, event_type, "")
            .ok()
            .and_then(|event| event["event_id"].as_str().map(str::to_owned))
            .is_some_and(|event_id| range.ids.contains(&event_id)),
    };
    let name_changed = changed("m.room.name");
    let avatar_changed = changed("m.room.avatar");
    let members_changed = held_range
        .as_ref()
        .is_none_or(|range| range.members_changed);
    let has_events = held_range
        .as_ref()
        .is_none_or(|range| !range.ids.is_empty());
    let avatar = if avatar_changed {
        state
            .rooms
            .state_event_unscoped(room_id, "m.room.avatar", "")
            .ok()
            .and_then(|content| content["url"].as_str().map(str::to_owned))
    } else {
        None
    };
    let heroes = if name.is_none() && (members_changed || name_changed) {
        crate::sliding::heroes(&roster.heroes, &identity.user_id)
    } else {
        Vec::new()
    };
    let bump_stamp = if has_events {
        Some(state.rooms.bump_stamp(room_id).map_err(room_error)?)
    } else {
        None
    };
    let unread = state
        .rooms
        .unread(room_id, &identity.user_id)
        .map_err(room_error)?;
    let badge = badge(state, identity, room_id, &unread)?;
    Ok(crate::sliding::room_entry(
        crate::sliding::Summary {
            name: name.filter(|_| name_changed),
            avatar,
            joined_count: members_changed.then_some(roster.joined.len()),
            invited_count: members_changed.then_some(roster.invited.len()),
            heroes,
            bump_stamp,
            is_dm: room.is_dm,
        },
        state_events,
        timeline,
        crate::sliding::Counts {
            notification_count: badge.notification_count,
            highlight_count: badge.highlight_count,
        },
        *room.need == crate::sliding::Need::Initial,
    ))
}

/// The asker and everyone joined to a room the asker is joined to: the
/// widest device-list change set the asker may be told about, for a sync
/// that resumes from another server's token (`tokens::Resume::Foreign`).
fn everyone_sharing_a_room(
    state: &AppState,
    identity: &crate::accounts::Identity,
) -> Result<Vec<String>, MatrixError> {
    let mut everyone = std::collections::BTreeSet::new();
    everyone.insert(identity.user_id.clone());
    for room_id in state.rooms.joined(&identity.user_id).map_err(room_error)? {
        everyone.extend(
            state
                .rooms
                .joined_member_ids(&room_id)
                .map_err(room_error)?
                .iter()
                .cloned(),
        );
    }
    Ok(everyone.into_iter().collect())
}

/// The E2EE sections of a `/sync` response, fetched before assembly.
///
/// To-device messages come first and destructively (`since` acknowledges the
/// previous batch — devices.rs explains the shared-counter protocol), so a
/// crash after this point re-delivers rather than loses. Device-list changes
/// are a diff and so exist only for an incremental sync — an initial sync's
/// client queries every key it cares about anyway. Their window is capped at
/// this response's own token so a change landing mid-assembly is reported by
/// the sync that owns it, exactly once.
#[allow(clippy::type_complexity)]
fn sync_device_sections(
    state: &AppState,
    identity: &crate::accounts::Identity,
    resume: crate::tokens::Resume,
    next_batch: u64,
    known: crate::routes::KnownRooms<'_>,
) -> Result<
    (
        Vec<Value>,
        DeviceListUpdates,
        serde_json::Map<String, Value>,
        Vec<String>,
    ),
    MatrixError,
> {
    let to_device = state
        .devices
        .take_pending_until(
            &identity.user_id,
            &identity.device_id,
            resume.position(),
            next_batch,
            None,
        )
        .map_err(|error| MatrixError::internal(&error.to_string()))?
        .0;
    let device_changes = match resume {
        crate::tokens::Resume::From(since) => {
            device_list_updates(state, identity, since, next_batch, Some(known))?
        }
        crate::tokens::Resume::Start => DeviceListUpdates::default(),
        // The client believes this is an incremental sync, so it will not
        // re-query keys the way a fresh login does. Device changes made on
        // the old server between its last sync and the switch are in a
        // stream this server never saw; naming everyone it shares a room
        // with makes it re-query them, rather than encrypt to a stale list.
        crate::tokens::Resume::Foreign => DeviceListUpdates {
            changed: everyone_sharing_a_room(state, identity)?,
            left: Vec::new(),
        },
    };
    let key_counts = state
        .devices
        .one_time_key_counts(&identity.user_id, &identity.device_id)
        .map_err(|error| MatrixError::internal(&error.to_string()))?;
    let unused_fallback = state
        .devices
        .unused_fallback_algorithms(&identity.user_id, &identity.device_id)
        .map_err(|error| MatrixError::internal(&error.to_string()))?;
    Ok((to_device, device_changes, key_counts, unused_fallback))
}

/// How many timeline events per room `/sync` returns. A filter's own limit
/// outranks the query parameter: the client set both, and the filter is the
/// more specific of the two.
fn sync_timeline_limit(filter: Option<&crate::filters::Filter>, query: Option<usize>) -> usize {
    filter
        .and_then(|filter| filter.room.timeline.as_ref())
        .and_then(|timeline| timeline.limit)
        .or(query)
        .unwrap_or(20)
        .clamp(1, 100)
}

/// How much of the state block the read materializes.
///
/// Asked for in the read, not filtered out of the answer: see
/// `Rooms::sync`. The exact narrowing still happens in `sync_join`,
/// against the filtered timeline; this is what stops the roster being
/// read and parsed in the first place.
fn sync_state_block(
    incremental: bool,
    filter: Option<&crate::filters::Filter>,
) -> crate::rooms::StateBlock {
    let state_section = filter.and_then(|filter| filter.room.state.as_ref());
    let lazy_members = state_section.and_then(|state| state.lazy_load_members) == Some(true);
    // A client that asked for the whole state block and applied no filter to
    // it wants exactly the bytes the state-render cache already holds. In
    // that case nothing downstream narrows the block, so materializing it
    // into `Value`s only to serialize them straight back is work done to
    // arrive where we started -- `sync_join` splices the cached render
    // instead. Any state filter at all, however permissive, takes the
    // ordinary path: deciding which filters happen to be no-ops is a way to
    // be subtly wrong, and the win is in the unfiltered case anyway.
    if incremental {
        // An incremental sync carries no state block; the mode is moot, and
        // `Rendered` is the one that materializes nothing in that case.
        crate::rooms::StateBlock::Rendered
    } else if lazy_members {
        crate::rooms::StateBlock::LazyMembers
    } else if state_section.is_some() {
        crate::rooms::StateBlock::Rendered
    } else {
        crate::rooms::StateBlock::Deferred
    }
}

/// How long an incremental `/sync` may wait, capped at a minute.
fn sync_timeout(requested: Option<u64>) -> std::time::Duration {
    std::time::Duration::from_millis(requested.unwrap_or(0).min(60_000))
}

/// `GET /_matrix/client/v3/sync`
///
/// The token is a position in the server-global stream (SPEC §10.2), because
/// `/sync` is the one endpoint that needs an order *across* rooms and the
/// linear index only orders within one.
async fn sync(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Query(query): axum::extract::Query<SyncQuery>,
) -> Result<axum::response::Response, MatrixError> {
    let resume = sync_resume(&identity, query.since.as_deref())?;
    // Before the read, so a sync that brings its user online carries that
    // change itself; held to the end, so a long-poll keeps them online.
    let _presence = sync_presence_start(&state, &identity, query.set_presence.as_deref()).await?;
    let since = resume.position();
    let filter = requested_filter(&state, &identity.user_id, query.filter.as_deref())?;
    let timeline_limit = sync_timeline_limit(filter.as_ref(), query.timeline_limit);

    let state_block = sync_state_block(since.is_some(), filter.as_ref());
    let state_after = query.state_after();
    // The read and the assembly are synchronous room work -- a cold room
    // is a load from the store -- so both run on the blocking pool rather
    // than on an async worker (#614). The long-poll between them is the
    // one stretch that genuinely waits, and it stays async.
    let reader = identity.user_id.clone();
    let read = |since: Option<u64>| {
        let state = state.clone();
        let user_id = reader.clone();
        crate::blocking::offload(
            std::sync::Arc::clone(&state.metrics),
            crate::metrics::BlockingTask::Sync,
            move || {
                let started = std::time::Instant::now();
                let result = state
                    .rooms
                    .sync(&user_id, since, timeline_limit, state_block, state_after)
                    .map_err(room_error);
                state
                    .metrics
                    .observe_sync_phase(crate::metrics::SyncPhase::SyncRead, started.elapsed());
                result
            },
        )
    };
    // Before the read: what lands after this and is not in what was read
    // is still there for the wait to find.
    let mut ears = Listening::from_now(&state);
    let mut result = read(since).await?;

    // Long-poll, but only for an incremental sync: an initial sync always has
    // something to say, and blocking one would leave a first-time client
    // staring at nothing for the whole timeout.
    let long_poll = since.is_some() && query.timeout.unwrap_or(0) > 0;
    let timeout = sync_timeout(query.timeout);
    let deadline = tokio::time::Instant::now() + timeout;
    let state_label = query.state_label();
    let identity = std::sync::Arc::new(identity);
    let filter = std::sync::Arc::new(filter);
    let assemble = |result: crate::rooms::SyncResult| {
        let worker_state = state.clone();
        let identity = std::sync::Arc::clone(&identity);
        let filter = std::sync::Arc::clone(&filter);
        crate::blocking::offload(
            std::sync::Arc::clone(&state.metrics),
            crate::metrics::BlockingTask::Sync,
            move || {
                let started = std::time::Instant::now();
                let answer = sync_answer(
                    &worker_state,
                    &identity,
                    result,
                    filter.as_ref().as_ref(),
                    state_label,
                    resume,
                );
                worker_state
                    .metrics
                    .observe_sync_phase(crate::metrics::SyncPhase::SyncAssemble, started.elapsed());
                answer
            },
        )
    };

    // The stream is server-global, so it moves for everyone's news: another
    // user's to-device message, their presence, a room this user is not in.
    // A long-poll answers when there is something for *this* user, not when
    // the stream merely moved, or the client is handed an empty response and
    // has to ask again. That is not just a wasted round trip: matrix-rust-sdk
    // sleeps a second before a sync that follows the last within a second,
    // taking the answer as a server ignoring its timeout. A room key sent in
    // that second waited it out, and a client that asked for the encrypted
    // event meanwhile could not decrypt it (#705). Synapse answers the same
    // way: it re-checks a woken sync for the user's news and keeps waiting
    // when there is none.
    let mut typing_moved = false;
    loop {
        let seen = result.next_batch;
        // Nothing at all since the client's token, rooms or side streams,
        // so there is no answer to assemble to find that out -- unless a
        // typing change woke the wait, which moves no position.
        let quiet = since == Some(seen) && result.is_empty() && !typing_moved;
        let expired = tokio::time::Instant::now() >= deadline;
        if !long_poll || expired || !quiet {
            let (response, news) = assemble(result).await?;
            if !long_poll || expired || news {
                return Ok(mark_long_poll(response, long_poll));
            }
        }
        // Either a stream move or a change in who is typing ends the wait.
        // Typing is not an event and has no stream position, so it cannot
        // be discovered by re-reading the log -- without this arm a client
        // would learn that someone started typing only when they stopped
        // and sent the message.
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        typing_moved = ears
            .wait(&state, &identity.user_id, TypingWakes::Changes, left)
            .await;
        result = read(since).await?;
    }
}

/// What `/sync` does to its user's presence: online unless `set_presence`
/// says otherwise. The guard keeps the user from timing out while held.
async fn sync_presence_start(
    state: &AppState,
    identity: &crate::accounts::Identity,
    set_presence: Option<&str>,
) -> Result<Option<crate::presence::SyncGuard>, MatrixError> {
    let wanted = match set_presence {
        None => crate::presence::State::Online,
        Some(value) => crate::presence::State::parse(value).ok_or_else(|| {
            MatrixError::new(
                StatusCode::BAD_REQUEST,
                "M_INVALID_PARAM",
                format!("set_presence must be 'online', 'offline' or 'unavailable', not {value:?}"),
            )
        })?,
    };
    if !state.presence.enabled() {
        return Ok(None);
    }
    // Telling peers means finding the rooms the user shares with them,
    // which can load a cold one: off the async workers.
    let worker_state = state.clone();
    let user_id = identity.user_id.clone();
    crate::blocking::offload(
        std::sync::Arc::clone(&state.metrics),
        crate::metrics::BlockingTask::Sync,
        move || {
            worker_state
                .presence
                .sync_started(crate::presence::Peers::of(&worker_state), &user_id, wanted)
                .map_err(|error| MatrixError::internal(&error.to_string()))
        },
    )
    .await
}

/// The body of a `/sync` response, assembled synchronously from what the
/// read found, and whether it tells its user anything: a room in any
/// section, a to-device message, a device-list change, account data,
/// presence or a finished delayed event. The one-time-key counts and the
/// fallback key types are in every answer, so they are not news on their
/// own.
fn sync_answer(
    state: &AppState,
    identity: &crate::accounts::Identity,
    mut result: crate::rooms::SyncResult,
    filter: Option<&crate::filters::Filter>,
    state_label: &'static str,
    resume: crate::tokens::Resume,
) -> Result<(axum::response::Response, bool), MatrixError> {
    let since = resume.position();
    // Read only when somebody said something the list could hide.
    let spoken = result.rooms.iter().chain(&result.left).any(|room| {
        room.events.iter().any(|event| {
            event.get("state_key").is_none() && event["sender"] != identity.user_id.as_str()
        })
    });
    let ignored = if spoken {
        state.account_data.ignored_users(&identity.user_id)
    } else {
        crate::account_data::IgnoredUsers::default()
    };
    if !ignored.is_empty() {
        for room in result.rooms.iter_mut().chain(&mut result.left) {
            ignored.strip(&mut room.events);
        }
        // Nothing but ignored messages is no news of a room. A `limited`
        // window stays: it tells the client of what lies before it.
        result.rooms.retain(|room| {
            room.fresh || room.limited || !room.events.is_empty() || !room.state.is_empty()
        });
    }
    let join = sync_join(
        state,
        identity,
        result.rooms,
        &result.joined,
        filter,
        state_label,
        (since, result.next_batch),
    )?;

    let invite = sync_invite(state, identity, result.invited, filter);
    let knock = sync_knock(state, identity, result.knocked, filter);
    // The read's departed rooms are those with events in the window, which
    // is every departure the device lists can be told of.
    let departed: Vec<String> = result
        .left
        .iter()
        .map(|room| room.room_id.clone())
        .collect();
    let leave = sync_leave(result.left, filter);

    let (to_device, device_changes, key_counts, unused_fallback) = sync_device_sections(
        state,
        identity,
        resume,
        result.next_batch,
        crate::routes::KnownRooms {
            joined: &result.joined,
            departed: &departed,
        },
    )?;

    let global = sync_account_data(state, identity, filter, since, result.next_batch)?;
    let mut news = !join.is_empty()
        || !invite.is_empty()
        || !knock.is_empty()
        || !leave.is_empty()
        || !to_device.is_empty()
        || !device_changes.is_empty()
        || !global.is_empty();

    // Assembled from pre-serialized parts rather than as one `Value`, so the
    // joined rooms' state blocks -- which `sync_join` may have taken straight
    // from the render cache -- reach the wire without a parse and a
    // re-serialize in between. Everything else is small and converted here.
    let mut rooms: BTreeMap<&str, Box<RawValue>> = BTreeMap::new();
    rooms.insert("join", raw(&join)?);
    rooms.insert("invite", raw(&invite)?);
    rooms.insert("knock", raw(&knock)?);
    rooms.insert("leave", raw(&leave)?);

    let mut body: BTreeMap<&str, Box<RawValue>> = BTreeMap::new();
    body.insert(
        "next_batch",
        raw(&crate::tokens::Sync(result.next_batch).to_string())?,
    );
    body.insert("rooms", raw(&rooms)?);
    body.insert("to_device", raw(&json!({ "events": to_device }))?);
    body.insert(
        "device_lists",
        raw(&json!({ "changed": device_changes.changed, "left": device_changes.left }))?,
    );
    body.insert("device_one_time_keys_count", raw(&key_counts)?);
    body.insert("device_unused_fallback_key_types", raw(&unused_fallback)?);
    body.insert("account_data", raw(&json!({ "events": global }))?);
    if let Some(presence) = sync_presence(state, identity, filter, since, result.next_batch)? {
        news |= !presence.is_empty();
        body.insert("presence", raw(&json!({ "events": presence }))?);
    }

    let window = (since, result.next_batch);
    if let Some(done) = finalised_delays(state, &identity.user_id, filter, window)? {
        news = true;
        body.insert("org.matrix.msc4140.finalised_delayed_events", raw(&done)?);
    }

    let text =
        serde_json::to_string(&body).map_err(|error| MatrixError::internal(&error.to_string()))?;
    Ok((
        (
            [(axum::http::header::CONTENT_TYPE, "application/json")],
            text,
        )
            .into_response(),
        news,
    ))
}

/// One room's entry in `rooms.join`, for every joined room the sync found.
///
/// Lifted out of the handler because the handler had four sections to
/// assemble and the joined one is by far the largest: it is the only one that
/// carries state, account data, ephemeral events and an unread count at once.
/// MSC4309's delayed events that finished in this sync's window.
///
/// `None` rather than an empty vector when there is nothing to report, so
/// the caller omits the key entirely as the MSC requires. The distinction
/// matters at this server's scale rather than in principle: almost nobody
/// has ever scheduled a delay, so an always-present key would be dead weight
/// on essentially every sync response this server writes.
fn finalised_delays(
    state: &AppState,
    user_id: &str,
    filter: Option<&crate::filters::Filter>,
    (since, next_batch): (Option<u64>, u64),
) -> Result<Option<Vec<Value>>, MatrixError> {
    if !filter.is_none_or(crate::filters::Filter::wants_finalised_delayed_events) {
        return Ok(None);
    }
    let finalised = state
        .delayed
        .finalised_between(user_id, since, next_batch)
        .map_err(|error| MatrixError::internal(&error.to_string()))?;
    Ok((!finalised.is_empty()).then(|| {
        finalised
            .iter()
            .map(crate::delayed::FinalisedDelay::sync_view)
            .collect()
    }))
}

/// The `presence` section: `None` with presence off, so the key is absent
/// rather than an empty list that would read as "nobody is online".
///
/// An initial sync carries everyone the user shares a room with who is not
/// offline, themselves included -- offline is what a client assumes of
/// anyone it has not been told about, so listing those would be bytes that
/// say nothing. An incremental one carries the changes in its window, to
/// the same audience.
fn sync_presence(
    state: &AppState,
    identity: &crate::accounts::Identity,
    filter: Option<&crate::filters::Filter>,
    since: Option<u64>,
    until: u64,
) -> Result<Option<Vec<Value>>, MatrixError> {
    if !state.presence.enabled() {
        return Ok(None);
    }
    let section = filter.and_then(|filter| filter.presence.as_ref());
    // A filter that excludes every presence event is common -- clients that
    // do not render presence say so -- and is honoured before any reading.
    if section.is_some_and(|section| {
        section.limit == Some(0) || section.types.as_ref().is_some_and(Vec::is_empty)
    }) {
        return Ok(Some(Vec::new()));
    }
    let store_error = |error: spindle_store::StoreError| MatrixError::internal(&error.to_string());
    let mut events = Vec::new();
    match since {
        None => {
            let around = state
                .presence
                .not_offline(everyone_sharing_a_room(state, identity)?)
                .map_err(store_error)?;
            for (user_id, status) in around {
                events.push(status.event(&user_id));
            }
        }
        Some(since) => {
            let changes = state.presence.changes(since, until).map_err(store_error)?;
            if !changes.is_empty() {
                let mine = state.rooms.joined(&identity.user_id).map_err(room_error)?;
                for (user_id, status) in changes {
                    let visible = user_id == identity.user_id
                        || state
                            .rooms
                            .joined(&user_id)
                            .map_err(room_error)?
                            .iter()
                            .any(|room_id| mine.contains(room_id));
                    if visible {
                        events.push(status.event(&user_id));
                    }
                }
            }
        }
    }
    Ok(Some(crate::filters::Filter::apply(section, events)))
}

/// The account-level account data a sync carries, defaults included.
///
/// Lifted out of the handler because it is the one section with a rule of
/// its own: a user who has never edited a push rule still has a ruleset, and
/// clients read it from here rather than from `/pushrules/`.
fn sync_account_data(
    state: &AppState,
    identity: &crate::accounts::Identity,
    filter: Option<&crate::filters::Filter>,
    since: Option<u64>,
    until: u64,
) -> Result<Vec<Value>, MatrixError> {
    let mut global = state
        .account_data
        .between(&identity.user_id, "", since, until)
        .map_err(|error| account_data_error(&error))?;
    // The ruleset is stored bare -- `/pushrules/` edits it a rule at a
    // time and wraps it in `global` on the way out -- but the account-data
    // event's content is `{"global": ruleset}` by the spec, and a client
    // that finds the kinds at the top level refuses the whole event:
    // matrix-rust-sdk logged "missing field `global`" and carried on with
    // no push rules at all, which is every notification count wrong.
    for event in &mut global {
        if event["type"] == crate::push_rules::TYPE {
            let ruleset = event["content"].take();
            event["content"] = json!({
                "global": crate::push_rules::with_defaults(ruleset, &identity.user_id),
            });
        }
    }
    // A user who has never edited a rule still has a ruleset, and a client
    // reads it from here rather than from `/pushrules/`. Injected rather than
    // written at registration for the reason `ruleset_of` gives: only an edit
    // freezes a ruleset, so an unedited one keeps tracking the defaults as the
    // spec adds rules.
    if since.is_none()
        && !global
            .iter()
            .any(|event| event["type"] == crate::push_rules::TYPE)
    {
        global.push(json!({
            "type": crate::push_rules::TYPE,
            "content": { "global": crate::push_rules::defaults(&identity.user_id) },
        }));
    }
    Ok(crate::filters::Filter::apply(
        filter.and_then(|filter| filter.account_data.as_ref()),
        global,
    ))
}

/// MSC4319: the full invite or knock member event under
/// `org.matrix.msc4319.state`, beside the stripped copy that older clients
/// still read from `invite_state` / `knock_state`.
fn add_membership_state(state: &AppState, room_id: &str, user_id: &str, entry: &mut Value) {
    if let Ok(Some(event)) = state.rooms.full_membership_event(room_id, user_id) {
        entry["org.matrix.msc4319.state"] = json!({ "events": [event] });
    }
}

/// Take out the invites that somebody `user_id` ignores sent. They stay
/// stored, so an un-ignored sender's invite shows again. Reads nothing when
/// there is no invite.
fn drop_ignored_invites<C>(state: &AppState, user_id: &str, invited: &mut C)
where
    C: Default + IntoIterator<Item = String> + FromIterator<String>,
{
    let mut rooms = std::mem::take(invited).into_iter().peekable();
    if rooms.peek().is_none() {
        return;
    }
    let ignored = state.account_data.ignored_users(user_id);
    let sent_by_ignored = |room_id: &str| {
        state
            .rooms
            .stripped_state(room_id, user_id)
            .unwrap_or_default()
            .iter()
            .find(|event| event["type"] == "m.room.member" && event["state_key"] == user_id)
            .and_then(|invite| invite["sender"].as_str())
            .is_some_and(|sender| ignored.contains(sender))
    };
    *invited = rooms
        .filter(|room_id| ignored.is_empty() || !sent_by_ignored(room_id))
        .collect();
}

fn sync_invite(
    state: &AppState,
    identity: &crate::accounts::Identity,
    mut invited: Vec<String>,
    filter: Option<&crate::filters::Filter>,
) -> serde_json::Map<String, Value> {
    let mut invite = serde_json::Map::new();
    // MSC4380: invites that arrived before the block stay stored but unseen,
    // so lifting the block can show them again.
    // Checked only when there is an invite to hide, so a sync without
    // invites costs no extra reads.
    if !invited.is_empty() && state.account_data.invites_blocked(&identity.user_id) {
        return invite;
    }
    drop_ignored_invites(state, &identity.user_id, &mut invited);
    for room_id in invited {
        if filter.is_some_and(|f| !f.allows_room(&room_id)) {
            continue;
        }
        // An invited user is not in the room, so there is no timeline to
        // show them. `invite_state` is the stripped state a client renders
        // the invite from: what room, whose, how it admits — and nothing
        // they are not yet entitled to.
        let events = state
            .rooms
            .stripped_state(&room_id, &identity.user_id)
            .unwrap_or_default();
        let mut entry = json!({ "invite_state": { "events": events } });
        add_membership_state(state, &room_id, &identity.user_id, &mut entry);
        invite.insert(room_id, entry);
    }
    invite
}

/// The rooms this user has knocked on, with the state a client renders the
/// wait from.
///
/// Deliberately its own section and not folded into `invite`. An invite is
/// something to accept or decline; a knock is something to wait on, and a
/// client that showed them together would offer an accept button for a room
/// that has not agreed to let anyone in. The spec gives it `knock_state` for
/// the same reason it gives an invite `invite_state`: the knocker is not in
/// the room, so there is no timeline they are entitled to -- only enough to
/// know which room they are waiting on.
fn sync_knock(
    state: &AppState,
    identity: &crate::accounts::Identity,
    knocked: Vec<String>,
    filter: Option<&crate::filters::Filter>,
) -> serde_json::Map<String, Value> {
    let mut knock = serde_json::Map::new();
    for room_id in knocked {
        if filter.is_some_and(|f| !f.allows_room(&room_id)) {
            continue;
        }
        let events = state
            .rooms
            .stripped_state(&room_id, &identity.user_id)
            .unwrap_or_default();
        let mut entry = json!({ "knock_state": { "events": events } });
        add_membership_state(state, &room_id, &identity.user_id, &mut entry);
        knock.insert(room_id, entry);
    }
    knock
}

fn sync_leave(
    left: Vec<crate::rooms::SyncRoom>,
    filter: Option<&crate::filters::Filter>,
) -> serde_json::Map<String, Value> {
    let mut leave = serde_json::Map::new();
    for room in left {
        if filter.is_some_and(|f| !f.allows_room(&room.room_id)) {
            continue;
        }
        // No `state` block: the state of a room you are not in is not yours to
        // read, and the departure event in the timeline already says what a
        // client needs -- that you are out, and how you came to be.
        leave.insert(
            room.room_id,
            json!({
                "timeline": timeline_block(room.events, room.limited, room.prev_batch),
            }),
        );
    }
    leave
}

/// A joined room's timeline events as this device may see them: the
/// client's timeline filter applied, and its own transaction IDs on the
/// events it sent.
fn sync_timeline(
    state: &AppState,
    identity: &crate::accounts::Identity,
    room_filter: Option<&crate::filters::RoomFilter>,
    events: Vec<Value>,
) -> Vec<Value> {
    crate::filters::Filter::apply(room_filter.and_then(|room| room.timeline.as_ref()), events)
        .into_iter()
        .map(|event| with_transaction_id(state, identity, event))
        .collect()
}

/// A sync `timeline` block. `prev_batch` is where the window begins, as
/// the token `/messages?dir=b` pages back from (#331); absent only for an
/// empty window, since a client with no token cannot page back at all.
fn timeline_block(events: Vec<Value>, limited: bool, prev_batch: Option<i64>) -> Value {
    let mut block = serde_json::Map::new();
    block.insert("events".to_owned(), Value::Array(events));
    block.insert("limited".to_owned(), json!(limited));
    if let Some(li) = prev_batch {
        block.insert(
            "prev_batch".to_owned(),
            json!(crate::tokens::Pagination(li).to_string()),
        );
    }
    Value::Object(block)
}

/// The room's unexpired sticky events this client has not been sent --
/// every one when `since` is `None`, which is an initial sync or the one
/// that joins the room, and those since the token otherwise -- minus what the timeline already carries, each
/// stamped with the time it has left. Not subject to the room filter, as
/// the spec says. Empty when there is nothing to hand over, so the section
/// is left out.
fn sticky_section(
    state: &AppState,
    user_id: &str,
    room_id: &str,
    timeline: &[Value],
    since: Option<u64>,
) -> Result<Vec<Value>, MatrixError> {
    let in_timeline: std::collections::HashSet<&str> = timeline
        .iter()
        .filter_map(|event| event["event_id"].as_str())
        .collect();
    let sticky = state
        .rooms
        .sticky_events(room_id, since)
        .map_err(room_error)?;
    if sticky.is_empty() {
        return Ok(Vec::new());
    }
    let ignored = state.account_data.ignored_users(user_id);
    let events = sticky
        .into_iter()
        .filter(|(id, _, _)| !in_timeline.contains(id.as_str()))
        // Every ignored sender's, state or not: the spec makes no exception
        // here, and the room's state carries the state event regardless.
        .filter(|(_, event, _)| {
            !event["sender"]
                .as_str()
                .is_some_and(|sender| ignored.contains(sender))
        })
        .map(|(_, mut event, ttl)| {
            crate::rooms::sticky::mark(&mut event, ttl);
            event
        })
        .collect();
    state
        .rooms
        .prune_erased_events(user_id, room_id, events)
        .map_err(room_error)
}

#[allow(
    clippy::too_many_lines,
    reason = "every section of one joined room, in the order the response holds them"
)]
fn sync_join(
    state: &AppState,
    identity: &crate::accounts::Identity,
    rooms: Vec<crate::rooms::SyncRoom>,
    joined: &[String],
    filter: Option<&crate::filters::Filter>,
    state_label: &'static str,
    (since, until): (Option<u64>, u64),
) -> Result<BTreeMap<String, Box<RawValue>>, MatrixError> {
    let mut join: BTreeMap<String, Box<RawValue>> = BTreeMap::new();
    // Readers whose receipt moved inside this sync's window, local or
    // federated, per room: what an incremental sync owes as `m.receipt`.
    let moved_receipts = since.map(|since| {
        state
            .rooms
            .receipt_readers_since(joined.iter().map(String::as_str), since, until)
    });
    let receipts_for = |room_id: &str, timeline: &[Value]| {
        sync_receipts(
            state,
            identity,
            room_id,
            moved_receipts
                .as_ref()
                .map(|moved| moved.get(room_id).map_or(&[][..], Vec::as_slice)),
            timeline,
        )
    };
    for room in rooms {
        if filter.is_some_and(|f| !f.allows_room(&room.room_id)) {
            continue;
        }
        let unread = state
            .rooms
            .unread(&room.room_id, &identity.user_id)
            .map_err(room_error)?;
        let badge = badge(state, identity, &room.room_id, &unread)?;
        // Sent in full on every sync, incremental ones included, rather than
        // only what changed: repeating it is the answer that cannot silently
        // drop a change. A room whose only news is its account data has no
        // events to bring it here, and `sync_quiet_rooms` adds it.
        let room_data = state
            .account_data
            .all(&identity.user_id, &room.room_id)
            .map_err(|error| account_data_error(&error))?;
        let typing = state.typing.event(&room.room_id);
        let room_filter = filter.map(|filter| &filter.room);
        let events = sync_timeline(state, identity, room_filter, room.events);
        let receipts = receipts_for(&room.room_id, &events)?;
        let sticky_since = if room.fresh { None } else { since };
        let sticky = sticky_section(
            state,
            &identity.user_id,
            &room.room_id,
            &events,
            sticky_since,
        )?;
        let mut room_state = crate::filters::Filter::apply(
            room_filter.and_then(|room| room.state.as_ref()),
            room.state,
        );
        // Lazy-loaded members: send only the membership events this response
        // makes the client need -- the senders in its timeline -- instead of
        // the whole roster. In a 10,000-member room the roster *is* the
        // initial sync, and a client renders none of it until someone speaks.
        //
        // The syncing user's own membership is always kept: the spec permits
        // redundant members, and a client that cannot find itself in the
        // state it was sent tends to conclude it is not in the room.
        if room_filter
            .and_then(|room| room.state.as_ref())
            .and_then(|state| state.lazy_load_members)
            == Some(true)
        {
            // Sticky events count as timeline events here, by the spec.
            let needed: std::collections::HashSet<&str> = events
                .iter()
                .chain(&sticky)
                .filter_map(|event| event["sender"].as_str())
                .chain(std::iter::once(identity.user_id.as_str()))
                .collect();
            room_state.retain(|event| {
                event["type"] != "m.room.member"
                    || event["state_key"]
                        .as_str()
                        .is_some_and(|member| needed.contains(member))
            });
        }
        let room_data = crate::filters::Filter::apply(
            room_filter.and_then(|room| room.account_data.as_ref()),
            room_data,
        );
        let mut entry: BTreeMap<&str, Box<RawValue>> = BTreeMap::new();
        entry.insert(
            "timeline",
            raw(&timeline_block(events, room.limited, room.prev_batch))?,
        );
        if !sticky.is_empty() {
            let section = raw(&json!({ "events": sticky }))?;
            entry.insert(crate::rooms::UNSTABLE_STICKY_KEY, section.clone());
            entry.insert(crate::rooms::STICKY_KEY, section);
        }
        // `state` is the state before the window and `state_after` (MSC4222)
        // the state after it; `Rooms::sync` read whichever the flag asked
        // for, so here the flag only picks the label. The cached case:
        // `Rooms::sync` materialized nothing because the window holds no
        // state event, so the render of the state *now* is exactly the
        // bytes this block should carry either way. Spliced rather than
        // parsed and re-serialized -- which is the whole point, since
        // parsing it only to serialize it back is the cost this avoids.
        let state_json = if room.cached_state {
            let rendered = state
                .rooms
                .state_serialized_unscoped(&room.room_id)
                .map_err(room_error)?;
            RawValue::from_string(format!(r#"{{"events":{rendered}}}"#))
                .map_err(|error| MatrixError::internal(&error.to_string()))?
        } else {
            raw(&json!({ "events": room_state }))?
        };
        entry.insert(state_label, state_json);
        entry.insert("account_data", raw(&json!({ "events": room_data }))?);
        entry.insert(
            "ephemeral",
            raw(&json!({
                "events": crate::filters::Filter::apply(
                    room_filter.and_then(|room| room.ephemeral.as_ref()),
                    typing.into_iter().chain(receipts).collect(),
                ),
            }))?,
        );
        let by_thread = room_filter
            .and_then(|room| room.timeline.as_ref())
            .and_then(|timeline| timeline.unread_thread_notifications)
            .unwrap_or(false);
        for (key, value) in badge_sections(&badge, by_thread)? {
            entry.insert(key, value);
        }
        join.insert(room.room_id, raw(&entry)?);
    }

    // Rooms whose account data the user changed inside the window: only an
    // incremental sync can leave a room out, an initial one sent them all.
    let moved_account_data = since
        .map(|since| {
            state
                .account_data
                .rooms_changed_between(&identity.user_id, since, until)
                .map_err(|error| account_data_error(&error))
        })
        .transpose()?;
    sync_quiet_rooms(
        state,
        identity,
        filter,
        joined,
        QuietNews {
            receipts: moved_receipts.as_ref(),
            account_data: moved_account_data.as_ref(),
        },
        &mut join,
    )?;
    Ok(join)
}

/// What moved in an incremental sync's window that `Rooms::sync` does not
/// see: receipts by room, and the rooms whose account data changed.
#[derive(Clone, Copy)]
struct QuietNews<'a> {
    receipts: Option<&'a std::collections::HashMap<String, Vec<String>>>,
    account_data: Option<&'a std::collections::HashSet<String>>,
}

/// A room where the only news is that someone is typing, that a receipt
/// moved, or that the user changed its account data -- a tag, say -- has
/// no timeline events, so `Rooms::sync` leaves it out, correctly, since it
/// knows nothing about any of them. Adding it back here is what keeps all
/// three out of the log layer. Without the account data, a long-poll slept
/// through a tag on a quiet room, and matrix-rust-sdk's protected
/// `test_room_account_data`, which waits three seconds for one, failed
/// (#488).
fn sync_quiet_rooms(
    state: &AppState,
    identity: &crate::accounts::Identity,
    filter: Option<&crate::filters::Filter>,
    joined: &[String],
    moved: QuietNews<'_>,
    join: &mut BTreeMap<String, Box<RawValue>>,
) -> Result<(), MatrixError> {
    for room_id in joined {
        if join.contains_key(room_id) || filter.is_some_and(|f| !f.allows_room(room_id)) {
            continue;
        }
        // An initial sync spoke about every room already; only an
        // incremental one has receipt-only rooms to add.
        let receipts = match moved.receipts.and_then(|moved| moved.get(room_id)) {
            Some(readers) => sync_receipts(state, identity, room_id, Some(readers), &[])?,
            None => None,
        };
        let events: Vec<Value> = state
            .typing
            .event(room_id)
            .into_iter()
            .chain(receipts)
            .collect();
        let events = crate::filters::Filter::apply(
            filter.and_then(|filter| filter.room.ephemeral.as_ref()),
            events,
        );
        let room_data = if moved
            .account_data
            .is_some_and(|moved| moved.contains(room_id))
        {
            crate::filters::Filter::apply(
                filter.and_then(|filter| filter.room.account_data.as_ref()),
                state
                    .account_data
                    .all(&identity.user_id, room_id)
                    .map_err(|error| account_data_error(&error))?,
            )
        } else {
            Vec::new()
        };
        if events.is_empty() && room_data.is_empty() {
            continue;
        }
        let mut entry = serde_json::Map::new();
        if !events.is_empty() {
            entry.insert("ephemeral".to_owned(), json!({ "events": events }));
        }
        if !room_data.is_empty() {
            entry.insert("account_data".to_owned(), json!({ "events": room_data }));
        }
        join.insert(room_id.clone(), raw(&entry)?);
    }
    Ok(())
}

/// The `m.receipt` event one room's `/sync` entry carries, if any.
///
/// Incrementally (`moved` is `Some`), the receipts of every reader whose
/// receipt moved in the window -- local or from another server. On an
/// initial sync, the receipts on the events in the timeline being sent
/// plus the caller's own (others capped at the newest
/// [`crate::receipts::MAX_INITIAL_RECEIPTS`]): what a client draws read
/// markers on, without shipping a ten-thousand-member room's whole receipt
/// table on login.
fn sync_receipts(
    state: &AppState,
    identity: &crate::accounts::Identity,
    room_id: &str,
    moved: Option<&[String]>,
    timeline: &[Value],
) -> Result<Option<Value>, MatrixError> {
    let rows: Vec<crate::receipts::ReceiptRow> = match moved {
        Some([]) => return Ok(None),
        Some(readers) => readers_receipts(state, room_id, readers)?,
        None => {
            let shown: std::collections::HashSet<&str> = timeline
                .iter()
                .filter_map(|event| event["event_id"].as_str())
                .collect();
            crate::receipts::newest(
                state
                    .rooms
                    .room_receipts(room_id)
                    .map_err(room_error)?
                    .into_iter()
                    .filter(|(user, _, event_id, _, _)| {
                        *user == identity.user_id || shown.contains(event_id.as_str())
                    }),
                &identity.user_id,
                crate::receipts::MAX_INITIAL_RECEIPTS,
            )
        }
    };
    let content = crate::receipts::event_content(rows, &identity.user_id);
    Ok((!content.is_empty()).then(|| json!({ "type": "m.receipt", "content": content })))
}

/// Every receipt the named readers hold in a room, as rows.
fn readers_receipts(
    state: &AppState,
    room_id: &str,
    readers: &[String],
) -> Result<Vec<crate::receipts::ReceiptRow>, MatrixError> {
    let mut rows = Vec::new();
    for reader in readers {
        for (receipt_type, event_id, ts, thread) in state
            .rooms
            .user_receipts(room_id, reader)
            .map_err(room_error)?
        {
            rows.push((reader.clone(), receipt_type, event_id, ts, thread));
        }
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::filters::Filter;
    use crate::rooms::StateBlock;

    fn filter(value: Value) -> Filter {
        serde_json::from_value(value).expect("a filter")
    }

    #[test]
    fn members_are_added_to_an_object_that_is_written_out_already() {
        let more = json!({ "pos": "s5.1", "txn_id": "a\"b" });
        for object in [json!({}), json!({ "lists": {}, "rooms": { "!r": {} } })] {
            let written = with_members(serde_json::to_vec(&object).unwrap(), &more);
            let mut whole = object;
            whole["pos"] = json!("s5.1");
            whole["txn_id"] = json!("a\"b");
            assert_eq!(serde_json::from_slice::<Value>(&written).unwrap(), whole);
        }
    }

    #[test]
    fn a_reconfigured_sliding_request_does_not_wait() {
        assert_eq!(sliding_timeout_ms(true, Some(5), Some(5)), 0);
    }

    #[test]
    fn a_sliding_timeout_prefers_the_body_and_is_capped() {
        assert_eq!(sliding_timeout_ms(false, Some(5), Some(7)), 5);
        assert_eq!(sliding_timeout_ms(false, None, Some(7)), 7);
        assert_eq!(sliding_timeout_ms(false, None, None), 0);
        assert_eq!(sliding_timeout_ms(false, Some(90_000), None), 60_000);
    }

    #[test]
    fn a_filters_timeline_limit_outranks_the_query_and_is_clamped() {
        let limited = |limit| filter(json!({ "room": { "timeline": { "limit": limit } } }));
        assert_eq!(sync_timeline_limit(Some(&limited(5)), Some(9)), 5);
        assert_eq!(sync_timeline_limit(Some(&filter(json!({}))), Some(9)), 9);
        assert_eq!(sync_timeline_limit(None, None), 20);
        assert_eq!(sync_timeline_limit(None, Some(0)), 1);
        assert_eq!(sync_timeline_limit(Some(&limited(500)), None), 100);
    }

    #[test]
    fn the_state_block_mode_follows_the_token_and_the_state_filter() {
        let lazy = filter(json!({ "room": { "state": { "lazy_load_members": true } } }));
        let plain = filter(json!({ "room": { "state": {} } }));
        assert_eq!(sync_state_block(true, Some(&lazy)), StateBlock::Rendered);
        assert_eq!(
            sync_state_block(false, Some(&lazy)),
            StateBlock::LazyMembers
        );
        assert_eq!(sync_state_block(false, Some(&plain)), StateBlock::Rendered);
        assert_eq!(
            sync_state_block(false, Some(&filter(json!({})))),
            StateBlock::Deferred
        );
        assert_eq!(sync_state_block(false, None), StateBlock::Deferred);
    }

    #[test]
    fn a_sync_timeout_is_capped_at_a_minute() {
        use std::time::Duration;
        assert_eq!(sync_timeout(None), Duration::ZERO);
        assert_eq!(sync_timeout(Some(5)), Duration::from_millis(5));
        assert_eq!(sync_timeout(Some(90_000)), Duration::from_secs(60));
    }
}

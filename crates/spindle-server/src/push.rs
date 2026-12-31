//! Push: telling a user's devices about the events their rules say to
//! notify about, through the gateways those devices registered.
//!
//! A pusher (`pushers.rs`) is a promise a client extracted from this
//! server: "when my rules say notify, call this URL". This module keeps
//! it. It walks the global stream the way the appservice push does, asks
//! every reader's ruleset about every event, and delivers the spec's
//! notification body to each gateway a matching reader registered.
//!
//! **Where the walk stops is not where delivery stops.** The one durable
//! cursor (`Keyspace::PushCursor`) advances once a batch has been read and
//! judged; what the judgement produced waits, queued per gateway, until
//! that gateway acknowledges it. So a gateway that is down delays only its
//! own devices. The queue lives in memory and in `Keyspace::PushPending`:
//! each notification's row is written in the same batch that moves the
//! cursor past its event, and deleted once the gateway answers, so a
//! crash loses nothing the cursor has passed (#739). A crash between an
//! answer and the delete sends that one notification twice, which is the
//! side to err on: a badge that arrives twice is noise, a message that
//! never rings is a missed message.
//!
//! **A pusher URL is an outbound fetch somebody else chose**, which makes
//! it the same request-forgery vector as a URL preview, and it is judged
//! by the same `netguard`: the address it resolves to is vetted at every
//! delivery, a literal address is vetted before the request is built, and
//! a redirect is vetted hop by hop. A registration is refused up front for
//! what can be seen up front -- the scheme, the spec's path, a literal
//! address inside the network -- so a client learns at `/pushers/set`
//! rather than by never being notified.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use spindle_store::{FjallStore, ReadView, Store};

use crate::account_data::AccountData;
use crate::metrics::{Metrics, PushKind};
use crate::netguard::{Cidr, VettingResolver, parse_allow_list, permits, redirect_policy};
use crate::profiles::Profiles;
use crate::push_badge::Badges;
use crate::pushers::Pushers;
use crate::rooms::Rooms;

/// The path the spec fixes for every push gateway.
pub const NOTIFY_PATH: &str = "/_matrix/push/v1/notify";

/// Events one pass reads from the stream. A burst larger than this is
/// walked over several passes, each advancing the cursor, so a backlog
/// after a restart is bounded work per tick rather than one long read.
const BATCH_LIMIT: usize = 256;

/// Notifications one gateway may have waiting. Past this the oldest is
/// dropped: a gateway that has been unreachable for this long is not
/// going to want the first of them.
///
/// Sized for a room, not a device: one gateway URL serves every device
/// of every user on it, so a single ring in a thousand-member room is a
/// thousand notifications queued for one URL at once, and a cap of a
/// thousand -- the first figure here -- dropped the first phone of
/// exactly that ring in the latency benchmark. A pending notification is
/// a few kilobytes, so ten thousand is tens of megabytes per gateway at
/// the very worst, in memory and again in the store, and only while it
/// is down; a dropped notification's row goes with it.
const QUEUE_CAP: usize = 10_000;

/// The most of a gateway's answer that is read. The answer is a list of
/// rejected pushkeys, and a gateway is any URL a client registered.
const GATEWAY_ANSWER_MAX_BYTES: usize = 64 * 1024;

/// Attempts at one notification before it is dropped. With the retry
/// base doubling to 64× that is the better part of two minutes at the
/// default base, which is longer than any ring and long enough for a
/// gateway to come back from a restart. The count is not persisted: a
/// restart gives every waiting notification its attempts afresh, which
/// costs at most this many more requests per restart.
const MAX_ATTEMPTS: u32 = 8;

/// How often the loop looks for new events and due gateways.
///
/// The tick is the floor on dispatch latency: a ring appended just after
/// one waits nearly a whole tick before anything is sent. 100 ms is the
/// fire loop's tick too, so the two halves of a call's push -- the ring
/// and the departure -- land with the same delay. Retry backoff is a
/// separate knob (`[federation] retry_base_ms`) and not tied to it.
const TICK: Duration = Duration::from_millis(100);

/// Notifications in flight at once, across gateways.
const MAX_IN_FLIGHT: usize = 64;

/// Of [`MAX_IN_FLIGHT`], how many may go to gateways whose last answer was a
/// failure. The rest are kept for gateways that answered last time, as the
/// federation outbox keeps slots for destinations that answer.
const RETRY_SLOTS: usize = 48;

/// Notifications in flight at once to one gateway.
///
/// A gateway serves every device of every user on it, so a ring in a
/// hundred-member room is a hundred notifications to one URL. Sent one
/// after another, the last phone rings a hundred round trips after the
/// first. A gateway starts at one and gains one for each answer, up to
/// this, so one that does not answer holds one slot and not sixteen.
const GATEWAY_IN_FLIGHT: usize = 16;

/// Notifications in flight at once for one account, to gateways that are not
/// answering yet, so that the slots are shared between accounts. A gateway
/// that is answering moves on in a round trip, so it is not counted there.
const ACCOUNT_IN_FLIGHT: usize = 8;

/// How far into one gateway's queue a pass looks for a device with nothing
/// in flight. Bounded, because the queue may hold [`QUEUE_CAP`] and is
/// looked at again after every answer.
const LOOKAHEAD: usize = 256;

/// MSC4075's ring under its unstable name, which is what clients send: the
/// MSC now calls the event `m.rtc.invite`, and kept the earlier
/// `rtc.notification` for the unstable identifier.
pub const RING_UNSTABLE: &str = "org.matrix.msc4075.rtc.notification";

/// Whether `event_type` is a `MatrixRTC` ring (MSC4075), under the stable
/// or the unstable name.
#[must_use]
pub fn is_ring(event_type: &str) -> bool {
    event_type == "m.rtc.notification"
        || event_type == "m.rtc.invite"
        || event_type == RING_UNSTABLE
}

/// The client every push goes through, and the judgement on where it may
/// go.
pub struct Gateway {
    client: reqwest::Client,
    allowed: Vec<Cidr>,
}

impl Gateway {
    /// # Errors
    ///
    /// Returns the first allow-list entry that does not parse -- a config
    /// error surfaced at startup, because a typo'd range that silently
    /// matched nothing is a judgement that fails in a way nobody sees.
    pub fn new(allow_internal: &[String]) -> Result<Self, String> {
        let allowed = parse_allow_list(allow_internal)?;
        let resolver = Arc::new(VettingResolver {
            allowed: allowed.clone(),
        });
        let client = reqwest::Client::builder()
            .dns_resolver(resolver)
            .redirect(redirect_policy(allowed.clone(), "pushable"))
            .timeout(Duration::from_secs(30))
            .user_agent("spindle-push")
            .build()
            .map_err(|error| error.to_string())?;
        Ok(Self { client, allowed })
    }

    /// Whether `url` is one this server will deliver to.
    ///
    /// Three things can be judged without a network: the scheme, the path
    /// the spec fixes, and a literal address -- which never touches DNS,
    /// so the resolver that vets every hostname would never see it. A
    /// hostname passes here and is judged by what it resolves to at each
    /// delivery.
    ///
    /// # Errors
    ///
    /// Returns why the URL is refused, in words meant for the client.
    pub fn vet_url(&self, url: &str) -> Result<(), String> {
        let parsed: reqwest::Url = url
            .parse()
            .map_err(|_| "data.url is not a URL".to_owned())?;
        if parsed.scheme() != "http" && parsed.scheme() != "https" {
            return Err("a pusher URL must be http or https".to_owned());
        }
        if parsed.path() != NOTIFY_PATH {
            return Err(format!("a pusher URL's path must be {NOTIFY_PATH}"));
        }
        if let Ok(literal) = parsed
            .host_str()
            .unwrap_or_default()
            .trim_matches(['[', ']'])
            .parse::<IpAddr>()
            && !permits(&self.allowed, literal)
        {
            return Err("that address is not one this server delivers push to".to_owned());
        }
        Ok(())
    }

    /// Deliver one notification. `Ok` carries the pushkeys the gateway
    /// reported `rejected`; `Err` says whether the attempt is worth
    /// repeating.
    async fn notify(&self, url: &str, body: String) -> Result<Vec<String>, Failure> {
        // A registration that was fine when it was stored may name an
        // address the allow-list no longer covers; the resolver cannot
        // catch a literal, so the judgement is repeated here.
        self.vet_url(url).map_err(Failure::Permanent)?;
        let response = self
            .client
            .post(url)
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await
            .map_err(|error| {
                // Not `error.to_string()`: reqwest quotes the whole URL in
                // it, and the caller logs this text.
                let kind = if error.is_timeout() {
                    "timed out"
                } else if error.is_connect() {
                    "could not connect"
                } else {
                    "request failed"
                };
                Failure::Transient(kind.to_owned())
            })?;
        let status = response.status();
        if status.is_success() {
            // Only `rejected` is read from the answer, so a gateway that
            // sends more than a small object is treated like one whose
            // answer does not parse.
            let answer: Value = crate::federation::read_bounded(
                response,
                GATEWAY_ANSWER_MAX_BYTES,
                "gateway answer",
            )
            .await
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or(Value::Null);
            return Ok(answer["rejected"]
                .as_array()
                .map(|keys| {
                    keys.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default());
        }
        // A gateway that says "you are wrong" will say it again; one that
        // says "not now" (429) or "I am broken" (5xx) may not.
        if status.is_client_error() && status != reqwest::StatusCode::TOO_MANY_REQUESTS {
            Err(Failure::Permanent(format!("gateway answered {status}")))
        } else {
            Err(Failure::Transient(format!("gateway answered {status}")))
        }
    }
}

enum Failure {
    /// Retry after a backoff.
    Transient(String),
    /// Do not retry this notification.
    Permanent(String),
}

/// What the loop reads, held weakly for the reason `spawn_delivery_loops`
/// gives: the loop must never be the store's last owner.
pub struct Sources {
    pub store: Weak<FjallStore>,
    pub rooms: Weak<Rooms>,
    pub pushers: Weak<Pushers>,
    pub account_data: Weak<AccountData>,
    pub profiles: Weak<Profiles>,
    pub gateway: Weak<Gateway>,
    pub metrics: Weak<Metrics>,
}

/// One notification body bound for one gateway, with the pushkeys it
/// carries so a `rejected` answer can be acted on.
struct Pending {
    /// Its `Keyspace::PushPending` row, deleted once it is done with.
    seq: u64,
    user_id: String,
    body: Value,
    /// `(app_id, pushkey)` of every device in the body.
    devices: Vec<(String, String)>,
    attempts: u32,
    /// Its event's kind and commit time. Not persisted: what a restart
    /// restores is left untimed, as is an event no longer remembered.
    timing: Option<(PushKind, Instant)>,
}

/// What a pending notification's row holds: everything but its attempt
/// count (see [`MAX_ATTEMPTS`]).
#[derive(serde::Serialize, serde::Deserialize)]
struct Stored<'a> {
    url: std::borrow::Cow<'a, str>,
    user_id: std::borrow::Cow<'a, str>,
    body: std::borrow::Cow<'a, Value>,
    devices: std::borrow::Cow<'a, [(String, String)]>,
}

/// A device as its gateway knows it: `(app_id, pushkey)`.
type Device = (String, String);

/// What one gateway is owed and how it has been answering. Dropped once
/// nothing is queued or in flight.
#[derive(Default)]
struct Lane {
    /// Waiting, in `seq` order.
    queue: VecDeque<Pending>,
    /// Devices with a notification in flight. The next one for the same
    /// device waits for the answer, so its badge counts arrive in order.
    busy: HashSet<Device>,
    in_flight: usize,
    /// Answers since the last failure, which is how far past one in flight
    /// this gateway has earned.
    answered: usize,
    /// Failures in a row, and when the wait for the last one ends.
    failures: u32,
    until: Option<Instant>,
}

impl Lane {
    fn waiting(&self, now: Instant) -> bool {
        self.until.is_some_and(|until| until > now)
    }

    /// How many requests this gateway may have in flight.
    fn width(&self) -> usize {
        (1 + self.answered).min(GATEWAY_IN_FLIGHT)
    }

    /// Take the oldest notification whose devices all have nothing in
    /// flight and nothing older still queued, and whose account `has_room`
    /// for one more.
    fn take(&mut self, has_room: impl Fn(&str) -> bool) -> Option<Pending> {
        let mut held: HashSet<&Device> = HashSet::new();
        let mut found = None;
        for (index, pending) in self.queue.iter().take(LOOKAHEAD).enumerate() {
            if !has_room(&pending.user_id)
                || pending
                    .devices
                    .iter()
                    .any(|device| self.busy.contains(device) || held.contains(device))
            {
                held.extend(&pending.devices);
            } else {
                found = Some(index);
                break;
            }
        }
        let pending = self.queue.remove(found?)?;
        self.busy.extend(pending.devices.iter().cloned());
        self.in_flight += 1;
        Some(pending)
    }

    /// Put a notification that failed back where it was in the order.
    fn put_back(&mut self, pending: Pending) {
        let at = self
            .queue
            .partition_point(|queued| queued.seq < pending.seq);
        self.queue.insert(at, pending);
    }

    fn released(&mut self, pending: &Pending) {
        self.in_flight -= 1;
        for device in &pending.devices {
            self.busy.remove(device);
        }
    }

    fn succeeded(&mut self, now: Instant) {
        // An answer to a request sent beside the one that failed does not
        // end the wait: the one that failed would be tried again at once,
        // and use up its attempts in a moment.
        if !self.waiting(now) {
            self.answered = (self.answered + 1).min(GATEWAY_IN_FLIGHT);
            self.failures = 0;
            self.until = None;
        }
    }

    fn failed(&mut self, now: Instant, retry_base: Duration) {
        // Requests sent together fail together; that is one failure.
        if !self.waiting(now) {
            self.failures += 1;
            self.until = Some(now + retry_base * 2_u32.saturating_pow(self.failures.min(6)));
        }
        self.answered = 0;
    }
}

/// Every gateway's lane, by URL.
type Lanes = HashMap<String, Lane>;

/// The requests in flight, and what each one carries. The task holds only
/// the request, so one that panics loses nothing.
#[derive(Default)]
struct InFlight {
    tasks: tokio::task::JoinSet<Result<Vec<String>, Failure>>,
    carried: HashMap<tokio::task::Id, (String, Pending)>,
}

type Answer = Result<(tokio::task::Id, Result<Vec<String>, Failure>), tokio::task::JoinError>;

/// The delivery loop: walk the stream, judge, queue, send.
///
/// Every [`TICK`] a pass reads what the stream gained since the cursor,
/// judges every event for every reader with a pusher, queues the
/// notifications per gateway URL and advances the cursor. Sending does not
/// wait for the tick: whenever a pass has judged or a gateway has answered,
/// every free slot is given to a notification that may go.
///
/// Gateways are sent to concurrently, and so are the devices behind one
/// gateway ([`GATEWAY_IN_FLIGHT`]). They used to be sent one after another,
/// so the last phone in a large room rang as many round trips after the
/// first as there were phones. One device still has at most one request in
/// flight:
/// its notifications arrive in the order they happened, which is the order
/// a badge count has to arrive in to be right at the end.
///
/// Ends once the router is gone, like every delivery loop here. The
/// requests are tasks this loop owns and are dropped with it; their rows
/// wait for the next start.
pub async fn deliver_loop(sources: Sources, retry_base: Duration) {
    let Some((mut lanes, mut next_seq)) = sources.store.upgrade().map(|store| restore(&store))
    else {
        return;
    };
    let sources = std::sync::Arc::new(sources);
    let mut badges = Badges::default();
    let mut in_flight = InFlight::default();
    let mut next_tick = tokio::time::Instant::now() + TICK;
    loop {
        let answered = tokio::select! {
            () = tokio::time::sleep_until(next_tick) => None,
            done = in_flight.tasks.join_next_with_id(), if !in_flight.tasks.is_empty() => done,
        };
        // Only a tick reads the stream: a pass looks up every reader of a
        // room, which is worth doing once for a tick's events and not once
        // for each answer.
        if answered.is_none() {
            let Some(news) = stream_moved(&sources) else {
                return;
            };
            if news {
                // Judging reads rooms, rules and badges with no `.await` in
                // between, for as long as the room is large. On an async
                // worker that held up every request, `/versions` included.
                let Some(metrics) = sources.metrics.upgrade() else {
                    return;
                };
                let from = std::sync::Arc::clone(&sources);
                let pass = crate::blocking::offload(
                    metrics,
                    crate::metrics::BlockingTask::PushJudge,
                    move || {
                        let going = judge(&from, &mut lanes, &mut next_seq, &mut badges);
                        Ok((going, lanes, next_seq, badges))
                    },
                )
                .await;
                // An error is a panic in the pass, already logged.
                let Ok((true, judged, next, counted)) = pass else {
                    return;
                };
                (lanes, next_seq, badges) = (judged, next, counted);
            }
            next_tick = tokio::time::Instant::now() + TICK;
        }
        let mut done: Vec<Answer> = answered.into_iter().collect();
        while let Some(answer) = in_flight.tasks.try_join_next_with_id() {
            done.push(answer);
        }
        if !done.is_empty()
            && !settle(
                &sources,
                &mut lanes,
                &mut in_flight.carried,
                retry_base,
                done,
            )
        {
            return;
        }
        let Some(gateway) = sources.gateway.upgrade() else {
            return;
        };
        dispatch(&gateway, &mut lanes, &mut in_flight);
    }
}

/// Whether the stream holds anything past the push cursor: two cheap reads,
/// so an idle tick costs no hop to the blocking pool. `None` once the router
/// is gone.
fn stream_moved(sources: &Sources) -> Option<bool> {
    let (store, rooms) = (sources.store.upgrade()?, sources.rooms.upgrade()?);
    Some(rooms.stream_position() > read_cursor(&store))
}

/// Judge what the stream gained since the cursor, and queue what that
/// produced. Returns `false` once the router is gone, which ends the loop.
///
/// Holds the sources strongly for exactly this long, and awaits nothing: a
/// request in flight to a gateway that never answers must not be what keeps
/// the store open while the runtime shuts down (#292).
fn judge(sources: &Sources, lanes: &mut Lanes, next_seq: &mut u64, badges: &mut Badges) -> bool {
    let (Some(store), Some(rooms), Some(pushers), Some(account_data), Some(profiles)) = (
        sources.store.upgrade(),
        sources.rooms.upgrade(),
        sources.pushers.upgrade(),
        sources.account_data.upgrade(),
        sources.profiles.upgrade(),
    ) else {
        return false;
    };
    let cursor = read_cursor(&store);
    let position = rooms.stream_position();
    if position <= cursor {
        return true;
    }
    let mut pass = Pass {
        rooms: &rooms,
        pushers: &pushers,
        account_data: &account_data,
        profiles: &profiles,
        pushers_of: HashMap::new(),
        readers_of: HashMap::new(),
        rulesets: HashMap::new(),
        facts: HashMap::new(),
        ignored: HashMap::new(),
        display_names: HashMap::new(),
        unread: HashMap::new(),
        sender_names: HashMap::new(),
        badges,
    };
    for room_id in rooms.take_purged() {
        pass.badges.forget_room(&room_id);
    }
    match rooms.stream_events(cursor, position, BATCH_LIMIT) {
        Ok((records, advance_to)) => {
            // Before any badge is counted: the first event's badge
            // covers what came after it too.
            // Once per room, however many of the batch's events
            // are in it: forgetting walks every reader remembered.
            let mut forgotten = std::collections::HashSet::new();
            for (room_id, _) in &records {
                if forgotten.insert(room_id.as_str()) {
                    pass.badges.forget_room(room_id);
                }
            }
            let judged = records
                .iter()
                .flat_map(|(room_id, event)| {
                    let timing = pass.timing_of(event);
                    let mut found = pass.notifications_for(room_id, event);
                    for (_, pending) in &mut found {
                        pending.timing = timing;
                    }
                    found
                })
                .collect();
            queue_judged(&store, lanes, next_seq, judged, advance_to);
        }
        Err(error) => tracing::warn!("push: reading the stream: {error}"),
    }
    true
}

/// Queue what a pass judged, and move the cursor past the events it came
/// from, in one write.
///
/// Why the notifications are stored rather than the cursor held back
/// until they are delivered: the cursor is one position for every
/// gateway, so holding it for a gateway that is down would, after a
/// restart, judge again and resend everything the healthy gateways
/// already took -- every phone ringing twice for one dead URL. And a
/// judgement made again later is a different one: unread counts and rules
/// have moved on. A row per notification, in the batch that already
/// writes the cursor, keeps exactly what was judged at the price of one
/// write per notification and one delete per answer.
fn queue_judged(
    store: &FjallStore,
    lanes: &mut Lanes,
    next_seq: &mut u64,
    mut judged: Vec<(String, Pending)>,
    advance_to: u64,
) {
    let mut rows = Vec::with_capacity(judged.len() + 1);
    for (url, pending) in &mut judged {
        pending.seq = *next_seq;
        *next_seq += 1;
        let stored = Stored {
            url: url.as_str().into(),
            user_id: pending.user_id.as_str().into(),
            body: std::borrow::Cow::Borrowed(&pending.body),
            devices: pending.devices.as_slice().into(),
        };
        if let Ok(bytes) = serde_json::to_vec(&stored) {
            rows.push((spindle_core::keys::push_pending(pending.seq), bytes));
        }
    }
    rows.push((
        spindle_core::keys::push_cursor(),
        advance_to.to_be_bytes().to_vec(),
    ));
    if let Err(error) = Store::commit_deferred(store, &rows) {
        // Neither the rows nor the cursor: the next pass judges these
        // events again, rather than sending what a restart would forget.
        tracing::warn!("push: queueing notifications: {error}");
        return;
    }
    let mut dropped = Vec::new();
    for (url, pending) in judged {
        let queue = &mut lanes.entry(url).or_default().queue;
        if queue.len() >= QUEUE_CAP
            && let Some(oldest) = queue.pop_front()
        {
            dropped.push(spindle_core::keys::push_pending(oldest.seq));
        }
        queue.push_back(pending);
    }
    // One write for every row the caps dropped, not one per row: a burst
    // past a down gateway's cap drops as many as it queues.
    if !dropped.is_empty() {
        let _ = Store::delete_batch(store, &dropped);
    }
}

/// What a previous run judged and its gateways never answered, back in
/// the queues in the order it was judged; and the next row to write.
fn restore(store: &FjallStore) -> (Lanes, u64) {
    let mut lanes = Lanes::new();
    let mut next_seq = 0;
    let rows = ReadView::scan_prefix(store, &spindle_core::keys::push_pending_all())
        .unwrap_or_else(|error| {
            tracing::warn!("push: reading pending notifications: {error}");
            Vec::new()
        });
    for (key, value) in rows {
        let Some(seq) = spindle_core::keys::push_pending_seq(&key) else {
            continue;
        };
        next_seq = seq + 1;
        let Ok(stored) = serde_json::from_slice::<Stored<'_>>(&value) else {
            let _ = Store::delete(store, &key);
            continue;
        };
        lanes
            .entry(stored.url.into_owned())
            .or_default()
            .queue
            .push_back(Pending {
                seq,
                user_id: stored.user_id.into_owned(),
                body: stored.body.into_owned(),
                devices: stored.devices.into_owned(),
                attempts: 0,
                timing: None,
            });
    }
    (lanes, next_seq)
}

/// Give the free slots to notifications that may go. Each slot goes to the
/// gateway with the fewest in flight, then the one that has waited longest,
/// so a long queue for one gateway does not take them all.
fn dispatch(gateway: &Arc<Gateway>, lanes: &mut Lanes, in_flight: &mut InFlight) {
    let now = Instant::now();
    // Gateways with nothing that may go: every waiting notification is
    // behind one in flight, or its account has no room.
    let mut held: HashSet<String> = HashSet::new();
    let mut of_account: HashMap<String, usize> = HashMap::new();
    for (_, pending) in in_flight.carried.values() {
        *of_account.entry(pending.user_id.clone()).or_default() += 1;
    }
    while in_flight.tasks.len() < MAX_IN_FLIGHT {
        let retrying: usize = lanes
            .values()
            .filter(|lane| lane.failures > 0)
            .map(|lane| lane.in_flight)
            .sum();
        let Some((url, lane)) = lanes
            .iter_mut()
            .filter(|(url, lane)| {
                !lane.queue.is_empty()
                    && !lane.waiting(now)
                    && lane.in_flight < lane.width()
                    && (lane.failures == 0 || retrying < RETRY_SLOTS)
                    && !held.contains(*url)
            })
            .min_by_key(|(_, lane)| (lane.in_flight, lane.queue.front().map(|head| head.seq)))
        else {
            break;
        };
        let answering = lane.answered > 0;
        let taken = lane.take(|user_id| {
            answering || of_account.get(user_id).copied().unwrap_or(0) < ACCOUNT_IN_FLIGHT
        });
        let Some(pending) = taken else {
            held.insert(url.clone());
            continue;
        };
        *of_account.entry(pending.user_id.clone()).or_default() += 1;
        let task = in_flight.tasks.spawn({
            let gateway = Arc::clone(gateway);
            let url = url.clone();
            let body = pending.body.to_string();
            async move { gateway.notify(&url, body).await }
        });
        in_flight.carried.insert(task.id(), (url.clone(), pending));
    }
    // A lane with nothing queued or in flight is dropped, failures and
    // all: a gateway URL is a user's to choose, so keeping one lane per
    // URL that ever failed would grow without bound. Its next
    // notification starts at one in flight, as a new gateway does.
    lanes.retain(|_, lane| !lane.queue.is_empty() || lane.in_flight > 0);
}

/// Record what gateways answered: forget the rows of what is finished with
/// -- answered, or given up on -- and the pushers a gateway `rejected`, and
/// put what failed back in its queue to wait. Returns `false` once the
/// store is gone, which ends the loop.
fn settle(
    sources: &Sources,
    lanes: &mut Lanes,
    carried: &mut HashMap<tokio::task::Id, (String, Pending)>,
    retry_base: Duration,
    answers: Vec<Answer>,
) -> bool {
    // Upgraded afresh, like the federation outbox's acknowledgement: if the
    // router went while a request was in flight, the rows wait and the next
    // start sends them again, and the registrations outlive a shutdown
    // either way -- a rejected pushkey the loop could not forget is
    // forgotten on the next answer from that gateway.
    let (Some(store), Some(pushers), Some(metrics)) = (
        sources.store.upgrade(),
        sources.pushers.upgrade(),
        sources.metrics.upgrade(),
    ) else {
        return false;
    };
    let mut finished = Vec::new();
    for answer in answers {
        let (id, answer) = answer.unwrap_or_else(|error| {
            let why = Failure::Transient("delivery task failed".to_owned());
            (error.id(), Err(why))
        });
        let Some((url, mut pending)) = carried.remove(&id) else {
            continue;
        };
        let lane = lanes.entry(url.clone()).or_default();
        lane.released(&pending);
        let now = Instant::now();
        match answer {
            Ok(rejected) => {
                lane.succeeded(now);
                if let Some((kind, committed)) = pending.timing {
                    metrics.observe_push_dispatch(kind, committed.elapsed());
                }
                for (app_id, pushkey) in &pending.devices {
                    if rejected.contains(pushkey) {
                        // The gateway has said this device is gone (the app
                        // was uninstalled, the token revoked). The spec has
                        // the homeserver remove the pusher, and nothing
                        // else would.
                        let _ = pushers.remove(&pending.user_id, app_id, pushkey);
                    }
                }
            }
            Err(Failure::Permanent(why)) => {
                // Warn, not debug: the one question an operator asks of push
                // is why a phone was not told, and a dropped notification is
                // the answer. Only the host is logged: a UnifiedPush gateway
                // URL carries the device's topic, which is as good as a
                // credential.
                tracing::warn!("push to {} dropped: {why}", gateway_host(&url));
            }
            Err(Failure::Transient(why)) => {
                tracing::warn!(
                    "push to {} failed, attempt {}: {why}",
                    gateway_host(&url),
                    pending.attempts + 1
                );
                lane.failed(now, retry_base);
                pending.attempts += 1;
                if pending.attempts < MAX_ATTEMPTS {
                    lane.put_back(pending);
                    continue;
                }
            }
        }
        finished.push(spindle_core::keys::push_pending(pending.seq));
    }
    // One write for every row this round of answers finished with, not
    // one per answer: a gateway answering a ring's worth at once used to
    // cost a tombstone write per phone. A failed batch leaves the rows,
    // and the next start sends those notifications again -- the same
    // side a failed single delete erred on.
    if !finished.is_empty() {
        let _ = Store::delete_batch(store.as_ref(), &finished);
    }
    true
}

/// The host of a gateway URL, for a log line. The path, query and any
/// `user:password@` part are left out: they can identify the device or be
/// a credential, and a log is read by more people than the store is.
fn gateway_host(url: &str) -> String {
    url.parse::<reqwest::Url>()
        .ok()
        .and_then(|parsed| parsed.host_str().map(str::to_owned))
        .unwrap_or_else(|| "an unparseable address".to_owned())
}

/// The room facts the rules ask about, gathered once per room per pass.
struct RoomFacts {
    members: Arc<Vec<String>>,
    power_levels: Value,
    name: Option<String>,
    alias: Option<String>,
}

/// What one pass has already looked up, so a busy room does not pay a
/// member scan, a ruleset read and a profile read per event per reader.
struct Pass<'a> {
    rooms: &'a Rooms,
    pushers: &'a Pushers,
    account_data: &'a AccountData,
    profiles: &'a Profiles,
    pushers_of: HashMap<String, Vec<Value>>,
    /// The joined members of a room who may hold a pusher, by room.
    readers_of: HashMap<String, Vec<String>>,
    rulesets: HashMap<String, std::sync::Arc<Value>>,
    facts: HashMap<String, RoomFacts>,
    /// Who each reader ignores, their display name and their badge: each
    /// is a store read (the badge a scan of their rooms too), and none of
    /// them is a fact about the event being judged, so a batch asks once
    /// per reader however many of its events notify them. The badge is
    /// already that kind of snapshot: `judge` forgets the batch's rooms
    /// before it starts, so the first event's count covers the rest.
    ignored: HashMap<String, crate::account_data::IgnoredUsers>,
    display_names: HashMap<String, Option<String>>,
    unread: HashMap<String, usize>,
    /// A sender as each room knows them, by `(room, sender)`.
    sender_names: HashMap<(String, String), Option<String>>,
    badges: &'a mut Badges,
}

impl Pass<'_> {
    /// Every notification `event` produces: one per `(reader, gateway,
    /// format)`, carrying every device of that reader on that gateway.
    fn notifications_for(&mut self, room_id: &str, event: &Value) -> Vec<(String, Pending)> {
        // A dummy event merges forks (#626); it is nobody's news.
        if crate::rooms::extremities::is_dummy_event(event) {
            return Vec::new();
        }
        let sender = event["sender"].as_str().unwrap_or_default().to_owned();
        let readers = self.readers_for(room_id, event, &sender);
        if readers.is_empty() {
            return Vec::new();
        }
        let Some(facts) = self.facts_of(room_id) else {
            return Vec::new();
        };
        let member_count = facts.members.len();
        let power_levels = facts.power_levels.clone();
        let room_name = facts.name.clone();
        let room_alias = facts.alias.clone();
        let sender_display_name = self.sender_name(room_id, &sender);

        let mut out = Vec::new();
        for reader in readers {
            let http_pushers = self.live_http_pushers(&reader);
            if http_pushers.is_empty() {
                continue;
            }
            // An invite is a state event and is hidden from them all the
            // same, so here the sender alone decides.
            if self.ignores(&reader, &sender) {
                continue;
            }
            let ruleset = self.ruleset_of(&reader);
            let display_name = self.display_name_of(&reader);
            let context = crate::push_rules::Context {
                user_id: &reader,
                display_name: display_name.as_deref(),
                room_id,
                member_count,
                power_levels: &power_levels,
            };
            let Some(actions) = crate::push_rules::evaluate(&ruleset, event, &context) else {
                continue;
            };
            let tweaks = tweaks_of(&actions);
            let unread = self.unread_of(&reader);

            // One body per gateway per format: the spec lets devices on
            // the same gateway share a request, and the two formats say
            // different things.
            let mut by_gateway: BTreeMap<(String, bool), Vec<Value>> = BTreeMap::new();
            for pusher in http_pushers {
                let url = pusher["data"]["url"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned();
                let id_only = pusher["data"]["format"] == "event_id_only";
                let mut data = pusher["data"].clone();
                if let Some(object) = data.as_object_mut() {
                    object.remove("url");
                }
                by_gateway.entry((url, id_only)).or_default().push(json!({
                    "app_id": pusher["app_id"],
                    "pushkey": pusher["pushkey"],
                    "data": data,
                    "tweaks": tweaks,
                }));
            }
            for ((url, id_only), devices) in by_gateway {
                let device_ids = devices
                    .iter()
                    .map(|device| {
                        (
                            device["app_id"].as_str().unwrap_or_default().to_owned(),
                            device["pushkey"].as_str().unwrap_or_default().to_owned(),
                        )
                    })
                    .collect();
                let body = notification_body(
                    event,
                    room_id,
                    &reader,
                    id_only,
                    unread,
                    &tweaks,
                    sender_display_name.as_deref(),
                    room_name.as_deref(),
                    room_alias.as_deref(),
                    devices,
                );
                out.push((
                    url,
                    Pending {
                        // Numbered when queued, in the batch that stores it.
                        seq: 0,
                        user_id: reader.clone(),
                        body,
                        devices: device_ids,
                        attempts: 0,
                        timing: None,
                    },
                ));
            }
        }
        out
    }

    /// What a delivery of `event` is timed as and from, if its commit is
    /// still remembered.
    fn timing_of(&self, event: &Value) -> Option<(PushKind, Instant)> {
        let kind = if is_ring(event["type"].as_str().unwrap_or_default()) {
            PushKind::Ring
        } else {
            PushKind::Other
        };
        let committed = self.rooms.committed_at(event["event_id"].as_str()?)?;
        Some((kind, committed))
    }

    /// Who `event` may notify: everyone joined, and -- for an invite -- the
    /// one person it is addressed to, who is not joined yet and is exactly
    /// who `.m.rule.invite_for_me` exists to reach. Not its sender: a
    /// reader's own events never notify, the spec's one rule the ruleset
    /// does not spell out.
    ///
    /// Only those who may hold a pusher. Most members of a large room hold
    /// none, and a remote member never does.
    fn readers_for(&mut self, room_id: &str, event: &Value, sender: &str) -> Vec<String> {
        if !self.readers_of.contains_key(room_id) {
            let readers = self
                .rooms
                .joined_member_ids(room_id)
                .map(|members| self.pushers.possible_holders(&members))
                .unwrap_or_default();
            self.readers_of.insert(room_id.to_owned(), readers);
        }
        let mut readers = self.readers_of[room_id].clone();
        if event["type"] == "m.room.member"
            && event["content"]["membership"] == "invite"
            && let Some(invitee) = event["state_key"].as_str()
            && !readers.iter().any(|reader| reader == invitee)
        {
            readers.extend(self.pushers.possible_holders(&[invitee.to_owned()]));
        }
        readers.retain(|reader| reader != sender);
        readers
    }

    fn facts_of(&mut self, room_id: &str) -> Option<&RoomFacts> {
        if !self.facts.contains_key(room_id) {
            let members = self.rooms.joined_member_ids(room_id).ok()?;
            // `state_event_unscoped` answers with the event's content.
            let state = |event_type: &str, field: &str| {
                self.rooms
                    .state_event_unscoped(room_id, event_type, "")
                    .ok()
                    .and_then(|content| content[field].as_str().map(str::to_owned))
            };
            let facts = RoomFacts {
                members,
                power_levels: self
                    .rooms
                    .state_event_unscoped(room_id, "m.room.power_levels", "")
                    .unwrap_or_else(|_| json!({})),
                name: state("m.room.name", "name"),
                alias: state("m.room.canonical_alias", "alias"),
            };
            self.facts.insert(room_id.to_owned(), facts);
        }
        self.facts.get(room_id)
    }

    /// The reader's http pushers that receive anything: MSC3881 lets
    /// another client switch one off, and one switched off stays
    /// registered and gets nothing.
    fn live_http_pushers(&mut self, user_id: &str) -> Vec<Value> {
        self.pushers_for(user_id)
            .iter()
            .filter(|pusher| {
                pusher["kind"] == "http"
                    && pusher["data"]["url"].is_string()
                    && pusher["enabled"] != false
            })
            .cloned()
            .collect()
    }

    fn pushers_for(&mut self, user_id: &str) -> &Vec<Value> {
        if !self.pushers_of.contains_key(user_id) {
            let pushers = self.pushers.list(user_id).unwrap_or_default();
            self.pushers_of.insert(user_id.to_owned(), pushers);
        }
        &self.pushers_of[user_id]
    }

    fn ruleset_of(&mut self, user_id: &str) -> std::sync::Arc<Value> {
        if !self.rulesets.contains_key(user_id) {
            let ruleset = self
                .account_data
                .get(user_id, "", crate::push_rules::TYPE)
                .ok()
                .flatten()
                .map_or_else(
                    || crate::push_rules::shared_defaults(user_id),
                    |stored| std::sync::Arc::new(crate::push_rules::with_defaults(stored, user_id)),
                );
            self.rulesets.insert(user_id.to_owned(), ruleset);
        }
        std::sync::Arc::clone(&self.rulesets[user_id])
    }

    fn ignores(&mut self, reader: &str, sender: &str) -> bool {
        if !self.ignored.contains_key(reader) {
            let ignored = self.account_data.ignored_users(reader);
            self.ignored.insert(reader.to_owned(), ignored);
        }
        self.ignored[reader].contains(sender)
    }

    fn display_name_of(&mut self, reader: &str) -> Option<String> {
        if !self.display_names.contains_key(reader) {
            let name = self.profiles.get(reader).ok().and_then(|p| p.displayname);
            self.display_names.insert(reader.to_owned(), name);
        }
        self.display_names[reader].clone()
    }

    fn unread_of(&mut self, reader: &str) -> usize {
        if !self.unread.contains_key(reader) {
            let unread = self.badges.unread(self.rooms, reader);
            self.unread.insert(reader.to_owned(), unread);
        }
        self.unread[reader]
    }

    fn sender_name(&mut self, room_id: &str, sender: &str) -> Option<String> {
        let key = (room_id.to_owned(), sender.to_owned());
        if !self.sender_names.contains_key(&key) {
            let name = self.display_name_in(room_id, sender);
            self.sender_names.insert(key.clone(), name);
        }
        self.sender_names[&key].clone()
    }

    /// The sender as the room knows them, falling back to their profile.
    fn display_name_in(&self, room_id: &str, user_id: &str) -> Option<String> {
        self.rooms
            .state_event_unscoped(room_id, "m.room.member", user_id)
            .ok()
            .and_then(|content| content["displayname"].as_str().map(str::to_owned))
            .or_else(|| self.profiles.get(user_id).ok().and_then(|p| p.displayname))
    }
}

/// The `set_tweak` actions as the object the gateway expects: a tweak
/// with no value is `true`.
fn tweaks_of(actions: &[Value]) -> Value {
    let mut tweaks = serde_json::Map::new();
    for action in actions {
        if let Some(name) = action["set_tweak"].as_str() {
            tweaks.insert(
                name.to_owned(),
                action.get("value").cloned().unwrap_or(Value::Bool(true)),
            );
        }
    }
    Value::Object(tweaks)
}

/// The spec's notification object.
///
/// `prio` is what the gateway uses to decide whether to wake the device:
/// high for anything with a sound or a highlight -- a ring is a highlight,
/// through `m.mentions` -- and for an encrypted event, which the device
/// has to decrypt before it can know. `event_id_only` strips the body to
/// what its name says: the device fetches the rest itself, and a gateway
/// asked for that format is one the client does not trust with content.
#[allow(clippy::too_many_arguments)]
fn notification_body(
    event: &Value,
    room_id: &str,
    reader: &str,
    id_only: bool,
    unread: usize,
    tweaks: &Value,
    sender_display_name: Option<&str>,
    room_name: Option<&str>,
    room_alias: Option<&str>,
    devices: Vec<Value>,
) -> Value {
    let mut notification = serde_json::Map::new();
    notification.insert("event_id".to_owned(), event["event_id"].clone());
    notification.insert("room_id".to_owned(), json!(room_id));
    notification.insert("counts".to_owned(), json!({ "unread": unread }));
    notification.insert("devices".to_owned(), Value::Array(devices));
    if !id_only {
        let loud = tweaks["highlight"]
            .as_bool()
            .unwrap_or(tweaks["highlight"].is_string())
            || tweaks.get("sound").is_some()
            || event["type"] == "m.room.encrypted";
        notification.insert("prio".to_owned(), json!(if loud { "high" } else { "low" }));
        notification.insert("type".to_owned(), event["type"].clone());
        notification.insert("sender".to_owned(), event["sender"].clone());
        notification.insert("content".to_owned(), event["content"].clone());
        if let Some(name) = sender_display_name {
            notification.insert("sender_display_name".to_owned(), json!(name));
        }
        if let Some(name) = room_name {
            notification.insert("room_name".to_owned(), json!(name));
        }
        if let Some(alias) = room_alias {
            notification.insert("room_alias".to_owned(), json!(alias));
        }
        if event["type"] == "m.room.member" && event["state_key"] == reader {
            notification.insert("user_is_target".to_owned(), Value::Bool(true));
        }
    }
    json!({ "notification": Value::Object(notification) })
}

/// The stream position every event at or below which has been judged; 0
/// for never.
fn read_cursor(store: &FjallStore) -> u64 {
    ReadView::get(store, &spindle_core::keys::push_cursor())
        .ok()
        .flatten()
        .and_then(|raw| raw.get(..8).and_then(|bytes| bytes.try_into().ok()))
        .map_or(0, u64::from_be_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pending(seq: u64, pushkey: &str) -> Pending {
        Pending {
            seq,
            user_id: "@bob:x".to_owned(),
            body: Value::Null,
            devices: vec![("app".to_owned(), pushkey.to_owned())],
            attempts: 0,
            timing: None,
        }
    }

    #[test]
    fn a_device_waits_for_its_own_answer_and_not_for_another_devices() {
        let mut lane = Lane::default();
        for (seq, key) in [(1, "a"), (2, "a"), (3, "b"), (4, "a"), (5, "b")] {
            lane.queue.push_back(pending(seq, key));
        }
        let first = lane.take(|_| true).unwrap();
        assert_eq!(first.seq, 1);
        let second = lane.take(|_| true).unwrap();
        assert_eq!(second.seq, 3, "device a is busy, device b is not");
        assert!(lane.take(|_| true).is_none(), "both devices are busy");

        // A failure goes back ahead of what was queued behind it.
        lane.released(&first);
        lane.put_back(first);
        assert_eq!(lane.take(|_| true).unwrap().seq, 1);
        lane.released(&second);
        assert_eq!(lane.take(|_| true).unwrap().seq, 5);
    }

    #[test]
    fn a_notification_for_two_devices_is_not_overtaken_on_either() {
        let mut lane = Lane::default();
        lane.queue.push_back(pending(1, "a"));
        let mut both = pending(2, "a");
        both.devices.push(("app".to_owned(), "b".to_owned()));
        lane.queue.push_back(both);
        lane.queue.push_back(pending(3, "b"));
        assert_eq!(lane.take(|_| true).unwrap().seq, 1);
        assert!(
            lane.take(|_| true).is_none(),
            "3 is behind 2, which waits for 1"
        );
    }

    #[test]
    fn requests_that_fail_together_are_one_failure() {
        let mut lane = Lane::default();
        let base = Duration::from_millis(100);
        let now = Instant::now();
        for _ in 0..GATEWAY_IN_FLIGHT * 2 {
            lane.succeeded(now);
        }
        assert_eq!(lane.width(), GATEWAY_IN_FLIGHT);
        lane.failed(now, base);
        lane.failed(now, base);
        assert_eq!((lane.failures, lane.width()), (1, 1));
        // One that was sent beside them and answered does not end the wait.
        lane.succeeded(now);
        assert!(lane.waiting(now));
        let later = now + base * 2;
        assert!(!lane.waiting(later));
        lane.failed(later, base);
        assert_eq!(lane.failures, 2);
        assert!(lane.waiting(later + base * 3));
        lane.succeeded(later + base * 4);
        assert_eq!((lane.failures, lane.width()), (0, 2));
    }

    #[test]
    fn a_lane_with_nothing_left_is_dropped_however_it_failed() {
        let gateway = Arc::new(Gateway::new(&[]).unwrap());
        let mut lanes = Lanes::from([(
            "https://push.example.org/_matrix/push/v1/notify".to_owned(),
            Lane {
                failures: 3,
                ..Lane::default()
            },
        )]);
        dispatch(&gateway, &mut lanes, &mut InFlight::default());
        assert!(lanes.is_empty());
    }

    /// Everything a pass reads, over a store of its own.
    struct Fixture {
        _dir: tempfile::TempDir,
        store: Arc<FjallStore>,
        rooms: Rooms,
        pushers: Pushers,
        account_data: AccountData,
        profiles: Profiles,
        key: ruma::signatures::Ed25519KeyPair,
    }

    impl Fixture {
        fn new() -> Self {
            let dir = tempfile::TempDir::new().unwrap();
            let store = Arc::new(FjallStore::open(dir.path()).unwrap());
            let document = ruma::signatures::Ed25519KeyPair::generate();
            Self {
                rooms: Rooms::new(Arc::clone(&store), "example.org"),
                pushers: Pushers::new(Arc::clone(&store)),
                account_data: AccountData::new(Arc::clone(&store)),
                profiles: Profiles::new(Arc::clone(&store)),
                key: ruma::signatures::Ed25519KeyPair::from_der(&document, "1".to_owned()).unwrap(),
                store,
                _dir: dir,
            }
        }

        /// A room of alice's with `members` others in it.
        fn room_of(&self, members: usize) -> String {
            let none = serde_json::Map::new();
            let room = self
                .rooms
                .create(
                    "@alice:example.org",
                    &self.key,
                    None,
                    None,
                    Some("public_chat"),
                    &[],
                    &[],
                    None,
                    None,
                    None,
                    &none,
                )
                .unwrap();
            for index in 0..members {
                let user = format!("@m{index}:example.org");
                self.rooms
                    .set_membership(&room, &user, &user, "join", None, &self.key)
                    .unwrap();
            }
            room
        }

        fn set_pusher(&self, user_id: &str) {
            let pusher = json!({
                "app_id": "app", "pushkey": "key", "kind": "http",
                "data": { "url": "https://push.example.org/_matrix/push/v1/notify" },
            });
            self.pushers.set(user_id, "app", "key", &pusher).unwrap();
        }

        /// Send a message to `room` and judge it in a pass of its own:
        /// whom it notifies, and the store scans that took.
        fn judge_a_message(&self, room: &str) -> (Vec<String>, u64) {
            let before = self.rooms.stream_position();
            let content = json!({ "msgtype": "m.text", "body": "hi" });
            self.rooms
                .send(
                    room,
                    "@alice:example.org",
                    &self.key,
                    "m.room.message",
                    &content,
                )
                .unwrap();
            let (records, _) = self
                .rooms
                .stream_events(before, self.rooms.stream_position(), BATCH_LIMIT)
                .unwrap();
            let mut badges = Badges::default();
            let mut pass = Pass {
                rooms: &self.rooms,
                pushers: &self.pushers,
                account_data: &self.account_data,
                profiles: &self.profiles,
                pushers_of: HashMap::new(),
                readers_of: HashMap::new(),
                rulesets: HashMap::new(),
                facts: HashMap::new(),
                ignored: HashMap::new(),
                display_names: HashMap::new(),
                unread: HashMap::new(),
                sender_names: HashMap::new(),
                badges: &mut badges,
            };
            let scans = self.store.scans();
            let notified = records
                .iter()
                .flat_map(|(room_id, event)| pass.notifications_for(room_id, event))
                .map(|(_, pending)| pending.user_id)
                .collect();
            (notified, self.store.scans() - scans)
        }

        /// Send `count` messages to `room` and judge them in one pass, as
        /// `judge` judges a tick's batch: how many notifications that
        /// produced, and the store reads and scans it took.
        fn judge_messages(&self, room: &str, count: usize) -> (usize, u64, u64) {
            let before = self.rooms.stream_position();
            let content = json!({ "msgtype": "m.text", "body": "hi" });
            for _ in 0..count {
                self.rooms
                    .send(
                        room,
                        "@alice:example.org",
                        &self.key,
                        "m.room.message",
                        &content,
                    )
                    .unwrap();
            }
            let (records, _) = self
                .rooms
                .stream_events(before, self.rooms.stream_position(), BATCH_LIMIT)
                .unwrap();
            let mut badges = Badges::default();
            badges.forget_room(room);
            let mut pass = Pass {
                rooms: &self.rooms,
                pushers: &self.pushers,
                account_data: &self.account_data,
                profiles: &self.profiles,
                pushers_of: HashMap::new(),
                readers_of: HashMap::new(),
                rulesets: HashMap::new(),
                facts: HashMap::new(),
                ignored: HashMap::new(),
                display_names: HashMap::new(),
                unread: HashMap::new(),
                sender_names: HashMap::new(),
                badges: &mut badges,
            };
            let (reads, scans) = (self.store.reads(), self.store.scans());
            let notified = records
                .iter()
                .map(|(room_id, event)| pass.notifications_for(room_id, event).len())
                .sum();
            (
                notified,
                self.store.reads() - reads,
                self.store.scans() - scans,
            )
        }
    }

    /// Counted in scans opened, because one that finds nothing returns no
    /// row and still seeks the whole tree.
    #[test]
    fn judging_an_event_does_not_ask_the_store_about_members_without_a_pusher() {
        let fixture = Fixture::new();
        let (small, large) = (fixture.room_of(3), fixture.room_of(120));
        fixture.judge_a_message(&small);
        for room in [&small, &large] {
            assert_eq!(fixture.judge_a_message(room), (Vec::new(), 0));
        }

        fixture.set_pusher("@m1:example.org");
        let (notified, scans) = fixture.judge_a_message(&small);
        assert_eq!(notified, ["@m1:example.org"]);
        assert_eq!(
            fixture.judge_a_message(&large),
            (notified, scans),
            "one reader with a pusher costs the same in a room of any size"
        );
    }

    #[test]
    fn judging_a_batch_asks_the_store_about_each_reader_once_not_once_per_event() {
        let fixture = Fixture::new();
        let room = fixture.room_of(8);
        for index in 0..8 {
            fixture.set_pusher(&format!("@m{index}:example.org"));
        }
        // Warm the room's own caches, so the counts below are the pass's.
        fixture.judge_messages(&room, 1);
        let (one, reads_one, scans_one) = fixture.judge_messages(&room, 1);
        let (many, reads_many, scans_many) = fixture.judge_messages(&room, 32);
        assert_eq!((one, many), (8, 256));
        assert_eq!(
            (reads_many, scans_many),
            (reads_one, scans_one),
            "32 events for the same 8 readers cost the store what 1 does"
        );
    }

    #[test]
    fn a_pusher_is_seen_from_the_moment_it_is_set_until_it_is_removed() {
        let fixture = Fixture::new();
        let room = fixture.room_of(2);
        let notified = || fixture.judge_a_message(&room).0;
        // One set before the first look, one after it.
        fixture.set_pusher("@m0:example.org");
        assert_eq!(notified(), ["@m0:example.org"]);
        fixture.set_pusher("@m1:example.org");
        assert_eq!(notified(), ["@m0:example.org", "@m1:example.org"]);
        // Deleted the way the end of a session does it, past `Pushers`.
        Store::delete(
            fixture.store.as_ref(),
            &spindle_core::keys::pusher("@m0:example.org", "app", "key"),
        )
        .unwrap();
        assert_eq!(notified(), ["@m1:example.org"]);
        fixture.set_pusher("@m0:example.org");
        assert_eq!(notified(), ["@m0:example.org", "@m1:example.org"]);
    }

    /// Purged messages leave the badge though no event says so: the next
    /// push, from any room, carries what the reader still has to read.
    #[test]
    fn a_badge_leaves_out_messages_purged_since_the_last_one() {
        const BOB: &str = "@m0:example.org";
        let fixture = Fixture::new();
        let (quiet, busy) = (fixture.room_of(1), fixture.room_of(1));
        fixture.set_pusher(BOB);
        let metrics = Arc::new(Metrics::new());
        let gateway = Arc::new(Gateway::new(&[]).unwrap());
        let Fixture {
            _dir,
            store,
            rooms,
            pushers,
            account_data,
            profiles,
            key,
        } = fixture;
        let (rooms, pushers) = (Arc::new(rooms), Arc::new(pushers));
        let (account_data, profiles) = (Arc::new(account_data), Arc::new(profiles));
        let sources = Sources {
            store: Arc::downgrade(&store),
            rooms: Arc::downgrade(&rooms),
            pushers: Arc::downgrade(&pushers),
            account_data: Arc::downgrade(&account_data),
            profiles: Arc::downgrade(&profiles),
            gateway: Arc::downgrade(&gateway),
            metrics: Arc::downgrade(&metrics),
        };
        let say = |room: &str| {
            let content = json!({ "msgtype": "m.text", "body": "hi" });
            let alice = "@alice:example.org";
            rooms
                .send(room, alice, &key, "m.room.message", &content)
                .unwrap()
        };
        let (mut next_seq, mut badges) = (0, Badges::default());
        let mut pushed_badge = || {
            let mut lanes = Lanes::new();
            assert!(judge(&sources, &mut lanes, &mut next_seq, &mut badges));
            let lane = lanes.values().next().expect("one gateway");
            let last = lane.queue.back().expect("a notification");
            last.body["notification"]["counts"]["unread"].clone()
        };

        let said: Vec<String> = (0..3).map(|_| say(&quiet)).collect();
        say(&busy);
        assert_eq!(pushed_badge(), 4);

        // The older messages of the quiet room.
        let anchor = crate::rooms::StateAtAnchor::Event(said[2].clone());
        let (floor, _) = rooms.resolve_anchor(&quiet, &anchor).unwrap();
        let purged = rooms.truncate_room_log(&quiet, floor).unwrap().bodies;
        assert!(purged > 0);
        say(&busy);
        assert_eq!(pushed_badge(), 5 - purged, "without what was purged");
    }

    #[test]
    fn a_pusher_url_is_judged_on_what_can_be_seen_without_a_network() {
        let gateway = Gateway::new(&[]).unwrap();
        assert!(
            gateway
                .vet_url("https://push.example.org/_matrix/push/v1/notify")
                .is_ok()
        );
        assert!(
            gateway
                .vet_url("http://push.example.org/_matrix/push/v1/notify")
                .is_ok()
        );
        // The wrong path is a URL that is not a push gateway, whatever host it names.
        assert!(gateway.vet_url("https://push.example.org/notify").is_err());
        assert!(
            gateway
                .vet_url("ftp://push.example.org/_matrix/push/v1/notify")
                .is_err()
        );
        assert!(gateway.vet_url("not a url").is_err());
        // A literal inside address never reaches DNS, so it is refused here.
        assert!(
            gateway
                .vet_url("http://127.0.0.1:9000/_matrix/push/v1/notify")
                .is_err()
        );
        assert!(
            gateway
                .vet_url("http://169.254.169.254/_matrix/push/v1/notify")
                .is_err()
        );
        assert!(
            gateway
                .vet_url("http://[::1]/_matrix/push/v1/notify")
                .is_err()
        );
        // Listing the range opens it back up.
        let opened = Gateway::new(&["127.0.0.0/8".to_owned()]).unwrap();
        assert!(
            opened
                .vet_url("http://127.0.0.1:9000/_matrix/push/v1/notify")
                .is_ok()
        );
    }

    #[test]
    fn a_gateway_is_named_in_the_log_by_its_host_alone() {
        assert_eq!(
            gateway_host("https://push.example.org/_matrix/push/v1/notify?topic=secret"),
            "push.example.org"
        );
        assert_eq!(
            gateway_host("https://user:hunter2@push.example.org:8443/_matrix/push/v1/notify"),
            "push.example.org"
        );
        assert_eq!(gateway_host("not a url"), "an unparseable address");
    }

    #[test]
    fn a_bad_allow_list_entry_is_refused_at_construction() {
        assert!(Gateway::new(&["not-a-range".to_owned()]).is_err());
    }

    #[test]
    fn tweaks_are_rendered_as_the_gateway_expects() {
        let actions = vec![
            json!("notify"),
            json!({ "set_tweak": "sound", "value": "default" }),
            json!({ "set_tweak": "highlight" }),
        ];
        assert_eq!(
            tweaks_of(&actions),
            json!({ "sound": "default", "highlight": true })
        );
    }

    #[test]
    fn a_highlight_or_a_sound_is_high_priority_and_id_only_strips_the_body() {
        let event = json!({
            "event_id": "$e", "type": "m.room.message", "sender": "@alice:x",
            "content": { "body": "hi" },
        });
        let devices = vec![json!({ "app_id": "a", "pushkey": "k", "data": {}, "tweaks": {} })];
        let quiet = notification_body(
            &event,
            "!r",
            "@bob:x",
            false,
            3,
            &json!({}),
            None,
            None,
            None,
            devices.clone(),
        );
        assert_eq!(quiet["notification"]["prio"], "low");
        assert_eq!(quiet["notification"]["counts"]["unread"], 3);
        assert_eq!(quiet["notification"]["content"]["body"], "hi");
        let loud = notification_body(
            &event,
            "!r",
            "@bob:x",
            false,
            3,
            &json!({ "highlight": true }),
            Some("Alice"),
            Some("The room"),
            None,
            devices.clone(),
        );
        assert_eq!(loud["notification"]["prio"], "high");
        assert_eq!(loud["notification"]["sender_display_name"], "Alice");
        assert_eq!(loud["notification"]["room_name"], "The room");
        let stripped = notification_body(
            &event,
            "!r",
            "@bob:x",
            true,
            3,
            &json!({ "highlight": true }),
            Some("Alice"),
            None,
            None,
            devices,
        );
        assert_eq!(stripped["notification"]["event_id"], "$e");
        assert!(stripped["notification"].get("content").is_none());
        assert!(stripped["notification"].get("sender").is_none());
        assert!(stripped["notification"].get("prio").is_none());
    }

    #[tokio::test]
    async fn slots_are_shared_between_accounts() {
        let gateway = Arc::new(Gateway::new(&[]).unwrap());
        let hosts: Vec<String> = (0..MAX_IN_FLIGHT * 2).map(|n| format!("g{n}")).collect();
        let mut rows: Vec<(&str, &str, &str)> = hosts
            .iter()
            .map(|host| (host.as_str(), "@many:x", host.as_str()))
            .collect();
        rows.push(("other", "@bob:x", "phone"));
        // Behind one gateway, the account that is full is passed over.
        rows.push(("shared", "@many:x", "tablet"));
        rows.push(("shared", "@carol:x", "phone"));
        let mut lanes = Lanes::new();
        for (seq, (host, user_id, pushkey)) in (0..).zip(rows) {
            let mut row = pending(seq, pushkey);
            user_id.clone_into(&mut row.user_id);
            // Nothing arrives anywhere: the name does not resolve, and the
            // test ends before its requests are polled.
            let url = format!("http://{host}.invalid{NOTIFY_PATH}");
            lanes.entry(url).or_default().queue.push_back(row);
        }
        let mut in_flight = InFlight::default();
        dispatch(&gateway, &mut lanes, &mut in_flight);
        let sent = |user_id: &str| {
            in_flight
                .carried
                .values()
                .filter(|(_, row)| row.user_id == user_id)
                .count()
        };
        assert_eq!(sent("@many:x"), ACCOUNT_IN_FLIGHT);
        assert_eq!((sent("@bob:x"), sent("@carol:x")), (1, 1));
    }
}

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

use std::collections::{BTreeMap, HashMap, VecDeque};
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

/// How many notifications one gateway is sent per pass.
///
/// A gateway serves every device of every user on it, so a ring in a
/// hundred-member room is a hundred notifications to one URL. One per
/// tick would make the last phone ring ten seconds after the first; a
/// batch keeps that to the time the gateway takes to answer, bounded so a
/// slow gateway cannot hold the pass -- and every other gateway's turn --
/// for long.
const SEND_BATCH: usize = 64;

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
    async fn notify(&self, url: &str, body: &Value) -> Result<Vec<String>, Failure> {
        // A registration that was fine when it was stored may name an
        // address the allow-list no longer covers; the resolver cannot
        // catch a literal, so the judgement is repeated here.
        self.vet_url(url).map_err(Failure::Permanent)?;
        let response = self
            .client
            .post(url)
            .header("content-type", "application/json")
            .body(body.to_string())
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

/// Every gateway's waiting notifications, oldest first, by URL.
type Queues = HashMap<String, VecDeque<Pending>>;

/// The delivery loop: walk the stream, judge, queue, send.
///
/// A pass reads what the stream gained since the cursor, judges every
/// event for every reader with a pusher, queues the notifications per
/// gateway URL and advances the cursor; then it sends the head of every
/// queue whose gateway is not backing off. One request per gateway per
/// pass keeps a gateway's notifications in the order they happened, which
/// is the order a badge count has to arrive in to be right at the end.
///
/// Ends once the router is gone, like every delivery loop here.
pub async fn deliver_loop(sources: Sources, retry_base: Duration) {
    let Some((mut queues, mut next_seq)) = sources.store.upgrade().map(|store| restore(&store))
    else {
        return;
    };
    let mut backoff: HashMap<String, (u32, Instant)> = HashMap::new();
    let mut badges = Badges::default();
    loop {
        tokio::time::sleep(TICK).await;
        // Plan under the strong references, send under none: a request in
        // flight to a gateway that never answers must not be what keeps
        // the store open while the runtime shuts down (#292).
        let (Some(store), Some(rooms), Some(pushers), Some(account_data), Some(profiles)) = (
            sources.store.upgrade(),
            sources.rooms.upgrade(),
            sources.pushers.upgrade(),
            sources.account_data.upgrade(),
            sources.profiles.upgrade(),
        ) else {
            return;
        };
        let Some(gateway) = sources.gateway.upgrade() else {
            return;
        };

        let cursor = read_cursor(&store);
        let position = rooms.stream_position();
        if position > cursor {
            let mut pass = Pass {
                rooms: &rooms,
                pushers: &pushers,
                account_data: &account_data,
                profiles: &profiles,
                pushers_of: HashMap::new(),
                readers_of: HashMap::new(),
                rulesets: HashMap::new(),
                facts: HashMap::new(),
                badges: &mut badges,
            };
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
                    queue_judged(&store, &mut queues, &mut next_seq, judged, advance_to);
                }
                Err(error) => tracing::warn!("push: reading the stream: {error}"),
            }
        }
        drop((store, rooms, pushers, account_data, profiles));

        // A batch per gateway per pass, taken from the queues that are not
        // backing off. The gateway client owns no store.
        let now = Instant::now();
        let due: Vec<(String, VecDeque<Pending>)> = queues
            .iter_mut()
            .filter(|(url, _)| backoff.get(*url).is_none_or(|(_, until)| *until <= now))
            .map(|(url, queue)| {
                let take = queue.len().min(SEND_BATCH);
                (url.clone(), queue.drain(..take).collect())
            })
            .collect();
        queues.retain(|_, queue| !queue.is_empty());

        let Some(metrics) = sources.metrics.upgrade() else {
            return;
        };
        let (removals, done) = send_batches(
            &gateway,
            &metrics,
            due,
            &mut queues,
            &mut backoff,
            retry_base,
        )
        .await;
        if done.is_empty() && removals.is_empty() {
            continue;
        }
        // Upgraded afresh, like the federation outbox's acknowledgement: if
        // the router went while a request was in flight, the rows wait and
        // the next start sends them again, and the registrations outlive a
        // shutdown either way -- a rejected pushkey the loop could not
        // forget is forgotten on the next answer from that gateway.
        let (Some(store), Some(pushers)) = (sources.store.upgrade(), sources.pushers.upgrade())
        else {
            return;
        };
        for seq in done {
            let _ = Store::delete(store.as_ref(), &spindle_core::keys::push_pending(seq));
        }
        for (user_id, app_id, pushkey) in removals {
            let _ = pushers.remove(&user_id, &app_id, &pushkey);
        }
    }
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
    queues: &mut Queues,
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
    for (url, pending) in judged {
        let queue = queues.entry(url).or_default();
        if queue.len() >= QUEUE_CAP
            && let Some(dropped) = queue.pop_front()
        {
            let _ = Store::delete(store, &spindle_core::keys::push_pending(dropped.seq));
        }
        queue.push_back(pending);
    }
}

/// What a previous run judged and its gateways never answered, back in
/// the queues in the order it was judged; and the next row to write.
fn restore(store: &FjallStore) -> (Queues, u64) {
    let mut queues = Queues::new();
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
        queues
            .entry(stored.url.into_owned())
            .or_default()
            .push_back(Pending {
                seq,
                user_id: stored.user_id.into_owned(),
                body: stored.body.into_owned(),
                devices: stored.devices.into_owned(),
                attempts: 0,
                timing: None,
            });
    }
    (queues, next_seq)
}

/// Send each gateway its batch, in order, stopping a gateway at its first
/// transient failure: what was not sent goes back to the front of its
/// queue and the gateway backs off. Returns the `(user_id, app_id,
/// pushkey)` of every device a gateway reported `rejected`, and the rows
/// of every notification finished with -- answered, or given up on.
async fn send_batches(
    gateway: &Gateway,
    metrics: &Metrics,
    due: Vec<(String, VecDeque<Pending>)>,
    queues: &mut HashMap<String, VecDeque<Pending>>,
    backoff: &mut HashMap<String, (u32, Instant)>,
    retry_base: Duration,
) -> (Vec<(String, String, String)>, Vec<u64>) {
    let mut removals: Vec<(String, String, String)> = Vec::new();
    let mut done = Vec::new();
    for (url, mut batch) in due {
        while let Some(mut pending) = batch.pop_front() {
            match gateway.notify(&url, &pending.body).await {
                Ok(rejected) => {
                    backoff.remove(&url);
                    if let Some((kind, committed)) = pending.timing {
                        metrics.observe_push_dispatch(kind, committed.elapsed());
                    }
                    for (app_id, pushkey) in &pending.devices {
                        if rejected.contains(pushkey) {
                            // The gateway has said this device is gone
                            // (the app was uninstalled, the token
                            // revoked). The spec has the homeserver
                            // remove the pusher, and nothing else would.
                            removals.push((
                                pending.user_id.clone(),
                                app_id.clone(),
                                pushkey.clone(),
                            ));
                        }
                    }
                    done.push(pending.seq);
                }
                Err(Failure::Permanent(why)) => {
                    // Warn, not debug: the one question an operator asks of
                    // push is why a phone was not told, and a dropped
                    // notification is the answer. Only the host is logged:
                    // a UnifiedPush gateway URL carries the device's topic,
                    // which is as good as a credential.
                    tracing::warn!("push to {} dropped: {why}", gateway_host(&url));
                    done.push(pending.seq);
                }
                Err(Failure::Transient(why)) => {
                    tracing::warn!(
                        "push to {} failed, attempt {}: {why}",
                        gateway_host(&url),
                        pending.attempts + 1
                    );
                    // The one that failed goes back first, then what
                    // was behind it, in order, and the gateway waits.
                    pending.attempts += 1;
                    if pending.attempts < MAX_ATTEMPTS {
                        batch.push_front(pending);
                    } else {
                        done.push(pending.seq);
                    }
                    let queue = queues.entry(url.clone()).or_default();
                    for unsent in batch.into_iter().rev() {
                        queue.push_front(unsent);
                    }
                    let failures = backoff.get(&url).map_or(0, |(count, _)| *count) + 1;
                    let delay = retry_base * 2_u32.saturating_pow(failures.min(6));
                    backoff.insert(url, (failures, Instant::now() + delay));
                    break;
                }
            }
        }
    }
    (removals, done)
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
        let sender_display_name = self.display_name_in(room_id, &sender);

        let mut out = Vec::new();
        for reader in readers {
            let http_pushers = self.live_http_pushers(&reader);
            if http_pushers.is_empty() {
                continue;
            }
            // An invite is a state event and is hidden from them all the
            // same, so here the sender alone decides.
            if self.account_data.ignored_users(&reader).contains(&sender) {
                continue;
            }
            let ruleset = self.ruleset_of(&reader);
            let display_name = self.profiles.get(&reader).ok().and_then(|p| p.displayname);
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
            let unread = self.badges.unread(self.rooms, &reader);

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
}

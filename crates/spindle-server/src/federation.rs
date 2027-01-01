//! Federation identity: signing our requests, verifying theirs.
//!
//! The X-Matrix scheme is the root of all server-to-server trust: every
//! federation request carries a signature over `(method, uri, origin,
//! destination, content)` made with the origin's published ed25519 key.
//! Everything else federation does — accepting events, answering queries —
//! stands on this check, so it fails closed at every fork: an unparseable
//! header, an unfetchable key, a stale key, a destination that is not us,
//! all refuse rather than degrade.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use ruma::{CanonicalJsonObject, CanonicalJsonValue};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use spindle_core::keys::{self};
use spindle_store::{FjallStore, ReadView, Store};

use crate::netguard::{Cidr, VettingResolver, permits};
use crate::signing::ServerKey;

mod edu_outbox;
mod keyring;
pub mod outbox;
mod retry;
mod srv;
pub use keyring::{PeerKeys, signing_key_ids};
use srv::Destination;

use crate::metrics::{KeyFetchResult, KeySource};

/// How long a failed key fetch is remembered before the origin is tried
/// again. Without it every miss refetched, so a stranger could make this
/// server connect to the same unreachable name as often as they could
/// send a header (#288). A minute bounds that at one connection per name
/// per minute, and a peer that was genuinely down retries within it.
/// `(server, room, suggested_only)`: what one hierarchy answer is for.
type HierarchyKey = (String, String, bool);

/// How long a remote hierarchy answer is reused, and how long a failure is
/// remembered. Short, because a space's children change and a client that
/// just added one expects to see it; the failure entry is shorter still so a
/// server that comes back is asked again soon.
const HIERARCHY_TTL: Duration = Duration::from_secs(120);
const HIERARCHY_FAILURE_TTL: Duration = Duration::from_secs(30);
const HIERARCHY_CACHE_MAX: usize = 512;
/// One client request must not wait on a slow peer for the signed-request
/// default of 30 seconds.
const HIERARCHY_TIMEOUT: Duration = Duration::from_secs(5);
const HIERARCHY_MAX_BYTES: usize = 4 * 1024 * 1024;

tokio::task_local! {
    /// The source address of the request this task is serving, so a key
    /// fetch it starts can be charged to it without every route passing the
    /// address down (#943).
    static KEY_FETCH_SOURCE: KeyFetchSource;
}

/// The caller a key fetch is charged to, and whether one was refused.
pub struct KeyFetchSource {
    address: String,
    /// Milliseconds to wait, set when a fetch was refused; 0 if none was.
    refused: std::sync::atomic::AtomicU64,
}

/// Run `work` with its key fetches charged to `address`. Returns the
/// milliseconds the caller must wait if any fetch was refused for budget.
pub async fn with_key_fetch_source<F: std::future::Future>(
    address: String,
    work: F,
) -> (F::Output, Option<u64>) {
    KEY_FETCH_SOURCE
        .scope(
            KeyFetchSource {
                address,
                refused: std::sync::atomic::AtomicU64::new(0),
            },
            async {
                let output = work.await;
                let wait = KEY_FETCH_SOURCE
                    .with(|source| source.refused.load(std::sync::atomic::Ordering::Relaxed));
                (output, (wait > 0).then_some(wait))
            },
        )
        .await
}

const NEGATIVE_CACHE: Duration = Duration::from_secs(60);

/// How soon after a successful fetch an origin is asked again because the
/// key someone named was not in what it said. A peer that has just
/// rotated is found within this; a stranger naming key IDs that do not
/// exist gets at most one fetch of the real server per interval.
const REFETCH_INTERVAL: Duration = Duration::from_secs(10);

/// Bounds for attacker-selected direct-key origins and network work.
const MAX_KEY_FETCH_ORIGINS: usize = 8_192;
const MAX_CONCURRENT_KEY_FETCHES: usize = 32;

/// How soon the notaries are asked about the same origin again, whatever
/// they answered. Their answer for one origin carries its whole history,
/// so asking again sooner learns nothing new.
const NOTARY_INTERVAL: Duration = Duration::from_secs(30);

/// The most notary queries made in one minute, for all origins together.
/// Every server name a stranger can put in front of this server is a
/// possible query; this is what keeps it from becoming a stranger's way
/// to make us hammer matrix.org.
const NOTARY_QUERIES_PER_MINUTE: u32 = 120;

/// The most of a key document read, from a server or a notary. A server's
/// document is a few hundred bytes; a notary's answer for one server with
/// its history is a few kilobytes.
const KEY_DOCUMENT_MAX_BYTES: usize = 256 * 1024;
/// Origins named in one batched notary query ([`Federation::prefetch_keys`]).
const NOTARY_BATCH: usize = 64;
/// The largest answer to a batched notary query: a document each, with
/// some history, for [`NOTARY_BATCH`] origins.
const NOTARY_BATCH_MAX_BYTES: usize = 4 * 1024 * 1024;
/// Origins asked for their own keys at once by a prefetch: under
/// [`MAX_CONCURRENT_KEY_FETCHES`], so other lookups keep a slot.
const PREFETCH_CONCURRENCY: usize = 16;

/// How long one key fetch, direct or notary, may take.
const KEY_FETCH_TIMEOUT: Duration = Duration::from_secs(10);

/// How long one connection to another server may take to set up: the name,
/// TCP and TLS. Without a limit of its own a server that is down took the
/// whole timeout of every request, which is sized for a peer that is
/// connected and busy -- 30 s for a template, 60 s for a large `send_join`
/// -- and left none for the next SRV target. Those timeouts are as they
/// were: this ends when the connection stands.
///
/// As long as [`KEY_FETCH_TIMEOUT`], which already covers a connection and
/// an answer: a server too slow for this could not give us its keys either.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a remote server has to confirm an `OpenID` token. A client is
/// waiting to join a call on the other end, and a server that takes longer
/// than this to say who its own user is will not have answered in time to
/// be useful anyway.
const OPENID_USERINFO_TIMEOUT: Duration = Duration::from_secs(5);

/// The most of a `userinfo` answer read: it is `{"sub": "@user:server"}`.
const OPENID_USERINFO_MAX_BYTES: usize = 4 * 1024;

/// How long a server's `.well-known/matrix/server` answer is used when the
/// response does not say (SPEC: server discovery, step 3: "24 hours is
/// recommended"), and the bounds a `Cache-Control: max-age` is held to.
const WELL_KNOWN_DEFAULT: Duration = Duration::from_secs(24 * 3600);
const WELL_KNOWN_MIN: Duration = Duration::from_secs(5 * 60);
const WELL_KNOWN_MAX: Duration = Duration::from_secs(48 * 3600);

/// How long a server whose `.well-known` could not be had is reached at
/// `name:8448` before its `.well-known` is asked again. Short, because a
/// peer whose web server was briefly down would otherwise be addressed at
/// a port nothing listens on for as long as this says; finite, because
/// every name a stranger puts in a room is one more fetch.
const WELL_KNOWN_FAILURE: Duration = Duration::from_secs(5 * 60);

/// The most of a `.well-known/matrix/server` body read. The document is
/// one short JSON object; anything larger is not one.
const WELL_KNOWN_MAX_BYTES: usize = 64 * 1024;
/// The most `.well-known` answers remembered at once.
const DELEGATIONS_MAX: usize = 10_000;
/// The most read of a peer's answer that is one event or one small object:
/// a join, knock or leave template, an invite, a profile, an alias. A
/// peer's answer is read to a bound and no further, because `bytes()` keeps
/// whatever a peer sends, and a gzip body can grow a thousandfold.
const SMALL_JSON_MAX_BYTES: usize = 1024 * 1024;
/// A `send_knock` answer: the stripped state of the room knocked on.
const KNOCK_STATE_MAX_BYTES: usize = 4 * 1024 * 1024;
/// A `send_join` answer carries a room's whole state and auth chain: the
/// same bound the state resync gives `/state`.
const SEND_JOIN_MAX_BYTES: usize = 256 * 1024 * 1024;
/// The cap `signed_json` applies when its caller names none: key queries,
/// key claims, and an application service's proxied request.
const SIGNED_JSON_DEFAULT_MAX_BYTES: usize = 16 * 1024 * 1024;
/// A `/user/devices` answer: one person's devices with their keys. A
/// megabyte holds thousands of them; a bigger answer is not a device
/// list, and what it costs to read and store lands here, not on the peer
/// that sent it.
const USER_DEVICES_MAX_BYTES: usize = 1024 * 1024;
/// The body of a refusal, read only to quote it in a log line or to find
/// an `errcode`.
const ERROR_BODY_MAX_BYTES: usize = 64 * 1024;
/// What a multipart media answer may carry beyond the media itself: its
/// boundaries and the JSON metadata part.
const MULTIPART_SLACK_BYTES: usize = 64 * 1024;

pub struct Federation {
    store: Arc<FjallStore>,
    server_name: String,
    key: Arc<ServerKey>,
    client: reqwest::Client,
    /// Where the outbox depth gauge is set; the server's one registry.
    metrics: Arc<crate::metrics::Metrics>,
    /// Peers reached by configuration rather than by name
    /// (`[federation] peers`), keyed by server name.
    peers: HashMap<String, Peer>,
    /// Fetch peer keys over plain http. For test rigs whose "servers" are
    /// loopback stubs; a production config leaving this on has disabled
    /// federation authentication in all but name, and the config comment
    /// says so.
    insecure_http: bool,
    /// Ranges a fetch may reach although they are not routable; every
    /// other non-global address is refused, by the resolver for names and
    /// by [`Federation::base_url`] for literals.
    allowed: Vec<Cidr>,
    /// Origins whose key fetch failed, and until when not to try again.
    negative: std::sync::Mutex<HashMap<String, Instant>>,
    /// Recent answers (or failures) of `remote_hierarchy`, so one space
    /// browsed by many clients costs one request per TTL, and a dead
    /// server costs one timeout rather than one per page.
    hierarchy_cache: std::sync::Mutex<HashMap<HierarchyKey, (Instant, Option<Value>)>>,
    key_fetch_slots: tokio::sync::Semaphore,
    /// What one source address may spend on key fetches (#943), and the
    /// budget itself. Unset, as in a test rig, nothing is counted.
    key_fetch_budget: Option<(crate::config::Rate, crate::ratelimit::RateLimiter)>,
    /// Ephemeral EDUs waiting for the next transaction to each destination.
    ///
    /// In memory and nowhere else, deliberately: typing and presence are
    /// ephemeral by contract, and one that failed to deliver is dropped
    /// rather than retried — stale typing redelivered late is a lie about
    /// the present, and whoever is still typing says so again within
    /// seconds. The classes that must arrive go to [`Self::durable_edus`].
    edu_queue: std::sync::Mutex<std::collections::HashMap<String, Vec<Value>>>,
    /// To-device messages, device-list and cross-signing updates waiting
    /// for each destination, in the store until acknowledged (#739).
    durable_edus: edu_outbox::EduOutbox,
    /// Read receipts waiting for each destination, coalesced into
    /// `m.receipt` EDU contents rather than queued one EDU per receipt: a
    /// busy room's readers would otherwise fill [`Self::queue_edu`]'s
    /// hundred slots and push out the device-list updates that share them.
    receipt_queue: std::sync::Mutex<std::collections::HashMap<String, PendingReceipts>>,
    /// Signalled when an EDU someone is waiting for is queued
    /// ([`wakes_delivery`]), so the delivery loop need not wait for its poll.
    edu_wake: Arc<tokio::sync::Notify>,
    /// `[federation] enabled`. Off refuses every outbound request in
    /// [`Federation::base_url`], the one place each of them is addressed.
    enabled: bool,
    /// `[federation] allow` and `deny`. Checked in [`Federation::address`]
    /// beside `enabled`, so one place covers every outbound request.
    allow: Vec<String>,
    deny: Vec<String>,
    /// The deny list an operator edits through the admin API (#827). Kept
    /// apart from `deny` so the file's list stays the floor; both apply.
    added_deny: std::sync::RwLock<Vec<String>>,
    /// What each server name's `.well-known/matrix/server` said; shared
    /// with every [`Discovery`] handed out, so one fetch serves them all.
    delegations: Arc<Delegations>,
    /// The port `.well-known` is fetched from: 443, as the spec says. Tests
    /// that cannot bind 443 move it with [`Federation::with_well_known_port`].
    well_known_port: u16,
    destinations: Arc<std::sync::Mutex<HashMap<String, (Destination, Instant)>>>,
    srv_dns: Arc<std::sync::OnceLock<Result<hickory_resolver::TokioResolver, String>>>,
    /// `[federation] trusted_key_servers`: who is asked for a peer's keys
    /// when the peer cannot answer for them itself.
    notaries: Vec<Notary>,
    /// Origins fetched successfully, and when: a fetch for a key the last
    /// answer lacked waits [`REFETCH_INTERVAL`] after it.
    fetched: std::sync::Mutex<HashMap<String, Instant>>,
    /// Origins the notaries were asked about, and when.
    notary_asked: std::sync::Mutex<HashMap<String, Instant>>,
    /// Notary queries in the current minute: `(minute began, count)`.
    notary_budget: std::sync::Mutex<(Instant, u32)>,
    /// How delivery to each destination has gone since this process
    /// started, as the outbox loop reports it: what the admin API's
    /// `federation/destinations` shows (Synapse's `destinations` table).
    delivery: std::sync::Mutex<HashMap<String, DeliveryHealth>>,
    /// Destinations to retry now: an administrator asked
    /// (`reset_connection`), or the destination sent us a request. The
    /// outbox loop ends their wait on its next pass.
    delivery_resets: std::sync::Mutex<std::collections::HashSet<String>>,
}

/// How delivery to one destination stands, in the terms of Synapse's
/// `destinations` table so the admin API can report it in that shape.
///
/// Restored from the outbox's stored backoff at startup, so a destination
/// failing before a restart is reported, and waited on, as failing after
/// it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeliveryHealth {
    /// When the last failed attempt was made, in ms; 0 while healthy.
    pub retry_last_ts: u64,
    /// How long the outbox waits before the next attempt, in ms; 0 while
    /// healthy.
    pub retry_interval: u64,
    /// When the current run of failures began; `None` while healthy.
    pub failure_ts: Option<u64>,
    /// The outbox sequence number of the newest PDU the destination
    /// acknowledged, if it acknowledged any since this process started.
    pub last_successful_stream_ordering: Option<u64>,
    /// Whether the last failed attempt got no HTTP answer at all: the name
    /// did not resolve, the connection failed, or the peer said nothing in
    /// time. A peer that answered with an error is reachable. False while
    /// healthy.
    pub unreachable: bool,
}

/// One trusted key server, and the keys its answers must carry if the
/// operator pinned them.
#[derive(Clone, Debug)]
struct Notary {
    server_name: String,
    pinned: Option<ruma::signatures::PublicKeySet>,
}

/// What a key lookup has to find: a key under one of `key_ids` that
/// answers for `at` (see [`PeerKeys::covers`]), or, with no key IDs, any
/// document still valid now.
struct Want<'a> {
    key_ids: &'a [String],
    at: Option<u64>,
    enforce: bool,
}

#[derive(Debug)]
pub enum FederationError {
    /// The request carries no usable X-Matrix authorization.
    Unauthorized(String),
    /// The origin's keys cannot be fetched or do not verify the signature.
    Refused(String),
    /// The peer answered, and the answer was no: a `4xx` with a Matrix
    /// error body, kept whole.
    ///
    /// Separate from [`Self::Refused`] because the two call for different
    /// things from a caller brokering a membership change. A resident's
    /// 403 to `make_join` or `make_knock` *is the room's answer* -- the
    /// join rule refused this user -- and the client asking most needs to
    /// be told exactly that. Folded into a transport error it reaches them
    /// as "no server could be reached", a transient fault inviting a retry
    /// of something that will be refused every time (#231). A `5xx`, a
    /// timeout, or an unparseable body stays [`Self::Refused`]: those are
    /// the peer failing to answer, not answering.
    Answered {
        status: u16,
        body: Value,
    },
    Storage(String),
}

/// A peer reached by configuration: see [`Federation::with_peers`].
#[derive(Clone, Debug)]
struct Peer {
    url: String,
    max_backoff: Option<Duration>,
}

/// What each server name's `.well-known/matrix/server` said, and until
/// when to believe it: `Some(server name)` for a delegation, `None` for no
/// usable answer (SRV discovery then uses the original name).
type Delegations = std::sync::Mutex<HashMap<String, (Option<String>, Instant)>>;

/// Where one request goes: see [`Federation::address`].
enum Address {
    /// Known without asking the network: a configured peer, a name with
    /// an explicit port, or an IP literal.
    Fixed(Destination),
    /// A bare hostname: `.well-known`, then SRV decide; `fallback`
    /// (`name:8448`) is used when neither provides a destination.
    Discover {
        name: String,
        fallback: String,
        discovery: Discovery,
    },
}

impl Address {
    /// The destination, discovering delegation and SRV if needed.
    async fn resolve(self) -> Result<Destination, FederationError> {
        match self {
            Self::Fixed(destination) => Ok(destination),
            Self::Discover {
                name,
                fallback,
                discovery,
            } => discovery.destination(&name, &fallback).await,
        }
    }
}

/// Server discovery, with what it needs and nothing else: no store, so it
/// can be held across the `.well-known` fetch by a task that must not keep
/// the store open (the outbox drain).
#[derive(Clone)]
struct Discovery {
    client: reqwest::Client,
    insecure_http: bool,
    allowed: Vec<Cidr>,
    delegations: Arc<Delegations>,
    well_known_port: u16,
    destinations: Arc<std::sync::Mutex<HashMap<String, (Destination, Instant)>>>,
    srv_dns: Arc<std::sync::OnceLock<Result<hickory_resolver::TokioResolver, String>>>,
}

impl Discovery {
    /// `base_url(name)`, with a literal address judged like a resolved one.
    fn vetted_url(&self, name: &str) -> Result<String, FederationError> {
        let url = base_url(name, self.insecure_http)?;
        let parsed = reqwest::Url::parse(&url).map_err(|error| {
            FederationError::Refused(format!("not a server name {name:?}: {error}"))
        })?;
        if !crate::netguard::permits_host(&self.allowed, &parsed) {
            return Err(FederationError::Refused(format!(
                "{name} is not an address this server reaches"
            )));
        }
        Ok(url)
    }

    /// Where `name` delegated its federation traffic, if it did.
    ///
    /// The answer is cached for as long as the response allows (24 h by
    /// default, held between 5 min and 48 h), and a failure for
    /// [`WELL_KNOWN_FAILURE`], so a busy destination costs one fetch per
    /// period, not one per request.
    async fn delegation(&self, name: &str) -> Option<String> {
        let now = Instant::now();
        if let Some((delegated, until)) = self
            .delegations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(name)
            && *until > now
        {
            return delegated.clone();
        }
        let (delegated, ttl) = match self.fetch_well_known(name).await {
            Ok((server, ttl)) => match self.vetted_url(&server) {
                Ok(_) => (Some(server), ttl),
                Err(error) => {
                    tracing::debug!(%name, %server, %error, "unusable federation delegation");
                    (None, WELL_KNOWN_FAILURE)
                }
            },
            Err(error) => {
                tracing::debug!(%name, %error, "no federation delegation; checking SRV");
                (None, WELL_KNOWN_FAILURE)
            }
        };
        let mut delegations = self
            .delegations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Bounded: a stranger can name any number of servers, and each
        // one is an entry that the peer may keep alive for 48 hours. When
        // dropping the expired ones does not make room, the cache starts
        // over: a refetch per name, not memory without a bound. The same
        // rule `hierarchy_cache` follows.
        if delegations.len() >= DELEGATIONS_MAX && !delegations.contains_key(name) {
            delegations.retain(|_, (_, until)| *until > now);
            if delegations.len() >= DELEGATIONS_MAX {
                delegations.clear();
            }
        }
        delegations.insert(name.to_owned(), (delegated.clone(), now + ttl));
        delegated
    }

    async fn destination(
        &self,
        name: &str,
        fallback: &str,
    ) -> Result<Destination, FederationError> {
        let now = Instant::now();
        if let Some((destination, until)) = self
            .destinations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(name)
            && *until > now
        {
            return Ok(destination.clone());
        }
        let delegated = self.delegation(name).await;
        let delegation_until = self
            .delegations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(name)
            .map_or(now, |(_, until)| *until);
        let logical = delegated.as_deref().unwrap_or(name);
        let server = ruma::OwnedServerName::try_from(logical)
            .map_err(|error| FederationError::Refused(error.to_string()))?;
        let (destination, until) = if server.port().is_none() && !server.is_ip_literal() {
            let resolver = self
                .srv_dns
                .get_or_init(|| {
                    hickory_resolver::Resolver::builder_tokio()
                        .and_then(|mut builder| {
                            builder.options_mut().ip_strategy =
                                hickory_resolver::config::LookupIpStrategy::Ipv4AndIpv6;
                            builder.build()
                        })
                        .map_err(|error| error.to_string())
                })
                .as_ref()
                .map_err(|error| FederationError::Refused(error.clone()))?;
            let (srv, until) = tokio::time::timeout(
                Duration::from_secs(10),
                srv::resolve(resolver, logical, &self.allowed, self.insecure_http),
            )
            .await
            .map_err(|_| FederationError::Refused("SRV discovery timed out".to_owned()))??;
            let url = if delegated.is_some() {
                self.vetted_url(logical)?
            } else {
                fallback.to_owned()
            };
            (
                srv.unwrap_or_else(|| {
                    Destination::fixed(url, Some(logical.to_owned()), self.client.clone())
                }),
                until,
            )
        } else {
            (
                Destination::fixed(
                    self.vetted_url(logical)?,
                    Some(logical.to_owned()),
                    self.client.clone(),
                ),
                now + WELL_KNOWN_MIN,
            )
        };
        let mut cache = self
            .destinations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // A cached SRV destination owns TLS connection pools. Bound their
        // total count, rather than treating a hundred-target answer like
        // one entry with a negligible memory cost.
        cache.remove(name);
        cache.retain(|_, (_, until)| *until > now);
        while cache.values().map(|(d, _)| d.pool_size()).sum::<usize>() + destination.pool_size()
            > 128
        {
            let Some(oldest) = cache
                .iter()
                .min_by_key(|(_, (_, until))| *until)
                .map(|(name, _)| name.clone())
            else {
                break;
            };
            cache.remove(&oldest);
        }
        // A DNS answer cannot extend a delegation beyond its own expiry.
        cache.insert(
            name.to_owned(),
            (destination.clone(), until.min(delegation_until)),
        );
        Ok(destination)
    }

    /// GET `https://<name>/.well-known/matrix/server` and return the
    /// delegated server name and how long to believe it.
    ///
    /// The fetch goes through the same vetting resolver and redirect
    /// policy as every other federation request, so a name that resolves
    /// inward, or a redirect into a private range, is refused here too.
    async fn fetch_well_known(&self, name: &str) -> Result<(String, Duration), FederationError> {
        let scheme = if self.insecure_http { "http" } else { "https" };
        let url = if self.well_known_port == 443 && !self.insecure_http {
            format!("{scheme}://{name}/.well-known/matrix/server")
        } else {
            format!(
                "{scheme}://{name}:{}/.well-known/matrix/server",
                self.well_known_port
            )
        };
        let response = self
            .client
            .get(&url)
            .timeout(Duration::from_secs(10))
            .send()
            .await
            .map_err(|error| FederationError::Refused(format!("well-known: {error}")))?;
        if !response.status().is_success() {
            return Err(FederationError::Refused(format!(
                "well-known: {}",
                response.status()
            )));
        }
        let ttl = well_known_ttl(response.headers().get(reqwest::header::CACHE_CONTROL));
        // Read to the bound and no further: `Content-Length` is the peer's
        // to omit, and a gzip body is checked after decoding, by size.
        let body = read_bounded(response, WELL_KNOWN_MAX_BYTES, "well-known").await?;
        Ok((parse_well_known(&body)?, ttl))
    }
}

impl std::fmt::Display for FederationError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unauthorized(why) => write!(formatter, "unauthorized: {why}"),
            Self::Refused(why) => write!(formatter, "refused: {why}"),
            Self::Answered { status, body } => write!(formatter, "answered {status}: {body}"),
            Self::Storage(why) => write!(formatter, "storage: {why}"),
        }
    }
}

/// A peer's non-success response, sorted into the two errors above.
///
/// `what` names the request for the message, e.g. `make_join`.
fn peer_refusal(
    destination: &str,
    what: &str,
    status: reqwest::StatusCode,
    body: Value,
) -> FederationError {
    if status.is_client_error() && body.is_object() {
        FederationError::Answered {
            status: status.as_u16(),
            body,
        }
    } else {
        FederationError::Refused(format!("{destination} refused {what}: {status} {body}"))
    }
}

/// A parsed `Authorization: X-Matrix …` header.
#[derive(Debug, PartialEq)]
pub struct XMatrix {
    pub origin: String,
    pub destination: Option<String>,
    pub key_id: String,
    pub signature: String,
}

impl Federation {
    /// # Errors
    ///
    /// Returns [`FederationError::Refused`] if an `allow_internal` entry
    /// does not parse: a config error, surfaced at startup.
    pub fn new(
        store: Arc<FjallStore>,
        server_name: impl Into<String>,
        key: Arc<ServerKey>,
        insecure_http: bool,
        allow_internal: &[String],
    ) -> Result<Self, FederationError> {
        let allowed =
            crate::netguard::parse_allow_list(allow_internal).map_err(FederationError::Refused)?;
        // Every name this client connects to resolves through the vetting
        // resolver, so a peer whose name points inward is refused before a
        // socket is opened. Literal IPs never reach DNS; `base_url` vets
        // the first hop and the redirect policy every hop after it (#312):
        // a public peer that answers `302 Location: http://169.254.169.254/`
        // would otherwise be followed straight past the resolver.
        let client = client_builder(&allowed)
            .build()
            .map_err(|error| FederationError::Refused(error.to_string()))?;
        Ok(Self {
            store,
            server_name: server_name.into(),
            key,
            client,
            metrics: Arc::default(),
            peers: HashMap::new(),
            insecure_http,
            allowed,
            negative: std::sync::Mutex::new(HashMap::new()),
            hierarchy_cache: std::sync::Mutex::new(HashMap::new()),
            key_fetch_slots: tokio::sync::Semaphore::new(MAX_CONCURRENT_KEY_FETCHES),
            key_fetch_budget: None,
            edu_queue: std::sync::Mutex::new(std::collections::HashMap::new()),
            durable_edus: edu_outbox::EduOutbox::default(),
            receipt_queue: std::sync::Mutex::new(std::collections::HashMap::new()),
            edu_wake: Arc::default(),
            enabled: true,
            allow: Vec::new(),
            deny: Vec::new(),
            added_deny: std::sync::RwLock::new(Vec::new()),
            delegations: Arc::new(std::sync::Mutex::new(HashMap::new())),
            well_known_port: 443,
            destinations: Arc::new(std::sync::Mutex::new(HashMap::new())),
            srv_dns: Arc::new(std::sync::OnceLock::new()),
            notaries: Vec::new(),
            fetched: std::sync::Mutex::new(HashMap::new()),
            notary_asked: std::sync::Mutex::new(HashMap::new()),
            notary_budget: std::sync::Mutex::new((Instant::now(), 0)),
            delivery: std::sync::Mutex::new(HashMap::new()),
            delivery_resets: std::sync::Mutex::new(std::collections::HashSet::new()),
        })
    }

    /// Bound key fetches per source address (#943); see
    /// `ratelimit.key_fetches`.
    #[must_use]
    pub fn with_key_fetch_budget(mut self, rate: crate::config::Rate, enabled: bool) -> Self {
        self.key_fetch_budget = Some((rate, crate::ratelimit::RateLimiter::with_enabled(enabled)));
        self
    }

    /// Spend one key fetch from the budget of the source this task is
    /// serving. A task with no source (a background refresh) is free.
    fn spend_key_fetch(&self) -> bool {
        let Some((rate, limiter)) = &self.key_fetch_budget else {
            return true;
        };
        let Ok(spent) =
            KEY_FETCH_SOURCE.try_with(|source| match limiter.check_rate(&source.address, *rate) {
                Ok(()) => true,
                Err(retry) => {
                    source.refused.store(
                        retry.as_millis().max(1),
                        std::sync::atomic::Ordering::Relaxed,
                    );
                    false
                }
            })
        else {
            return true;
        };
        spent
    }

    /// Ask these notaries for a peer's keys when the peer cannot answer
    /// for them (`[federation] trusted_key_servers`). None by default: an
    /// embedder that builds a client by hand has not chosen to trust
    /// anyone.
    ///
    /// # Errors
    ///
    /// Returns [`FederationError::Refused`] if a pinned key does not parse:
    /// a config error, surfaced at startup.
    pub fn with_trusted_key_servers(
        mut self,
        servers: &[crate::config::TrustedKeyServer],
    ) -> Result<Self, FederationError> {
        let mut notaries = Vec::with_capacity(servers.len());
        for server in servers {
            let pinned = match server.verify_keys() {
                None => None,
                Some(keys) => {
                    let mut set = ruma::signatures::PublicKeySet::new();
                    for (key_id, key) in keys {
                        set.insert(key_id.clone(), keyring_key(key)?);
                    }
                    Some(set)
                }
            };
            notaries.push(Notary {
                server_name: server.server_name().to_owned(),
                pinned,
            });
        }
        self.notaries = notaries;
        Ok(self)
    }

    /// Fetch `.well-known/matrix/server` from `port` instead of 443.
    ///
    /// For tests, which cannot bind 443; with `insecure_http` the fetch is
    /// plain http as well. A deployment has no reason to set this.
    #[doc(hidden)]
    #[must_use]
    pub fn with_well_known_port(mut self, port: u16) -> Self {
        self.well_known_port = port;
        self
    }

    /// Federate or not (`[federation] enabled`). Disabled, every outbound
    /// request is refused before its destination is resolved.
    #[must_use]
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// Restrict federation to `allow` (when not empty) and never `deny`
    /// (`[federation] allow`, `deny`), and load the deny list the admin
    /// API saved.
    ///
    /// # Errors
    ///
    /// Returns [`FederationError::Storage`] if the stored admin deny list
    /// cannot be read or parsed. The stored list is part of the gate, so
    /// a row that cannot be read leaves the gate's state unknown; the
    /// build refuses rather than start with the admin list silently
    /// empty and permit what the operator denied.
    pub fn with_server_lists(
        mut self,
        allow: &[String],
        deny: &[String],
    ) -> Result<Self, FederationError> {
        self.allow = allow.to_vec();
        self.deny = deny.to_vec();
        match ReadView::get(self.store.as_ref(), &keys::federation_deny_list()) {
            Ok(Some(bytes)) => match serde_json::from_slice::<Vec<String>>(&bytes) {
                Ok(list) => {
                    *self
                        .added_deny
                        .get_mut()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = list;
                }
                Err(error) => {
                    return Err(FederationError::Storage(format!(
                        "stored federation deny list is unreadable: {error}"
                    )));
                }
            },
            Ok(None) => {}
            Err(error) => {
                return Err(FederationError::Storage(format!(
                    "could not read the stored federation deny list: {error}"
                )));
            }
        }
        Ok(self)
    }

    /// The deny list set through the admin API.
    #[must_use]
    pub fn added_deny(&self) -> Vec<String> {
        self.added_deny
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Replace the admin API's deny list, returning the list it replaced.
    /// Takes effect for the next request, with no restart.
    ///
    /// The write guard is held across the save, and the replaced list is
    /// read under it: two replaces cannot interleave so that the store
    /// holds one list and the running list another, and a caller's diff
    /// against the replaced list is exact. A failed save leaves the
    /// running list as it was.
    ///
    /// # Errors
    /// The store refused the write.
    ///
    /// # Panics
    /// Never in practice: a list of strings always serialises.
    pub fn set_added_deny(
        &self,
        list: Vec<String>,
    ) -> Result<Vec<String>, spindle_store::StoreError> {
        let bytes = serde_json::to_vec(&list).expect("a list of strings serialises");
        let mut running = self
            .added_deny
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let replaced = running.clone();
        Store::put(self.store.as_ref(), &keys::federation_deny_list(), &bytes)?;
        *running = list;
        Ok(replaced)
    }

    /// The `[federation] deny` globs from the file.
    #[must_use]
    pub fn configured_deny(&self) -> &[String] {
        &self.deny
    }

    /// Whether the server-wide lists let this server talk to `name`. The
    /// deny list wins; an empty allow list admits everyone else.
    #[must_use]
    pub fn server_permitted(&self, name: &str) -> bool {
        use crate::server_acl::matches_any;
        !matches_any(&self.deny, name)
            && !matches_any(
                &self
                    .added_deny
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
                name,
            )
            && (self.allow.is_empty() || matches_any(&self.allow, name))
    }

    /// The origin an `X-Matrix` header names, if the lists refuse it. A
    /// refused server's keys are never fetched, so its signature cannot be
    /// checked; the header's claim is enough to turn it away.
    #[must_use]
    pub fn listed_out_origin(&self, authorization: Option<&str>) -> Option<String> {
        let origin = parse_x_matrix(authorization?).ok()?.origin;
        (!self.server_permitted(&origin)).then_some(origin)
    }

    /// Whether this server federates at all.
    #[must_use]
    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// Record into `metrics` rather than a registry of this client's own.
    #[must_use]
    pub fn with_metrics(mut self, metrics: Arc<crate::metrics::Metrics>) -> Self {
        self.metrics = metrics;
        self
    }

    /// The registry this client records into.
    #[must_use]
    pub fn metrics(&self) -> &crate::metrics::Metrics {
        &self.metrics
    }

    /// Reach the named peers at their configured URLs rather than by
    /// resolving their names (`[federation] peers`).
    #[must_use]
    pub fn with_peers(mut self, peers: &BTreeMap<String, crate::config::PeerConfig>) -> Self {
        self.peers = peers
            .iter()
            .map(|(name, peer)| {
                (
                    name.clone(),
                    Peer {
                        url: peer.url.trim_end_matches('/').to_owned(),
                        max_backoff: peer.max_backoff_ms.map(Duration::from_millis),
                    },
                )
            })
            .collect();
        self
    }

    /// The longest the outbox waits between attempts at `destination`,
    /// when the operator has said how patient to be with it.
    #[must_use]
    pub fn peer_max_backoff(&self, destination: &str) -> Option<Duration> {
        self.peers
            .get(destination)
            .and_then(|peer| peer.max_backoff)
    }

    /// The URL a request to `name` goes to, or a refusal.
    async fn request(
        &self,
        method: reqwest::Method,
        name: &str,
        uri: &str,
    ) -> Result<srv::Request, FederationError> {
        Ok(self.address(name)?.resolve().await?.request(method, uri))
    }

    /// Where a request to `name` goes, as far as can be said without the
    /// network: a refusal, a fixed URL, or a name whose `.well-known` must
    /// be asked first ([`Address::resolve`]).
    ///
    /// Grammar first (#286), then, for a name that is a literal address,
    /// the same judgement the resolver applies to a hostname: a literal
    /// never touches DNS, so this is the only place it can be vetted.
    /// Synchronous and free of the store, so the outbox can address a
    /// transaction while it plans and resolve it after it lets go.
    /// Whether `name` is one this server would never fetch keys for: not
    /// a server name, or one [`Self::address`] refuses before any I/O.
    /// Repeats `address`'s refusals; a name refused here never reaches
    /// `address`, so the allow/deny refusal is counted here instead.
    fn not_a_key_origin(&self, name: &str) -> bool {
        if name.len() > 255 || ruma::ServerName::parse(name).is_err() {
            return true;
        }
        if !self.enabled {
            return true;
        }
        if !self.server_permitted(name) {
            self.metrics
                .record_federation_listed(crate::metrics::ListedDirection::Outbound);
            return true;
        }
        !self.peers.contains_key(name) && self.discovery().vetted_url(name).is_err()
    }

    fn address(&self, name: &str) -> Result<Address, FederationError> {
        // Every outbound request is addressed here, so this is the one
        // switch that keeps a dark copy of a live server off the network:
        // refused before a name is resolved or a socket opened.
        if !self.enabled {
            return Err(FederationError::Refused(format!(
                "federation is disabled on this server; not contacting {name}"
            )));
        }
        if !self.server_permitted(name) {
            self.metrics
                .record_federation_listed(crate::metrics::ListedDirection::Outbound);
            return Err(FederationError::Refused(format!(
                "{name} is not permitted by [federation] allow/deny; not contacting it"
            )));
        }
        // A configured peer goes where the operator said, and its host is
        // judged the same way a name's would be: a literal here, a hostname
        // by the resolver when the connection is made.
        if let Some(peer) = self.peers.get(name) {
            if let Some(host) = reqwest::Url::parse(&peer.url)
                .ok()
                .and_then(|url| url.host_str().map(str::to_owned))
                && let Ok(literal) = host.trim_matches(['[', ']']).parse::<IpAddr>()
                && !permits(&self.allowed, literal)
            {
                return Err(FederationError::Refused(format!(
                    "{name} is configured at an address this server does not reach"
                )));
            }
            return Ok(Address::Fixed(Destination::fixed(
                peer.url.clone(),
                None,
                self.client.clone(),
            )));
        }
        let discovery = self.discovery();
        let url = discovery.vetted_url(name)?;
        // Server discovery (SPEC: server-server API, "Resolving server
        // names"): a hostname with no port may have delegated its
        // federation traffic with `.well-known/matrix/server`. An IP
        // literal or an explicit port is used as it is.
        //
        // A test rig on plain http has nothing on 443 to ask, so it skips
        // discovery unless a test moved the port.
        let discover = !self.insecure_http || self.well_known_port != 443;
        if discover
            && let Ok(server) = ruma::OwnedServerName::try_from(name)
            && server.port().is_none()
            && !server.is_ip_literal()
        {
            return Ok(Address::Discover {
                name: name.to_owned(),
                fallback: url,
                discovery,
            });
        }
        Ok(Address::Fixed(Destination::fixed(
            url,
            Some(name.to_owned()),
            self.client.clone(),
        )))
    }

    fn discovery(&self) -> Discovery {
        Discovery {
            client: self.client.clone(),
            insecure_http: self.insecure_http,
            allowed: self.allowed.clone(),
            delegations: Arc::clone(&self.delegations),
            well_known_port: self.well_known_port,
            destinations: Arc::clone(&self.destinations),
            srv_dns: Arc::clone(&self.srv_dns),
        }
    }

    /// Queue one EDU for `destination`'s next transaction.
    ///
    /// To-device messages, device-list updates and cross-signing updates
    /// are written to the durable EDU outbox and retried until the peer
    /// acknowledges them (see `federation/edu_outbox.rs`); sorted here, by
    /// type, so no caller can queue one of them where a failure loses it.
    /// A store that refuses the write is logged: the callers answer their
    /// client from writes already made, and this one is the peer's copy.
    ///
    /// Everything else is ephemeral and bounded per destination: past a
    /// hundred waiting, the oldest are dropped — the spec caps a
    /// transaction at a hundred EDUs, and an unreachable peer must not
    /// grow an unbounded queue of claims about a present it keeps missing.
    pub fn queue_edu(&self, destination: &str, edu: Value) {
        let wakes = wakes_delivery(&edu);
        self.hold_edu(destination, edu);
        // After the EDU is held, so the pass this starts finds it. A permit
        // is kept when the loop is not waiting, as for a queued PDU.
        if wakes {
            self.edu_wake.notify_one();
        }
    }

    fn hold_edu(&self, destination: &str, edu: Value) {
        if edu_outbox::is_durable(&edu) {
            if let Err(error) = self.durable_edus.push(&self.store, destination, &edu) {
                tracing::warn!(
                    destination,
                    edu_type = edu["edu_type"].as_str(),
                    "cannot queue a durable EDU: {error}"
                );
            }
            return;
        }
        let mut queue = self
            .edu_queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let pending = queue.entry(destination.to_owned()).or_default();
        pending.push(edu);
        if pending.len() > 100 {
            let excess = pending.len() - 100;
            pending.drain(..excess);
        }
    }

    /// Queue one public read receipt for `destination`, coalesced.
    ///
    /// A reader's newer receipt in the same room and thread replaces the
    /// one still waiting -- the peer only ever wants where they are now.
    /// `m.receipt` content is keyed by reader, so one EDU cannot carry a
    /// reader's unthreaded and threaded receipts at once; a receipt that
    /// collides with a different thread goes into the next EDU, up to
    /// [`MAX_RECEIPT_EDUS`]. Bounded per destination at
    /// [`MAX_PENDING_RECEIPTS`] readers: an unreachable peer must not grow
    /// an unbounded queue, and a receipt is superseded by the reader's
    /// next one anyway.
    pub fn queue_receipt(&self, destination: &str, receipt: &OutboundReceipt<'_>) {
        let mut queue = self
            .receipt_queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        queue
            .entry(destination.to_owned())
            .or_default()
            .insert(receipt);
    }

    /// Take the ephemeral EDUs queued for `destination`, at most `limit` --
    /// coalesced receipts first (never more than [`MAX_RECEIPT_EDUS`], so
    /// they always fit), then the rest. What does not fit stays queued for
    /// the next transaction.
    #[must_use]
    pub fn take_edus(&self, destination: &str, limit: usize) -> Vec<Value> {
        let mut edus: Vec<Value> = self
            .receipt_queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(destination)
            .map(PendingReceipts::into_edus)
            .unwrap_or_default();
        let mut queue = self
            .edu_queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(mut pending) = queue.remove(destination) {
            let room = limit.saturating_sub(edus.len());
            if pending.len() > room {
                let rest = pending.split_off(room);
                queue.insert(destination.to_owned(), rest);
            }
            edus.extend(pending);
        }
        edus
    }

    /// How delivery to every destination attempted since this process
    /// started stands.
    #[must_use]
    pub fn delivery_health(&self) -> HashMap<String, DeliveryHealth> {
        self.delivery
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Whether the outbox is backing off from `destination` because its
    /// last attempt got no answer at all. A request that must answer a
    /// client soon -- a key query -- skips such a peer rather than spend
    /// its whole deadline waiting on it (#723). A peer that answered with
    /// an error is not counted: it is up, and may well answer a different
    /// request.
    #[must_use]
    pub fn unreachable_backing_off(&self, destination: &str) -> bool {
        self.delivery
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(destination)
            .is_some_and(|health| {
                health.unreachable
                    && health.retry_last_ts.saturating_add(health.retry_interval) > now_millis()
            })
    }

    /// Record that `destination` acknowledged a transaction. `last_seq` is
    /// the outbox sequence of the newest PDU in it, `None` for EDUs only.
    pub fn record_delivery_success(&self, destination: &str, last_seq: Option<u64>) {
        let mut delivery = self
            .delivery
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let health = delivery.entry(destination.to_owned()).or_default();
        health.retry_last_ts = 0;
        health.retry_interval = 0;
        health.failure_ts = None;
        health.unreachable = false;
        if let Some(seq) = last_seq {
            health.last_successful_stream_ordering = Some(
                health
                    .last_successful_stream_ordering
                    .map_or(seq, |previous| previous.max(seq)),
            );
        }
    }

    /// Record a failed attempt at `destination`, how long the outbox now
    /// waits before the next one, and whether the peer gave no answer at
    /// all (see [`DeliveryHealth::unreachable`]).
    pub fn record_delivery_failure(
        &self,
        destination: &str,
        retry_in: Duration,
        unreachable: bool,
    ) {
        let now = now_millis();
        let mut delivery = self
            .delivery
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let health = delivery.entry(destination.to_owned()).or_default();
        health.failure_ts.get_or_insert(now);
        health.retry_last_ts = now;
        health.retry_interval = u64::try_from(retry_in.as_millis()).unwrap_or(u64::MAX);
        health.unreachable = unreachable;
    }

    /// Clear `destination`'s backoff so the outbox tries it on its next
    /// pass: Synapse's admin `reset_connection`, and what a request from the
    /// destination does ([`Self::heard_from`]). Returns whether this server
    /// had any record of the destination.
    pub fn reset_delivery(&self, destination: &str) -> bool {
        let known = {
            let mut delivery = self
                .delivery
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            delivery.get_mut(destination).is_some_and(|health| {
                health.retry_last_ts = 0;
                health.retry_interval = 0;
                health.failure_ts = None;
                health.unreachable = false;
                true
            })
        };
        self.delivery_resets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(destination.to_owned());
        known
    }

    /// Note that `origin` sent an authenticated request: if the outbox is
    /// backing off from it, the wait is over -- a server that talks to us
    /// is up. Synapse resets its retry timings on any inbound request for
    /// the same reason. A lookup per request; the reset only while a wait
    /// is running, so a chatty peer resets at most once per failure.
    fn heard_from(&self, origin: &str) {
        let backing_off = self
            .delivery
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(origin)
            .is_some_and(|health| health.retry_interval > 0);
        if backing_off {
            self.reset_delivery(origin);
        }
    }

    /// Put back how delivery to `destination` stood before a restart.
    fn restore_delivery(&self, destination: &str, entry: &retry::Backoff) {
        self.delivery
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(
                destination.to_owned(),
                DeliveryHealth {
                    retry_last_ts: entry.last,
                    retry_interval: entry.interval,
                    failure_ts: entry.since,
                    last_successful_stream_ordering: None,
                    unreachable: entry.unreachable,
                },
            );
    }

    /// The destinations whose backoff was cleared since the last call: by
    /// an administrator, or by a request from the destination itself.
    fn take_delivery_resets(&self) -> Vec<String> {
        self.delivery_resets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .drain()
            .collect()
    }

    /// The destinations with EDUs waiting.
    #[must_use]
    pub fn edu_destinations(&self) -> Vec<String> {
        let mut destinations: std::collections::BTreeSet<String> = self
            .edu_queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .keys()
            .cloned()
            .collect();
        destinations.extend(
            self.receipt_queue
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .keys()
                .cloned(),
        );
        destinations.into_iter().collect()
    }

    /// Sign an outbound request, returning the `Authorization` header value.
    ///
    /// # Errors
    ///
    /// Returns [`FederationError`] if the request JSON cannot be built or
    /// signed — which would mean our own key is unusable, so nothing sent.
    pub fn sign_request(
        &self,
        method: &str,
        uri: &str,
        destination: &str,
        content: Option<&Value>,
    ) -> Result<String, FederationError> {
        let mut object = request_object(method, uri, &self.server_name, destination, content)?;
        ruma::signatures::sign_json(&self.server_name, self.key.pair(), &mut object)
            .map_err(|error| FederationError::Refused(error.to_string()))?;
        let signature = object
            .get("signatures")
            .and_then(|s| s.as_object())
            .and_then(|s| s.get(&self.server_name))
            .and_then(|s| s.as_object())
            .and_then(|s| s.get(&self.key.key_id()))
            .and_then(|s| s.as_str())
            .ok_or_else(|| FederationError::Refused("signing produced no signature".to_owned()))?
            .to_owned();
        Ok(format!(
            "X-Matrix origin=\"{}\",destination=\"{destination}\",key=\"{}\",sig=\"{signature}\"",
            self.server_name,
            self.key.key_id(),
        ))
    }

    /// Verify an inbound request's X-Matrix authorization, returning the
    /// authenticated origin server name.
    ///
    /// # Errors
    ///
    /// Returns [`FederationError`] when anything along the chain fails: no
    /// header, a destination that is not us, unfetchable origin keys, or a
    /// signature that does not verify. The caller turns all of these into
    /// 401 `M_UNAUTHORIZED` — a federation peer gets no diagnostic gradient
    /// to probe.
    pub async fn verify_request(
        &self,
        authorization: Option<&str>,
        method: &str,
        uri: &str,
        content: Option<&Value>,
    ) -> Result<String, FederationError> {
        let header = authorization
            .ok_or_else(|| FederationError::Unauthorized("no authorization".to_owned()))?;
        let parsed = parse_x_matrix(header)?;
        // A missing destination is tolerated (older implementations omit
        // it); a present one must name us, or this is a replayed request
        // that was signed for somebody else.
        if let Some(destination) = &parsed.destination
            && destination != &self.server_name
        {
            return Err(FederationError::Unauthorized(format!(
                "request signed for {destination}, we are {}",
                self.server_name
            )));
        }

        let verify_key = self.server_key(&parsed.origin, &parsed.key_id).await?;

        let mut object = request_object(
            method,
            uri,
            &parsed.origin,
            // The signed object carries the destination the *origin* wrote.
            parsed.destination.as_deref().unwrap_or(&self.server_name),
            content,
        )?;
        object.insert(
            "signatures".to_owned(),
            CanonicalJsonValue::try_from(json!({
                parsed.origin.clone(): { parsed.key_id.clone(): parsed.signature.clone() }
            }))
            .map_err(|error| FederationError::Refused(error.to_string()))?,
        );

        let mut key_map = ruma::signatures::PublicKeyMap::new();
        key_map.entry(parsed.origin.clone()).or_default().insert(
            parsed.key_id.clone(),
            ruma::serde::Base64::parse(verify_key)
                .map_err(|error| FederationError::Refused(error.to_string()))?,
        );
        ruma::signatures::verify_json(&key_map, &object)
            .map_err(|error| FederationError::Unauthorized(format!("bad signature: {error}")))?;
        self.heard_from(&parsed.origin);
        Ok(parsed.origin)
    }

    /// Every key the origin is known to have held, current, retired and
    /// historical, for verifying whole events -- which may carry any key
    /// the origin held when it signed them. See [`PeerKeys`] for which key
    /// answers for which event, and [`Federation::event_keys`] for finding
    /// one an event names that is not held yet.
    ///
    /// From the cache while some document is still valid; otherwise the
    /// origin is asked, then the notaries. If neither answers, whatever is
    /// held still serves: a lapsed document still answers for the events
    /// signed while it was valid.
    ///
    /// # Errors
    ///
    /// Returns [`FederationError`] if nothing at all is held for `origin`
    /// and nothing credible can be had.
    pub async fn peer_keys(&self, origin: &str) -> Result<PeerKeys, FederationError> {
        let record = self.key_record(origin)?;
        if let Some(record) = &record
            && keyring::fresh(record, now_millis())
        {
            self.metrics
                .record_key_fetch(KeySource::Cache, KeyFetchResult::Hit);
            return Ok(PeerKeys::from_record(origin, record));
        }
        self.metrics
            .record_key_fetch(KeySource::Cache, KeyFetchResult::Miss);
        let want = Want {
            key_ids: &[],
            at: None,
            enforce: true,
        };
        Box::pin(self.refresh_keys(origin, record, &want))
            .await?
            .0
            .map(|record| PeerKeys::from_record(origin, &record))
            .ok_or_else(|| FederationError::Refused(format!("no keys for {origin}")))
    }

    /// `origin`'s keys, with one of `key_ids` -- the ones it signed an event
    /// with -- answering for `at`, the moment the event says it was signed,
    /// if that can be had.
    ///
    /// `held` is what the caller already has for `origin`, if anything. When
    /// it, or the cache, covers the event, nothing is fetched. Otherwise the
    /// origin has rotated to a key not seen yet, or the event predates every
    /// document held, or the origin is unreachable: the origin is asked,
    /// then the notaries, which keep history. Both are throttled per
    /// origin, so a stranger naming key IDs that do not exist costs a
    /// bounded number of fetches.
    ///
    /// What comes back may still not cover the event; verification then
    /// fails, and [`Federation::classify_signature_failure`] says why.
    ///
    /// # Errors
    ///
    /// Returns [`FederationError`] if nothing at all is held for `origin`
    /// and nothing credible can be had.
    pub async fn event_keys(
        &self,
        origin: &str,
        held: Option<&PeerKeys>,
        key_ids: &[String],
        at: Option<u64>,
        enforce: bool,
    ) -> Result<PeerKeys, FederationError> {
        if let Some(held) = held
            && (key_ids.is_empty() || held.covers(key_ids, at, enforce))
        {
            return Ok(held.clone());
        }
        let record = self.key_record(origin)?;
        if let Some(record) = &record {
            let keys = PeerKeys::from_record(origin, record);
            if keys.covers(key_ids, at, enforce)
                || (key_ids.is_empty() && keyring::fresh(record, now_millis()))
            {
                self.metrics
                    .record_key_fetch(KeySource::Cache, KeyFetchResult::Hit);
                return Ok(keys);
            }
        }
        self.metrics
            .record_key_fetch(KeySource::Cache, KeyFetchResult::Miss);
        let want = Want {
            key_ids,
            at,
            enforce,
        };
        Box::pin(self.refresh_keys(origin, record, &want))
            .await?
            .0
            .map(|record| PeerKeys::from_record(origin, &record))
            .ok_or_else(|| FederationError::Refused(format!("no keys for {origin}")))
    }

    /// Why `event`, which failed to verify against `keys` for `server`, did:
    /// for the signature-failure metric and the refusal message.
    #[must_use]
    pub fn classify_signature_failure(
        keys: Option<&PeerKeys>,
        server: Option<&str>,
        event: &Value,
        error: &str,
    ) -> crate::metrics::SignatureFailure {
        use crate::metrics::SignatureFailure;
        if error.contains("ed25519 signature verification failed")
            || error.contains("Invalid ed25519 signature length")
            || error.contains("Could not parse base64-encoded signature")
        {
            return SignatureFailure::BadSignature;
        }
        if error.contains("Could not find signatures for entity")
            || error.contains("no signature by")
        {
            return SignatureFailure::MissingSignature;
        }
        if error.contains("Could not find supported signature")
            || error.contains("Could not find public keys")
            || error.contains("no keys for")
            || error.contains("could not be fetched")
        {
            let known = match (keys, server) {
                (Some(keys), Some(server)) => {
                    keys.knows_any(&keyring::signing_key_ids(event, server))
                }
                _ => false,
            };
            return if known {
                SignatureFailure::ExpiredKey
            } else {
                SignatureFailure::NoKey
            };
        }
        SignatureFailure::Malformed
    }

    /// The origin's key document as it published it, from cache or
    /// fetched: what a notary hands on (`/_matrix/key/v2/query`), still
    /// carrying the origin's own signature so the asker can check it too.
    ///
    /// Only what the origin itself served is handed on -- never a
    /// document this server had from a notary, and a lookup here never
    /// asks one: vouching for a key is vouching for what we saw.
    ///
    /// # Errors
    ///
    /// Returns [`FederationError`] if the document cannot be fetched or is
    /// not credible.
    pub async fn peer_key_document(&self, origin: &str) -> Result<Value, FederationError> {
        let now = now_millis();
        let mut record = self.key_record(origin)?.unwrap_or_else(|| json!({}));
        let fresh = record["fetched_valid_until"]
            .as_u64()
            .is_some_and(|until| until > now);
        if !(fresh && record["document"].is_object())
            && let Some(document) = self.direct_key_document(origin, false).await
        {
            keyring::merge(&mut record, &document, keyring::Source::Direct, now);
            record["checked_at"] = json!(now);
            self.put_key_record(origin, &record)?;
        }
        if record["document"].is_object() {
            Ok(record["document"].clone())
        } else {
            Err(FederationError::Refused(format!("no keys for {origin}")))
        }
    }

    /// The origin's public key `key_id` (unpadded base64) for checking a
    /// request it signed now: valid now and not retired. From cache, or
    /// fetched -- from the origin, then the notaries.
    async fn server_key(&self, origin: &str, key_id: &str) -> Result<String, FederationError> {
        let now = now_millis();
        let record = self.key_record(origin)?;
        if let Some(record) = &record
            && let Some(key) = PeerKeys::from_record(origin, record).request_key(key_id, now)
        {
            self.metrics
                .record_key_fetch(KeySource::Cache, KeyFetchResult::Hit);
            return Ok(key.encode());
        }
        self.metrics
            .record_key_fetch(KeySource::Cache, KeyFetchResult::Miss);
        let key_ids = [key_id.to_owned()];
        let want = Want {
            key_ids: &key_ids,
            at: Some(now),
            enforce: true,
        };
        let (record, fetched) = Box::pin(self.refresh_keys(origin, record, &want)).await?;
        // A document fetched for this very request answers it, whatever
        // validity it claims: the origin said so just now. A cache serves
        // only what is still valid.
        if let Some(key) = fetched
            .as_ref()
            .and_then(|document| document["verify_keys"][key_id]["key"].as_str())
        {
            return Ok(key.to_owned());
        }
        let record = record.ok_or_else(|| {
            FederationError::Refused(format!("{origin}'s keys could not be fetched"))
        })?;
        PeerKeys::from_record(origin, &record)
            .request_key(key_id, now_millis())
            .map(Base64::encode)
            .ok_or_else(|| FederationError::Unauthorized(format!("{origin} has no key {key_id}")))
    }
}

type Base64 = ruma::serde::Base64;

fn keyring_key(key: &str) -> Result<Base64, FederationError> {
    Base64::parse(key).map_err(|error| FederationError::Refused(error.to_string()))
}

impl Federation {
    /// The stored key record for `origin`, if any.
    fn key_record(&self, origin: &str) -> Result<Option<Value>, FederationError> {
        Ok(ReadView::get(self.store.as_ref(), &server_keys_row(origin))
            .map_err(|error| FederationError::Storage(error.to_string()))?
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
            .filter(keyring::has_documents))
    }

    fn put_key_record(&self, origin: &str, record: &Value) -> Result<(), FederationError> {
        Store::put(
            self.store.as_ref(),
            &server_keys_row(origin),
            record.to_string().as_bytes(),
        )
        .map_err(|error| FederationError::Storage(error.to_string()))
    }

    /// Whether `record` has what `want` asks for.
    fn satisfies(origin: &str, record: &Value, want: &Want<'_>) -> bool {
        if want.key_ids.is_empty() {
            return keyring::fresh(record, now_millis());
        }
        PeerKeys::from_record(origin, record).covers(want.key_ids, want.at, want.enforce)
    }

    /// Look further for `origin`'s keys: the origin itself, then, if that
    /// did not give what `want` asks for, the notaries. Whatever verified is
    /// kept. The record afterwards (`None` if nothing is held at all), and
    /// the document the origin served just now, if it did.
    ///
    /// While the record is still valid, the origin was answering, so it is
    /// asked again only [`REFETCH_INTERVAL`] after it last answered: that
    /// is a stranger naming key IDs it never had. A lapsed record is
    /// refetched whenever it is needed, as it always was.
    async fn refresh_keys(
        &self,
        origin: &str,
        record: Option<Value>,
        want: &Want<'_>,
    ) -> Result<(Option<Value>, Option<Value>), FederationError> {
        let now = now_millis();
        let mut record = record.unwrap_or_else(|| json!({}));
        let mut changed = false;
        let fresh = keyring::fresh(&record, now);
        let fetched = self.direct_key_document(origin, fresh).await;
        if let Some(document) = &fetched {
            keyring::merge(&mut record, document, keyring::Source::Direct, now);
            changed = true;
        }
        if !Self::satisfies(origin, &record, want) {
            for document in self.notary_key_documents(origin, want).await {
                keyring::merge(&mut record, &document, keyring::Source::Notary, now);
                changed = true;
            }
        }
        if changed {
            record["checked_at"] = json!(now);
            self.put_key_record(origin, &record)?;
        }
        Ok((keyring::has_documents(&record).then_some(record), fetched))
    }

    /// The origin's own key document, verified, or `None` if it failed, or
    /// failed too recently to be asked again -- or, with `recent_success`,
    /// answered too recently.
    async fn direct_key_document(&self, origin: &str, recent_success: bool) -> Option<Value> {
        // A name this server would refuse to contact costs no fetch, so it
        // must not take a throttle entry either: decided here, before a
        // slot or an entry is spent. Otherwise one unauthenticated notary
        // query listing thousands of private literals fills the negative
        // cache, and every other origin's key fetch is refused until it
        // drains.
        if self.not_a_key_origin(origin) {
            return None;
        }
        let Ok(_slot) = self.key_fetch_slots.try_acquire() else {
            self.metrics
                .record_key_fetch(KeySource::Direct, KeyFetchResult::Throttled);
            return None;
        };
        let instant = Instant::now();
        {
            let mut negative = self
                .negative
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            negative.retain(|_, until| *until > instant);
            let mut fetched = self
                .fetched
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            fetched.retain(|_, at| instant.duration_since(*at) < REFETCH_INTERVAL);
            if negative.contains_key(origin) || (recent_success && fetched.contains_key(origin)) {
                self.metrics
                    .record_key_fetch(KeySource::Direct, KeyFetchResult::Throttled);
                return None;
            }
            // Refuse new origins at cache saturation without evicting a
            // live throttle. The semaphore bounds concurrent cache misses.
            if negative.len() >= MAX_KEY_FETCH_ORIGINS
                || (fetched.len() >= MAX_KEY_FETCH_ORIGINS && !fetched.contains_key(origin))
            {
                self.metrics
                    .record_key_fetch(KeySource::Direct, KeyFetchResult::Throttled);
                return None;
            }
        }
        // Last, so a request the caches answer costs the source nothing.
        if !self.spend_key_fetch() {
            self.metrics
                .record_key_fetch(KeySource::Direct, KeyFetchResult::Throttled);
            return None;
        }
        match self.fetch_key_document(origin).await {
            Ok(document) => {
                self.metrics
                    .record_key_fetch(KeySource::Direct, KeyFetchResult::Ok);
                self.negative
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(origin);
                let mut fetched = self
                    .fetched
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if fetched.len() < MAX_KEY_FETCH_ORIGINS {
                    fetched.insert(origin.to_owned(), Instant::now());
                }
                Some(document)
            }
            Err((error, invalid)) => {
                tracing::debug!(%origin, "key fetch failed: {error}");
                self.metrics.record_key_fetch(
                    KeySource::Direct,
                    if invalid {
                        KeyFetchResult::Invalid
                    } else {
                        KeyFetchResult::Error
                    },
                );
                let mut negative = self
                    .negative
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if negative.len() < MAX_KEY_FETCH_ORIGINS {
                    negative.insert(origin.to_owned(), Instant::now() + NEGATIVE_CACHE);
                }
                None
            }
        }
    }

    /// GET a peer's key document and check it vouches for itself. The
    /// error says whether the peer answered with something that did not
    /// verify (`true`) or did not answer usefully at all.
    ///
    /// The name is resolved like every other destination
    /// ([`Federation::base_url`]): `.well-known` delegation first, then
    /// `name:8448`.
    async fn fetch_key_document(&self, origin: &str) -> Result<Value, (FederationError, bool)> {
        let response = self
            .request(reqwest::Method::GET, origin, "/_matrix/key/v2/server")
            .await
            .map_err(|error| (error, false))?
            .timeout(KEY_FETCH_TIMEOUT)
            .send()
            .await
            .map_err(|error| {
                (
                    FederationError::Refused(format!("key fetch: {error}")),
                    false,
                )
            })?;
        if !response.status().is_success() {
            return Err((
                FederationError::Refused(format!("key fetch: {}", response.status())),
                false,
            ));
        }
        let bytes = read_bounded(response, KEY_DOCUMENT_MAX_BYTES, "key document")
            .await
            .map_err(|error| (error, false))?;
        let document: Value = serde_json::from_slice(&bytes).map_err(|error| {
            (
                FederationError::Refused(format!("key document: {error}")),
                true,
            )
        })?;
        // The document must be signed by the server it describes, with the
        // very key inside it — otherwise anyone on the path could hand us a
        // key of their own making.
        keyring::verify_self_signed(origin, &document).map_err(|error| (error, true))?;
        Ok(document)
    }

    /// Ask the notaries for `origin`'s key documents. Each one returned is
    /// signed by the notary with a key it is trusted with, and by `origin`
    /// with a key inside it ([`keyring::verify_notary_document`]); the rest
    /// are dropped. The first notary that hands on anything credible ends
    /// the search.
    async fn notary_key_documents(&self, origin: &str, want: &Want<'_>) -> Vec<Value> {
        // The same judgement before a notary turn is spent: invented or
        // unreachable names would otherwise use up the per-minute budget
        // that origins this server does talk to depend on.
        if self.notaries.is_empty() || origin == self.server_name || self.not_a_key_origin(origin) {
            return Vec::new();
        }
        if !self.notary_turn(origin) {
            self.metrics
                .record_key_fetch(KeySource::Notary, KeyFetchResult::Throttled);
            return Vec::new();
        }
        // The criteria: the key IDs the event names, each needing to be
        // valid when the event was signed (or now). With none named, every
        // key the notary holds for the origin -- its whole history.
        let minimum = want.at.unwrap_or_else(now_millis);
        let criteria: serde_json::Map<String, Value> = want
            .key_ids
            .iter()
            .map(|key_id| (key_id.clone(), json!({ "minimum_valid_until_ts": minimum })))
            .collect();
        let query = json!({ "server_keys": { origin: criteria } });
        for notary in &self.notaries {
            if notary.server_name == origin {
                continue;
            }
            let Some(notary_keys) = self.notary_keys(notary).await else {
                tracing::debug!(notary = %notary.server_name, "notary's own keys cannot be had");
                self.metrics
                    .record_key_fetch(KeySource::Notary, KeyFetchResult::Error);
                continue;
            };
            let answer = match self.query_notary(&notary.server_name, &query).await {
                Ok(answer) => answer,
                Err(error) => {
                    tracing::debug!(notary = %notary.server_name, %origin, "notary query failed: {error}");
                    self.metrics
                        .record_key_fetch(KeySource::Notary, KeyFetchResult::Error);
                    continue;
                }
            };
            let mut verified = Vec::new();
            let mut rejected = 0_usize;
            for document in answer["server_keys"]
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or_default()
                .iter()
                .filter(|document| document["server_name"].as_str() == Some(origin))
                .take(keyring::MAX_HISTORY)
            {
                match keyring::verify_notary_document(
                    origin,
                    &notary.server_name,
                    &notary_keys,
                    document,
                ) {
                    Ok(document) => verified.push(document),
                    Err(error) => {
                        rejected += 1;
                        tracing::warn!(
                            notary = %notary.server_name,
                            %origin,
                            "refused a key document a notary handed on: {error}"
                        );
                    }
                }
            }
            if !verified.is_empty() {
                self.metrics
                    .record_key_fetch(KeySource::Notary, KeyFetchResult::Ok);
                return verified;
            }
            self.metrics.record_key_fetch(
                KeySource::Notary,
                if rejected > 0 {
                    KeyFetchResult::Invalid
                } else {
                    KeyFetchResult::Error
                },
            );
        }
        Vec::new()
    }

    /// The part of `wanted` (origin to key IDs) whose keys are not held.
    pub(crate) fn keys_not_held(
        &self,
        wanted: BTreeMap<String, Vec<String>>,
    ) -> BTreeMap<String, Vec<String>> {
        wanted
            .into_iter()
            .filter(|(origin, key_ids)| {
                origin != &self.server_name
                    && !self
                        .key_record(origin)
                        .ok()
                        .flatten()
                        .is_some_and(|record| {
                            PeerKeys::from_record(origin, &record).knows_any(key_ids)
                        })
            })
            .collect()
    }

    /// Gather the keys of every server in `wanted` (origin to the key IDs
    /// its signatures name) before a batch of events is checked one at a
    /// time. Returns the origins that are settled: their keys are held, or
    /// every source was asked and none had them. An origin that is not
    /// settled was not asked to the end (a notary did not answer, or the
    /// budget ran out), so a caller must not read its missing keys as a
    /// verdict.
    ///
    /// One event at a time, a room of thousands of servers costs one
    /// lookup each, in series: the origin, with a ten-second timeout for
    /// every dead one, then a notary query each, which the per-minute
    /// budget soon refuses. `#fedora:fedoraproject.org` did not resync in
    /// an hour. Here the notaries are asked first, for
    /// [`NOTARY_BATCH`] origins in one query, and only what they lack is
    /// asked of the origins, [`PREFETCH_CONCURRENCY`] at a time.
    ///
    /// **Trust.** Asking a notary first, for a batch, trusts it no more
    /// than the fallback does: every document must still carry the
    /// origin's own signature, and a key the origin serves later is merged
    /// beside it.
    pub async fn prefetch_keys(
        &self,
        wanted: &BTreeMap<String, Vec<String>>,
    ) -> std::collections::BTreeSet<String> {
        use futures_util::stream::{self, StreamExt as _};
        let mut settled = std::collections::BTreeSet::new();
        let mut missing = Vec::new();
        for (origin, key_ids) in wanted {
            if origin == &self.server_name {
                settled.insert(origin.clone());
                continue;
            }
            let held = self
                .key_record(origin)
                .ok()
                .flatten()
                .is_some_and(|record| PeerKeys::from_record(origin, &record).knows_any(key_ids));
            if held {
                settled.insert(origin.clone());
            } else {
                missing.push(origin.clone());
            }
        }
        if missing.is_empty() {
            return settled;
        }
        let answered = self.prefetch_from_notaries(&missing).await;
        // The origins themselves, for what the notaries lack.
        let still: Vec<String> = missing
            .into_iter()
            .filter(|origin| {
                let held = self
                    .key_record(origin)
                    .ok()
                    .flatten()
                    .is_some_and(|record| {
                        PeerKeys::from_record(origin, &record).knows_any(&wanted[origin])
                    });
                if held {
                    settled.insert(origin.clone());
                }
                !held
            })
            .collect();
        let asked: Vec<String> = stream::iter(still)
            .map(|origin| async move {
                if let Some(document) = self.direct_key_document(&origin, false).await {
                    let now = now_millis();
                    let mut record = self
                        .key_record(&origin)
                        .ok()
                        .flatten()
                        .unwrap_or_else(|| json!({}));
                    keyring::merge(&mut record, &document, keyring::Source::Direct, now);
                    record["checked_at"] = json!(now);
                    let _ = self.put_key_record(&origin, &record);
                }
                origin
            })
            .buffer_unordered(PREFETCH_CONCURRENCY)
            .collect()
            .await;
        for origin in asked {
            if self.notaries.is_empty() || answered.contains(&origin) {
                settled.insert(origin);
            }
        }
        settled
    }

    /// The batched half of [`Self::prefetch_keys`]: [`NOTARY_BATCH`]
    /// origins a query, each document verified and merged as one from
    /// [`Self::notary_key_documents`] is. Returns the origins a notary
    /// answered for, whether or not it had their keys.
    async fn prefetch_from_notaries(
        &self,
        missing: &[String],
    ) -> std::collections::BTreeSet<String> {
        let mut answered = std::collections::BTreeSet::new();
        for notary in &self.notaries {
            let Some(notary_keys) = self.notary_keys(notary).await else {
                self.metrics
                    .record_key_fetch(KeySource::Notary, KeyFetchResult::Error);
                continue;
            };
            for chunk in missing.chunks(NOTARY_BATCH) {
                let query = json!({
                    "server_keys": chunk
                        .iter()
                        .filter(|origin| **origin != notary.server_name)
                        .map(|origin| (origin.clone(), json!({})))
                        .collect::<serde_json::Map<_, _>>(),
                });
                let answer = match self
                    .query_notary_bounded(&notary.server_name, &query, NOTARY_BATCH_MAX_BYTES)
                    .await
                {
                    Ok(answer) => answer,
                    Err(error) => {
                        tracing::debug!(notary = %notary.server_name, "batched notary query failed: {error}");
                        self.metrics
                            .record_key_fetch(KeySource::Notary, KeyFetchResult::Error);
                        continue;
                    }
                };
                self.metrics
                    .record_key_fetch(KeySource::Notary, KeyFetchResult::Ok);
                let now = now_millis();
                for origin in chunk {
                    answered.insert(origin.clone());
                    let documents = answer["server_keys"]
                        .as_array()
                        .map(Vec::as_slice)
                        .unwrap_or_default()
                        .iter()
                        .filter(|document| document["server_name"].as_str() == Some(origin))
                        .take(keyring::MAX_HISTORY);
                    let mut record = None;
                    for document in documents {
                        match keyring::verify_notary_document(
                            origin,
                            &notary.server_name,
                            &notary_keys,
                            document,
                        ) {
                            Ok(document) => {
                                let record = record.get_or_insert_with(|| {
                                    self.key_record(origin)
                                        .ok()
                                        .flatten()
                                        .unwrap_or_else(|| json!({}))
                                });
                                keyring::merge(record, &document, keyring::Source::Notary, now);
                            }
                            Err(error) => tracing::warn!(
                                notary = %notary.server_name,
                                %origin,
                                "refused a key document a notary handed on: {error}"
                            ),
                        }
                    }
                    if let Some(mut record) = record {
                        record["checked_at"] = json!(now);
                        let _ = self.put_key_record(origin, &record);
                    }
                }
            }
        }
        answered
    }

    /// Whether the notaries may be asked about `origin` now: not asked
    /// about it within [`NOTARY_INTERVAL`], and the minute's budget not
    /// spent. Asking takes the turn.
    fn notary_turn(&self, origin: &str) -> bool {
        let now = Instant::now();
        let mut asked = self
            .notary_asked
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        asked.retain(|_, at| now.duration_since(*at) < NOTARY_INTERVAL);
        if asked.contains_key(origin) {
            return false;
        }
        let mut budget = self
            .notary_budget
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if now.duration_since(budget.0) >= Duration::from_secs(60) {
            *budget = (now, 0);
        }
        if budget.1 >= NOTARY_QUERIES_PER_MINUTE {
            return false;
        }
        budget.1 += 1;
        asked.insert(origin.to_owned(), now);
        true
    }

    /// The keys `notary`'s answers must be signed with: the pinned ones,
    /// or else its own current keys, fetched from it directly and never
    /// from a notary -- a notary does not vouch for itself.
    async fn notary_keys(&self, notary: &Notary) -> Option<ruma::signatures::PublicKeySet> {
        if let Some(pinned) = &notary.pinned {
            return Some(pinned.clone());
        }
        let now = now_millis();
        let mut record = self
            .key_record(&notary.server_name)
            .ok()
            .flatten()
            .unwrap_or_else(|| json!({}));
        let held = PeerKeys::from_record(&notary.server_name, &record).current_keys(now);
        if !held.is_empty() {
            return Some(held);
        }
        let document = self.direct_key_document(&notary.server_name, false).await?;
        keyring::merge(&mut record, &document, keyring::Source::Direct, now);
        record["checked_at"] = json!(now);
        let _ = self.put_key_record(&notary.server_name, &record);
        let keys = PeerKeys::from_record(&notary.server_name, &record).current_keys(now);
        (!keys.is_empty()).then_some(keys)
    }

    /// `POST /_matrix/key/v2/query` to `notary`, bounded in time and size.
    /// Unsigned: the endpoint is public, and the answer is checked by its
    /// signatures, not by who we asked.
    async fn query_notary(&self, notary: &str, query: &Value) -> Result<Value, FederationError> {
        self.query_notary_bounded(notary, query, KEY_DOCUMENT_MAX_BYTES)
            .await
    }

    /// [`Self::query_notary`] with a size bound of its own: a batch names
    /// many origins, and its answer is as large as their documents.
    async fn query_notary_bounded(
        &self,
        notary: &str,
        query: &Value,
        maximum: usize,
    ) -> Result<Value, FederationError> {
        let response = self
            .request(reqwest::Method::POST, notary, "/_matrix/key/v2/query")
            .await?
            .header("content-type", "application/json")
            .body(query.to_string())
            .timeout(KEY_FETCH_TIMEOUT)
            .send()
            .await
            .map_err(|error| FederationError::Refused(format!("notary query: {error}")))?;
        if !response.status().is_success() {
            return Err(FederationError::Refused(format!(
                "notary query: {}",
                response.status()
            )));
        }
        let bytes = read_bounded(response, maximum, "notary answer").await?;
        serde_json::from_slice(&bytes)
            .map_err(|error| FederationError::Refused(format!("notary answer: {error}")))
    }
}

/// A response body, refused past `maximum` bytes rather than read whole.
pub(crate) async fn read_bounded(
    mut response: reqwest::Response,
    maximum: usize,
    what: &str,
) -> Result<Vec<u8>, FederationError> {
    if response
        .content_length()
        .is_some_and(|length| length > maximum as u64)
    {
        return Err(FederationError::Refused(format!("{what} is too large")));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| FederationError::Refused(format!("{what}: {error}")))?
    {
        if chunk.len() > maximum.saturating_sub(bytes.len()) {
            return Err(FederationError::Refused(format!("{what} is too large")));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

/// The most of an answer [`discard`] reads, and the longest it waits for it.
const DISCARD_BYTES: usize = 64 * 1024;
const DISCARD_WAIT: Duration = Duration::from_secs(1);

/// Read the rest of an answer whose status already said all there is to
/// know.
///
/// A connection can carry the next request only once this answer has been
/// read to its end. Dropping it instead closed the connection whenever the
/// body came after the headers, and the next send paid for a new one: a
/// round trip for TCP and one or two more for TLS.
///
/// Nothing about the body can fail the request it answers: one that is
/// long, slow or broken costs only the connection.
pub(crate) async fn discard(mut response: reqwest::Response) {
    let rest = async {
        let mut left = DISCARD_BYTES;
        while let Ok(Some(chunk)) = response.chunk().await {
            let Some(remaining) = left.checked_sub(chunk.len()) else {
                break;
            };
            left = remaining;
        }
    };
    let _ = tokio::time::timeout(DISCARD_WAIT, rest).await;
}

impl Federation {
    /// Ask a resident server for a join template — the client half of the
    /// handshake our own `make_join` route serves.
    ///
    /// # Errors
    ///
    /// Returns [`FederationError`] if the request cannot be signed or sent,
    /// or the peer refuses.
    pub async fn remote_make_join(
        &self,
        destination: &str,
        room_id: &str,
        user_id: &str,
    ) -> Result<Value, FederationError> {
        // Every version this server can actually join a room at, not one
        // literal. The resident answers with the room's real version and
        // refuses if it is absent from this list (#201 made it stop
        // guessing), so a hardcoded `ver=11` is this server declaring it
        // cannot speak a version it creates rooms at -- and it could not:
        // no Spindle server could federate into another's v12 room.
        let versions = crate::surface::ROOM_VERSIONS
            .iter()
            .map(|version| format!("ver={version}"))
            .collect::<Vec<_>>()
            .join("&");
        let uri = format!(
            "/_matrix/federation/v1/make_join/{}/{}?{versions}",
            path_segment(room_id),
            path_segment(user_id)
        );
        let authorization = self.sign_request("GET", &uri, destination, None)?;
        let response = self
            .request(reqwest::Method::GET, destination, &uri)
            .await?
            .header("authorization", authorization)
            .timeout(Duration::from_secs(30))
            .send()
            .await
            .map_err(|error| FederationError::Refused(format!("make_join: {error}")))?;
        let status = response.status();
        let bytes = read_bounded(response, SMALL_JSON_MAX_BYTES, "make_join body").await?;
        let body: Value = serde_json::from_slice(&bytes)
            .map_err(|error| FederationError::Refused(format!("make_join body: {error}")))?;
        if !status.is_success() {
            return Err(peer_refusal(destination, "make_join", status, body));
        }
        Ok(body)
    }

    /// Ask a resident server for a knock template — the client half of the
    /// handshake our own `make_knock` route serves.
    ///
    /// Same version list as [`Self::remote_make_join`], for the same reason:
    /// the resident answers with the room's real version and refuses if this
    /// server did not name it. A refusal the resident chose comes back as
    /// [`FederationError::Answered`], because a 403 here is the room saying
    /// it does not take knocks, and the knocking client is owed that answer
    /// rather than a gateway error.
    ///
    /// # Errors
    ///
    /// Returns [`FederationError`] if the request cannot be signed or sent,
    /// or the peer refuses.
    pub async fn remote_make_knock(
        &self,
        destination: &str,
        room_id: &str,
        user_id: &str,
    ) -> Result<Value, FederationError> {
        let versions = crate::surface::ROOM_VERSIONS
            .iter()
            .map(|version| format!("ver={version}"))
            .collect::<Vec<_>>()
            .join("&");
        let uri = format!(
            "/_matrix/federation/v1/make_knock/{}/{}?{versions}",
            path_segment(room_id),
            path_segment(user_id)
        );
        let authorization = self.sign_request("GET", &uri, destination, None)?;
        let response = self
            .request(reqwest::Method::GET, destination, &uri)
            .await?
            .header("authorization", authorization)
            .timeout(Duration::from_secs(30))
            .send()
            .await
            .map_err(|error| FederationError::Refused(format!("make_knock: {error}")))?;
        let status = response.status();
        let bytes = read_bounded(response, SMALL_JSON_MAX_BYTES, "make_knock body").await?;
        let body: Value = serde_json::from_slice(&bytes)
            .map_err(|error| FederationError::Refused(format!("make_knock body: {error}")))?;
        if !status.is_success() {
            return Err(peer_refusal(destination, "make_knock", status, body));
        }
        Ok(body)
    }

    /// Send the signed knock back — the client half of `send_knock`.
    ///
    /// What comes back is `knock_room_state`, not the room: a knock admits
    /// nobody, so there is no state block and no auth chain to seed from,
    /// only the stripped view the knocker is allowed to render while they
    /// wait to be answered. The resident re-authorizes the signed event, so
    /// a refusal here is still the room speaking and comes back as
    /// [`FederationError::Answered`].
    ///
    /// # Errors
    ///
    /// Returns [`FederationError`] if the request cannot be signed or sent,
    /// or the peer refuses.
    pub async fn remote_send_knock(
        &self,
        destination: &str,
        room_id: &str,
        event_id: &str,
        knock: &Value,
    ) -> Result<Value, FederationError> {
        let uri = format!(
            "/_matrix/federation/v1/send_knock/{room_id}/{}",
            path_segment(event_id)
        );
        let authorization = self.sign_request("PUT", &uri, destination, Some(knock))?;
        let response = self
            .request(reqwest::Method::PUT, destination, &uri)
            .await?
            .header("authorization", authorization)
            .header("content-type", "application/json")
            .timeout(Duration::from_secs(60))
            .body(knock.to_string())
            .send()
            .await
            .map_err(|error| FederationError::Refused(format!("send_knock: {error}")))?;
        let status = response.status();
        let bytes = read_bounded(response, KNOCK_STATE_MAX_BYTES, "send_knock body").await?;
        let body: Value = serde_json::from_slice(&bytes)
            .map_err(|error| FederationError::Refused(format!("send_knock body: {error}")))?;
        if !status.is_success() {
            return Err(peer_refusal(destination, "send_knock", status, body));
        }
        Ok(body)
    }

    /// A signed request to a peer, answered as JSON. `body` makes it a
    /// POST; without one it is a GET.
    ///
    /// # Errors
    ///
    /// Returns [`FederationError`] if the request cannot be signed or
    /// sent, or the peer refuses.
    async fn signed_json(
        &self,
        destination: &str,
        uri: &str,
        body: Option<&Value>,
        what: &'static str,
    ) -> Result<Value, FederationError> {
        self.signed_json_bounded(destination, uri, body, what, SIGNED_JSON_DEFAULT_MAX_BYTES)
            .await
    }

    async fn signed_json_bounded(
        &self,
        destination: &str,
        uri: &str,
        body: Option<&Value>,
        what: &'static str,
        maximum: usize,
    ) -> Result<Value, FederationError> {
        let method = if body.is_some() { "POST" } else { "GET" };
        let authorization = self.sign_request(method, uri, destination, body)?;
        let request = match body {
            Some(body) => self
                .request(reqwest::Method::POST, destination, uri)
                .await?
                .header("content-type", "application/json")
                .body(body.to_string()),
            None => self.request(reqwest::Method::GET, destination, uri).await?,
        };
        let response = request
            .header("authorization", authorization)
            .timeout(Duration::from_secs(30))
            .send()
            .await
            .map_err(|error| FederationError::Refused(format!("{what}: {error}")))?;
        let status = response.status();
        let bytes = read_bounded(response, maximum, &format!("{what} response")).await?;
        let answer: Value = serde_json::from_slice(&bytes)
            .map_err(|error| FederationError::Refused(format!("{what} body: {error}")))?;
        if !status.is_success() {
            return Err(peer_refusal(destination, what, status, answer));
        }
        Ok(answer)
    }

    /// A signed MSC3995 hub request (#22): a `GET` without `body`, a
    /// `POST` with one. The answer is bounded; a `4xx` with a Matrix error
    /// body comes back as [`FederationError::Answered`], which is how a
    /// participant reads the hub's "your head is stale".
    ///
    /// # Errors
    ///
    /// As [`Self::signed_json`].
    #[cfg(feature = "hub-mode")]
    pub(crate) async fn hub_request(
        &self,
        destination: &str,
        uri: &str,
        body: Option<&Value>,
    ) -> Result<Value, FederationError> {
        self.signed_json_bounded(destination, uri, body, "msc3995 hub", 4 * 1024 * 1024)
            .await
    }

    /// Fetch a bounded predecessor window. Returned PDUs still need event
    /// identity, signature and room authorization checks before storage.
    ///
    /// # Errors
    /// Returns [`FederationError`] for an invalid limit, a refused request,
    /// an oversized response, or an invalid response shape.
    pub async fn remote_missing_events(
        &self,
        destination: &str,
        room_id: &str,
        earliest: &[String],
        latest: &[String],
        limit: usize,
    ) -> Result<Vec<Value>, FederationError> {
        if !(1..=100).contains(&limit) {
            return Err(FederationError::Refused(
                "missing-event limit must be 1..=100".to_owned(),
            ));
        }
        let uri = format!(
            "/_matrix/federation/v1/get_missing_events/{}",
            path_segment(room_id)
        );
        let body = serde_json::json!({
            "earliest_events": earliest, "latest_events": latest,
            "limit": limit, "min_depth": 0,
        });
        let response = self
            .signed_json_bounded(
                destination,
                &uri,
                Some(&body),
                "get_missing_events",
                16 * 1024 * 1024,
            )
            .await?;
        let events = response["events"].as_array().ok_or_else(|| {
            FederationError::Refused("get_missing_events response has no events array".to_owned())
        })?;
        if events.len() > limit || events.iter().any(|event| !event.is_object()) {
            return Err(FederationError::Refused(
                "get_missing_events returned an invalid event window".to_owned(),
            ));
        }
        Ok(events.clone())
    }

    /// Fetch history walking backwards from `from` (`GET /backfill`), for
    /// filling a recorded gap. Returned PDUs still need event identity,
    /// signature and room authorization checks before storage, and the
    /// caller keeps only the ones its walk actually asked for.
    ///
    /// # Errors
    /// Returns [`FederationError`] for an invalid request, a refusal, an
    /// oversized response, or an invalid response shape.
    pub async fn remote_backfill(
        &self,
        destination: &str,
        room_id: &str,
        from: &[String],
        limit: usize,
    ) -> Result<Vec<Value>, FederationError> {
        if !(1..=100).contains(&limit) || from.is_empty() || from.len() > 50 {
            return Err(FederationError::Refused(
                "backfill needs 1..=50 starting events and a limit of 1..=100".to_owned(),
            ));
        }
        // Built and dropped before the request: the serializer is not `Send`.
        let query = {
            let mut query = form_urlencoded::Serializer::new(String::new());
            for event_id in from {
                query.append_pair("v", event_id);
            }
            query.append_pair("limit", &limit.to_string());
            query.finish()
        };
        let uri = format!(
            "/_matrix/federation/v1/backfill/{}?{query}",
            path_segment(room_id),
        );
        let response = self
            .signed_json_bounded(destination, &uri, None, "backfill", 32 * 1024 * 1024)
            .await?;
        let pdus = response["pdus"].as_array().ok_or_else(|| {
            FederationError::Refused("backfill response has no pdus array".to_owned())
        })?;
        // A peer may include the starting events beside `limit` more; any
        // more than that is not a page.
        if pdus.len() > limit.saturating_add(from.len()) || pdus.iter().any(|pdu| !pdu.is_object())
        {
            return Err(FederationError::Refused(
                "backfill returned an invalid page".to_owned(),
            ));
        }
        Ok(pdus.clone())
    }

    /// Fetch one event body for dependency recovery. The requesting caller
    /// must verify its computed ID and signature against the requested ID.
    ///
    /// # Errors
    /// Returns [`FederationError`] if the peer refuses or returns anything
    /// other than one PDU in a bounded transaction response.
    pub async fn remote_event(
        &self,
        destination: &str,
        event_id: &str,
    ) -> Result<Value, FederationError> {
        let uri = format!("/_matrix/federation/v1/event/{}", path_segment(event_id));
        let response = self
            .signed_json_bounded(destination, &uri, None, "event", 16 * 1024 * 1024)
            .await?;
        let pdus = response["pdus"]
            .as_array()
            .filter(|pdus| pdus.len() == 1 && pdus[0].is_object())
            .ok_or_else(|| {
                FederationError::Refused("event response must contain exactly one PDU".to_owned())
            })?;
        Ok(pdus[0].clone())
    }

    /// Fetch the peer's auth chain. Bodies are untrusted until each event's
    /// identity, signature and auth dependencies have been checked.
    ///
    /// # Errors
    /// Returns [`FederationError`] if the request is refused or the response
    /// exceeds the byte budget or has an invalid auth chain.
    pub async fn remote_event_auth(
        &self,
        destination: &str,
        room_id: &str,
        event_id: &str,
    ) -> Result<Vec<Value>, FederationError> {
        let uri = format!(
            "/_matrix/federation/v1/event_auth/{}/{}",
            path_segment(room_id),
            path_segment(event_id)
        );
        let response = self
            .signed_json_bounded(destination, &uri, None, "event_auth", 16 * 1024 * 1024)
            .await?;
        let events = response["auth_chain"]
            .as_array()
            .filter(|events| events.iter().all(Value::is_object))
            .ok_or_else(|| {
                FederationError::Refused("event_auth response has no valid auth chain".to_owned())
            })?;
        Ok(events.clone())
    }

    /// Fetch the IDs of state and auth events before a missing predecessor.
    /// The caller must fetch and validate the bodies before using that state.
    ///
    /// # Errors
    /// Returns [`FederationError`] for a refusal, an oversized response or
    /// invalid state/auth ID arrays.
    pub async fn remote_state_ids(
        &self,
        destination: &str,
        room_id: &str,
        event_id: &str,
    ) -> Result<Value, FederationError> {
        let encoded: String = form_urlencoded::byte_serialize(event_id.as_bytes()).collect();
        let uri = format!(
            "/_matrix/federation/v1/state_ids/{}?event_id={encoded}",
            path_segment(room_id),
        );
        let response = self
            .signed_json_bounded(destination, &uri, None, "state_ids", 16 * 1024 * 1024)
            .await?;
        for field in ["pdu_ids", "auth_chain_ids"] {
            if !response[field]
                .as_array()
                .is_some_and(|ids| ids.iter().all(Value::is_string))
            {
                return Err(FederationError::Refused(format!(
                    "state_ids response has no valid {field} array"
                )));
            }
        }
        Ok(response)
    }

    /// Fetch the state at an event with its auth chain, bodies and all
    /// (`/state`): one request where `/state_ids` and an `/event` per
    /// missing body would be thousands, for a resync that lacks most of a
    /// large room's roster. Bodies are untrusted until verified.
    ///
    /// # Errors
    /// Returns [`FederationError`] for a refusal, a response over
    /// `max_bytes` or one without both PDU arrays.
    pub async fn remote_state(
        &self,
        destination: &str,
        room_id: &str,
        event_id: &str,
        max_bytes: usize,
    ) -> Result<Value, FederationError> {
        let encoded: String = form_urlencoded::byte_serialize(event_id.as_bytes()).collect();
        let uri = format!(
            "/_matrix/federation/v1/state/{}?event_id={encoded}",
            path_segment(room_id),
        );
        let response = self
            .signed_json_bounded(destination, &uri, None, "state", max_bytes)
            .await?;
        for field in ["pdus", "auth_chain"] {
            if !response[field]
                .as_array()
                .is_some_and(|events| events.iter().all(Value::is_object))
            {
                return Err(FederationError::Refused(format!(
                    "state response has no valid {field} array"
                )));
            }
        }
        Ok(response)
    }

    /// Ask a peer for its users' device keys (`user/keys/query`).
    ///
    /// # Errors
    ///
    /// As [`Self::signed_json`].
    pub async fn remote_keys_query(
        &self,
        destination: &str,
        device_keys: &serde_json::Map<String, Value>,
    ) -> Result<Value, FederationError> {
        self.signed_json(
            destination,
            "/_matrix/federation/v1/user/keys/query",
            Some(&serde_json::json!({ "device_keys": device_keys })),
            "keys/query",
        )
        .await
    }

    /// Claim one-time keys from a peer for its users (`user/keys/claim`).
    ///
    /// # Errors
    ///
    /// As [`Self::signed_json`].
    pub async fn remote_keys_claim(
        &self,
        destination: &str,
        one_time_keys: &serde_json::Map<String, Value>,
    ) -> Result<Value, FederationError> {
        self.signed_json(
            destination,
            "/_matrix/federation/v1/user/keys/claim",
            Some(&serde_json::json!({ "one_time_keys": one_time_keys })),
            "keys/claim",
        )
        .await
    }

    /// A peer's whole device list for one of its users (`user/devices`).
    ///
    /// # Errors
    ///
    /// As [`Self::signed_json`].
    pub async fn remote_user_devices(
        &self,
        destination: &str,
        user_id: &str,
    ) -> Result<Value, FederationError> {
        self.signed_json_bounded(
            destination,
            &format!("/_matrix/federation/v1/user/devices/{user_id}"),
            None,
            "user/devices",
            USER_DEVICES_MAX_BYTES,
        )
        .await
    }

    /// Resolve a room alias on the server that owns it — the client half
    /// of `query/directory`.
    ///
    /// # Errors
    ///
    /// Returns [`FederationError`] if the request cannot be signed or sent,
    /// or the peer refuses.
    pub async fn remote_query_directory(
        &self,
        destination: &str,
        alias: &str,
    ) -> Result<Value, FederationError> {
        let encoded: String = form_urlencoded::byte_serialize(alias.as_bytes()).collect();
        let uri = format!("/_matrix/federation/v1/query/directory?room_alias={encoded}");
        let authorization = self.sign_request("GET", &uri, destination, None)?;
        let response = self
            .request(reqwest::Method::GET, destination, &uri)
            .await?
            .header("authorization", authorization)
            .timeout(Duration::from_secs(10))
            .send()
            .await
            .map_err(|error| FederationError::Refused(format!("query/directory: {error}")))?;
        let status = response.status();
        let bytes = read_bounded(response, SMALL_JSON_MAX_BYTES, "directory body").await?;
        let body: Value = serde_json::from_slice(&bytes)
            .map_err(|error| FederationError::Refused(format!("directory body: {error}")))?;
        if !status.is_success() {
            return Err(FederationError::Refused(format!(
                "{destination} refused query/directory: {status} {body}"
            )));
        }
        Ok(body)
    }

    /// One level of a space as `server` describes it: the client half of
    /// `GET /_matrix/federation/v1/hierarchy/{roomId}`. The answer is
    /// untrusted data; the caller must sanitise it and decide what its own
    /// user may see.
    ///
    /// Answers are cached for [`HIERARCHY_TTL`] and failures for
    /// [`HIERARCHY_FAILURE_TTL`], and a request is cut off after
    /// [`HIERARCHY_TIMEOUT`].
    ///
    /// # Errors
    ///
    /// Returns [`FederationError`] if the request cannot be signed or sent,
    /// times out, or the peer refuses.
    pub async fn remote_hierarchy(
        &self,
        server: &str,
        room_id: &str,
        suggested_only: bool,
    ) -> Result<Value, FederationError> {
        let key = (server.to_owned(), room_id.to_owned(), suggested_only);
        let now = Instant::now();
        {
            let cache = self
                .hierarchy_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some((until, answer)) = cache.get(&key)
                && *until > now
            {
                return answer.clone().ok_or_else(|| {
                    FederationError::Refused(format!("{server} recently failed hierarchy"))
                });
            }
        }
        let uri = format!(
            "/_matrix/federation/v1/hierarchy/{}?suggested_only={suggested_only}",
            path_segment(room_id)
        );
        let fetched = tokio::time::timeout(
            HIERARCHY_TIMEOUT,
            self.signed_json_bounded(server, &uri, None, "hierarchy", HIERARCHY_MAX_BYTES),
        )
        .await
        .unwrap_or_else(|_| {
            Err(FederationError::Refused(format!(
                "{server} did not answer hierarchy in time"
            )))
        });
        let mut cache = self
            .hierarchy_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if cache.len() >= HIERARCHY_CACHE_MAX {
            cache.retain(|_, (until, _)| *until > now);
            if cache.len() >= HIERARCHY_CACHE_MAX {
                cache.clear();
            }
        }
        let (ttl, stored) = match &fetched {
            Ok(answer) => (HIERARCHY_TTL, Some(answer.clone())),
            Err(_) => (HIERARCHY_FAILURE_TTL, None),
        };
        cache.insert(key, (Instant::now() + ttl, stored));
        fetched
    }

    /// Ask a peer for one of its users' profiles — the client half of
    /// `query/profile`.
    ///
    /// # Errors
    ///
    /// Returns [`FederationError`] if the request cannot be signed or sent,
    /// or the peer refuses.
    pub async fn remote_query_profile(
        &self,
        destination: &str,
        user_id: &str,
    ) -> Result<Value, FederationError> {
        let encoded: String = form_urlencoded::byte_serialize(user_id.as_bytes()).collect();
        let uri = format!("/_matrix/federation/v1/query/profile?user_id={encoded}");
        let authorization = self.sign_request("GET", &uri, destination, None)?;
        let response = self
            .request(reqwest::Method::GET, destination, &uri)
            .await?
            .header("authorization", authorization)
            .timeout(Duration::from_secs(10))
            .send()
            .await
            .map_err(|error| FederationError::Refused(format!("query/profile: {error}")))?;
        let status = response.status();
        let bytes = read_bounded(response, SMALL_JSON_MAX_BYTES, "profile body").await?;
        let body: Value = serde_json::from_slice(&bytes)
            .map_err(|error| FederationError::Refused(format!("profile body: {error}")))?;
        if !status.is_success() {
            return Err(FederationError::Refused(format!(
                "{destination} refused query/profile: {status} {body}"
            )));
        }
        Ok(body)
    }

    /// Redeem another server's `OpenID` token at that server: `GET
    /// /_matrix/federation/v1/openid/userinfo`, the call `lk-jwt-service`
    /// makes, and the user ID it names (unchecked: the caller decides what
    /// it must match).
    ///
    /// Unsigned, as the spec has it: the token is the credential and the
    /// endpoint is public. Addressed like every other request, so the
    /// server name is held to the same grammar, delegation and address
    /// rules as an `X-Matrix` origin's -- the name arrives in a request
    /// body from anyone, and must not become a way to make this server
    /// fetch an inward address. Bounded in time and size for the same
    /// reason: a client waits on this.
    ///
    /// # Errors
    ///
    /// [`FederationError::Answered`] when the server answered and refused
    /// the token; [`FederationError::Refused`] when it could not be asked,
    /// did not answer in time, or answered with something unreadable.
    pub async fn remote_openid_userinfo(
        &self,
        destination: &str,
        access_token: &str,
    ) -> Result<String, FederationError> {
        let encoded: String = form_urlencoded::byte_serialize(access_token.as_bytes()).collect();
        let uri = format!("/_matrix/federation/v1/openid/userinfo?access_token={encoded}");
        let response = self
            .request(reqwest::Method::GET, destination, &uri)
            .await?
            .timeout(OPENID_USERINFO_TIMEOUT)
            .send()
            .await
            .map_err(|error| FederationError::Refused(format!("openid/userinfo: {error}")))?;
        let status = response.status();
        let bytes = read_bounded(response, OPENID_USERINFO_MAX_BYTES, "openid/userinfo").await?;
        if status.is_client_error() {
            return Err(FederationError::Answered {
                status: status.as_u16(),
                body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
            });
        }
        if !status.is_success() {
            return Err(FederationError::Refused(format!(
                "{destination} answered openid/userinfo with {status}"
            )));
        }
        serde_json::from_slice::<Value>(&bytes)
            .ok()
            .and_then(|body| body["sub"].as_str().map(str::to_owned))
            .ok_or_else(|| {
                FederationError::Refused(format!(
                    "{destination} answered openid/userinfo without a sub"
                ))
            })
    }

    /// Send the signed join back — the client half of `send_join`.
    ///
    /// `omit_members` asks the resident to leave out the member events this
    /// server can resync later (MSC3706, spec v1.6); a resident that does
    /// says so with `members_omitted`, and one that ignores the parameter
    /// answers in full as before.
    ///
    /// # Errors
    ///
    /// Returns [`FederationError`] if the request cannot be signed or sent,
    /// or the peer refuses.
    pub async fn remote_send_join(
        &self,
        destination: &str,
        room_id: &str,
        event_id: &str,
        join: &Value,
        omit_members: bool,
    ) -> Result<Value, FederationError> {
        let mut uri = format!(
            "/_matrix/federation/v2/send_join/{room_id}/{}",
            path_segment(event_id)
        );
        if omit_members {
            uri.push_str("?omit_members=true");
        }
        let authorization = self.sign_request("PUT", &uri, destination, Some(join))?;
        let response = self
            .request(reqwest::Method::PUT, destination, &uri)
            .await?
            .header("authorization", authorization)
            .header("content-type", "application/json")
            .timeout(Duration::from_secs(60))
            .body(join.to_string())
            .send()
            .await
            .map_err(|error| FederationError::Refused(format!("send_join: {error}")))?;
        let status = response.status();
        let bytes = read_bounded(response, SEND_JOIN_MAX_BYTES, "send_join body").await?;
        let body: Value = serde_json::from_slice(&bytes)
            .map_err(|error| FederationError::Refused(format!("send_join body: {error}")))?;
        if !status.is_success() {
            return Err(peer_refusal(destination, "send_join", status, body));
        }
        Ok(body)
    }

    /// Ask the invited user's server to co-sign an invite — the client
    /// half of `v2/invite`.
    ///
    /// The body carries the signed invite event, the room version, and the
    /// stripped state the invited user may render the invite from. What
    /// comes back is the same event with the invitee's server's signature
    /// added, which is what makes the invite provable to every other
    /// server in the room.
    ///
    /// # Errors
    ///
    /// Returns [`FederationError`] if the request cannot be signed or sent,
    /// or the peer refuses — a refusal here fails the invite, because an
    /// invite the target's server never co-signed is one its user will
    /// never see.
    pub async fn remote_invite(
        &self,
        destination: &str,
        room_id: &str,
        event_id: &str,
        body: &Value,
    ) -> Result<Value, FederationError> {
        let uri = format!(
            "/_matrix/federation/v2/invite/{room_id}/{}",
            path_segment(event_id)
        );
        let authorization = self.sign_request("PUT", &uri, destination, Some(body))?;
        let response = self
            .request(reqwest::Method::PUT, destination, &uri)
            .await?
            .header("authorization", authorization)
            .header("content-type", "application/json")
            .timeout(Duration::from_secs(30))
            .body(body.to_string())
            .send()
            .await
            .map_err(|error| FederationError::Refused(format!("invite: {error}")))?;
        let status = response.status();
        let bytes = read_bounded(response, SMALL_JSON_MAX_BYTES, "invite body").await?;
        let body: Value = serde_json::from_slice(&bytes)
            .map_err(|error| FederationError::Refused(format!("invite body: {error}")))?;
        if !status.is_success() {
            return Err(FederationError::Refused(format!(
                "{destination} refused invite: {status} {body}"
            )));
        }
        Ok(body)
    }

    /// Ask the resident server for a leave template — the client half of
    /// `make_leave`.
    ///
    /// # Errors
    ///
    /// Returns [`FederationError`] if the request cannot be signed or sent,
    /// or the peer refuses.
    pub async fn remote_make_leave(
        &self,
        destination: &str,
        room_id: &str,
        user_id: &str,
    ) -> Result<Value, FederationError> {
        let uri = format!(
            "/_matrix/federation/v1/make_leave/{}/{}",
            path_segment(room_id),
            path_segment(user_id)
        );
        let authorization = self.sign_request("GET", &uri, destination, None)?;
        let response = self
            .request(reqwest::Method::GET, destination, &uri)
            .await?
            .header("authorization", authorization)
            .timeout(Duration::from_secs(30))
            .send()
            .await
            .map_err(|error| FederationError::Refused(format!("make_leave: {error}")))?;
        let status = response.status();
        let bytes = read_bounded(response, SMALL_JSON_MAX_BYTES, "make_leave body").await?;
        let body: Value = serde_json::from_slice(&bytes)
            .map_err(|error| FederationError::Refused(format!("make_leave body: {error}")))?;
        if !status.is_success() {
            return Err(FederationError::Refused(format!(
                "{destination} refused make_leave: {status} {body}"
            )));
        }
        Ok(body)
    }

    /// Send the signed leave back — the client half of `send_leave`.
    ///
    /// # Errors
    ///
    /// Returns [`FederationError`] if the request cannot be signed or sent,
    /// or the peer refuses.
    pub async fn remote_send_leave(
        &self,
        destination: &str,
        room_id: &str,
        event_id: &str,
        leave: &Value,
    ) -> Result<(), FederationError> {
        let uri = format!(
            "/_matrix/federation/v2/send_leave/{room_id}/{}",
            path_segment(event_id)
        );
        let authorization = self.sign_request("PUT", &uri, destination, Some(leave))?;
        let response = self
            .request(reqwest::Method::PUT, destination, &uri)
            .await?
            .header("authorization", authorization)
            .header("content-type", "application/json")
            .timeout(Duration::from_secs(30))
            .body(leave.to_string())
            .send()
            .await
            .map_err(|error| FederationError::Refused(format!("send_leave: {error}")))?;
        let status = response.status();
        if !status.is_success() {
            let body = read_bounded(response, ERROR_BODY_MAX_BYTES, "send_leave error")
                .await
                .unwrap_or_default();
            return Err(FederationError::Refused(format!(
                "{destination} refused send_leave: {status} {}",
                String::from_utf8_lossy(&body)
            )));
        }
        Ok(())
    }

    /// Send one federation request an application service asked for
    /// (MSC4512's `fed_proxy`), signed as this server, and relay what came
    /// back: the status and, when it is JSON, the body.
    ///
    /// The caller has already confined `uri` to the service's own prefix;
    /// this only signs, sends and reads.
    ///
    /// # Errors
    ///
    /// Returns [`FederationError`] when the request cannot be signed or the
    /// destination cannot be reached -- not when it answers with an error,
    /// which is relayed.
    pub async fn remote_proxy(
        &self,
        destination: &str,
        method: reqwest::Method,
        uri: &str,
        body: Option<&Value>,
    ) -> Result<(u16, Option<Value>), FederationError> {
        let authorization = self.sign_request(method.as_str(), uri, destination, body)?;
        let mut request = self
            .request(method, destination, uri)
            .await?
            .header("authorization", authorization)
            .timeout(Duration::from_secs(30));
        if let Some(body) = body {
            request = request
                .header("content-type", "application/json")
                .body(body.to_string());
        }
        let response = request
            .send()
            .await
            .map_err(|error| FederationError::Refused(format!("fed_proxy: {error}")))?;
        let status = response.status().as_u16();
        let bytes = read_bounded(response, SIGNED_JSON_DEFAULT_MAX_BYTES, "fed_proxy body").await?;
        Ok((status, serde_json::from_slice(&bytes).ok()))
    }

    /// This server's own name, which a proxied request may not be sent to.
    #[must_use]
    pub fn own_name(&self) -> &str {
        &self.server_name
    }

    /// Fetch a peer's media over authenticated federation (MSC3916),
    /// falling back to the legacy public endpoint for older peers.
    ///
    /// The modern response is `multipart/mixed`: a JSON metadata part, then
    /// the file. The legacy response is the file alone. Either way the
    /// caller gets `(content_type, filename, bytes)`.
    ///
    /// # Errors
    ///
    /// Returns [`FederationError`] if neither endpoint yields the file, or
    /// the multipart body cannot be parsed.
    pub async fn remote_media_download(
        &self,
        destination: &str,
        media_id: &str,
        max_bytes: usize,
    ) -> Result<(String, Option<String>, Vec<u8>), FederationError> {
        let uri = format!("/_matrix/federation/v1/media/download/{media_id}");
        let authorization = self.sign_request("GET", &uri, destination, None)?;
        let response = self
            .request(reqwest::Method::GET, destination, &uri)
            .await?
            .header("authorization", authorization)
            .timeout(Duration::from_secs(60))
            .send()
            .await
            .map_err(|error| FederationError::Refused(format!("media download: {error}")))?;
        if response.status().is_success() {
            let content_type = response
                .headers()
                .get("content-type")
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default()
                .to_owned();
            let body = read_bounded(
                response,
                max_bytes.saturating_add(MULTIPART_SLACK_BYTES),
                "media body",
            )
            .await?;
            let (content_type, filename, bytes) = match parse_multipart_media(&content_type, &body)?
            {
                MediaPart::Inline(content_type, filename, bytes) => (content_type, filename, bytes),
                MediaPart::Location(location) => {
                    self.media_at_location(destination, &location, max_bytes)
                        .await?
                }
            };
            // No real avatar or attachment is zero bytes; an empty part is
            // a peer that did not send the file. Cached, it would be served
            // as the media, with no type to thumbnail, and never asked for
            // again.
            if bytes.is_empty() {
                return Err(FederationError::Refused(format!(
                    "{destination} sent media {media_id} with no bytes"
                )));
            }
            return Ok((content_type, filename, bytes));
        }
        let status = response.status();
        // `M_TOO_LARGE` is the peer's answer, not its failure to answer: a
        // peer that caps what it serves (a mesh homeserver at 256 KiB, say)
        // has said so, and the legacy endpoint would only say it again.
        let body: Value = read_bounded(response, ERROR_BODY_MAX_BYTES, "media error")
            .await
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or(Value::Null);
        if status == reqwest::StatusCode::PAYLOAD_TOO_LARGE || body["errcode"] == "M_TOO_LARGE" {
            return Err(FederationError::Answered {
                status: status.as_u16(),
                body,
            });
        }

        // Legacy fallback: the public v3 endpoint, no signature. Kept for
        // peers predating authenticated media; a 404 there is final.
        let legacy =
            format!("/_matrix/media/v3/download/{destination}/{media_id}?allow_redirect=false");
        let response = self
            .request(reqwest::Method::GET, destination, &legacy)
            .await?
            .timeout(Duration::from_secs(60))
            .send()
            .await
            .map_err(|error| FederationError::Refused(format!("legacy media: {error}")))?;
        if !response.status().is_success() {
            return Err(FederationError::Refused(format!(
                "{destination} refused media {media_id}: {status} then {}",
                response.status()
            )));
        }
        let content_type = response
            .headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok())
            .unwrap_or("application/octet-stream")
            .to_owned();
        let filename = response
            .headers()
            .get("content-disposition")
            .and_then(|value| value.to_str().ok())
            .and_then(disposition_filename);
        let bytes = read_bounded(response, max_bytes, "legacy media body").await?;
        Ok((content_type, filename, bytes))
    }

    /// The file a peer's media answer named by `Location` rather than
    /// carried (spec v1.11): a plain `GET`, unsigned, because the URL is
    /// usually a CDN and not a homeserver. [`Self::client`] vets the
    /// address a name resolves to and every redirect after it, and a
    /// literal address is vetted here, so a peer cannot point this server
    /// at its own network.
    async fn media_at_location(
        &self,
        destination: &str,
        url: &str,
        max_bytes: usize,
    ) -> Result<(String, Option<String>, Vec<u8>), FederationError> {
        let parsed = reqwest::Url::parse(url).map_err(|error| {
            FederationError::Refused(format!("{destination} named media at {url}: {error}"))
        })?;
        let scheme_ok =
            parsed.scheme() == "https" || (self.insecure_http && parsed.scheme() == "http");
        if !scheme_ok {
            return Err(FederationError::Refused(format!(
                "{destination} named media at a {} URL",
                parsed.scheme()
            )));
        }
        if !crate::netguard::permits_host(&self.allowed, &parsed) {
            return Err(FederationError::Refused(format!(
                "{destination} named media at an address this server does not reach"
            )));
        }
        let response = self
            .client
            .get(parsed)
            .timeout(Duration::from_secs(60))
            .send()
            .await
            .map_err(|error| FederationError::Refused(format!("media location: {error}")))?;
        if !response.status().is_success() {
            return Err(FederationError::Refused(format!(
                "{destination}'s media location answered {}",
                response.status()
            )));
        }
        let content_type = response
            .headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok())
            .unwrap_or("application/octet-stream")
            .to_owned();
        let filename = response
            .headers()
            .get("content-disposition")
            .and_then(|value| value.to_str().ok())
            .and_then(disposition_filename);
        let bytes = read_bounded(response, max_bytes, "media location body").await?;
        Ok((content_type, filename, bytes))
    }

    /// Deliver one signed transaction to a peer.
    ///
    /// # Errors
    ///
    /// Returns [`FederationError`] if the request cannot be signed or sent,
    /// or the peer answers anything but success.
    pub async fn send_transaction(
        &self,
        destination: &str,
        txn_id: &str,
        body: &Value,
    ) -> Result<(), FederationError> {
        deliver(
            self.transaction_request(destination, txn_id, body)?,
            destination,
            &self.metrics,
        )
        .await
        .1
    }

    /// Ask a room's policy server for a signature, stable first, then MSC4284.
    /// The whole operation, including discovery and reading the body, is bounded.
    ///
    /// # Errors
    /// Returns a refusal for a denied event or any transport/protocol failure.
    pub async fn policy_sign(
        &self,
        destination: &str,
        event: &Value,
    ) -> Result<Value, FederationError> {
        let work = async {
            for (index, uri) in [
                "/_matrix/policy/v1/sign",
                "/_matrix/policy/unstable/org.matrix.msc4284/sign",
            ]
            .iter()
            .enumerate()
            {
                let authorization = self.sign_request("POST", uri, destination, Some(event))?;
                let response = self
                    .request(reqwest::Method::POST, destination, uri)
                    .await?
                    .header("authorization", authorization)
                    .header("content-type", "application/json")
                    .body(event.to_string())
                    .send()
                    .await
                    .map_err(|error| {
                        FederationError::Refused(format!("policy signing: {error}"))
                    })?;
                let status = response.status();
                let bytes = read_bounded(response, 64 * 1024, "policy signature").await?;
                if index == 0
                    && (status == reqwest::StatusCode::NOT_FOUND
                        || status == reqwest::StatusCode::METHOD_NOT_ALLOWED)
                {
                    continue;
                }
                let body: Value = serde_json::from_slice(&bytes).map_err(|error| {
                    FederationError::Refused(format!("policy signature: {error}"))
                })?;
                if index == 0
                    && (!status.is_success() && body["errcode"].as_str() == Some("M_UNRECOGNIZED"))
                {
                    continue;
                }
                if !status.is_success() {
                    return Err(FederationError::Answered {
                        status: status.as_u16(),
                        body,
                    });
                }
                return Ok(body);
            }
            Err(FederationError::Refused(
                "policy signing endpoint unavailable".to_owned(),
            ))
        };
        tokio::time::timeout(Duration::from_secs(30), work)
            .await
            .map_err(|_| FederationError::Refused("policy signing timed out".to_owned()))?
    }

    /// The signed request carrying one transaction, built but not sent.
    ///
    /// Split from the send so the outbox drain can build every request of
    /// a pass while it holds the store and the federation strongly, and
    /// send them once it has let go: what the builder carries is a client
    /// handle, the destination's address, a signature and the body, none of
    /// which the store's close waits on. A destination that must be looked
    /// up in its `.well-known` is looked up at send time.
    ///
    /// # Errors
    ///
    /// Returns [`FederationError`] if the request cannot be signed, or the
    /// destination is not one this server reaches.
    fn transaction_request(
        &self,
        destination: &str,
        txn_id: &str,
        body: &Value,
    ) -> Result<PreparedTransaction, FederationError> {
        let uri = format!("/_matrix/federation/v1/send/{txn_id}");
        let authorization = self.sign_request("PUT", &uri, destination, Some(body))?;
        Ok(PreparedTransaction {
            address: self.address(destination)?,
            uri,
            authorization,
            body: body.to_string(),
        })
    }
}

/// One signed transaction, addressed but not yet resolved: the
/// destination's `.well-known` is asked (if it must be) when it is sent,
/// after the outbox has let go of the store.
struct PreparedTransaction {
    address: Address,
    uri: String,
    authorization: String,
    body: String,
}

/// Send one built transaction and read the peer's verdict, counting how it
/// ended and how long it took. The [`TxnResult`](crate::metrics::TxnResult)
/// comes back too: the outbox needs to know whether the peer answered at
/// all.
async fn deliver(
    prepared: PreparedTransaction,
    destination: &str,
    metrics: &crate::metrics::Metrics,
) -> (crate::metrics::TxnResult, Result<(), FederationError>) {
    let started = Instant::now();
    let (result, outcome) = deliver_once(prepared, destination).await;
    metrics.observe_outbound_txn(result, started.elapsed());
    (result, outcome)
}

async fn deliver_once(
    prepared: PreparedTransaction,
    destination: &str,
) -> (crate::metrics::TxnResult, Result<(), FederationError>) {
    use crate::metrics::TxnResult;
    let destination_address = match prepared.address.resolve().await {
        Ok(address) => address,
        Err(error) => return (TxnResult::Error, Err(error)),
    };
    let response = match destination_address
        .request(reqwest::Method::PUT, &prepared.uri)
        .header("authorization", prepared.authorization)
        .header("content-type", "application/json")
        .timeout(Duration::from_secs(30))
        .body(prepared.body)
        .send()
        .await
    {
        Ok(response) => response,
        Err(error) => {
            let result = if error.is_timeout() {
                TxnResult::Timeout
            } else {
                TxnResult::Error
            };
            return (
                result,
                Err(FederationError::Refused(format!("send: {error}"))),
            );
        }
    };
    let status = response.status();
    discard(response).await;
    if !status.is_success() {
        return (
            TxnResult::HttpError,
            Err(FederationError::Refused(format!(
                "{destination} answered {status}"
            ))),
        );
    }
    (TxnResult::Success, Ok(()))
}

fn client_builder(allowed: &[Cidr]) -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(CONNECT_TIMEOUT)
        .dns_resolver(Arc::new(VettingResolver {
            allowed: allowed.to_vec(),
        }))
        .redirect(crate::netguard::redirect_policy(
            allowed.to_vec(),
            "federatable",
        ))
}

/// Whether queuing `edu` starts a delivery pass at once. Someone waits on a
/// to-device message (a call, a verification, a key asked for) and on the
/// key updates that decide what can be decrypted, and typing is only true
/// now. Presence and receipts wait for the poll, which gathers those of many
/// users into one transaction.
fn wakes_delivery(edu: &Value) -> bool {
    edu["edu_type"] == "m.typing" || edu_outbox::is_durable(edu)
}

/// One pending delivery: its store key and the PDU it carries.
type OutboxRow = (Vec<u8>, Vec<u8>);

/// One transaction a pass will send: where it goes, the rows it carries
/// -- PDU outbox keys and durable EDU rows, deleted once the peer
/// acknowledges -- and the request, or the reason one could not be built,
/// which backs the destination off like a refusal.
struct OutboundTransaction {
    destination: String,
    keys: Vec<Vec<u8>>,
    edus: Vec<edu_outbox::Carried>,
    request: Result<PreparedTransaction, FederationError>,
}

/// Transactions in flight at once, across destinations. One per
/// destination at most, so each peer still sees its transactions in order.
const MAX_IN_FLIGHT: usize = 64;

/// Of [`MAX_IN_FLIGHT`], how many may go to destinations that are backing
/// off. The rest are kept for destinations that answered last time, so a
/// crowd of dead servers -- each holding a slot for a 30 s timeout -- can
/// never take every slot from a live one.
const RETRY_SLOTS: usize = 48;

/// What became of one transaction, sent back to the loop that owns the
/// backoff table and the store.
struct Delivered {
    destination: String,
    keys: Vec<Vec<u8>>,
    edus: Vec<edu_outbox::Carried>,
    /// The peer gave no answer at all (connect or DNS failure, timeout).
    unreachable: bool,
    sent: Result<(), FederationError>,
}

/// Drain the outbound queue, forever.
///
/// A polling loop that an enqueue also wakes: of a PDU, or of an EDU that
/// cannot wait ([`wakes_delivery`]). The poll stays for retries that fall
/// due, and for receipts and presence. The outbox itself is read when the
/// server starts and every [`outbox::RESCAN_EVERY`], on the blocking pool,
/// and never because there is nothing to send: a scan steps over every row
/// delivered since the last compaction, so on a poll it would cost what the
/// server has ever sent. Rows are deleted only after the destination acknowledged the transaction carrying
/// them — a crash between send and delete re-sends, and the transaction ID
/// being derived from the rows it carries lets the peer's replay table absorb
/// the duplicate.
///
/// A destination that fails is backed off, the wait growing with the
/// outage up to a day and ending early when it sends us a request; one
/// back from a long outage is caught up rather than replayed. Both survive
/// a restart: see [`retry`].
///
/// Destinations are sent to concurrently, at most one transaction each and
/// [`MAX_IN_FLIGHT`] in all. They used to be sent one after another, so a
/// pass waited out the 30 s timeout of every unreachable server before the
/// next destination's turn: on reilly.asia, with thousands of rooms'
/// worth of dead servers, a call ring for matrix.org waited behind hours
/// of timeouts and never rang.
///
/// Holds the store and the federation weakly and ends when they are gone,
/// for the reason `spawn_delivery_loops` gives. A pass upgrades them to
/// plan -- scan, group, sign -- and lets go before any request is sent,
/// upgrading the store again for each acknowledgement. The requests run as
/// tasks this loop owns; when the loop ends they are dropped with it, and
/// their rows wait in the outbox for the next start, the at-least-once a
/// crash between send and delete already promises.
pub async fn drain_outbox(
    store: Weak<FjallStore>,
    federation: Weak<Federation>,
    outbox: Arc<outbox::OutboxIndex>,
    retry_base: Duration,
) {
    // Where the last process left off with each failing destination.
    let (mut backoff, edu_wake) = {
        let (Some(store), Some(federation)) = (store.upgrade(), federation.upgrade()) else {
            return;
        };
        let stored = retry::load(&store);
        for (destination, entry) in &stored {
            federation.restore_delivery(destination, entry);
        }
        (stored, Arc::clone(&federation.edu_wake))
    };
    let mut rescan: Option<tokio::task::JoinHandle<()>> = None;
    let mut in_flight: tokio::task::JoinSet<Delivered> = tokio::task::JoinSet::new();
    let mut busy: HashMap<tokio::task::Id, String> = HashMap::new();
    let poll = retry_base
        .min(Duration::from_millis(500))
        .max(Duration::from_millis(25));
    loop {
        let finished = next_pass(&outbox, &edu_wake, poll, &mut in_flight).await;
        let mut outcomes: Vec<Delivered> = Vec::new();
        let mut collect = |done: Result<(tokio::task::Id, Delivered), tokio::task::JoinError>,
                           busy: &mut HashMap<tokio::task::Id, String>| {
            match done {
                Ok((id, delivered)) => {
                    busy.remove(&id);
                    outcomes.push(delivered);
                }
                // A delivery task that panicked: its destination is free
                // again and backs off like any failure; its rows stay.
                Err(error) => {
                    if let Some(destination) = busy.remove(&error.id()) {
                        outcomes.push(Delivered {
                            destination,
                            keys: Vec::new(),
                            edus: Vec::new(),
                            unreachable: false,
                            sent: Err(FederationError::Refused(format!(
                                "delivery task failed: {error}"
                            ))),
                        });
                    }
                }
            }
        };
        if let Some(done) = finished {
            collect(done, &mut busy);
        }
        while let Some(done) = in_flight.try_join_next_with_id() {
            collect(done, &mut busy);
        }
        for delivered in outcomes {
            if !settle(
                &store,
                &federation,
                &outbox,
                &mut backoff,
                retry_base,
                delivered,
            ) {
                return;
            }
        }
        rescan_if_due(&store, &outbox, &mut rescan);
        if in_flight.len() >= MAX_IN_FLIGHT {
            continue;
        }
        let (transactions, metrics) = {
            let (Some(store), Some(federation)) = (store.upgrade(), federation.upgrade()) else {
                return;
            };
            take_resets(&store, &federation, &mut backoff, retry_base);
            bound_queues(&federation, &outbox, &backoff);
            let retrying_in_flight = busy
                .values()
                .filter(|destination| backoff.contains_key(*destination))
                .count();
            let slots = Slots {
                busy: busy.values().cloned().collect(),
                free: MAX_IN_FLIGHT - in_flight.len(),
                retry_free: RETRY_SLOTS.saturating_sub(retrying_in_flight),
            };
            // The registry is not something the store's close waits on,
            // so holding it across a send is as harmless as the request.
            let mut transactions =
                plan_transactions(&store, &federation, &outbox, &backoff, &slots);
            // After the rows are read and not before: one queued in between
            // would be sent without a sync.
            if transactions.iter().any(|planned| !planned.keys.is_empty())
                && let Err(error) = outbox.sync_queued(&store)
            {
                tracing::warn!("queued events are not sent, as they cannot be synced: {error}");
                transactions.retain(|planned| planned.keys.is_empty());
            }
            (transactions, Arc::clone(&federation.metrics))
        };
        for transaction in transactions {
            let name = transaction.destination.clone();
            let handle = in_flight.spawn(send_transaction(transaction, Arc::clone(&metrics)));
            busy.insert(handle.id(), name);
        }
    }
}

/// Wait for the next pass of [`drain_outbox`], and return the delivery that
/// ended the wait, if one did.
///
/// Waits for the poll interval, or less: a delivery that ends frees its
/// destination's next transaction without waiting for the tick, and a newly
/// queued event or to-device message is planned at once. Waking early only brings the pass
/// forward: a destination that is busy or backing off still waits.
async fn next_pass(
    outbox: &outbox::OutboxIndex,
    edu_wake: &tokio::sync::Notify,
    poll: Duration,
    in_flight: &mut tokio::task::JoinSet<Delivered>,
) -> Option<Result<(tokio::task::Id, Delivered), tokio::task::JoinError>> {
    tokio::select! {
        () = tokio::time::sleep(poll) => None,
        () = outbox.enqueued() => None,
        () = edu_wake.notified() => None,
        done = in_flight.join_next_with_id(), if !in_flight.is_empty() => done,
    }
}

/// Read the outbox for rows the index was not told about, if that is due and
/// the last read is over. On the blocking pool: deliveries go on meanwhile,
/// and what it finds wakes the loop.
fn rescan_if_due(
    store: &Weak<FjallStore>,
    outbox: &Arc<outbox::OutboxIndex>,
    running: &mut Option<tokio::task::JoinHandle<()>>,
) {
    if !outbox.rescan_due() || running.as_ref().is_some_and(|rescan| !rescan.is_finished()) {
        return;
    }
    let (store, outbox) = (Weak::clone(store), Arc::clone(outbox));
    *running = Some(tokio::task::spawn_blocking(move || {
        if let Some(store) = store.upgrade() {
            outbox.rescan(&store);
        }
    }));
}

/// Say which queues are bounded: those of destinations down a long time,
/// with no patience setting.
fn bound_queues(
    federation: &Federation,
    outbox: &outbox::OutboxIndex,
    backoff: &HashMap<String, retry::Backoff>,
) {
    outbox.set_shedding(
        backoff
            .iter()
            .filter(|(destination, entry)| {
                entry.long && federation.peer_max_backoff(destination).is_none()
            })
            .map(|(destination, _)| destination.clone()),
    );
}

/// End the wait of every destination reset since the last pass -- by an
/// administrator or by a request from it -- and count who is still
/// backing off.
fn take_resets(
    store: &FjallStore,
    federation: &Federation,
    backoff: &mut HashMap<String, retry::Backoff>,
    retry_base: Duration,
) {
    for destination in federation.take_delivery_resets() {
        match backoff.get(&destination).and_then(retry::Backoff::reset) {
            Some(entry) => {
                retry::save(store, &destination, &entry);
                backoff.insert(destination, entry);
            }
            None => {
                if backoff.remove(&destination).is_some() {
                    retry::forget(store, &destination);
                }
            }
        }
    }
    let long = backoff
        .values()
        .filter(|entry| retry::is_long(entry, retry_base))
        .count();
    federation
        .metrics()
        .set_destinations_backing_off((backoff.len() - long) as u64, long as u64);
}

/// One transaction's delivery, run as its own task.
async fn send_transaction(
    transaction: OutboundTransaction,
    metrics: Arc<crate::metrics::Metrics>,
) -> Delivered {
    let OutboundTransaction {
        destination,
        keys,
        edus,
        request,
    } = transaction;
    // `unreachable`: the peer gave no answer at all. A request that could
    // not be built never reached the network, so it says nothing about
    // the peer.
    let (unreachable, sent) = match request {
        Ok(request) => {
            let (result, sent) = deliver(request, &destination, &metrics).await;
            let silent = matches!(
                result,
                crate::metrics::TxnResult::Error | crate::metrics::TxnResult::Timeout
            );
            (silent, sent)
        }
        Err(error) => {
            metrics.observe_outbound_txn(crate::metrics::TxnResult::Error, Duration::ZERO);
            (false, Err(error))
        }
    };
    Delivered {
        destination,
        keys,
        edus,
        unreachable,
        sent,
    }
}

/// Record one delivery's outcome: delete the acknowledged rows and clear the
/// destination's backoff, or back it off. Returns `false` once the store or
/// the federation is gone, which ends the loop.
fn settle(
    store: &Weak<FjallStore>,
    federation: &Weak<Federation>,
    outbox: &outbox::OutboxIndex,
    backoff: &mut HashMap<String, retry::Backoff>,
    retry_base: Duration,
    delivered: Delivered,
) -> bool {
    let Delivered {
        destination,
        keys,
        edus,
        unreachable,
        sent,
    } = delivered;
    match sent {
        Ok(()) => {
            let Some(store) = store.upgrade() else {
                return false;
            };
            for key in &keys {
                let _ = Store::delete(store.as_ref(), key);
            }
            outbox.delivered(&store, &destination, keys.len() as u64);
            if backoff.remove(&destination).is_some() {
                retry::forget(&store, &destination);
            }
            if let Some(federation) = federation.upgrade() {
                federation
                    .durable_edus
                    .acknowledge(&store, &destination, &edus);
                let last_seq = keys
                    .iter()
                    .filter_map(|key| key.get(key.len().saturating_sub(8)..))
                    .filter_map(|bytes| bytes.try_into().ok())
                    .map(u64::from_be_bytes)
                    .max();
                federation.record_delivery_success(&destination, last_seq);
            }
        }
        Err(error) => {
            tracing::debug!("outbox to {destination}: {error}");
            let (Some(store), Some(federation)) = (store.upgrade(), federation.upgrade()) else {
                return false;
            };
            let patient = federation.peer_max_backoff(&destination);
            let entry = retry::Backoff::after_failure(
                backoff.get(&destination),
                now_millis(),
                retry_base,
                patient,
                unreachable,
            );
            federation.record_delivery_failure(
                &destination,
                Duration::from_millis(entry.interval),
                unreachable,
            );
            retry::save(&store, &destination, &entry);
            // Cut the queue as soon as the outage is long, not only at the
            // next attempt a day away: the rows stop piling up meanwhile.
            if entry.long
                && patient.is_none()
                && let Some(rows) = outbox.head(&store, &destination, usize::MAX)
            {
                retry::cut(&store, federation.metrics(), outbox, &destination, rows);
            }
            backoff.insert(destination, entry);
        }
    }
    true
}

/// What a pass may start: destinations already in flight are skipped, at
/// most `free` transactions are built, and at most `retry_free` of them for
/// destinations that are backing off.
struct Slots {
    busy: std::collections::HashSet<String>,
    free: usize,
    retry_free: usize,
}

/// One pass's transactions: destinations owed one, not in flight and not
/// backing off, within `slots` -- those that answered last time first, then
/// those due a retry -- each request signed and ready. Every read of the
/// store and every take from the EDU queue happens here, under the strong
/// references the caller holds for exactly this long; nothing here awaits.
/// A destination left out keeps its ephemeral EDUs for a later pass; one
/// back from a long outage is cut to what a catch-up sends first
/// ([`retry::catch_up`]).
fn plan_transactions(
    store: &FjallStore,
    federation: &Federation,
    outbox: &outbox::OutboxIndex,
    backoff: &HashMap<String, retry::Backoff>,
    slots: &Slots,
) -> Vec<OutboundTransaction> {
    // The destinations with PDUs come from the index, not from a read of
    // the outbox: a destination backing off costs nothing here however
    // long its queue is (#821).
    let queues = outbox.snapshot();
    // Durable EDUs likewise: who has some from memory, the rows only for the
    // destinations chosen below.
    let durable = federation.durable_edus.destinations(store);
    let mut owed: std::collections::BTreeSet<String> = queues.keys().cloned().collect();
    // A destination with only EDUs waiting still gets a transaction:
    // typing must not wait for the next event, nor a to-device message.
    owed.extend(
        federation
            .edu_destinations()
            .into_iter()
            .chain(durable.iter().cloned()),
    );
    // A destination `[federation] allow`/`deny` refuses is not planned at
    // all: its rows wait, unsent and without backoff, so removing it from
    // the deny list delivers them. Planning it would only fail in `address`.
    owed.retain(|destination| federation.server_permitted(destination));
    set_queue_gauge(federation, &owed, &queues);
    let now = now_millis();
    let mut transactions = Vec::new();
    for destination in choose_destinations(outbox, backoff, slots, &owed, now) {
        let batch = load_batch(
            store,
            federation,
            outbox,
            backoff,
            &destination,
            queues.get(&destination).copied(),
        );
        let pdus: Vec<Value> = batch
            .iter()
            .filter_map(|(_, value)| serde_json::from_slice(value).ok())
            .collect();
        // The durable EDUs first, deleted only on acknowledgement; then the
        // ephemeral ones fill the transaction, taken from memory and so
        // dropped if it fails -- a stale ephemeral redelivered late is a
        // lie about the present.
        let carried = if durable.contains(&destination) {
            let head = federation.durable_edus.head(store, &destination);
            if head.is_empty() {
                federation
                    .durable_edus
                    .forget_if_drained(store, &destination);
            }
            head
        } else {
            Vec::new()
        };
        let edus: Vec<Value> = carried
            .iter()
            .map(|(_, edu)| edu.clone())
            .chain(federation.take_edus(&destination, MAX_EDUS_PER_TRANSACTION - carried.len()))
            .collect();
        if pdus.is_empty() && edus.is_empty() {
            continue;
        }
        for edu in &edus {
            federation
                .metrics()
                .record_edu_sent(crate::metrics::EduType::of(edu["edu_type"].as_str()));
        }
        let txn_id = transaction_id(&batch, &carried);
        let mut body = serde_json::json!({
            "origin": federation.server_name,
            "origin_server_ts": now_millis(),
            "pdus": pdus,
        });
        if !edus.is_empty() {
            body["edus"] = Value::Array(edus);
        }
        let request = federation.transaction_request(&destination, &txn_id, &body);
        transactions.push(OutboundTransaction {
            destination,
            keys: batch.into_iter().map(|(key, _)| key).collect(),
            edus: carried
                .iter()
                .map(|(seq, edu)| (*seq, edu_outbox::identity(edu).map(|(name, _)| name)))
                .collect(),
            request,
        });
    }
    transactions
}

/// The destinations among `owed` this pass starts a transaction for:
/// those not in flight and not backing off -- the ones that answered last
/// time first, then those due a retry -- within `slots`.
///
/// Each list starts after where the last pass stopped, so that under a
/// backlog every destination gets its turn and the names that sort first
/// do not keep the slots.
fn choose_destinations(
    outbox: &outbox::OutboxIndex,
    backoff: &HashMap<String, retry::Backoff>,
    slots: &Slots,
    owed: &std::collections::BTreeSet<String>,
    now: u64,
) -> Vec<String> {
    let (healthy, due): (Vec<String>, Vec<String>) = owed
        .iter()
        .filter(|destination| !slots.busy.contains(*destination))
        .filter(|destination| backoff.get(*destination).is_none_or(|entry| entry.due(now)))
        .cloned()
        .partition(|destination| !backoff.contains_key(destination));
    let healthy_taken = healthy.len().min(slots.free);
    let retry_taken = due
        .len()
        .min(slots.retry_free)
        .min(slots.free - healthy_taken);
    let mut chosen = Vec::with_capacity(healthy_taken + retry_taken);
    for (turn, list, taken) in [
        (outbox::Turn::Healthy, healthy, healthy_taken),
        (outbox::Turn::Retry, due, retry_taken),
    ] {
        let taken: Vec<String> = outbox.rotate(turn, list).into_iter().take(taken).collect();
        if let Some(last) = taken.last() {
            outbox.stopped_at(turn, last);
        }
        chosen.extend(taken);
    }
    chosen
}

/// At most fifty PDUs per transaction, by spec; the rest wait for the next
/// pass.
const PDUS_PER_TRANSACTION: usize = 50;

/// The rows `destination`'s next transaction carries, oldest first. Reads
/// only the first page of its queue -- except for a destination back from a
/// long outage, whose whole queue is cut to a catch-up first
/// ([`retry::cut`]).
fn load_batch(
    store: &FjallStore,
    federation: &Federation,
    outbox: &outbox::OutboxIndex,
    backoff: &HashMap<String, retry::Backoff>,
    destination: &str,
    queue: Option<outbox::Queue>,
) -> Vec<OutboxRow> {
    let Some(queue) = queue else {
        return Vec::new();
    };
    let catching_up = backoff.get(destination).is_some_and(|entry| entry.long)
        && federation.peer_max_backoff(destination).is_none();
    // Rows whose bodies were purged are dropped on the way, so a page that
    // lost some is read again until it is full or the queue is short.
    loop {
        let rows = if catching_up {
            outbox
                .head(store, destination, usize::MAX)
                .map(|rows| retry::cut(store, federation.metrics(), outbox, destination, rows))
        } else {
            outbox.head(store, destination, PDUS_PER_TRANSACTION)
        };
        // Unreadable is not empty: the destination stays listed.
        let Some(rows) = rows else {
            return Vec::new();
        };
        let read = rows.len();
        let page: Vec<OutboxRow> = rows.into_iter().take(PDUS_PER_TRANSACTION).collect();
        let (sendable, purged) =
            outbox::resolve(store, outbox, federation.metrics(), destination, page);
        if purged > 0 && read >= PDUS_PER_TRANSACTION {
            continue;
        }
        if sendable.is_empty() && read as u64 == purged {
            outbox.found_empty(destination, queue);
        }
        return sendable;
    }
}

/// Set the queue depth gauge from the index. A destination that only has
/// EDUs waiting is shown with an empty queue.
fn set_queue_gauge(
    federation: &Federation,
    owed: &std::collections::BTreeSet<String>,
    queues: &BTreeMap<String, outbox::Queue>,
) {
    federation.metrics().set_federation_queue(
        &owed
            .iter()
            .map(|destination| {
                (
                    destination.clone(),
                    queues.get(destination).map_or(0, |queue| queue.rows),
                )
            })
            .collect::<Vec<_>>(),
    );
}

/// The ID of a transaction carrying the PDU outbox rows `pdus` and the
/// durable EDU rows `durable`.
///
/// Deterministic by content, not by attempt: a retry of the same rows,
/// after a refusal or a crash, reuses the ID, which is what makes
/// redelivery a no-op on the peer. Named by every row it carries, not by
/// the first alone: when the peer took an attempt but its answer was lost,
/// a retry that carries rows queued since is a new transaction. Under the
/// old ID the peer's replay table would answer for those rows unread, and
/// they would be deleted here as delivered (#762). Durable EDUs name their
/// range the same way; their sequences never repeat for a destination (the
/// outbox keeps its high-water mark), so neither does the ID. A
/// transaction of ephemeral EDUs alone is fire-once, and uniqueness is all
/// its ID owes anyone.
fn transaction_id(pdu_rows: &[OutboxRow], durable: &[(u64, Value)]) -> String {
    let pdus = pdu_rows.first().map(|(first, _)| {
        let first_seq = first
            .get(first.len().saturating_sub(8)..)
            .and_then(|bytes| bytes.try_into().ok())
            .map_or(0, u64::from_be_bytes);
        let mut digest = Sha256::new();
        for (key, _) in pdu_rows {
            digest.update(key);
        }
        let rows = u64::from_be_bytes(digest.finalize()[..8].try_into().unwrap_or_default());
        format!("o{first_seq}-{rows:016x}")
    });
    let edus = durable
        .first()
        .zip(durable.last())
        .map(|((first, _), (last, _))| format!("d{first}-{last}"));
    match (pdus, edus) {
        (Some(pdus), Some(edus)) => format!("{pdus}{edus}"),
        (Some(id), None) | (None, Some(id)) => id,
        (None, None) => {
            static EDU_TXN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            format!(
                "e{}-{}",
                now_millis(),
                EDU_TXN.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            )
        }
    }
}

/// The object the X-Matrix signature covers.
fn request_object(
    method: &str,
    uri: &str,
    origin: &str,
    destination: &str,
    content: Option<&Value>,
) -> Result<CanonicalJsonObject, FederationError> {
    let mut value = json!({
        "method": method,
        "uri": uri,
        "origin": origin,
        "destination": destination,
    });
    if let Some(content) = content {
        value["content"] = content.clone();
    }
    match CanonicalJsonValue::try_from(value) {
        Ok(CanonicalJsonValue::Object(object)) => Ok(object),
        _ => Err(FederationError::Refused(
            "request cannot be canonicalized".to_owned(),
        )),
    }
}

/// An identifier as one path segment of a federation URL.
///
/// A room v3 event ID is standard base64 and may contain `/`, which would
/// otherwise split the segment and send the request to a route that does
/// not exist. Only the characters that change a path's meaning are
/// escaped, so every ID from v4 on (URL-safe) and every v1/v2 ID goes out
/// byte for byte as it always did -- the request signature covers the URI,
/// and a needless change to it is a change both sides must agree on.
pub(crate) fn path_segment(id: &str) -> String {
    let mut out = String::with_capacity(id.len());
    for character in id.chars() {
        match character {
            '/' => out.push_str("%2F"),
            '?' => out.push_str("%3F"),
            '#' => out.push_str("%23"),
            '%' => out.push_str("%25"),
            other => out.push(other),
        }
    }
    out
}

/// The URL a server name resolves to, before any request path.
///
/// A name with no explicit port speaks federation on 8448 (SPEC: server
/// discovery's final fallback), not 443 — `https://hs1/` would knock on a
/// door nothing is behind. `.well-known` delegation is resolved before this
/// is reached ([`Federation::base_url`]); SRV records are not.
/// Where requests to `name` go, refusing anything that is not a server name.
///
/// The name is never this server's own. It comes from a peer's X-Matrix
/// header, from a room's member list, or from a client's `server_name`
/// path segment, and it is pasted into a URL. Without this gate a header
/// reading `origin="127.0.0.1:6379/x?"` is a request this server makes on
/// a stranger's behalf, to a host, port and path of their choosing, from
/// inside whatever network it sits in, before a single signature has been
/// checked -- because checking the signature is what the fetch is for.
///
/// A Matrix server name is a hostname or IP literal and an optional port,
/// nothing else. ruma's validator is the spec's grammar, so this is not a
/// second opinion on what a server name is; it is the first time one is
/// asked for here.
fn base_url(name: &str, insecure_http: bool) -> Result<String, FederationError> {
    let server = ruma::OwnedServerName::try_from(name).map_err(|error| {
        FederationError::Refused(format!("not a server name {name:?}: {error}"))
    })?;
    let scheme = if insecure_http { "http" } else { "https" };
    // The port question is asked of the parsed name, not of the string: a
    // bare IPv6 literal contains colons and still has no port.
    Ok(match server.port() {
        Some(_) => format!("{scheme}://{name}"),
        None => format!("{scheme}://{name}:8448"),
    })
}

/// The delegated server name in a `.well-known/matrix/server` body.
///
/// The value must itself be a server name (hostname or IP literal, with
/// an optional port): it becomes the host and port of every request that
/// follows, so it gets the same grammar check as a name from a header.
fn parse_well_known(body: &[u8]) -> Result<String, FederationError> {
    let document: Value = serde_json::from_slice(body)
        .map_err(|error| FederationError::Refused(format!("well-known: {error}")))?;
    let server = document["m.server"]
        .as_str()
        .ok_or_else(|| FederationError::Refused("well-known has no m.server".to_owned()))?;
    ruma::OwnedServerName::try_from(server)
        .map(|server| server.to_string())
        .map_err(|error| {
            FederationError::Refused(format!("well-known m.server {server:?}: {error}"))
        })
}

/// How long to believe a `.well-known` answer, from its `Cache-Control`.
///
/// `max-age` is honoured within [`WELL_KNOWN_MIN`]..[`WELL_KNOWN_MAX`];
/// `no-store`/`no-cache` mean the minimum; anything else the default.
fn well_known_ttl(cache_control: Option<&reqwest::header::HeaderValue>) -> Duration {
    let Some(value) = cache_control.and_then(|value| value.to_str().ok()) else {
        return WELL_KNOWN_DEFAULT;
    };
    for directive in value.split(',').map(str::trim) {
        let directive = directive.to_ascii_lowercase();
        if directive == "no-store" || directive == "no-cache" {
            return WELL_KNOWN_MIN;
        }
        if let Some(seconds) = directive
            .strip_prefix("max-age=")
            .and_then(|seconds| seconds.trim_matches('"').parse::<u64>().ok())
        {
            return Duration::from_secs(seconds).clamp(WELL_KNOWN_MIN, WELL_KNOWN_MAX);
        }
    }
    WELL_KNOWN_DEFAULT
}

/// Pull `filename="..."` (or bare filename=) out of a Content-Disposition.
fn disposition_filename(header: &str) -> Option<String> {
    let (_, rest) = header.split_once("filename=")?;
    let rest = rest.trim();
    let name = rest
        .strip_prefix('"')
        .and_then(|inner| inner.split_once('"').map(|(name, _)| name))
        .unwrap_or_else(|| rest.split(';').next().unwrap_or(rest).trim());
    (!name.is_empty()).then(|| name.to_owned())
}

/// Bytes read after a boundary marker for the line break that ends it.
const MAX_BOUNDARY_PADDING: usize = 64;
/// Parts read from a media answer. The format has two.
const MAX_MEDIA_PARTS: usize = 8;

/// Take the file part out of an MSC3916 `multipart/mixed` media response.
///
/// The format is fixed by the MSC: a JSON metadata part first, the file
/// second. Parsed by boundary split rather than a multipart crate — two
/// known parts with known roles do not need a streaming parser, and the
/// body is already bounded by the media size cap.
fn parse_multipart_media(content_type: &str, body: &[u8]) -> Result<MediaPart, FederationError> {
    let boundary = content_type
        .split(';')
        .find_map(|param| param.trim().strip_prefix("boundary="))
        .map(|value| value.trim_matches('"').to_owned())
        .ok_or_else(|| {
            FederationError::Refused(format!("media response is not multipart: {content_type}"))
        })?;
    // RFC 2046 gives a boundary 1 to 70 characters.
    if boundary.is_empty() || boundary.len() > 70 {
        return Err(FederationError::Refused(
            "multipart media has an unusable boundary".to_owned(),
        ));
    }
    let marker = format!("--{boundary}");
    let marker = marker.as_bytes();
    // Split the body at each boundary marker.
    let mut parts: Vec<&[u8]> = Vec::new();
    let mut cursor = 0;
    while let Some(at) = find(&body[cursor..], marker) {
        let start = cursor + at + marker.len();
        // The final marker is `--boundary--`.
        if body[start..].starts_with(b"--") {
            break;
        }
        // Only padding may stand between a marker and its line break. Looking
        // further would read the rest of the body for every marker in it,
        // which a peer can make quadratic in a body of the media cap's size.
        let line = &body[start..body.len().min(start + MAX_BOUNDARY_PADDING)];
        let from = start
            + line.iter().position(|&b| b == b'\n').ok_or_else(|| {
                FederationError::Refused("multipart boundary has no line break".to_owned())
            })?
            + 1;
        if parts.len() == MAX_MEDIA_PARTS {
            return Err(FederationError::Refused(
                "multipart media has too many parts".to_owned(),
            ));
        }
        let end = find(&body[from..], marker).map_or(body.len(), |i| from + i);
        parts.push(&body[from..end]);
        cursor = end;
    }
    // The file is the last part: metadata first, file second, by the MSC.
    let part = parts
        .last()
        .ok_or_else(|| FederationError::Refused("multipart media had no parts".to_owned()))?;
    let split = find(part, b"\r\n\r\n")
        .map(|i| (&part[..i], &part[i + 4..]))
        .or_else(|| find(part, b"\n\n").map(|i| (&part[..i], &part[i + 2..])));
    let (headers, content) = split
        .ok_or_else(|| FederationError::Refused("multipart part had no header break".to_owned()))?;
    let headers = String::from_utf8_lossy(headers);
    let mut content_type = "application/octet-stream".to_owned();
    let mut filename = None;
    let mut location = None;
    for line in headers.lines() {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        match name.trim().to_ascii_lowercase().as_str() {
            "content-type" => value.trim().clone_into(&mut content_type),
            "content-disposition" => filename = disposition_filename(value),
            "location" => location = Some(value.trim().to_owned()),
            _ => {}
        }
    }
    // The spec lets the file part name where the bytes are instead of
    // carrying them. Read as a file, that part is empty: the bug that
    // cached Beeper's avatars as zero bytes.
    if let Some(location) = location {
        return Ok(MediaPart::Location(location));
    }
    // The part ends with the CRLF that precedes the next boundary.
    let content = content.strip_suffix(b"\r\n").unwrap_or(content);
    Ok(MediaPart::Inline(content_type, filename, content.to_vec()))
}

/// The file part of a federation media answer.
#[derive(Debug)]
enum MediaPart {
    /// The bytes themselves: `(content_type, filename, bytes)`.
    Inline(String, Option<String>, Vec<u8>),
    /// A URL to fetch the bytes from.
    Location(String),
}

/// First position of `needle` in `haystack`, if any.
fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Parse `X-Matrix origin="…",destination="…",key="…",sig="…"`.
///
/// # Errors
///
/// Returns [`FederationError::Unauthorized`] on any malformed header —
/// there is no lenient mode for the credential everything trusts.
pub fn parse_x_matrix(header: &str) -> Result<XMatrix, FederationError> {
    let rest = header
        .strip_prefix("X-Matrix ")
        .ok_or_else(|| FederationError::Unauthorized("not X-Matrix".to_owned()))?;
    let mut origin = None;
    let mut destination = None;
    let mut key_id = None;
    let mut signature = None;
    for part in rest.split(',') {
        let (name, value) = part
            .trim()
            .split_once('=')
            .ok_or_else(|| FederationError::Unauthorized("malformed parameter".to_owned()))?;
        let value = value.trim_matches('"').to_owned();
        match name {
            "origin" => origin = Some(value),
            "destination" => destination = Some(value),
            "key" => key_id = Some(value),
            "sig" => signature = Some(value),
            // Unknown parameters are ignored, per the header's extensibility.
            _ => {}
        }
    }
    Ok(XMatrix {
        origin: origin.ok_or_else(|| FederationError::Unauthorized("no origin".to_owned()))?,
        destination,
        key_id: key_id.ok_or_else(|| FederationError::Unauthorized("no key".to_owned()))?,
        signature: signature.ok_or_else(|| FederationError::Unauthorized("no sig".to_owned()))?,
    })
}

fn server_keys_row(server_name: &str) -> Vec<u8> {
    let mut key = vec![keys::KEY_SCHEMA_VERSION, keys::Keyspace::ServerKeys as u8];
    let bytes = server_name.as_bytes();
    let len = u16::try_from(bytes.len()).unwrap_or(u16::MAX);
    key.extend_from_slice(&len.to_be_bytes());
    key.extend_from_slice(&bytes[..len as usize]);
    key
}

fn now_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// The spec's cap on EDUs in one transaction.
const MAX_EDUS_PER_TRANSACTION: usize = 100;

/// How many `m.receipt` EDUs one destination's coalesced receipts may
/// span: more than one only when a reader has receipts in several threads
/// of one room waiting at once.
pub const MAX_RECEIPT_EDUS: usize = 8;

/// How many readers' receipts may wait for one destination; past it a
/// new reader's receipt is not queued (a waiting reader's still replaces).
pub const MAX_PENDING_RECEIPTS: usize = 1_000;

/// One public read receipt on its way to a peer.
#[derive(Clone, Copy, Debug)]
pub struct OutboundReceipt<'a> {
    pub room_id: &'a str,
    pub user_id: &'a str,
    pub event_id: &'a str,
    pub thread_id: Option<&'a str>,
    pub ts: u64,
}

/// Receipts waiting for one destination: a short list of `m.receipt`
/// contents, `room -> m.read -> user -> {event_ids, data}`.
#[derive(Debug, Default)]
pub struct PendingReceipts {
    edus: Vec<serde_json::Map<String, Value>>,
    rows: usize,
}

impl PendingReceipts {
    fn insert(&mut self, receipt: &OutboundReceipt<'_>) {
        let mut data = serde_json::json!({ "ts": receipt.ts });
        if let Some(thread) = receipt.thread_id {
            data["thread_id"] = Value::String(thread.to_owned());
        }
        let entry = serde_json::json!({ "event_ids": [receipt.event_id], "data": data });
        let thread_of =
            |existing: &Value| existing["data"]["thread_id"].as_str().map(str::to_owned);
        // Overwrite the reader's waiting receipt for the same thread, or
        // take the first EDU with no receipt of theirs in this room.
        let mut target = None;
        for (index, edu) in self.edus.iter().enumerate() {
            match edu
                .get(receipt.room_id)
                .and_then(|room| room["m.read"].get(receipt.user_id))
            {
                Some(existing) if thread_of(existing).as_deref() == receipt.thread_id => {
                    target = Some((index, false));
                    break;
                }
                Some(_) => {}
                None => {
                    if target.is_none() {
                        target = Some((index, true));
                    }
                }
            }
        }
        let (index, fresh) = match target {
            Some(found) => found,
            None if self.edus.len() < MAX_RECEIPT_EDUS => {
                self.edus.push(serde_json::Map::new());
                (self.edus.len() - 1, true)
            }
            // Every EDU already holds a different-thread receipt of this
            // reader's: replace the newest batch's.
            None => (self.edus.len() - 1, false),
        };
        if fresh {
            // A peer that has been unreachable long enough to leave this
            // many readers waiting is told about the ones it already owes;
            // a new reader's receipt waits for their next one.
            if self.rows >= MAX_PENDING_RECEIPTS {
                return;
            }
            self.rows += 1;
        }
        let room = self.edus[index]
            .entry(receipt.room_id.to_owned())
            .or_insert_with(|| serde_json::json!({ "m.read": {} }));
        room["m.read"][receipt.user_id] = entry;
    }

    fn into_edus(self) -> Vec<Value> {
        self.edus
            .into_iter()
            .filter(|content| !content.is_empty())
            .map(|content| serde_json::json!({ "edu_type": "m.receipt", "content": content }))
            .collect()
    }
}

#[cfg(test)]
mod multipart_tests {
    use super::{MediaPart, parse_multipart_media};

    #[test]
    fn the_file_part_is_read_and_padding_is_allowed() {
        let body = b"--x \t\r\nContent-Type: application/json\r\n\r\n{}\r\n\
                     --x\r\nContent-Type: image/png\r\n\r\nPNG\r\n--x--";
        let part = parse_multipart_media("multipart/mixed; boundary=x", body).unwrap();
        let MediaPart::Inline(content_type, _, bytes) = part else {
            panic!("the file is inline");
        };
        assert_eq!(
            (content_type.as_str(), &bytes[..]),
            ("image/png", &b"PNG"[..])
        );
    }

    /// Each of these made the parser read the rest of the body once for
    /// every marker in it, or build a part for each.
    #[test]
    fn a_body_of_boundaries_is_refused_at_the_first_wrong_one() {
        let no_break = b"--xa".repeat(1 << 20);
        let many = b"--x\n".repeat(1 << 20);
        for (body, why) in [(&no_break, "line break"), (&many, "too many parts")] {
            let error = parse_multipart_media("multipart/mixed; boundary=x", body).unwrap_err();
            assert!(error.to_string().contains(why), "{error}");
        }
        let long = format!("multipart/mixed; boundary={}", "b".repeat(71));
        for header in ["multipart/mixed; boundary=", long.as_str()] {
            assert!(parse_multipart_media(header, &many).is_err(), "{header}");
        }
    }
}

#[cfg(test)]
mod url_tests {
    use super::base_url;

    #[test]
    fn a_portless_name_gets_the_federation_port_not_443() {
        assert_eq!(base_url("hs1", false).unwrap(), "https://hs1:8448");
        assert_eq!(
            base_url("matrix.example.org", false).unwrap(),
            "https://matrix.example.org:8448"
        );
        // Colons inside an IPv6 literal are not a port.
        assert_eq!(base_url("[::1]", false).unwrap(), "https://[::1]:8448");
    }

    #[test]
    fn an_explicit_port_is_the_peer_telling_us_where_to_knock() {
        assert_eq!(base_url("hs1:443", false).unwrap(), "https://hs1:443");
        assert_eq!(
            base_url("127.0.0.1:8099", true).unwrap(),
            "http://127.0.0.1:8099"
        );
        assert_eq!(base_url("[::1]:8448", false).unwrap(), "https://[::1]:8448");
    }

    /// Every one of these parses as an X-Matrix `origin` and would have
    /// become a URL this server fetched from. None is a server name.
    #[test]
    fn a_name_that_is_not_a_server_name_becomes_no_url_at_all() {
        for hostile in [
            "127.0.0.1:6379/x?y=",
            "internal:8448/../admin",
            "attacker@internal:8448",
            "internal:8448#",
            "internal:8448?",
            "a b",
            ":8448",
            "",
            "internal:notaport",
        ] {
            assert!(base_url(hostile, true).is_err(), "{hostile:?} became a URL");
        }
    }
}

#[cfg(test)]
mod header_tests {
    use super::parse_x_matrix;

    #[test]
    fn a_full_header_round_trips() {
        let parsed = parse_x_matrix(
            "X-Matrix origin=\"other.org\",destination=\"us.example\",key=\"ed25519:0\",sig=\"abc\"",
        )
        .unwrap();
        assert_eq!(parsed.origin, "other.org");
        assert_eq!(parsed.destination.as_deref(), Some("us.example"));
        assert_eq!(parsed.key_id, "ed25519:0");
        assert_eq!(parsed.signature, "abc");
    }

    #[test]
    fn destination_is_optional_but_nothing_else_is() {
        assert!(
            parse_x_matrix("X-Matrix origin=\"a\",key=\"k\",sig=\"s\"")
                .unwrap()
                .destination
                .is_none()
        );
        for broken in [
            "Bearer token",
            "X-Matrix key=\"k\",sig=\"s\"",
            "X-Matrix origin=\"a\",sig=\"s\"",
            "X-Matrix origin=\"a\",key=\"k\"",
            "X-Matrix garbage",
        ] {
            assert!(parse_x_matrix(broken).is_err(), "{broken}");
        }
    }
}

#[cfg(test)]
mod well_known_tests {
    use super::{
        WELL_KNOWN_DEFAULT, WELL_KNOWN_MAX, WELL_KNOWN_MIN, parse_well_known, well_known_ttl,
    };
    use std::time::Duration;

    fn ttl(header: &str) -> Duration {
        well_known_ttl(Some(
            &reqwest::header::HeaderValue::from_str(header).unwrap(),
        ))
    }

    #[test]
    fn the_delegated_name_is_read_and_checked() {
        assert_eq!(
            parse_well_known(br#"{"m.server": "matrix.reilly.asia:443"}"#).unwrap(),
            "matrix.reilly.asia:443"
        );
        assert_eq!(
            parse_well_known(br#"{"m.server": "matrix-federation.matrix.org"}"#).unwrap(),
            "matrix-federation.matrix.org"
        );
        for bad in [
            &br"{}"[..],
            br#"{"m.server": 443}"#,
            br#"{"m.server": "evil host"}"#,
            br#"{"m.server": "a:1/../admin"}"#,
            br"not json",
        ] {
            assert!(
                parse_well_known(bad).is_err(),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn the_cache_time_follows_cache_control_within_bounds() {
        assert_eq!(well_known_ttl(None), WELL_KNOWN_DEFAULT);
        assert_eq!(ttl("public, max-age=7200"), Duration::from_secs(7200));
        assert_eq!(ttl("max-age=1"), WELL_KNOWN_MIN);
        assert_eq!(ttl("max-age=99999999"), WELL_KNOWN_MAX);
        assert_eq!(ttl("no-store"), WELL_KNOWN_MIN);
        assert_eq!(ttl("private"), WELL_KNOWN_DEFAULT);
    }
}

#[cfg(test)]
mod receipt_queue_tests {
    use super::{MAX_PENDING_RECEIPTS, OutboundReceipt, PendingReceipts};

    fn receipt<'a>(user: &'a str, event: &'a str, thread: Option<&'a str>) -> OutboundReceipt<'a> {
        OutboundReceipt {
            room_id: "!r:x",
            user_id: user,
            event_id: event,
            thread_id: thread,
            ts: 1,
        }
    }

    #[test]
    fn a_readers_newer_receipt_replaces_the_waiting_one() {
        let mut pending = PendingReceipts::default();
        pending.insert(&receipt("@a:x", "$1", None));
        pending.insert(&receipt("@b:x", "$1", None));
        pending.insert(&receipt("@a:x", "$2", None));
        let edus = pending.into_edus();
        assert_eq!(edus.len(), 1, "{edus:?}");
        assert_eq!(edus[0]["edu_type"], "m.receipt");
        assert_eq!(
            edus[0]["content"]["!r:x"]["m.read"]["@a:x"]["event_ids"],
            serde_json::json!(["$2"])
        );
        assert_eq!(
            edus[0]["content"]["!r:x"]["m.read"]["@b:x"]["event_ids"],
            serde_json::json!(["$1"])
        );
    }

    #[test]
    fn a_reader_in_two_threads_needs_two_edus() {
        let mut pending = PendingReceipts::default();
        pending.insert(&receipt("@a:x", "$1", None));
        pending.insert(&receipt("@a:x", "$2", Some("$root")));
        pending.insert(&receipt("@a:x", "$3", Some("$root")));
        let edus = pending.into_edus();
        assert_eq!(edus.len(), 2, "{edus:?}");
        let threaded = &edus[1]["content"]["!r:x"]["m.read"]["@a:x"];
        assert_eq!(threaded["data"]["thread_id"], "$root");
        assert_eq!(threaded["event_ids"], serde_json::json!(["$3"]));
        assert!(edus[0]["content"]["!r:x"]["m.read"]["@a:x"]["data"]["thread_id"].is_null());
    }

    #[test]
    fn the_queue_for_one_destination_is_bounded() {
        let mut pending = PendingReceipts::default();
        let users: Vec<String> = (0..MAX_PENDING_RECEIPTS + 50)
            .map(|index| format!("@u{index}:x"))
            .collect();
        for user in &users {
            pending.insert(&receipt(user, "$1", None));
        }
        let held: usize = pending
            .into_edus()
            .iter()
            .map(|edu| edu["content"]["!r:x"]["m.read"].as_object().unwrap().len())
            .sum();
        assert_eq!(held, MAX_PENDING_RECEIPTS);
    }
}

#[cfg(test)]
mod key_fetch_capacity_tests {
    use super::*;

    /// One source cannot grow the negative cache past its budget (#943),
    /// and another source is unaffected.
    #[tokio::test]
    async fn one_source_cannot_fill_the_negative_cache_past_its_budget() {
        let directory = tempfile::TempDir::new().unwrap();
        let store = Arc::new(FjallStore::open(directory.path()).unwrap());
        let key = Arc::new(ServerKey::load_or_create(store.as_ref()).unwrap());
        // A tiny refill, so the burst is the whole budget.
        let federation = Federation::new(store, "example.org", key, false, &[])
            .unwrap()
            .with_key_fetch_budget(crate::config::Rate::new(0.001, 3), true);
        let ((), refused) = Box::pin(with_key_fetch_source("203.0.113.9".to_owned(), async {
            for number in 0..20 {
                federation
                    .direct_key_document(&format!("host{number}.invalid"), false)
                    .await;
            }
        }))
        .await;
        assert_eq!(federation.negative.lock().unwrap().len(), 3);
        assert!(refused.is_some_and(|wait| wait > 0));
        // Another address has a budget of its own.
        let ((), refused) = Box::pin(with_key_fetch_source("203.0.113.10".to_owned(), async {
            federation.direct_key_document("other.invalid", false).await;
        }))
        .await;
        assert!(refused.is_none());
        assert_eq!(federation.negative.lock().unwrap().len(), 4);
    }

    #[tokio::test]
    async fn saturated_origin_cache_and_fetch_slots_refuse_before_network_io() {
        let directory = tempfile::TempDir::new().unwrap();
        let store = Arc::new(FjallStore::open(directory.path()).unwrap());
        let key = Arc::new(ServerKey::load_or_create(store.as_ref()).unwrap());
        let federation = Federation::new(store, "example.org", key, false, &[]).unwrap();
        assert!(
            federation
                .direct_key_document(&"x".repeat(256), false)
                .await
                .is_none()
        );
        assert!(federation.negative.lock().unwrap().is_empty());
        let permits = federation
            .key_fetch_slots
            .acquire_many(u32::try_from(MAX_CONCURRENT_KEY_FETCHES).unwrap())
            .await
            .unwrap();
        assert!(
            federation
                .direct_key_document("invalid.invalid", false)
                .await
                .is_none()
        );
        assert!(federation.negative.lock().unwrap().is_empty());
        drop(permits);
        {
            let mut negative = federation.negative.lock().unwrap();
            for number in 0..MAX_KEY_FETCH_ORIGINS {
                negative.insert(format!("{number}.invalid"), Instant::now() + NEGATIVE_CACHE);
            }
        }
        assert!(
            federation
                .direct_key_document("new.invalid", false)
                .await
                .is_none()
        );
        assert_eq!(
            federation.negative.lock().unwrap().len(),
            MAX_KEY_FETCH_ORIGINS
        );
        assert_eq!(
            federation.key_fetch_slots.available_permits(),
            MAX_CONCURRENT_KEY_FETCHES
        );
    }
}

#[cfg(test)]
mod untouchable_origin_tests {
    use super::*;

    fn federation(directory: &tempfile::TempDir) -> Federation {
        let store = Arc::new(FjallStore::open(directory.path()).unwrap());
        let key = Arc::new(ServerKey::load_or_create(store.as_ref()).unwrap());
        Federation::new(store, "example.org", key, false, &[]).unwrap()
    }

    /// One unauthenticated notary query can list thousands of names. A name
    /// that is refused before any socket is opened cost nothing to refuse,
    /// so it must not take one of the entries every other origin needs.
    #[tokio::test]
    async fn names_refused_without_io_take_no_throttle_entry() {
        let directory = tempfile::TempDir::new().unwrap();
        let federation = federation(&directory);
        for port in 1..=64_u16 {
            assert!(
                federation
                    .peer_key_document(&format!("10.0.0.1:{port}"))
                    .await
                    .is_err()
            );
        }
        assert!(
            federation.negative.lock().unwrap().is_empty(),
            "a name that cost no fetch must not cost every other origin its turn"
        );
    }

    /// Past the cap, with nothing expired, the cache starts over rather
    /// than growing: a peer sets the lifetime, up to 48 hours.
    #[tokio::test]
    async fn the_delegation_cache_is_bounded_when_nothing_has_expired() {
        let directory = tempfile::TempDir::new().unwrap();
        // A port nothing listens on, so the lookup below fails at once.
        let closed = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let store = Arc::new(FjallStore::open(directory.path()).unwrap());
        let key = Arc::new(ServerKey::load_or_create(store.as_ref()).unwrap());
        let federation =
            Federation::new(store, "example.org", key, true, &["127.0.0.0/8".to_owned()])
                .unwrap()
                .with_well_known_port(closed);
        {
            let mut delegations = federation.delegations.lock().unwrap();
            let far = Instant::now() + WELL_KNOWN_MAX;
            for number in 0..DELEGATIONS_MAX {
                delegations.insert(
                    format!("{number}.invalid"),
                    (Some("x.invalid:443".to_owned()), far),
                );
            }
        }
        assert_eq!(federation.discovery().delegation("localhost").await, None);
        assert!(
            federation.delegations.lock().unwrap().len() <= DELEGATIONS_MAX,
            "the cache grew past its cap"
        );
    }
}

#[cfg(test)]
mod outbox_wake_tests {
    use super::*;

    /// A newly queued event must not wait for the poll (#1314). The clock
    /// is paused, so it moves only when the wait sleeps to its timer.
    #[tokio::test(start_paused = true)]
    async fn an_enqueue_ends_the_wait_without_waiting_for_the_poll() {
        let directory = tempfile::TempDir::new().unwrap();
        let store = FjallStore::open(directory.path()).unwrap();
        let metrics = crate::metrics::Metrics::default();
        let index = outbox::OutboxIndex::load(&store);
        let poll = Duration::from_millis(500);
        let edu_wake = tokio::sync::Notify::new();
        let mut in_flight = tokio::task::JoinSet::new();

        // Queued before the wait began, as while the loop is planning.
        index
            .enqueue(&store, &metrics, &[("a.example", 1)], b"{}")
            .unwrap();
        index
            .sync_with(|_| store.sync(spindle_store::Durability::Group))
            .unwrap();
        let start = tokio::time::Instant::now();
        assert!(
            next_pass(&index, &edu_wake, poll, &mut in_flight)
                .await
                .is_none()
        );
        assert_eq!(start.elapsed(), Duration::ZERO);

        // Queued while the loop waits.
        let start = tokio::time::Instant::now();
        let (finished, queued) =
            tokio::join!(next_pass(&index, &edu_wake, poll, &mut in_flight), async {
                index
                    .enqueue(&store, &metrics, &[("a.example", 2)], b"{}")
                    .and_then(|()| {
                        index.sync_with(|_| store.sync(spindle_store::Durability::Group))
                    })
            });
        queued.unwrap();
        assert!(finished.is_none());
        assert_eq!(start.elapsed(), Duration::ZERO);

        // With nothing new queued, the poll still ends the wait.
        let start = tokio::time::Instant::now();
        assert!(
            next_pass(&index, &edu_wake, poll, &mut in_flight)
                .await
                .is_none()
        );
        assert_eq!(start.elapsed(), poll);
    }

    /// How long the delivery loop waits, on the paused clock, after `edu`
    /// is queued. A write to the store takes no time on that clock.
    async fn wait_after(edu: Value) -> Duration {
        let directory = tempfile::TempDir::new().unwrap();
        let store = Arc::new(FjallStore::open(directory.path()).unwrap());
        let key = Arc::new(ServerKey::load_or_create(store.as_ref()).unwrap());
        let federation =
            Federation::new(Arc::clone(&store), "example.org", key, false, &[]).unwrap();
        let index = outbox::OutboxIndex::load(&store);
        let mut in_flight = tokio::task::JoinSet::new();
        federation.queue_edu("peer.example", edu);
        let start = tokio::time::Instant::now();
        let poll = Duration::from_millis(500);
        next_pass(&index, &federation.edu_wake, poll, &mut in_flight).await;
        start.elapsed()
    }

    #[tokio::test(start_paused = true)]
    async fn an_edu_someone_waits_for_does_not_wait_for_the_poll() {
        for edu_type in [
            "m.direct_to_device",
            "m.device_list_update",
            "m.signing_key_update",
            "m.typing",
        ] {
            let waited = wait_after(json!({ "edu_type": edu_type, "content": {} })).await;
            assert_eq!(waited, Duration::ZERO, "{edu_type}");
        }
        // Gathered by the poll instead of one transaction for each user.
        let waited = wait_after(json!({ "edu_type": "m.presence", "content": {} })).await;
        assert_eq!(waited, Duration::from_millis(500));
    }
}

#[cfg(test)]
mod outbox_planning_tests {
    use super::*;

    struct Rig {
        _directory: tempfile::TempDir,
        store: Arc<FjallStore>,
        federation: Federation,
        next_seq: u64,
    }

    impl Rig {
        fn new() -> Self {
            let directory = tempfile::TempDir::new().unwrap();
            let store = Arc::new(FjallStore::open(directory.path()).unwrap());
            let key = Arc::new(ServerKey::load_or_create(store.as_ref()).unwrap());
            let federation =
                Federation::new(Arc::clone(&store), "example.org", key, false, &[]).unwrap();
            Self {
                _directory: directory,
                store,
                federation,
                next_seq: 1,
            }
        }

        fn queue(&mut self, destination: &str, rows: usize) {
            for _ in 0..rows {
                let body =
                    json!({ "type": "m.room.message", "room_id": "!r:x", "n": self.next_seq });
                Store::put(
                    self.store.as_ref(),
                    &keys::federation_outbox(destination, self.next_seq),
                    body.to_string().as_bytes(),
                )
                .unwrap();
                self.next_seq += 1;
            }
        }

        fn queue_to_device(&self, destination: &str, rows: usize) {
            for number in 0..rows {
                let edu = json!({
                    "edu_type": "m.direct_to_device",
                    "content": {
                        "sender": "@a:example.org",
                        "type": "m.room_key",
                        "message_id": format!("m{number}"),
                        "messages": {},
                    },
                });
                self.federation
                    .durable_edus
                    .push(&self.store, destination, &edu)
                    .unwrap();
            }
        }

        fn decoded(&self) -> u64 {
            self.federation
                .durable_edus
                .decoded
                .load(std::sync::atomic::Ordering::Relaxed)
        }

        fn plan(
            &self,
            outbox: &outbox::OutboxIndex,
            backoff: &HashMap<String, retry::Backoff>,
            free: usize,
        ) -> Vec<OutboundTransaction> {
            let slots = Slots {
                busy: std::collections::HashSet::new(),
                free,
                retry_free: free,
            };
            plan_transactions(&self.store, &self.federation, outbox, backoff, &slots)
        }
    }

    /// Waiting out a long outage: the next attempt is a day away.
    fn backing_off() -> retry::Backoff {
        retry::Backoff {
            failures: 20,
            since: Some(0),
            last: now_millis(),
            interval: 86_400_000,
            unreachable: true,
            long: false,
        }
    }

    #[test]
    fn a_pass_reads_rows_only_for_destinations_it_can_send_to() {
        let mut rig = Rig::new();
        let mut backoff = HashMap::new();
        for number in 0..20 {
            let name = format!("dead{number}.example");
            rig.queue(&name, 200);
            backoff.insert(name, backing_off());
        }
        rig.queue("live.example", 5);
        let outbox = outbox::OutboxIndex::load(&rig.store);

        let before = rig.store.scanned();
        let planned = rig.plan(&outbox, &backoff, 8);
        let scanned = rig.store.scanned() - before;

        assert_eq!(planned.len(), 1);
        assert_eq!(planned[0].destination, "live.example");
        assert_eq!(planned[0].keys.len(), 5);
        assert_eq!(
            scanned, 5,
            "rows read for 4,000 queued for backed-off destinations"
        );
    }

    /// A server with nothing to send does not read the outbox to learn so.
    /// The clock is paused, so ten seconds are four hundred passes.
    #[tokio::test(start_paused = true)]
    async fn an_idle_loop_does_not_read_the_outbox_on_every_pass() {
        let mut rig = Rig::new();
        rig.queue("peer.example", 100);
        for seq in 1..=100 {
            Store::delete(
                rig.store.as_ref(),
                &keys::federation_outbox("peer.example", seq),
            )
            .unwrap();
        }
        let outbox = Arc::new(outbox::OutboxIndex::load(&rig.store));
        let federation = Arc::new(rig.federation);

        let before = rig.store.scans();
        let drain = tokio::spawn(drain_outbox(
            Arc::downgrade(&rig.store),
            Arc::downgrade(&federation),
            outbox,
            Duration::from_millis(25),
        ));
        tokio::time::sleep(Duration::from_secs(10)).await;
        let scans = rig.store.scans() - before;
        drain.abort();

        // The stored backoffs and the durable EDUs, once each.
        assert_eq!(scans, 2, "scans of the store in 400 idle passes");
    }

    #[test]
    fn a_pass_decodes_durable_edus_only_for_the_destinations_it_chose() {
        let rig = Rig::new();
        let mut backoff = HashMap::new();
        for number in 0..3 {
            let dead = format!("dead{number}.example");
            rig.queue_to_device(&dead, 10);
            backoff.insert(dead, backing_off());
            rig.queue_to_device(&format!("peer{number}.example"), 10);
        }
        let outbox = outbox::OutboxIndex::load(&rig.store);

        // One slot: one healthy destination is chosen, two have to wait.
        let planned = rig.plan(&outbox, &backoff, 1);

        assert_eq!(planned.len(), 1);
        assert_eq!(planned[0].edus.len(), 10);
        assert_eq!(
            rig.decoded(),
            10,
            "durable EDUs decoded for one chosen destination of six"
        );
    }

    /// The rows waiting for unreachable servers only grow, and a pass runs
    /// twice a second and after every delivery: it must not read them.
    #[test]
    fn a_pass_reads_no_durable_edus_waiting_for_destinations_backing_off() {
        let rig = Rig::new();
        let mut backoff = HashMap::new();
        for number in 0..20 {
            let dead = format!("dead{number}.example");
            rig.queue_to_device(&dead, 50);
            backoff.insert(dead, backing_off());
        }
        let outbox = outbox::OutboxIndex::load(&rig.store);
        // The first pass reads the keys once, for rows from before a restart.
        assert!(rig.plan(&outbox, &backoff, 8).is_empty());

        let before = rig.store.scanned();
        for _ in 0..10 {
            assert!(rig.plan(&outbox, &backoff, 8).is_empty());
        }
        assert_eq!(rig.store.scanned() - before, 0, "rows read by idle passes");

        rig.queue_to_device("live.example", 3);
        let before = rig.store.scanned();
        let planned = rig.plan(&outbox, &backoff, 8);
        assert_eq!(planned.len(), 1);
        assert_eq!(planned[0].edus.len(), 3);
        // Its three rows and its sequence mark.
        assert_eq!(rig.store.scanned() - before, 4);
    }

    #[test]
    fn a_destination_with_only_its_sequence_mark_is_owed_nothing() {
        let rig = Rig::new();
        rig.queue_to_device("peer.example", 2);
        let outbox = outbox::OutboxIndex::load(&rig.store);
        let planned = rig.plan(&outbox, &HashMap::new(), 8);
        rig.federation
            .durable_edus
            .acknowledge(&rig.store, "peer.example", &planned[0].edus);
        assert!(
            ReadView::get(rig.store.as_ref(), &keys::edu_outbox_next("peer.example"))
                .unwrap()
                .is_some(),
            "the mark outlives the rows"
        );
        assert!(rig.plan(&outbox, &HashMap::new(), 8).is_empty());
    }

    #[test]
    fn a_pass_reads_one_page_of_a_long_queue() {
        let mut rig = Rig::new();
        rig.queue("slow.example", 500);
        let outbox = outbox::OutboxIndex::load(&rig.store);
        let before = rig.store.scanned();
        let planned = rig.plan(&outbox, &HashMap::new(), 8);
        assert_eq!(planned[0].keys.len(), PDUS_PER_TRANSACTION);
        assert_eq!(
            rig.store.scanned() - before,
            u64::try_from(PDUS_PER_TRANSACTION).unwrap()
        );
    }

    #[test]
    fn under_a_backlog_successive_passes_reach_every_destination() {
        let mut rig = Rig::new();
        let names: Vec<String> = (0..10)
            .map(|number| format!("peer{number}.example"))
            .collect();
        for name in &names {
            rig.queue(name, 1);
        }
        let outbox = outbox::OutboxIndex::load(&rig.store);
        let mut reached = std::collections::BTreeSet::new();
        // Nothing is delivered, so every row stays and every destination
        // stays owed; two slots a pass.
        for _ in 0..5 {
            let planned = rig.plan(&outbox, &HashMap::new(), 2);
            assert_eq!(planned.len(), 2);
            reached.extend(planned.into_iter().map(|plan| plan.destination));
        }
        assert_eq!(reached.len(), names.len(), "reached only {reached:?}");
    }

    #[test]
    fn delivered_rows_leave_the_index_and_the_rest_keep_their_order() {
        let mut rig = Rig::new();
        rig.queue("peer.example", 120);
        let outbox = outbox::OutboxIndex::load(&rig.store);
        let mut delivered = Vec::new();
        loop {
            let planned = rig.plan(&outbox, &HashMap::new(), 8);
            let Some(transaction) = planned.into_iter().next() else {
                break;
            };
            for key in &transaction.keys {
                Store::delete(rig.store.as_ref(), key).unwrap();
            }
            outbox.release("peer.example", transaction.keys.len() as u64);
            delivered.extend(transaction.keys);
        }
        let expected: Vec<Vec<u8>> = (1..=120)
            .map(|seq| keys::federation_outbox("peer.example", seq))
            .collect();
        assert_eq!(delivered, expected);
        assert_eq!(outbox.queued("peer.example"), 0);
    }
}

/// A peer whose answers have their body some time after their headers, as
/// one behind a proxy or a slow link does.
#[cfg(test)]
pub(crate) mod late_body {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
    use tokio::net::TcpListener;

    /// Its port, and how many connections were made to it. `body` is what
    /// follows `head`; with `None` nothing does, and the peer just waits.
    pub(crate) async fn peer(
        head: &'static str,
        body: Option<&'static str>,
    ) -> (u16, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let connections = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&connections);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                counted.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut stream = BufReader::new(stream);
                    loop {
                        let mut length = 0;
                        loop {
                            let mut line = String::new();
                            if stream.read_line(&mut line).await.unwrap_or(0) == 0 {
                                return;
                            }
                            let line = line.trim_end().to_ascii_lowercase();
                            if let Some(value) = line.strip_prefix("content-length: ") {
                                length = value.parse().unwrap();
                            }
                            if line.is_empty() {
                                break;
                            }
                        }
                        let mut request = vec![0; length];
                        stream.read_exact(&mut request).await.unwrap();
                        stream.write_all(head.as_bytes()).await.unwrap();
                        let Some(body) = body else {
                            return std::future::pending().await;
                        };
                        tokio::time::sleep(Duration::from_millis(30)).await;
                        if stream.write_all(body.as_bytes()).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        (port, connections)
    }

    pub(crate) const OK: &str = "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n";
    pub(crate) const BUSY: &str = "HTTP/1.1 503 Service Unavailable\r\ncontent-length: 2\r\n\r\n";
}

#[cfg(test)]
mod delivery_connection_tests {
    use std::sync::atomic::Ordering;

    use super::*;
    use crate::metrics::TxnResult;

    /// Send `count` transactions, one after another; how each ended, and
    /// how many connections they took.
    async fn deliveries(
        count: usize,
        head: &'static str,
        body: Option<&'static str>,
    ) -> (Vec<TxnResult>, usize) {
        let directory = tempfile::TempDir::new().unwrap();
        let store = Arc::new(FjallStore::open(directory.path()).unwrap());
        let key = Arc::new(ServerKey::load_or_create(store.as_ref()).unwrap());
        let federation =
            Federation::new(store, "example.org", key, true, &["127.0.0.0/8".to_owned()]).unwrap();
        let (port, connections) = late_body::peer(head, body).await;
        let destination = format!("127.0.0.1:{port}");
        let mut results = Vec::new();
        for n in 0..count {
            let request = federation
                .transaction_request(&destination, &format!("t{n}"), &serde_json::json!({}))
                .unwrap();
            let (result, outcome) = deliver_once(request, &destination).await;
            assert_eq!(outcome.is_ok(), result == TxnResult::Success);
            results.push(result);
        }
        (results, connections.load(Ordering::SeqCst))
    }

    #[tokio::test]
    async fn transactions_to_one_peer_share_a_connection() {
        assert_eq!(
            deliveries(4, late_body::OK, Some("{}")).await,
            (vec![TxnResult::Success; 4], 1)
        );
        assert_eq!(
            deliveries(4, late_body::BUSY, Some("{}")).await,
            (vec![TxnResult::HttpError; 4], 1)
        );
    }

    /// The peer has said that it took the transaction, so what becomes of
    /// the body must not make the outbox send it again.
    #[tokio::test]
    async fn an_answer_whose_body_fails_is_still_an_acknowledgement() {
        // Never comes, breaks off, and never ends.
        for (head, body) in [
            (late_body::OK, None),
            (
                "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n",
                Some("no chunk\r\n"),
            ),
            (
                "HTTP/1.1 200 OK\r\ncontent-length: 100000000\r\n\r\n",
                Some("{}"),
            ),
        ] {
            let started = Instant::now();
            let (results, _) = deliveries(1, head, body).await;
            assert_eq!(results, [TxnResult::Success], "{head}");
            assert!(started.elapsed() < Duration::from_secs(20), "{head}");
        }
    }
}

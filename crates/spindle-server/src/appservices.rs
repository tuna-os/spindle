//! Application services: bridges and bots with a skeleton key.
//!
//! An appservice is a client whose token authenticates *a namespace of
//! users* rather than one account. The registration file (YAML, by spec)
//! is the whole contract: the `as_token` the service presents to us, the
//! `hs_token` we will present to it, the localpart it acts as by default,
//! and the regex namespaces inside which it may masquerade as anyone.
//!
//! Registrations load once at startup and a bad file is startup-fatal —
//! a bridge that silently failed to register would look exactly like a
//! bridge receiving nothing, which is the failure mode worth the loudest
//! possible error.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Weak};
use std::time::Duration;

use futures_util::stream::{FuturesUnordered, StreamExt as _};
use regex::Regex;
use serde::Deserialize;
use serde_json::{Map, Value};
use spindle_store::{FjallStore, ReadView, Store};

use crate::rooms::Rooms;
use crate::wakes::{Cursor, Wakes};

/// One namespace claim: a regex over full IDs, and whether the claim is
/// exclusive to this service.
#[derive(Debug, Clone, Deserialize)]
pub struct Namespace {
    #[serde(default)]
    pub exclusive: bool,
    pub regex: String,
    #[serde(skip)]
    compiled: Option<Regex>,
}

impl Namespace {
    fn compile(&mut self) -> Result<(), AppserviceError> {
        // Anchored per spec: a namespace regex matches the whole ID, and
        // an unanchored one would quietly claim every user whose name
        // merely *contains* the pattern.
        let anchored = format!("^(?:{})$", self.regex);
        self.compiled =
            Some(Regex::new(&anchored).map_err(|error| {
                AppserviceError::BadRegex(self.regex.clone(), error.to_string())
            })?);
        Ok(())
    }

    #[must_use]
    pub fn matches(&self, id: &str) -> bool {
        self.compiled
            .as_ref()
            .is_some_and(|regex| regex.is_match(id))
    }
}

/// The three namespace families a registration may claim.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Namespaces {
    #[serde(default)]
    pub users: Vec<Namespace>,
    #[serde(default)]
    pub aliases: Vec<Namespace>,
    #[serde(default)]
    pub rooms: Vec<Namespace>,
}

/// One appservice, as its registration file declares it.
#[expect(
    clippy::struct_excessive_bools,
    reason = "the flags mirror the registration file's wire format, one per MSC"
)]
#[derive(Debug, Clone, Deserialize)]
pub struct Registration {
    pub id: String,
    /// Where transactions get pushed; `None` (or explicit null) means the
    /// service only ever acts through the CS API and receives nothing.
    #[serde(default)]
    pub url: Option<String>,
    pub as_token: String,
    pub hs_token: String,
    pub sender_localpart: String,
    #[serde(default)]
    pub namespaces: Namespaces,
    /// The third-party networks the service answers `/thirdparty` lookups
    /// for. Bridges write `protocols: null` as well as leaving it out.
    #[serde(default)]
    pub protocols: Option<Vec<String>>,
    /// `false` exempts the service from rate limits; the default is the
    /// spec's: limited like anyone else.
    #[serde(default = "default_rate_limited")]
    pub rate_limited: bool,
    /// MSC2409, stable in the spec: whether transactions also carry
    /// ephemeral data (typing, for now) for the service's rooms. Opt-in
    /// because a bridge that never asked would have to parse and discard
    /// a stream of second-by-second presence noise. The unstable names
    /// are what shipping bridge registrations still write.
    #[serde(
        default,
        alias = "de.sorunome.msc2409.push_ephemeral",
        alias = "push_ephemeral"
    )]
    pub receive_ephemeral: bool,
    /// MSC4190: the service manages devices itself. Registration mints
    /// no session (the `as_token` is the only credential), and the
    /// service creates and deletes devices through `PUT`/`DELETE
    /// /devices/{deviceId}` under masquerade. The unstable name is
    /// accepted because that is what shipping bridges still write.
    #[serde(default, alias = "io.element.msc4190")]
    pub device_management: bool,
    /// MSC3202: transactions also carry device-list changes for users
    /// the service is interested in, and one-time-key counts for its own
    /// ghosts' devices — the signal an encrypting bridge replenishes
    /// keys on. The unstable name is what shipping bridges write.
    #[serde(default, alias = "org.matrix.msc3202")]
    pub receive_device_lists: bool,
    /// MSC4502: the scope tokens granted to the service. The one this
    /// server knows is the membership look-up (`/rooms/{id}/is_joined`),
    /// which lk-jwt-service uses to check a caller is in the room it asks a
    /// token for without being in the room itself.
    #[serde(default, alias = "io.element.msc4502.scopes")]
    pub scopes: Vec<String>,
    /// MSC4512: the part of the client-server and server-server API the
    /// service answers in this server's place, and where to send it.
    /// Both or neither.
    #[serde(default, alias = "io.element.msc4512.proxy_prefix")]
    pub proxy_prefix: Option<String>,
    #[serde(default, alias = "io.element.msc4512.proxy_url")]
    pub proxy_url: Option<String>,
}

fn default_rate_limited() -> bool {
    true
}

/// MSC4502's membership look-up scope, under its stable and its unstable
/// name.
pub const IS_JOINED_SCOPES: [&str; 2] = [
    "urn:matrix:client:rooms:is_joined",
    "urn:matrix:client:io.element.msc4502:rooms:is_joined",
];

impl Registration {
    /// Whether the service holds MSC4502's membership look-up scope.
    #[must_use]
    pub fn may_look_up_membership(&self) -> bool {
        self.scopes
            .iter()
            .any(|scope| IS_JOINED_SCOPES.contains(&scope.as_str()))
    }

    /// The prefix and URL the service claims (MSC4512), when it claims one.
    #[must_use]
    pub fn proxy(&self) -> Option<(&str, &str)> {
        Some((self.proxy_prefix.as_deref()?, self.proxy_url.as_deref()?))
    }

    /// The user the service acts as when it does not masquerade.
    #[must_use]
    pub fn sender_user(&self, server_name: &str) -> String {
        format!("@{}:{server_name}", self.sender_localpart)
    }

    /// Whether the service may act as `user_id`: its own sender, or
    /// anyone inside its user namespaces.
    #[must_use]
    pub fn may_masquerade_as(&self, user_id: &str, server_name: &str) -> bool {
        user_id == self.sender_user(server_name)
            || self
                .namespaces
                .users
                .iter()
                .any(|namespace| namespace.matches(user_id))
    }

    /// Whether this registration *exclusively* claims `user_id`. The
    /// to-device push runs behind this rather than plain namespace
    /// membership: delivered rows are deleted on acknowledgement, and
    /// only a user who exists solely through the service has no syncing
    /// client whose mail we would be eating.
    #[must_use]
    pub fn exclusively_claims(&self, user_id: &str) -> bool {
        self.namespaces
            .users
            .iter()
            .any(|namespace| namespace.exclusive && namespace.matches(user_id))
    }

    /// Whether the service hears about an event: its sender or any joined
    /// member inside the user namespaces (the sender user included), or
    /// the room itself inside the room namespaces.
    ///
    /// Alias namespaces deliberately do not gate the push — deciding
    /// interest by alias would mean resolving every event's room against
    /// the directory on the hot path, and a service that cares about a
    /// room it aliased is in that room through a namespace user anyway.
    #[must_use]
    pub fn wants_event(
        &self,
        room_id: &str,
        sender: &str,
        members: &[String],
        server_name: &str,
    ) -> bool {
        self.may_masquerade_as(sender, server_name)
            || self
                .namespaces
                .rooms
                .iter()
                .any(|namespace| namespace.matches(room_id))
            || members
                .iter()
                .any(|member| self.may_masquerade_as(member, server_name))
    }
}

/// How registration files are read: YAML 1.2, the way `serde_yaml` read them
/// before it was replaced (#653). `serde-saphyr`'s defaults are looser in two
/// places, and both would load files the old parser refused: it takes YAML
/// 1.1's `yes`/`no`/`on`/`off` as booleans, so `exclusive: on` would start
/// granting a namespace, and it expands `<<` merge keys, so fields could
/// arrive from an anchor the old parser ignored.
fn registration_yaml_options() -> serde_saphyr::Options {
    serde_saphyr::options! {
        strict_booleans: true,
        merge_keys: serde_saphyr::MergeKeyPolicy::AsOrdinary,
    }
}

/// Check and normalise a registration's MSC4512 claim: both properties or
/// neither, a prefix of whole path segments with no `.` or `..`, and a URL
/// that is one.
fn validate_proxy(path: &str, registration: &mut Registration) -> Result<(), AppserviceError> {
    let invalid = |why: &str| AppserviceError::Invalid(path.to_owned(), why.to_owned());
    match (&registration.proxy_prefix, &registration.proxy_url) {
        (None, None) => Ok(()),
        (Some(_), None) | (None, Some(_)) => Err(invalid(
            "proxy_prefix and proxy_url must be given together (MSC4512)",
        )),
        (Some(prefix), Some(url)) => {
            let prefix = prefix.trim_matches('/').to_owned();
            if prefix.is_empty()
                || prefix
                    .split('/')
                    .any(|segment| segment.is_empty() || segment == "." || segment == "..")
            {
                return Err(invalid("proxy_prefix must be a non-empty relative path"));
            }
            let parsed = reqwest::Url::parse(url).map_err(|error| invalid(&error.to_string()))?;
            if !matches!(parsed.scheme(), "http" | "https") {
                return Err(invalid("proxy_url must be an http or https URL"));
            }
            let url = url.trim_end_matches('/').to_owned();
            registration.proxy_prefix = Some(prefix);
            registration.proxy_url = Some(url);
            Ok(())
        }
    }
}

/// Whether `prefix` claims the path remainder `rest`: equal to it, or a
/// whole-segment prefix of it.
pub(crate) fn claims_path(prefix: &str, rest: &str) -> bool {
    rest == prefix
        || rest
            .strip_prefix(prefix)
            .is_some_and(|after| after.starts_with('/'))
}

/// Whether two services' claims would compete for one path.
fn claims_overlap(one: &str, other: &str) -> bool {
    claims_path(one, other) || claims_path(other, one)
}

/// Why registrations could not be loaded. All startup-fatal.
#[derive(Debug)]
pub enum AppserviceError {
    Unreadable(String, String),
    Invalid(String, String),
    BadRegex(String, String),
    /// Two registrations share an `id` or an `as_token` — either would
    /// make "which service is this?" ambiguous at auth time.
    Duplicate(String),
}

impl std::fmt::Display for AppserviceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unreadable(path, error) => write!(f, "{path}: {error}"),
            Self::Invalid(path, error) => write!(f, "{path} does not parse: {error}"),
            Self::BadRegex(regex, error) => write!(f, "namespace regex {regex:?}: {error}"),
            Self::Duplicate(what) => write!(f, "duplicate registration {what}"),
        }
    }
}

/// Every registered appservice, indexed for the auth path.
#[derive(Default)]
pub struct Appservices {
    list: Vec<Arc<Registration>>,
    /// For the key requests of [`Self::proxy_key_query`] and
    /// [`Self::proxy_otk_claim`].
    keys_client: KeysClient,
}

/// One client for every key request to a service, so that they share its
/// connections and its TLS set-up, which costs more than the request.
struct KeysClient(reqwest::Client);

impl Default for KeysClient {
    fn default() -> Self {
        // Let go of a connection before the service does. Node's HTTP server
        // closes an idle one after five seconds, and a request sent just then
        // fails, which would look like a service that has no keys.
        let client = reqwest::Client::builder()
            .pool_idle_timeout(Duration::from_secs(4))
            .build();
        Self(client.unwrap_or_default())
    }
}

impl Appservices {
    /// Load and validate every registration file named in the config.
    ///
    /// # Errors
    ///
    /// Returns [`AppserviceError`] on the first unreadable, unparseable or
    /// ambiguous registration — startup-fatal by design.
    pub fn load(paths: &[String]) -> Result<Self, AppserviceError> {
        let mut list: Vec<Arc<Registration>> = Vec::new();
        for path in paths {
            let raw = std::fs::read_to_string(path)
                .map_err(|error| AppserviceError::Unreadable(path.clone(), error.to_string()))?;
            let mut registration: Registration =
                serde_saphyr::from_str_with_options(&raw, registration_yaml_options())
                    .map_err(|error| AppserviceError::Invalid(path.clone(), error.to_string()))?;
            for namespace in registration
                .namespaces
                .users
                .iter_mut()
                .chain(registration.namespaces.aliases.iter_mut())
                .chain(registration.namespaces.rooms.iter_mut())
            {
                namespace.compile()?;
            }
            if list.iter().any(|existing| {
                existing.id == registration.id || existing.as_token == registration.as_token
            }) {
                return Err(AppserviceError::Duplicate(registration.id));
            }
            validate_proxy(path, &mut registration)?;
            if let Some((prefix, _)) = registration.proxy()
                && list
                    .iter()
                    .filter_map(|existing| existing.proxy())
                    .any(|(other, _)| claims_overlap(prefix, other))
            {
                return Err(AppserviceError::Duplicate(format!(
                    "proxy prefix {prefix:?} ({})",
                    registration.id
                )));
            }
            list.push(Arc::new(registration));
        }
        Ok(Self {
            list,
            keys_client: KeysClient::default(),
        })
    }

    /// The service whose MSC4512 prefix claims `rest`, the part of a path
    /// after `/_matrix/{client|federation}/{version}/`.
    #[must_use]
    pub fn proxy_for(&self, rest: &str) -> Option<&Arc<Registration>> {
        self.list.iter().find(|registration| {
            registration
                .proxy()
                .is_some_and(|(prefix, _)| claims_path(prefix, rest))
        })
    }

    /// The registration presenting `as_token`, if any.
    #[must_use]
    pub fn by_token(&self, token: &str) -> Option<&Arc<Registration>> {
        self.list
            .iter()
            .find(|registration| registration.as_token == token)
    }

    /// Every registration, for iteration by the transaction push.
    #[must_use]
    pub fn all(&self) -> &[Arc<Registration>] {
        &self.list
    }

    /// Whether `localpart` is some registration's `sender_localpart`.
    /// Ordinary registration must refuse it: the service creates that
    /// account on first use, and a user who got there first would hold a
    /// password login to the service's own identity.
    #[must_use]
    pub fn reserves_localpart(&self, localpart: &str) -> bool {
        self.list.iter().any(|registration| {
            registration
                .sender_localpart
                .eq_ignore_ascii_case(localpart)
        })
    }

    /// Whether any service holds an *exclusive* users-namespace claim on
    /// `user_id`. Exclusivity is a reservation against everyone else:
    /// ordinary registration must refuse the name, or the service arrives
    /// to find its namespace squatted.
    #[must_use]
    pub fn exclusively_claims(&self, user_id: &str) -> bool {
        self.list
            .iter()
            .any(|registration| registration.exclusively_claims(user_id))
    }

    /// Whether a service holds an exclusive aliases-namespace claim on
    /// `alias` and `user_id` is not one of the users it speaks for.
    #[must_use]
    pub fn alias_reserved_from(&self, alias: &str, user_id: &str, server_name: &str) -> bool {
        let mut claimants = self
            .list
            .iter()
            .filter(|registration| {
                registration
                    .namespaces
                    .aliases
                    .iter()
                    .any(|namespace| namespace.exclusive && namespace.matches(alias))
            })
            .peekable();
        claimants.peek().is_some()
            && !claimants.any(|registration| registration.may_masquerade_as(user_id, server_name))
    }

    /// The service (with a URL) that *exclusively* claims `user_id`, if
    /// any — the gate MSC3983/3984 key proxying runs behind. Exclusive,
    /// because that is the claim "these accounts exist only through me",
    /// which is exactly when the homeserver's own key tables can be
    /// empty while the service's are not.
    #[must_use]
    pub fn exclusive_claimant(&self, user_id: &str) -> Option<&Arc<Registration>> {
        self.list.iter().find(|registration| {
            registration.url.is_some() && registration.exclusively_claims(user_id)
        })
    }

    /// MSC3984: ask each service for the device keys of its own users, for a
    /// `/keys/query` that this server cannot answer. `wanted` is that
    /// request's `device_keys`, for users with an [`Self::exclusive_claimant`],
    /// and the answer has the same shape as the response's.
    pub async fn proxy_key_query(
        &self,
        wanted: Map<String, Value>,
        deadline: tokio::time::Instant,
    ) -> Map<String, Value> {
        self.ask_claimants(
            "org.matrix.msc3984/keys/query",
            wanted,
            |users| serde_json::json!({ "device_keys": users }),
            |mut answer| answer["device_keys"].take(),
            deadline,
        )
        .await
    }

    /// MSC3983: ask each service for one-time keys that this server does not
    /// hold. `wanted` maps a user to their devices and a device to a *list*
    /// of algorithms, per the MSC; the answer is the claim response's
    /// `one_time_keys` shape.
    pub async fn proxy_otk_claim(
        &self,
        wanted: Map<String, Value>,
        deadline: tokio::time::Instant,
    ) -> Map<String, Value> {
        self.ask_claimants(
            "org.matrix.msc3983/keys/claim",
            wanted,
            Value::Object,
            // Tolerate both the bare map and a wrapped `one_time_keys` — the
            // MSC says bare, some implementations echo the claim response.
            |mut answer| match answer.get_mut("one_time_keys") {
                Some(wrapped) => wrapped.take(),
                None => answer,
            },
            deadline,
        )
        .await
    }

    /// Ask every service that exclusively claims users of `wanted` about all
    /// of its users in one request, the services at the same time, until
    /// `deadline`. A service that does not answer by then has no part in the
    /// answer, and neither has a user that the service was not asked about.
    async fn ask_claimants(
        &self,
        endpoint: &str,
        wanted: Map<String, Value>,
        request: impl Fn(Map<String, Value>) -> Value,
        useful: impl Fn(Value) -> Value,
        deadline: tokio::time::Instant,
    ) -> Map<String, Value> {
        let mut by_service: Vec<(&Registration, Map<String, Value>)> = Vec::new();
        for (user_id, about) in wanted {
            let Some(claimant) = self.exclusive_claimant(&user_id) else {
                continue;
            };
            match by_service
                .iter_mut()
                .find(|(service, _)| service.id == claimant.id)
            {
                Some((_, users)) => {
                    users.insert(user_id, about);
                }
                None => by_service.push((claimant, Map::from_iter([(user_id, about)]))),
            }
        }
        let asked = by_service.into_iter().map(|(service, users)| {
            let names: Vec<String> = users.keys().cloned().collect();
            let body = request(users);
            async move {
                let answer = proxy_post(&self.keys_client.0, service, endpoint, &body);
                let answer = tokio::time::timeout_at(deadline, answer).await;
                (names, answer.unwrap_or_default())
            }
        });
        let mut found = Map::new();
        for (names, answer) in futures_util::future::join_all(asked).await {
            let mut answer = useful(answer);
            for user_id in names {
                if let Some(theirs) = answer.get_mut(&user_id) {
                    let theirs = theirs.take();
                    found.insert(user_id, theirs);
                }
            }
        }
        found
    }

    /// The classic user query: ask the services claiming `user_id`
    /// whether it exists (`GET {url}/_matrix/app/v1/users/{userId}`).
    ///
    /// A 200 is the service saying "it does now" — the expected
    /// implementation provisions the ghost through the register endpoint
    /// before answering. Returns whether any claimant said yes; when no
    /// service claims the ID this returns false without a request, so
    /// the common path costs nothing.
    pub async fn query_user(&self, user_id: &str, server_name: &str) -> bool {
        let client = reqwest::Client::new();
        for registration in &self.list {
            let Some(url) = &registration.url else {
                continue;
            };
            if !registration.may_masquerade_as(user_id, server_name) {
                continue;
            }
            if query_existence(&client, url, &registration.hs_token, "users", user_id).await {
                return true;
            }
        }
        false
    }

    /// The room-alias twin (`GET {url}/_matrix/app/v1/rooms/{roomAlias}`):
    /// a 200 means the service has created the room and mapped the alias,
    /// so a re-resolution will find it.
    pub async fn query_alias(&self, alias: &str) -> bool {
        let client = reqwest::Client::new();
        for registration in &self.list {
            let Some(url) = &registration.url else {
                continue;
            };
            if !registration
                .namespaces
                .aliases
                .iter()
                .any(|namespace| namespace.matches(alias))
            {
                continue;
            }
            if query_existence(&client, url, &registration.hs_token, "rooms", alias).await {
                return true;
            }
        }
        false
    }
}

/// The most a service's `/thirdparty` answer may hold. The answer goes to
/// a client, so a broken bridge must not decide how much memory it takes.
const THIRD_PARTY_ANSWER_BYTES: usize = 1024 * 1024;

impl Registration {
    /// Whether the service declares the third-party network `protocol`.
    #[must_use]
    pub fn speaks(&self, protocol: &str) -> bool {
        self.protocols
            .iter()
            .flatten()
            .any(|declared| declared == protocol)
    }

    /// `GET {url}/_matrix/app/v1/thirdparty/{path}`: `None` when the
    /// service has no answer, which includes a service that cannot be
    /// reached. One dead bridge must not fail a lookup that others answer.
    ///
    /// `path` is encoded by the caller, and `query` is already encoded.
    pub async fn third_party(&self, path: &str, query: &str) -> Option<Value> {
        let url = self.url.as_ref()?;
        let mut target = format!(
            "{}/_matrix/app/v1/thirdparty/{path}",
            url.trim_end_matches('/')
        );
        if !query.is_empty() {
            target.push('?');
            target.push_str(query);
        }
        let response = reqwest::Client::new()
            .get(target)
            .header("authorization", format!("Bearer {}", self.hs_token))
            .timeout(Duration::from_secs(10))
            .send()
            .await
            .ok()?;
        if !response.status().is_success() {
            return None;
        }
        let bytes = crate::federation::read_bounded(
            response,
            THIRD_PARTY_ANSWER_BYTES,
            "the application service's answer",
        )
        .await
        .ok()?;
        serde_json::from_slice(&bytes).ok()
    }
}

/// One MSC3983/3984 proxy call: POST `body` to the service's unstable
/// `endpoint`, answering `{}` on any failure — the callers' own
/// absence-handling (fallback keys, "unknown device") already covers an
/// empty answer, so a broken bridge degrades to exactly the behaviour
/// the server had before these MSCs existed. The caller bounds the wait.
async fn proxy_post(
    client: &reqwest::Client,
    registration: &Registration,
    endpoint: &str,
    body: &Value,
) -> Value {
    let Some(url) = &registration.url else {
        return serde_json::json!({});
    };
    let target = format!(
        "{}/_matrix/app/v1/unstable/{endpoint}",
        url.trim_end_matches('/')
    );
    let response = client
        .post(target)
        .header("authorization", format!("Bearer {}", registration.hs_token))
        .header("content-type", "application/json")
        .body(body.to_string())
        .send()
        .await;
    match response {
        Ok(response) if response.status().is_success() => response
            .bytes()
            .await
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_else(|| serde_json::json!({})),
        _ => serde_json::json!({}),
    }
}

/// One existence probe. `id` is percent-encoded for the path — an alias
/// starts with `#`, which unencoded would become a URL fragment and the
/// service would see a request for nothing.
async fn query_existence(
    client: &reqwest::Client,
    url: &str,
    hs_token: &str,
    kind: &str,
    id: &str,
) -> bool {
    let target = format!(
        "{}/_matrix/app/v1/{kind}/{}",
        url.trim_end_matches('/'),
        crate::federation::path_segment(id)
    );
    client
        .get(target)
        .header("authorization", format!("Bearer {hs_token}"))
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .is_ok_and(|response| response.status().is_success())
}

/// At most this many events ride one transaction; the rest wait for the
/// next pass. The cap bounds the request the receiving bridge has to
/// swallow, not our scan — `stream_events` stops reading at the cap too.
const TRANSACTION_LIMIT: usize = 100;

/// One computed-but-unacknowledged transaction: its ID, its events, and
/// the stream position an acknowledgement advances the cursor to.
///
/// Held in memory until delivered so that every retry re-sends *this*
/// batch under *this* ID — recomputing on retry would fold newly arrived
/// events into the batch and change the ID, and the service's replay
/// table can only absorb a duplicate that is actually a duplicate. A
/// crash loses the struct and recomputes from the durable cursor, which
/// re-delivers under a fresh ID: at-least-once, exactly as promised.
struct PendingPush {
    txn_id: String,
    events: Vec<Value>,
    /// MSC2409 ephemeral riders, pinned with the batch: a transaction is
    /// immutable once its ID is assigned, retries included.
    ephemeral: Vec<Value>,
    /// MSC3202: users whose device lists changed in the batch's range.
    /// Cursor-advancing like events — a missed change means encrypting
    /// to a stale device set, so it gets at-least-once, not fire-once.
    device_lists_changed: Vec<String>,
    /// MSC3202: `{user: {device: {algorithm: count}}}` for the service's
    /// key-holding ghost devices in the batch's rooms.
    otk_counts: Value,
    /// MSC3202: the same shape over unused fallback key algorithms.
    fallback_keys: Value,
    /// MSC2409: to-device messages for the service's exclusive users,
    /// pinned with the batch like events. The rows behind them are
    /// deleted only on acknowledgement — for session-establishment
    /// ciphertext, redelivery is the correct side to err on.
    to_device: Vec<Value>,
    /// The store keys of those rows, for the acknowledgement delete.
    to_device_keys: Vec<Vec<u8>>,
    advance_to: u64,
    /// See [`Look::cut_short`].
    cut_short: bool,
}

/// The acknowledged stream position for one service, 0 for never-pushed.
fn read_cursor(store: &FjallStore, appservice_id: &str) -> u64 {
    ReadView::get(store, &spindle_core::keys::appservice_cursor(appservice_id))
        .ok()
        .flatten()
        .and_then(|raw| raw.get(..8).and_then(|bytes| bytes.try_into().ok()))
        .map_or(0, u64::from_be_bytes)
}

/// Whether the store took it: a loop that reads on at once after a cursor
/// that did not move would never stop reading the same range.
fn write_cursor(store: &FjallStore, appservice_id: &str, position: u64) -> bool {
    Store::put(
        store,
        &spindle_core::keys::appservice_cursor(appservice_id),
        &position.to_be_bytes(),
    )
    .is_ok()
}

/// The next batch for one service: interested events in
/// `(cursor, position]`, the rooms they came from, and the stream
/// position the batch covers.
fn collect_batch(
    rooms: &Rooms,
    registration: &Registration,
    server_name: &str,
    cursor: u64,
    position: u64,
) -> Result<(Vec<Value>, std::collections::BTreeSet<String>, u64), crate::rooms::RoomError> {
    let (records, advance_to) = rooms.stream_events(cursor, position, TRANSACTION_LIMIT)?;
    // Membership is asked once per room per batch, not once per event —
    // a busy room would otherwise pay a full member scan per message.
    let mut members_of: HashMap<String, Vec<String>> = HashMap::new();
    let mut events = Vec::new();
    let mut batch_rooms = std::collections::BTreeSet::new();
    for (room_id, event) in records {
        let members = match members_of.entry(room_id.clone()) {
            std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::hash_map::Entry::Vacant(entry) => entry.insert(
                rooms
                    .joined_member_ids(&room_id)
                    .map(|members| members.as_ref().clone())
                    .unwrap_or_default(),
            ),
        };
        let sender = event["sender"].as_str().unwrap_or_default();
        // A membership event *about* an interesting user is interesting,
        // whatever the sender: the invite that summons the service's bot
        // into a room is sent by a human, to a bot that is not a joined
        // member yet — the two checks below both miss it, and a bridge
        // that never hears its own invites can never join anything.
        // matrix-hookshot, invited and waiting forever, found this.
        let about_ours = event["type"] == "m.room.member"
            && event["state_key"]
                .as_str()
                .is_some_and(|user| registration.may_masquerade_as(user, server_name));
        if about_ours || registration.wants_event(&room_id, sender, members, server_name) {
            batch_rooms.insert(room_id);
            events.push(event);
        }
    }
    Ok((events, batch_rooms, advance_to))
}

/// Whether the service cares about `user_id`'s devices: its own
/// namespaces, or any room they share with the service's interest.
fn interesting_user(
    rooms: &Rooms,
    registration: &Registration,
    server_name: &str,
    user_id: &str,
) -> bool {
    if registration.may_masquerade_as(user_id, server_name) {
        return true;
    }
    let Ok(joined) = rooms.joined(user_id) else {
        return false;
    };
    joined.iter().any(|room_id| {
        let members = rooms.joined_member_ids(room_id).unwrap_or_default();
        registration.wants_event(room_id, "", &members, server_name)
    })
}

/// MSC3202's key-count payloads for the service's ghost devices in the
/// batch's rooms: `{user: {device: {algorithm: count}}}` for one-time
/// keys, and the same shape over unused fallback algorithms.
///
/// Only devices that uploaded identity keys are reported — a device
/// without them has no E2E to replenish, and reporting zeros for every
/// ghost would drown the one zero that matters.
fn key_counts(
    store: &FjallStore,
    devices: &crate::devices::Devices,
    rooms: &Rooms,
    registration: &Registration,
    server_name: &str,
    batch_rooms: &std::collections::BTreeSet<String>,
) -> (Value, Value) {
    let accounts = crate::accounts::Accounts::new(store, server_name);
    let mut otk = serde_json::Map::new();
    let mut fallback = serde_json::Map::new();
    let mut seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for room_id in batch_rooms {
        let members = rooms.joined_member_ids(room_id).unwrap_or_default();
        for user_id in members.iter() {
            if !registration.may_masquerade_as(user_id, server_name)
                || !seen.insert(user_id.clone())
            {
                continue;
            }
            let Some(localpart) = user_id
                .strip_prefix('@')
                .and_then(|rest| rest.split(':').next())
            else {
                continue;
            };
            let Ok(user_devices) = accounts.devices_of(localpart) else {
                continue;
            };
            let mut user_otk = serde_json::Map::new();
            let mut user_fallback = serde_json::Map::new();
            for device in user_devices {
                if devices
                    .device_keys(user_id, &device.device_id)
                    .ok()
                    .flatten()
                    .is_none()
                {
                    continue;
                }
                if let Ok(counts) = devices.one_time_key_counts(user_id, &device.device_id) {
                    user_otk.insert(device.device_id.clone(), Value::Object(counts));
                }
                if let Ok(algorithms) =
                    devices.unused_fallback_algorithms(user_id, &device.device_id)
                {
                    user_fallback.insert(device.device_id.clone(), serde_json::json!(algorithms));
                }
            }
            if !user_otk.is_empty() {
                otk.insert(user_id.clone(), Value::Object(user_otk));
            }
            if !user_fallback.is_empty() {
                fallback.insert(user_id.clone(), Value::Object(user_fallback));
            }
        }
    }
    (Value::Object(otk), Value::Object(fallback))
}

/// The typing changes a service has not yet been told about, as MSC2409
/// ephemeral events (`m.typing` with a `room_id`, `/sync`-shaped).
///
/// `last_sent` is what the service currently believes, per room; the
/// delta is every interested room where reality differs, including "the
/// last typist stopped" — announced exactly once, as an empty
/// `user_ids`, by removing the room from the map rather than storing an
/// empty entry that would never stop comparing equal.
fn typing_delta(
    typing: &crate::typing::Typing,
    rooms: &Rooms,
    registration: &Registration,
    server_name: &str,
    last_sent: &mut HashMap<String, Vec<String>>,
) -> Vec<Value> {
    let mut current: HashMap<String, Vec<String>> = HashMap::new();
    for (room_id, users) in typing.rooms_active() {
        let members = rooms.joined_member_ids(&room_id).unwrap_or_default();
        // Sender "" matches nothing, so this is the membership and
        // room-namespace half of interest — exactly what an EDU has.
        if registration.wants_event(&room_id, "", &members, server_name) {
            current.insert(room_id, users);
        }
    }
    let mut out = Vec::new();
    let known: Vec<String> = last_sent.keys().cloned().collect();
    for room_id in current
        .keys()
        .cloned()
        .chain(known)
        .collect::<std::collections::BTreeSet<_>>()
    {
        let now = current.get(&room_id).cloned().unwrap_or_default();
        if last_sent.get(&room_id).cloned().unwrap_or_default() == now {
            continue;
        }
        out.push(serde_json::json!({
            "type": "m.typing",
            "room_id": room_id,
            "content": { "user_ids": now },
        }));
        if now.is_empty() {
            last_sent.remove(&room_id);
        } else {
            last_sent.insert(room_id, now);
        }
    }
    out
}

/// Deliver one transaction to the service's push URL.
async fn deliver(
    client: &reqwest::Client,
    url: &str,
    hs_token: &str,
    push: &PendingPush,
) -> Result<(), String> {
    let target = format!(
        "{}/_matrix/app/v1/transactions/{}",
        url.trim_end_matches('/'),
        push.txn_id
    );
    let mut body = serde_json::json!({ "events": push.events });
    // Only for services that opted in, and only when there is something
    // to say — MSC2409 has non-opted services never see the key at all,
    // and the MSC3202 payloads follow the same rule under their unstable
    // names, which are what shipping bridges parse.
    if !push.ephemeral.is_empty() {
        body["ephemeral"] = Value::Array(push.ephemeral.clone());
    }
    if !push.device_lists_changed.is_empty() {
        body["org.matrix.msc3202.device_lists"] = serde_json::json!({
            "changed": push.device_lists_changed,
            "left": [],
        });
    }
    if push
        .otk_counts
        .as_object()
        .is_some_and(|map| !map.is_empty())
    {
        body["org.matrix.msc3202.device_one_time_keys_count"] = push.otk_counts.clone();
    }
    if push
        .fallback_keys
        .as_object()
        .is_some_and(|map| !map.is_empty())
    {
        body["org.matrix.msc3202.device_unused_fallback_key_types"] = push.fallback_keys.clone();
    }
    if !push.to_device.is_empty() {
        body["to_device"] = Value::Array(push.to_device.clone());
    }
    let response = client
        .put(target)
        .header("authorization", format!("Bearer {hs_token}"))
        .header("content-type", "application/json")
        .timeout(Duration::from_secs(30))
        .body(body.to_string())
        .send()
        .await
        .map_err(|error| error.to_string())?;
    let status = response.status();
    crate::federation::discard(response).await;
    if !status.is_success() {
        return Err(format!("answered {status}"));
    }
    Ok(())
}

/// Everything [`compute_pending`] reads, bundled so the loop body stays
/// a loop body.
struct PushSources<'a> {
    store: &'a FjallStore,
    devices: &'a crate::devices::Devices,
    rooms: &'a Rooms,
    typing: &'a crate::typing::Typing,
    server_name: &'a str,
}

/// MSC2409's other half: queued to-device messages for users who exist
/// only through this service, shaped like sync's plus the MSC's
/// `to_user_id`/`to_device_id` so the bridge knows which ghost's inbox
/// each one is, and the store keys of their rows. Exclusive users only --
/// these rows are deleted on acknowledgement, and only a user with no
/// syncing client has no mail we could be eating.
fn to_device_for(
    devices: &crate::devices::Devices,
    registration: &Registration,
    since: u64,
    until: u64,
) -> (Vec<Value>, Vec<Vec<u8>>) {
    let mut messages = Vec::new();
    let mut keys = Vec::new();
    for row in devices
        .pending_to_device_in(since, until)
        .unwrap_or_default()
    {
        if !registration.exclusively_claims(&row.user_id) {
            continue;
        }
        let mut message = row.message;
        message["to_user_id"] = Value::String(row.user_id);
        message["to_device_id"] = Value::String(row.device_id);
        messages.push(message);
        keys.push(row.key);
    }
    (messages, keys)
}

/// What one look at the stream found for a service.
#[derive(Default)]
struct Look {
    push: Option<PendingPush>,
    /// The look got past what it read and stopped at [`TRANSACTION_LIMIT`]
    /// events, short of where the stream was: there is more to read already.
    cut_short: bool,
}

/// The next transaction one service is owed, if any. Advances the cursor
/// durably past a range nothing in which interested the service — a
/// service whose rooms went quiet must not re-scan the same dead range
/// every pass, forever.
fn compute_pending(
    sources: &PushSources<'_>,
    registration: &Registration,
    typing_sent: &mut HashMap<String, Vec<String>>,
    ephemeral_txn: &mut u64,
) -> Look {
    let cursor = read_cursor(sources.store, &registration.id);
    let position = sources.rooms.stream_position();
    let (events, batch_rooms, advance_to) = if position > cursor {
        let Ok(batch) = collect_batch(
            sources.rooms,
            registration,
            sources.server_name,
            cursor,
            position,
        ) else {
            return Look::default();
        };
        batch
    } else {
        (Vec::new(), std::collections::BTreeSet::new(), cursor)
    };
    let mut cut_short = advance_to > cursor && advance_to < position;
    let device_lists_changed: Vec<String> =
        if registration.receive_device_lists && advance_to > cursor {
            sources
                .devices
                .device_lists_changed(cursor, Some(advance_to))
                .unwrap_or_default()
                .into_iter()
                .filter(|user_id| {
                    interesting_user(sources.rooms, registration, sources.server_name, user_id)
                })
                .collect()
        } else {
            Vec::new()
        };
    if events.is_empty() && device_lists_changed.is_empty() && advance_to > cursor {
        cut_short &= write_cursor(sources.store, &registration.id, advance_to);
    }
    let (otk_counts, fallback_keys) =
        if registration.receive_device_lists && !batch_rooms.is_empty() {
            key_counts(
                sources.store,
                sources.devices,
                sources.rooms,
                registration,
                sources.server_name,
                &batch_rooms,
            )
        } else {
            (serde_json::json!({}), serde_json::json!({}))
        };
    let ephemeral = if registration.receive_ephemeral {
        typing_delta(
            sources.typing,
            sources.rooms,
            registration,
            sources.server_name,
            typing_sent,
        )
    } else {
        Vec::new()
    };
    let (to_device, to_device_keys) = if registration.receive_ephemeral && advance_to > cursor {
        to_device_for(sources.devices, registration, cursor, advance_to)
    } else {
        (Vec::new(), Vec::new())
    };
    // A batch advances the cursor when it carries anything at-least-once:
    // events, a device-list change a bridge must not miss (encrypting to
    // a stale device set is the failure mode), or to-device ciphertext.
    // Typing alone stays fire-once.
    let advancing = !events.is_empty() || !device_lists_changed.is_empty() || !to_device.is_empty();
    if !advancing && ephemeral.is_empty() {
        return Look {
            push: None,
            cut_short,
        };
    }
    let txn_id = if advancing {
        // Deterministic by range, not by attempt: the range is pinned
        // until acknowledged, so a retry reuses the ID and redelivery is
        // a no-op on the service.
        format!("s{}-{advance_to}", cursor + 1)
    } else {
        *ephemeral_txn += 1;
        format!("e{ephemeral_txn}")
    };
    Look {
        push: Some(PendingPush {
            txn_id,
            advance_to: if advancing { advance_to } else { cursor },
            cut_short,
            events,
            ephemeral,
            device_lists_changed,
            otk_counts,
            fallback_keys,
            to_device,
            to_device_keys,
        }),
        cut_short,
    }
}

/// What the push loop reads, held weakly for the reason
/// `spawn_delivery_loops` gives: the loop must never be the store's last
/// owner.
pub struct PushHandles {
    pub store: Weak<FjallStore>,
    pub appservices: Weak<Appservices>,
    pub rooms: Weak<Rooms>,
    pub typing: Weak<crate::typing::Typing>,
    pub devices: Weak<crate::devices::Devices>,
    pub metrics: Weak<crate::metrics::Metrics>,
}

/// What the push loop owns between passes. A pass takes it to the blocking
/// pool and hands it back.
#[derive(Default)]
struct Owed {
    /// Computed and refused at least once, waiting for the retry.
    pending: HashMap<String, PendingPush>,
    /// The services with a request out. One is not looked at again until it
    /// answers or times out, so it has one transaction at a time.
    in_flight: HashSet<String>,
    /// The services a pass left out because they were busy or backing off.
    /// What woke that pass may have been for one of them, and the wake is
    /// spent, so an acknowledgement from one asks for another pass.
    passed_over: HashSet<String>,
    /// The last pass read a range that held nothing for a service, and there
    /// is more behind it already.
    behind: bool,
    backoff: HashMap<String, (u32, std::time::Instant)>,
    /// What each opted-in service believes about who is typing where.
    typing_sent: HashMap<String, HashMap<String, Vec<String>>>,
    /// Ephemeral-only transactions are fire-once, so their IDs only owe
    /// anyone uniqueness -- same rule as the federation outbox's EDU IDs.
    ephemeral_txn: u64,
}

/// When the loop should look again after an answer.
#[derive(Debug, PartialEq, Eq)]
enum Next {
    /// At once: the service has more to read already.
    Now,
    /// As soon as a wake would: news came while the service was busy.
    Soon,
    /// On the tick.
    Tick,
}

impl Owed {
    /// Whether a transaction to this service could go out now.
    fn free(&self, registration: &Registration) -> bool {
        registration.url.is_some()
            && !self.in_flight.contains(&registration.id)
            && self
                .backoff
                .get(&registration.id)
                .is_none_or(|(_, until)| *until <= std::time::Instant::now())
    }

    /// Compute what each service that is neither backing off nor busy with
    /// a request is owed, and take out the transactions to send.
    fn due(
        &mut self,
        sources: &PushSources<'_>,
        appservices: &Appservices,
    ) -> Vec<(Arc<Registration>, PendingPush)> {
        self.behind = false;
        let mut due = Vec::new();
        for registration in appservices.all() {
            if registration.url.is_none() {
                continue;
            }
            if !self.free(registration) {
                self.passed_over.insert(registration.id.clone());
                continue;
            }
            self.passed_over.remove(&registration.id);
            let push = self.pending.remove(&registration.id).or_else(|| {
                let look = compute_pending(
                    sources,
                    registration,
                    self.typing_sent.entry(registration.id.clone()).or_default(),
                    &mut self.ephemeral_txn,
                );
                self.behind |= look.push.is_none() && look.cut_short;
                look.push
            });
            if let Some(push) = push {
                self.in_flight.insert(registration.id.clone());
                due.push((Arc::clone(registration), push));
            }
        }
        due
    }

    /// Record what became of one request. `None` when the server has gone
    /// and there is nowhere to record it; otherwise when to look again.
    fn answered(
        &mut self,
        handles: &PushHandles,
        registration: &Arc<Registration>,
        push: PendingPush,
        outcome: Result<(), String>,
        retry_base: Duration,
    ) -> Option<Next> {
        self.in_flight.remove(&registration.id);
        match outcome {
            Ok(()) => {
                // The delivered to-device rows are consumed, deleted
                // before the cursor moves: the reverse order could
                // strand rows below the cursor forever, while this
                // order at worst deletes what the 200 already proved
                // received.
                //
                // Both through a fresh upgrade: the router may have
                // gone while the request was in flight, and then the
                // loop ends here and the next start re-delivers from
                // the cursor under a fresh ID -- at-least-once,
                // exactly as promised.
                let (store, devices) = (handles.store.upgrade()?, handles.devices.upgrade()?);
                for key in &push.to_device_keys {
                    let _ = devices.delete_queued(key);
                }
                let moved = write_cursor(&store, &registration.id, push.advance_to);
                self.backoff.remove(&registration.id);
                Some(if moved && push.cut_short {
                    Next::Now
                } else if self.passed_over.contains(&registration.id) {
                    Next::Soon
                } else {
                    Next::Tick
                })
            }
            Err(error) => {
                tracing::debug!("appservice push to {}: {error}", registration.id);
                // An ephemeral-only transaction is dropped, never
                // retried: a typing notification redelivered after a
                // backoff is a lie about the present, exactly the
                // federation outbox's rule for its EDUs. The next
                // real change produces a fresh delta anyway.
                if !push.events.is_empty()
                    || !push.device_lists_changed.is_empty()
                    || !push.to_device.is_empty()
                {
                    self.pending.insert(registration.id.clone(), push);
                }
                let failures = self
                    .backoff
                    .get(&registration.id)
                    .map_or(0, |(count, _)| *count)
                    + 1;
                let delay = retry_base * 2_u32.saturating_pow(failures.min(6));
                self.backoff.insert(
                    registration.id.clone(),
                    (failures, std::time::Instant::now() + delay),
                );
                Some(Next::Tick)
            }
        }
    }
}

/// The longest rest between two passes of a catch-up that sends nothing.
///
/// Each is followed by a rest as long as it took, so a service passing a
/// long history takes at most half of one core from the server, however
/// long the history is. Capped, so that one pass held up by a busy disk
/// does not bring the wait for the tick back.
const CATCH_UP_REST: Duration = Duration::from_millis(25);

/// The shortest time between a pass that moved along the stream and one that
/// a wake starts. The first event after a quiet spell goes at once, and what
/// follows within this shares a transaction, so a burst costs passes by the
/// clock and not by the event. A typing notice waits this long even after a
/// quiet spell: one that ends as the message is sent then rides with it.
const MERGE: Duration = Duration::from_millis(25);

/// How long after a pass that took `took` a wake may start the next.
///
/// Four times as long as the pass, so that wakes take at most a fifth of one
/// core however busy the server is and however much a pass has to read, but
/// never longer than the tick, which was the wait before there were wakes.
fn rest_after(took: Duration, tick: Duration) -> Duration {
    (took * 4).max(MERGE).min(tick)
}

/// What tells the loop that there may be something new to push.
///
/// Holds the signals and not what they belong to, so waiting on them keeps
/// nothing open.
struct News {
    /// Events, to-device messages and device-list changes: everything that
    /// has a stream position.
    stream: Arc<Wakes>,
    /// Who is typing, when a service asked to be told.
    typing: Option<Arc<Wakes>>,
    stream_seen: Cursor,
    typing_seen: Option<Cursor>,
    /// Where the stream was when the last pass began.
    position: u64,
}

impl News {
    fn new(rooms: &Rooms, typing: &crate::typing::Typing, services: &[Arc<Registration>]) -> Self {
        let stream = rooms.wakes();
        let typing = services
            .iter()
            .any(|service| service.url.is_some() && service.receive_ephemeral)
            .then(|| typing.wakes());
        Self {
            stream_seen: stream.cursor(),
            typing_seen: typing.as_ref().map(|typing| typing.cursor()),
            stream,
            typing,
            position: 0,
        }
    }

    /// Note what a pass that starts now will see, and answer whether the
    /// stream moved since the last. The signals are read before the
    /// position, and both before the pass reads anything: what comes later
    /// than this ends the next wait, though the pass may have caught it.
    fn begin_pass(&mut self, rooms: &Rooms) -> bool {
        self.typing_seen = self.typing.as_ref().map(|typing| typing.cursor());
        self.stream_moved(rooms, true)
    }

    /// Whether the stream is past where the last pass found it. A wake is
    /// given for news that is not on the stream too, like account data, and
    /// none of that is for a service.
    fn stream_moved(&mut self, rooms: &Rooms, passing: bool) -> bool {
        self.stream_seen = self.stream.cursor();
        let position = rooms.stream_position();
        let moved = position > self.position;
        if passing {
            self.position = position;
        }
        moved
    }

    async fn stream_wake(&self) {
        self.stream.wait(self.stream_seen, |_| true).await;
    }

    async fn typing_wake(&self) {
        match (&self.typing, self.typing_seen) {
            (Some(typing), Some(seen)) => typing.wait(seen, |_| true).await,
            _ => std::future::pending().await,
        }
    }
}

/// Compute what every free service is owed, on the blocking pool: all of it
/// is synchronous store and room work, so it runs off the async workers, as
/// push judging does. The strong references are gone before anything is
/// sent: a registration is the operator's file, so a request in flight holds
/// nothing the store's close could wait on.
///
/// Answers with what to send and whether the stream moved since the last
/// pass, or `None` when the server has gone.
async fn run_pass(
    handles: &PushHandles,
    news: &mut News,
    mut owed: Owed,
    server_name: String,
) -> Option<(Vec<(Arc<Registration>, PendingPush)>, Owed, bool)> {
    let store = handles.store.upgrade()?;
    let appservices = handles.appservices.upgrade()?;
    let rooms = handles.rooms.upgrade()?;
    let typing = handles.typing.upgrade()?;
    let devices = handles.devices.upgrade()?;
    let metrics = handles.metrics.upgrade()?;
    let moved = news.begin_pass(&rooms);
    let pass = crate::blocking::offload(
        metrics,
        crate::metrics::BlockingTask::AppservicePush,
        move || {
            let sources = PushSources {
                store: &store,
                devices: &devices,
                rooms: &rooms,
                typing: &typing,
                server_name: &server_name,
            };
            let due = owed.due(&sources, &appservices);
            Ok((due, owed))
        },
    )
    .await;
    // An error is a panic in the pass, already logged.
    let (due, owed) = pass.ok()?;
    Some((due, owed, moved))
}

/// Push transactions to every service with a URL, forever.
///
/// A pass looks at what every service is owed. One starts when the stream
/// moves or somebody starts or stops typing, no sooner than [`rest_after`]
/// the one before, and on a tick besides: the tick finds the retries that
/// fell due and the typing notices that ran out, which nothing announces,
/// and it is the most that a missed wake costs. A wake only brings a pass
/// forward. It does not end a backoff, and while no service could be sent
/// anything the loop does not listen for one. A service that was busy when
/// its news came gets another pass when it answers.
///
/// A service that is behind the stream -- new, or back from an outage --
/// does not wait at all between one [`TRANSACTION_LIMIT`] of events and the
/// next: at two looks a second it would take minutes to pass a day of events
/// that are mostly not for it. Requests to different services are out at the
/// same time, so one that takes a request and never answers it holds up
/// nobody else for the request's 30 s timeout. The cursor row
/// advances only on acknowledgement; a batch nothing in which interested
/// the service still advances the cursor durably — otherwise a service
/// whose rooms went quiet would re-scan the same dead range every pass,
/// forever.
///
/// Holds everything it reads weakly and ends when it is gone, for the
/// reason `spawn_delivery_loops` gives; like the outbox drain, a pass holds
/// its sources strongly only while it reads and writes, and lets go of
/// them before a request is sent.
pub async fn push_loop(handles: PushHandles, server_name: String, retry_base: Duration) {
    let client = reqwest::Client::new();
    let mut owed = Owed::default();
    let mut requests = FuturesUnordered::new();
    let tick = retry_base
        .min(Duration::from_millis(500))
        .max(Duration::from_millis(25));
    let (services, mut news) = {
        let (Some(appservices), Some(rooms), Some(typing)) = (
            handles.appservices.upgrade(),
            handles.rooms.upgrade(),
            handles.typing.upgrade(),
        ) else {
            return;
        };
        let services = appservices.all().to_vec();
        let news = News::new(&rooms, &typing, &services);
        (services, news)
    };
    let mut next_pass = tokio::time::Instant::now() + tick;
    // No wake starts a pass before this.
    let mut rested = tokio::time::Instant::now();
    // Whether the stream, and typing, brought the next pass forward already.
    let (mut stream_woke, mut typing_woke) = (false, false);
    loop {
        let listening = !stream_woke && services.iter().any(|service| owed.free(service));
        tokio::select! {
            // Answers first: a catch-up has a pass ready all the time.
            biased;
            Some((registration, push, outcome)) = requests.next() => {
                match owed.answered(&handles, &registration, push, outcome, retry_base) {
                    None => return,
                    Some(Next::Now) => next_pass = tokio::time::Instant::now(),
                    Some(Next::Soon) => next_pass = next_pass.min(rested),
                    Some(Next::Tick) => {}
                }
                continue;
            }
            () = tokio::time::sleep_until(next_pass) => {}
            () = news.stream_wake(), if listening => {
                let Some(rooms) = handles.rooms.upgrade() else {
                    return;
                };
                if news.stream_moved(&rooms, false) {
                    stream_woke = true;
                    next_pass = next_pass.min(rested);
                }
                continue;
            }
            () = news.typing_wake(), if listening && !typing_woke => {
                typing_woke = true;
                next_pass = next_pass.min(rested.max(tokio::time::Instant::now() + MERGE));
                continue;
            }
        }
        (stream_woke, typing_woke) = (false, false);
        let began = tokio::time::Instant::now();
        let Some((due, kept, moved)) =
            run_pass(&handles, &mut news, owed, server_name.clone()).await
        else {
            return;
        };
        owed = kept;
        let took = began.elapsed();
        let now = tokio::time::Instant::now();
        rested = if moved {
            now + rest_after(took, tick)
        } else {
            now
        };
        next_pass = now
            + if owed.behind {
                took.min(CATCH_UP_REST)
            } else {
                tick
            };
        for (registration, push) in due {
            let client = client.clone();
            requests.push(async move {
                let url = registration.url.as_deref().unwrap_or_default();
                let outcome = deliver(&client, url, &registration.hs_token, &push).await;
                (registration, push, outcome)
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn transactions_to_a_service_share_a_connection() {
        use crate::federation::late_body;

        let (port, connections) = late_body::peer(late_body::OK, Some("{}")).await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        for n in 0..4 {
            let push = PendingPush {
                txn_id: format!("t{n}"),
                events: Vec::new(),
                ephemeral: Vec::new(),
                device_lists_changed: Vec::new(),
                otk_counts: Value::Null,
                fallback_keys: Value::Null,
                to_device: Vec::new(),
                to_device_keys: Vec::new(),
                advance_to: 0,
                cut_short: false,
            };
            let url = format!("http://127.0.0.1:{port}");
            deliver(&client, &url, "token", &push).await.unwrap();
        }
        assert_eq!(connections.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn namespace_regexes_match_the_whole_id_not_a_substring() {
        let mut namespace = Namespace {
            exclusive: true,
            regex: "@bot:server".to_owned(),
            compiled: None,
        };
        namespace.compile().unwrap();
        assert!(namespace.matches("@bot:server"));
        // Unanchored, both of these would match by containment — and a
        // namespace that matches by containment is a claim over IDs the
        // registration never wrote down.
        assert!(!namespace.matches("@bot:serverextra"));
        assert!(!namespace.matches("x@bot:server"));
    }

    /// Load one registration through the same path startup takes.
    fn load_one(yaml: &str) -> Result<Appservices, AppserviceError> {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("registration.yaml");
        std::fs::write(&path, yaml).unwrap();
        Appservices::load(&[path.display().to_string()])
    }

    fn parse_one(yaml: &str) -> Arc<Registration> {
        let loaded = load_one(yaml).unwrap_or_else(|error| panic!("{error}\n{yaml}"));
        Arc::clone(&loaded.all()[0])
    }

    // The YAML parser was swapped (serde_yaml was deprecated, #653). These
    // files are the shapes bridges ship and operators write by hand, and
    // every one of them parsed the same way before the swap; a parser that
    // reads any of them differently changes which users a bridge may act
    // as, so the fields are checked, not only the absence of an error.
    #[test]
    fn registration_files_bridges_ship_still_parse() {
        // mautrix: plain-scalar regexes with escapes, four-space indent,
        // and the unstable MSC names.
        let mautrix = parse_one(
            "id: whatsapp\n\
             url: http://localhost:29318\n\
             as_token: rCb2pV3aLq\n\
             hs_token: 9QbjJdS0Wx\n\
             sender_localpart: SH98XxA4xvgFtlbx1NxJm9VYW6q3BdYg\n\
             rate_limited: false\n\
             namespaces:\n\
             \x20   users:\n\
             \x20       - regex: ^@whatsappbot:example\\.com$\n\
             \x20         exclusive: true\n\
             \x20       - regex: ^@whatsapp_.*:example\\.com$\n\
             \x20         exclusive: true\n\
             de.sorunome.msc2409.push_ephemeral: true\n\
             io.element.msc4190: true\n\
             org.matrix.msc3202: true\n",
        );
        assert_eq!(mautrix.url.as_deref(), Some("http://localhost:29318"));
        assert!(!mautrix.rate_limited);
        assert!(mautrix.receive_ephemeral);
        assert!(mautrix.device_management);
        assert!(mautrix.receive_device_lists);
        assert_eq!(
            mautrix.namespaces.users[1].regex,
            "^@whatsapp_.*:example\\.com$"
        );
        assert!(mautrix.may_masquerade_as("@whatsapp_123:example.com", "example.com"));
        assert!(!mautrix.may_masquerade_as("@whatsapp_123:example.org", "example.com"));

        // The Synapse documentation's template: comments, keys this server
        // does not read (`protocols`, `group_id`), empty flow sequences,
        // a document marker, and a quoted regex.
        let synapse = parse_one(
            "---\n\
             # The registration Synapse's docs print.\n\
             id: \"irc\"\n\
             url: \"http://127.0.0.1:9999\"\n\
             as_token: \"30c05ae90a248a4188e620216fa72e349803310ec83e2a77b34fe90be6081f46\"\n\
             hs_token: \"312df522183efd404ec1cd22d2ffa4bbc76a8c1ccf541dd692eef281356bb74e\"\n\
             sender_localpart: \"_irc_bot\"  # the bot's localpart\n\
             protocols: [\"irc\"]\n\
             namespaces:\n\
             \x20 users:\n\
             \x20   - exclusive: true\n\
             \x20     regex: \"@_irc_bridge_.*\"\n\
             \x20     group_id: \"+irc:example.org\"\n\
             \x20 aliases:\n\
             \x20   - exclusive: false\n\
             \x20     regex: \"#_irc_bridge_.*\"\n\
             \x20 rooms: []\n",
        );
        assert_eq!(synapse.id, "irc");
        assert_eq!(synapse.sender_localpart, "_irc_bot");
        assert!(synapse.rate_limited, "the spec's default: rate-limited");
        assert!(!synapse.receive_ephemeral);
        assert!(synapse.namespaces.users[0].exclusive);
        assert!(!synapse.namespaces.aliases[0].exclusive);
        assert!(synapse.namespaces.rooms.is_empty());

        // heisenbridge and hand-written files: a single-quoted regex, an
        // explicit `~` URL, no namespaces at all, and the stable names.
        let heisenbridge = parse_one(
            "id: heisenbridge\n\
             url: ~\n\
             as_token: 'abc'\n\
             hs_token: 'def'\n\
             sender_localpart: heisenbridge\n\
             receive_ephemeral: true\n\
             device_management: false\n",
        );
        assert_eq!(heisenbridge.url, None);
        assert!(heisenbridge.receive_ephemeral);
        assert!(heisenbridge.namespaces.users.is_empty());
        let quoted = parse_one(
            "id: q\nas_token: a\nhs_token: h\nsender_localpart: q\n\
             namespaces: {users: [{regex: '@q_.*:example\\.org', exclusive: true}]}\n",
        );
        assert_eq!(quoted.namespaces.users[0].regex, "@q_.*:example\\.org");

        // lk-jwt-service and MSC4512 proxies, under the unstable names, with
        // an anchor and alias in the namespace list.
        let proxy = parse_one(
            "id: lk\n\
             as_token: lk_as\n\
             hs_token: lk_hs\n\
             sender_localpart: lk\n\
             io.element.msc4502.scopes:\n\
             \x20 - urn:matrix:client:io.element.msc4502:rooms:is_joined\n\
             io.element.msc4512.proxy_prefix: /_matrix/client/unstable/lk/\n\
             io.element.msc4512.proxy_url: https://lk.example.org/\n\
             namespaces:\n\
             \x20 users:\n\
             \x20   - &lk {exclusive: true, regex: '@lk:example\\.org'}\n\
             \x20 aliases:\n\
             \x20   - *lk\n",
        );
        assert!(proxy.may_look_up_membership());
        assert_eq!(
            proxy.proxy(),
            Some(("_matrix/client/unstable/lk", "https://lk.example.org"))
        );
        assert_eq!(proxy.namespaces.aliases[0].regex, "@lk:example\\.org");

        // A token that YAML would read as a number is still the string the
        // operator wrote, as it was before.
        let numeric = parse_one("id: n\nas_token: 12345\nhs_token: 0x1F\nsender_localpart: n\n");
        assert_eq!(numeric.as_token, "12345");
        assert_eq!(numeric.hs_token, "0x1F");

        // A flow sequence whose entries sit left of their key, which libyaml
        // never minded and hand-edited files do contain.
        let flow = parse_one(
            "id: f\nas_token: a\nhs_token: h\nsender_localpart: f\n\
             namespaces:\n  users: [\n{regex: '@f_.*', exclusive: true}\n  ]\n",
        );
        assert_eq!(flow.namespaces.users[0].regex, "@f_.*");
    }

    // The other half of keeping the surface: what failed to load before the
    // swap still fails, so a file that was refused at startup cannot start
    // being read as something its author did not write.
    #[test]
    fn registration_files_that_never_parsed_still_refuse_to_load() {
        let base = "id: x\nas_token: a\nhs_token: h\nsender_localpart: x\n";
        let refused = [
            ("an empty file", String::new()),
            (
                "a missing as_token",
                "id: x\nhs_token: h\nsender_localpart: x\n".to_owned(),
            ),
            (
                "a sequence for a token",
                "id: x\nas_token: [a]\nhs_token: h\nsender_localpart: x\n".to_owned(),
            ),
            ("a duplicate key", format!("{base}as_token: b\n")),
            (
                "YAML 1.1's `yes` for a boolean",
                format!("{base}rate_limited: yes\n"),
            ),
            (
                "YAML 1.1's `on` for exclusive",
                format!("{base}namespaces:\n  users:\n    - {{regex: '@x_.*', exclusive: on}}\n"),
            ),
            (
                "a token only a `<<` merge key would supply",
                "defaults: &defaults {hs_token: h}\nid: x\nas_token: a\nsender_localpart: x\n\
                 <<: *defaults\n"
                    .to_owned(),
            ),
            ("two documents", format!("{base}---\n{base}")),
            (
                "a tab for indentation",
                format!("{base}namespaces:\n\tusers: []\n"),
            ),
            (
                "an unclosed flow sequence",
                "id: x\nas_token: [not, a, string".to_owned(),
            ),
        ];
        for (what, yaml) in refused {
            assert!(
                matches!(load_one(&yaml), Err(AppserviceError::Invalid(..))),
                "{what} must not load:\n{yaml}"
            );
        }
    }

    /// A pass that finds a service busy spends the wake that started it, so
    /// the service's answer asks for another. Without that, what came while
    /// a request was out waited for the tick.
    #[tokio::test]
    async fn an_answer_after_news_that_found_the_service_busy_asks_for_a_pass() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = Arc::new(FjallStore::open(dir.path().join("data")).unwrap());
        let appservices = Arc::new(
            load_one(
                "id: b\nurl: http://127.0.0.1:9\nas_token: a\nhs_token: h\nsender_localpart: bot\n",
            )
            .unwrap(),
        );
        let rooms = Arc::new(Rooms::new(Arc::clone(&store), "example.org"));
        let typing = Arc::new(crate::typing::Typing::new());
        let devices = Arc::new(crate::devices::Devices::new(Arc::clone(&store)));
        let metrics = Arc::new(crate::metrics::Metrics::new());
        let handles = PushHandles {
            store: Arc::downgrade(&store),
            appservices: Arc::downgrade(&appservices),
            rooms: Arc::downgrade(&rooms),
            typing: Arc::downgrade(&typing),
            devices: Arc::downgrade(&devices),
            metrics: Arc::downgrade(&metrics),
        };
        let sources = PushSources {
            store: &store,
            devices: &devices,
            rooms: &rooms,
            typing: &typing,
            server_name: "example.org",
        };
        let push = || PendingPush {
            txn_id: "s1-1".to_owned(),
            events: vec![serde_json::json!({})],
            ephemeral: Vec::new(),
            device_lists_changed: Vec::new(),
            otk_counts: Value::Null,
            fallback_keys: Value::Null,
            to_device: Vec::new(),
            to_device_keys: Vec::new(),
            advance_to: 1,
            cut_short: false,
        };
        let service = &appservices.all()[0];
        let base = Duration::from_secs(60);
        let mut owed = Owed::default();

        owed.in_flight.insert("b".to_owned());
        let quiet = owed.answered(&handles, service, push(), Ok(()), base);
        assert_eq!(quiet, Some(Next::Tick), "nothing came meanwhile");

        owed.in_flight.insert("b".to_owned());
        assert!(owed.due(&sources, &appservices).is_empty(), "one at a time");
        let refused = owed.answered(&handles, service, push(), Err(String::new()), base);
        assert_eq!(refused, Some(Next::Tick), "a refusal waits its backoff");
        assert!(!owed.free(service));
        assert!(owed.due(&sources, &appservices).is_empty(), "backing off");

        owed.in_flight.insert("b".to_owned());
        let answered = owed.answered(&handles, service, push(), Ok(()), base);
        assert_eq!(answered, Some(Next::Soon), "the pass left it out");
        assert!(owed.free(service));
        owed.due(&sources, &appservices);
        assert!(owed.passed_over.is_empty(), "looked at now");
    }
}

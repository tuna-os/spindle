//! The Spindle homeserver's HTTP surface.
//!
//! What this crate is careful about, beyond wiring: **it does not advertise
//! anything it has not implemented.** See [`surface`] — the list of spec
//! versions and features `/versions` reports is derived from the same route
//! table that builds the router, so claiming something unbuilt is a
//! compile-or-test failure rather than a documentation drift.

/// The version this binary reports: to clients and peers, in the metrics
/// and traces, and as `spindle --version`.
///
/// A release build is given its tag in `SPINDLE_VERSION`. The crate version
/// does not follow the tags, so without it every release would call itself
/// the same thing, and nobody could tell a patched server from the outside.
/// Any other build says that it is not a release.
pub const VERSION: &str = match option_env!("SPINDLE_VERSION") {
    // `docker build` sets the variable to nothing when it is not given.
    Some(version) if !version.is_empty() => version,
    _ => concat!(env!("CARGO_PKG_VERSION"), "-dev"),
};

pub mod account;
pub mod account_data;
pub mod account_data_routes;
pub mod account_routes;
pub mod accounts;
pub mod admin;
pub mod admin_federation;
pub mod admin_media;
pub mod admin_tasks;
pub mod admin_ui;
pub mod appservice_proxy;
pub mod appservice_routes;
pub mod appservices;
pub mod auth;
pub mod authorize;
pub mod backup_stream;
pub mod backups;
pub mod blobs;
pub mod blocking;
pub mod branding;
pub mod captcha;
pub mod client_addr;
mod compress;
pub mod config;
pub mod dehydrated;
pub mod delayed;
pub mod delayed_routes;
pub mod delegated;
pub mod device_changes;
pub mod device_routes;
pub mod devices;
pub mod directory;
pub mod directory_routes;
pub mod discovery_routes;
pub mod disk_watchdog;
pub mod e2ee_federation;
pub mod email;
pub mod errors;
pub mod federation;
pub mod federation_routes;
pub mod filters;
#[cfg(feature = "hub-mode")]
pub mod hub;
pub mod import;
pub mod inbound;
pub mod keys_routes;
pub mod livekit;
mod login_hint;
pub mod mas;
pub mod media;
pub mod media_routes;
pub mod metrics;
pub mod moderation_routes;
pub mod netguard;
pub mod oidc;
pub mod openid;
pub mod policy;
pub use spindle_store::position_index;
pub mod presence;
pub mod presence_routes;
pub mod previews;
pub mod profile_routes;
pub mod profiles;
pub mod push;
mod push_badge;
pub mod push_routes;
pub mod push_rules;
pub mod pushers;
pub mod ratelimit;
pub mod reauth;
pub mod receipts;
pub mod recovery;
pub mod registration_stages;
pub mod registration_terms;
pub mod registration_tokens;
pub mod remote_space;
pub mod rendezvous;
pub mod room_routes;
pub mod rooms;
pub mod routes;
pub mod s3;
pub mod search_index;
pub mod secrets;
pub mod server_acl;
pub mod server_notices;
pub mod shared_secret_registration;
pub mod signing;
pub mod sliding;
mod staggered;
pub mod state_res;
pub mod state_res_v1;
pub mod stream;
pub mod surface;
pub mod sync_routes;
pub mod telemetry;
pub mod thirdparty_routes;
pub mod threepid;
pub mod timeline_routes;
pub mod tokens;
pub mod txn_replay;
pub mod typing;
pub mod upstream;
pub mod user_ids;
pub mod voip_routes;
pub mod wakes;
pub mod web;
pub mod write_watchdog;

use std::sync::Arc;

use axum::Router;
use spindle_store::FjallStore;

pub use config::{Config, ConfigError};

/// Everything a handler needs.
#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub store: Arc<FjallStore>,
    pub limiter: Arc<ratelimit::RateLimiter>,
    pub key: Arc<signing::ServerKey>,
    pub rooms: Arc<rooms::Rooms>,
    pub typing: Arc<typing::Typing>,
    /// Sliding-sync connections (MSC4186): in memory, with a copy in the
    /// store that a restart resumes from. `sliding.rs` says how.
    pub sliding: Arc<sliding::Connections>,
    pub account_data: Arc<account_data::AccountData>,
    pub directory: Arc<directory::Directory>,
    pub filters: Arc<filters::Filters>,
    pub pushers: Arc<pushers::Pushers>,
    pub media: Arc<media::Media>,
    pub devices: Arc<devices::Devices>,
    pub backups: Arc<backups::Backups>,
    pub presence: Arc<presence::Presence>,
    pub previews: Arc<previews::Previews>,
    pub profiles: Arc<profiles::Profiles>,
    pub appservices: Arc<appservices::Appservices>,
    /// Present exactly when MSC3861 delegation is configured; its
    /// absence is what "local auth" means everywhere else.
    pub delegated: Option<Arc<delegated::Delegated>>,
    /// Present exactly when the built-in OIDC provider is configured
    /// (#159): this server is then its own MSC3861 issuer.
    pub oidc: Option<Arc<oidc::BuiltinOidc>>,
    /// Present exactly when upstream identity providers are configured
    /// (#610): sign-in delegated to them, accounts linked here.
    pub upstream: Option<Arc<upstream::Upstream>>,
    /// The changes waiting for a new sign-in at an upstream provider, when
    /// passwords are off (#1272).
    pub reauth: Arc<reauth::Sessions>,
    /// The loaded `[branding]` section; `None` leaves the built-in pages
    /// as they are.
    pub branding: Option<Arc<branding::Branding>>,
    pub federation: Arc<federation::Federation>,
    /// The one registry every counter in this server records into, and
    /// the one `/metrics` renders.
    pub metrics: Arc<metrics::Metrics>,
    pub delayed: Arc<delayed::Delayed>,
    /// The push gateway client, and the judgement on which gateways it
    /// reaches; `set_pusher` asks it before storing a URL.
    pub push: Arc<push::Gateway>,
    /// The CAPTCHA check, when `[registration.captcha]` is set.
    pub captcha: Option<Arc<captcha::Verifier>>,
    /// Single-use challenges for Synapse-compatible shared-secret account
    /// creation. Process-local because a restart invalidates them.
    pub registration_nonces: Arc<shared_secret_registration::RegistrationNonces>,
    pub rendezvous: Arc<rendezvous::Rendezvous>,
    /// One dependency recovery per room at a time, and the peers resting
    /// after a 429, and the turns inbound transactions take at room work
    /// (`inbound::recovery`).
    pub recovery: Arc<inbound::RecoveryGate>,
    /// The turns that long reads take on the blocking pool (`blocking`).
    pub reads: blocking::ReadTurns,
    pub transactions: Arc<policy::TransactionLocks>,
    /// The background fill of recorded federation gaps, which a client
    /// paging into one wakes (`inbound::backfill`).
    pub backfill: Arc<inbound::GapBackfill>,
    /// Where the built-in provider's mail goes (#608): the SMTP relay
    /// `[email]` names, or what a test supplied. Absent, nothing is mailed
    /// and the pages that would need it are not offered.
    pub mailer: Option<Arc<dyn email::Mailer>>,
    /// The SFU sidecar supervisor: the local model's child process, watched
    /// and restarted. Present in every state — the remote model and the
    /// unconfigured server simply report through it rather than spawn.
    pub sfu: Arc<livekit::SfuSupervisor>,
    /// The built-in `LiveKit` minter's process state: its client for the
    /// SFU's room API, and the servers recently unreachable when asked to
    /// confirm an `OpenID` token.
    pub minter: Arc<livekit::Minter>,
    /// MSC3995 hub mode's process state (#22): who answered the capability
    /// probe, how far each hubbed room's attestations have gone, counters.
    #[cfg(feature = "hub-mode")]
    pub hub: Arc<hub::Hub>,
}

impl AppState {
    /// Whether a local password can sign anyone in or change anything:
    /// `[auth] password_login`.
    #[must_use]
    pub fn password_login_enabled(&self) -> bool {
        self.config.auth.password_login
    }

    /// The shared refusal of every client API path that takes, sets or
    /// recovers a password.
    pub(crate) fn require_password_login(&self) -> Result<(), errors::MatrixError> {
        if self.password_login_enabled() {
            Ok(())
        } else {
            Err(errors::MatrixError::password_login_disabled())
        }
    }
}

/// Why the application cannot be built. Both are startup-fatal on purpose:
/// a server without a signing key cannot create a single valid event, and a
/// preview allow-list that failed to parse must not fail *open*.
#[derive(Debug)]
pub enum AppError {
    Signing(signing::SigningError),
    PreviewConfig(String),
    FederationConfig(String),
    PushConfig(String),
    Captcha(String),
    Appservice(String),
    Email(String),
    Upstream(String),
    Branding(String),
    /// The store could not be read to resume the stream (#815).
    Store(String),
}

impl std::fmt::Display for AppError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Signing(error) => write!(formatter, "signing key: {error}"),
            Self::PreviewConfig(why) => write!(formatter, "preview config: {why}"),
            Self::FederationConfig(why) => write!(formatter, "federation config: {why}"),
            Self::PushConfig(why) => write!(formatter, "push config: {why}"),
            Self::Captcha(why) => write!(formatter, "captcha: {why}"),
            Self::Branding(why) => write!(formatter, "{why}"),
            Self::Appservice(why) => write!(formatter, "appservice registration: {why}"),
            Self::Email(why) => write!(formatter, "email: {why}"),
            Self::Upstream(why) => write!(formatter, "upstream identity provider: {why}"),
            Self::Store(why) => write!(formatter, "store: {why}"),
        }
    }
}

impl std::error::Error for AppError {}

/// The blob backend a config asks for.
///
/// Shared with the offline commands rather than inlined in [`app`]: a
/// media audit run from the CLI has to look in exactly the place the
/// server would, and a second copy of this `match` is a second chance to
/// point one of them at the wrong directory.
#[must_use]
pub fn blobs_for(config: &Config) -> blobs::Blobs {
    match &config.storage.s3 {
        Some(s3) => blobs::Blobs::S3(s3::S3Client::new(
            s3.endpoint.clone(),
            s3.bucket.clone(),
            s3.region.clone(),
            s3.access_key_id.clone(),
            s3.secret_access_key.clone(),
        )),
        None => blobs::Blobs::Local {
            root: config.storage.path.join("media"),
        },
    }
}

/// Build the HTTP application.
///
/// # Errors
///
/// Returns [`AppError`] if the server's signing key can be neither loaded
/// nor created, or if the preview allow-list does not parse. Fatal rather
/// than degraded in both cases — see [`AppError`].
pub fn app(config: Config, store: Arc<FjallStore>) -> Result<Router, AppError> {
    app_with_metrics(config, store, Arc::new(metrics::Metrics::new()))
}

/// [`app`], recording into `metrics` -- the handle `main` serves on the
/// scrape listener, and a test reads its assertions from.
///
/// # Errors
///
/// As [`app`].
pub fn app_with_metrics(
    config: Config,
    store: Arc<FjallStore>,
    metrics: Arc<metrics::Metrics>,
) -> Result<Router, AppError> {
    let state = app_state(config, store, metrics)?;
    spawn_delivery_loops(&state);
    Ok(routes::router(state))
}

/// [`app_with_metrics`], also handing back the state the router serves,
/// for tests that need to reach behind the HTTP surface -- to hold a
/// room's lock, or ask which rooms are resident.
///
/// # Errors
///
/// As [`app`].
#[doc(hidden)]
pub fn app_with_state(
    config: Config,
    store: Arc<FjallStore>,
    metrics: Arc<metrics::Metrics>,
) -> Result<(Router, AppState), AppError> {
    let state = app_state(config, store, metrics)?;
    spawn_delivery_loops(&state);
    Ok((routes::router(state.clone()), state))
}

/// [`app_with_metrics`], plus the startup warm-up `[storage]
/// warm_concurrency` asks for: what the server binary runs.
///
/// Separate so that a test building an app gets exactly the rooms it
/// touched resident and no background loads racing its assertions.
///
/// # Errors
///
/// As [`app`].
pub fn app_warming(
    config: Config,
    store: Arc<FjallStore>,
    metrics: Arc<metrics::Metrics>,
) -> Result<Router, AppError> {
    let concurrency = config.storage.warm_concurrency;
    let state = app_state(config, store, metrics)?;
    spawn_delivery_loops(&state);
    spawn_room_warmup(&state.rooms, &state.metrics, concurrency);
    Ok(routes::router(state))
}

/// Load every room a local user is joined to in the background, newest
/// activity first, `concurrency` at a time, on the blocking pool (#614).
///
/// Readiness does not wait for this. A room of a million events takes
/// minutes to load on the hardware this runs on, and a readiness gate
/// on it would hold a single-replica deployment out of service for all
/// of them -- an outage to avoid a slow first request. Requests for a
/// room the warm-up has not reached yet still work: they load it
/// themselves, off the async workers, and the warm-up skips it.
/// `spindle_room_warmup_pending` says how far it has got.
///
/// Holds the rooms weakly between loads, so a shutdown is held up by at
/// most the loads already in progress.
pub fn spawn_room_warmup(
    rooms: &Arc<rooms::Rooms>,
    metrics: &Arc<metrics::Metrics>,
    concurrency: usize,
) {
    if concurrency == 0 || tokio::runtime::Handle::try_current().is_err() {
        return;
    }
    let rooms = Arc::downgrade(rooms);
    let metrics = Arc::clone(metrics);
    tokio::spawn(async move {
        let started = std::time::Instant::now();
        let candidates = {
            let rooms = rooms.clone();
            tokio::task::spawn_blocking(move || {
                rooms
                    .upgrade()
                    .map_or_else(|| Ok(Vec::new()), |rooms| rooms.warm_candidates())
            })
            .await
        };
        let candidates = match candidates {
            Ok(Ok(candidates)) => candidates,
            Ok(Err(error)) => {
                tracing::warn!("room warm-up cannot list rooms: {error}");
                return;
            }
            Err(error) => {
                tracing::warn!("room warm-up failed: {error}");
                return;
            }
        };
        let total = candidates.len();
        metrics.set_warmup_pending(total as u64);
        tracing::info!(rooms = total, concurrency, "warming rooms");
        let queue = Arc::new(std::sync::Mutex::new(
            candidates
                .into_iter()
                .collect::<std::collections::VecDeque<_>>(),
        ));
        let workers: Vec<_> = (0..concurrency.min(total.max(1)))
            .map(|_| {
                let queue = Arc::clone(&queue);
                let rooms = rooms.clone();
                let metrics = Arc::clone(&metrics);
                tokio::task::spawn_blocking(move || warm_from(&queue, &rooms, &metrics))
            })
            .collect();
        for worker in workers {
            let _ = worker.await;
        }
        tracing::info!(
            rooms = total,
            elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            "room warm-up finished"
        );
    });
}

/// One warm-up worker: load rooms off the shared queue until it is empty
/// or the server is gone.
fn warm_from(
    queue: &std::sync::Mutex<std::collections::VecDeque<String>>,
    rooms: &std::sync::Weak<rooms::Rooms>,
    metrics: &metrics::Metrics,
) {
    loop {
        let Some(room_id) = queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pop_front()
        else {
            return;
        };
        let Some(rooms) = rooms.upgrade() else {
            return;
        };
        let _in_flight = metrics.blocking_started(metrics::BlockingTask::RoomWarmup);
        match rooms.warm(&room_id) {
            Ok(()) => metrics.warmup_loaded(),
            Err(error) => {
                tracing::warn!(room = room_id, "room warm-up cannot load: {error}");
                metrics.warmup_failed();
            }
        }
    }
}

/// The federation client `[federation]` describes.
fn federation_client(
    config: &Config,
    store: &Arc<FjallStore>,
    key: &Arc<signing::ServerKey>,
    metrics: &Arc<metrics::Metrics>,
) -> Result<Arc<federation::Federation>, AppError> {
    let client = federation::Federation::new(
        Arc::clone(store),
        config.server.name.clone(),
        Arc::clone(key),
        config.federation.insecure_http,
        &config.federation.allow_internal,
    )
    .and_then(|client| client.with_trusted_key_servers(&config.federation.trusted_key_servers()))
    .map_err(|error| AppError::FederationConfig(error.to_string()))?;
    let client = client
        .with_server_lists(&config.federation.allow, &config.federation.deny)
        .map_err(|error| AppError::FederationConfig(error.to_string()))?;
    Ok(Arc::new(
        client
            .with_peers(&config.federation.peers)
            .with_enabled(config.federation.enabled)
            .with_metrics(Arc::clone(metrics))
            .with_key_fetch_budget(config.ratelimit.key_fetches, config.ratelimit.enabled),
    ))
}

/// Everything a handler needs, built from configuration.
#[allow(
    clippy::too_many_lines,
    reason = "one construction of the shared state, a field per subsystem"
)]
fn app_state(
    config: Config,
    store: Arc<FjallStore>,
    metrics: Arc<metrics::Metrics>,
) -> Result<AppState, AppError> {
    let mailer = match &config.email {
        Some(email) => Some(Arc::new(
            email::SmtpMailer::new(email, &config.server.name).map_err(AppError::Email)?,
        ) as Arc<dyn email::Mailer>),
        None => None,
    };
    app_state_with(config, store, metrics, mailer)
}

/// [`app_with_metrics`], with the mail transport supplied rather than
/// built from `[email]` — a test's [`email::MemoryMailer`], typically.
/// The pages that send mail are offered whenever a mailer is present.
///
/// # Errors
///
/// As [`app`].
pub fn app_with_mailer(
    config: Config,
    store: Arc<FjallStore>,
    metrics: Arc<metrics::Metrics>,
    mailer: Arc<dyn email::Mailer>,
) -> Result<Router, AppError> {
    let state = app_state_with(config, store, metrics, Some(mailer))?;
    spawn_delivery_loops(&state);
    Ok(routes::router(state))
}

/// The rooms of a store, refusing to start when it cannot be read to find
/// where the stream resumes (#815).
fn open_rooms(
    config: &Config,
    store: &Arc<FjallStore>,
    metrics: &Arc<metrics::Metrics>,
) -> Result<Arc<rooms::Rooms>, AppError> {
    let rooms = rooms::Rooms::try_with_metrics(
        Arc::clone(store),
        config.server.name.clone(),
        Arc::clone(metrics),
    )
    .map_err(|error| AppError::Store(error.to_string()))?;
    rooms.set_max_resident_rooms(config.storage.max_resident_rooms);
    rooms.set_log_tail_window(config.storage.log_tail_window);
    rooms.set_search_index(config.search.index);
    rooms.set_forget_on_leave(config.rooms.forget_on_leave);
    Ok(Arc::new(rooms))
}

fn captcha_for(config: &Config) -> Result<Option<Arc<captcha::Verifier>>, AppError> {
    config
        .registration
        .captcha
        .as_ref()
        .map(captcha::Verifier::new)
        .transpose()
        .map(|verifier| verifier.map(Arc::new))
        .map_err(AppError::Captcha)
}

fn app_state_with(
    config: Config,
    store: Arc<FjallStore>,
    metrics: Arc<metrics::Metrics>,
    mailer: Option<Arc<dyn email::Mailer>>,
) -> Result<AppState, AppError> {
    passwords::configure(&config.limits);
    // Before the first write. A sync takes as long as the disk does, and on
    // two cores two of them at once left nobody to serve anything else.
    store.run_waits_in(blocking::disk_wait);
    let key =
        Arc::new(signing::ServerKey::load_or_create(store.as_ref()).map_err(AppError::Signing)?);
    let rooms = open_rooms(&config, &store, &metrics)?;
    let limiter = Arc::new(ratelimit::RateLimiter::with_enabled(
        config.ratelimit.enabled,
    ));
    let store_for_filters = Arc::clone(&store);
    let store_for_devices = Arc::clone(&store);
    let presence = presence_for(&config, &store);
    let store_for_backups = Arc::clone(&store);
    let account_data = Arc::new(account_data::AccountData::new(Arc::clone(&store)));
    let media = Arc::new(
        media::Media::new(Arc::clone(&store), blobs_for(&config), &config.server.name)
            .with_max_upload_bytes(config.media.max_upload_bytes)
            .with_quota_bytes(config.media.max_bytes_per_user)
            .with_max_thumbnail_pixels(config.media.max_thumbnail_pixels)
            .with_remote_cache_cap(Some(config.media.remote_cache_max_bytes)),
    );
    let directory = Arc::new(directory::Directory::new(
        Arc::clone(&store),
        config.server.name.clone(),
    ));
    let profiles = Arc::new(profiles::Profiles::new(Arc::clone(&store)));
    let appservices = Arc::new(
        appservices::Appservices::load(&config.appservices.registrations)
            .map_err(|error| AppError::Appservice(error.to_string()))?,
    );
    let previews = Arc::new(
        previews::Previews::new(
            Arc::clone(&store),
            Arc::clone(&media),
            &config.previews.allow_private,
        )
        .map(|previews| previews.with_cache_cap(config.media.preview_cache_max_bytes))
        .map_err(|error| AppError::PreviewConfig(error.to_string()))?,
    );
    let federation = federation_client(&config, &store, &key, &metrics)?;
    rooms.set_policy_federation(&federation);
    let delegated = config
        .auth
        .delegated
        .clone()
        .map(|delegated| Arc::new(delegated::Delegated::new(delegated)));
    let oidc_provider = config
        .auth
        .builtin_oidc
        .then(|| Arc::new(oidc::BuiltinOidc::new()));
    let upstream = upstream_for(&config)?;
    let push =
        Arc::new(push::Gateway::new(&config.push.allow_internal).map_err(AppError::PushConfig)?);
    let captcha = captcha_for(&config)?;
    let delayed = delayed_for(&config, &store);
    let failure_ttl = std::time::Duration::from_secs(config.federation.dependency_failure_ttl_secs);
    let config_for_sfu = config.clone();
    let store_for_sfu = Arc::clone(&store);
    let state = AppState {
        transactions: Arc::new(policy::TransactionLocks::default()),
        branding: branding_for(&config)?,
        config: Arc::new(config),
        store,
        limiter,
        key,
        rooms,
        typing: Arc::new(typing::Typing::new()),
        sliding: sliding::Connections::start(&store_for_sfu).map_err(AppError::Store)?,
        account_data,
        directory,
        filters: Arc::new(filters::Filters::new(Arc::clone(&store_for_filters))),
        pushers: Arc::new(pushers::Pushers::new(Arc::clone(&store_for_filters))),
        media,
        devices: Arc::new(devices::Devices::new(store_for_devices)),
        backups: Arc::new(backups::Backups::new(store_for_backups)),
        presence,
        previews,
        profiles,
        appservices,
        delegated,
        oidc: oidc_provider,
        upstream,
        reauth: Arc::default(),
        federation,
        delayed,
        push,
        captcha,
        registration_nonces: Arc::new(shared_secret_registration::RegistrationNonces::new()),
        rendezvous: Arc::new(rendezvous::Rendezvous::new()),
        recovery: Arc::new(inbound::RecoveryGate::new(failure_ttl)),
        reads: blocking::ReadTurns::new(Arc::clone(&metrics)),
        backfill: Arc::new(inbound::GapBackfill::new()),
        metrics,
        mailer,
        sfu: livekit::SfuSupervisor::new(config_for_sfu, store_for_sfu),
        minter: livekit::Minter::new(),
        #[cfg(feature = "hub-mode")]
        hub: Arc::new(hub::Hub::new()),
    };
    probe_resident_rooms(&state);
    Ok(state)
}

/// The `[[auth.upstream_oidc]]` providers; `None` without any.
fn upstream_for(config: &Config) -> Result<Option<Arc<upstream::Upstream>>, AppError> {
    Ok(upstream::Upstream::new(&config.auth.upstream_oidc)
        .map_err(AppError::Upstream)?
        .map(Arc::new))
}

/// The `[branding]` files, read once; `None` leaves the pages as shipped.
fn branding_for(config: &Config) -> Result<Option<Arc<branding::Branding>>, AppError> {
    let loaded = config.branding.as_ref().map(branding::Branding::load);
    Ok(loaded
        .transpose()
        .map_err(AppError::Branding)?
        .map(Arc::new))
}

/// Resident rooms are counted at scrape time, from the registry itself,
/// rather than kept as a counter every admission path would have to
/// remember to move. Weakly, so the registry never outlives the server.
fn probe_resident_rooms(state: &AppState) {
    let resident = Arc::downgrade(&state.rooms);
    state
        .metrics
        .set_resident_rooms_probe(move || resident.upgrade()?.resident_count());
}

/// The delayed-event store (MSC4140), capped as `[delayed_events]` says.
fn delayed_for(config: &Config, store: &Arc<FjallStore>) -> Arc<delayed::Delayed> {
    let caps = &config.delayed_events;
    Arc::new(
        delayed::Delayed::with_limits(Arc::clone(store), caps.max_delay_ms, caps.max_per_room)
            .with_user_cap(caps.max_per_user),
    )
}

/// The presence store, switched as `[presence] enabled` says.
fn presence_for(config: &Config, store: &Arc<FjallStore>) -> Arc<presence::Presence> {
    Arc::new(presence::Presence::new(
        Arc::clone(store),
        config.presence.enabled,
        config.server.name.clone(),
    ))
}

/// The delivery loops that run for the life of the process. Spawned only
/// when a runtime is running — which is every real caller; a build
/// outside one gets a router that serves but never sends, and the
/// absence of a runtime is that caller's own statement of intent.
///
/// Each loop holds what it reads weakly and ends once the router is
/// gone, so the last reference to the store is never the one a loop
/// holds. A runtime tears its tasks down as it shuts down, and a task
/// dropped that way is the wrong place for the store to close: fjall's
/// close joins its worker threads, and #292 caught it waiting forever
/// there. With the loops holding only weak references the store closes
/// where its last owner is dropped -- the router, on the thread that
/// served it -- and the loops notice on their next pass and return.
///
/// The same holds inside a pass: a loop upgrades to read and to write,
/// never across a request in flight, so a cancellation mid-send finds
/// nothing to drop either. `delivery_loops.rs` pins both -- the router
/// dropped while every loop is idle, and while each is mid-request.
///
/// `docs/delivery-loops.md` states what each sending loop reads, writes
/// and promises.
///
/// The delayed-event fire loop, on its own spawn: it needs the server
/// name as well as the stores, to judge a sender's standing when an
/// event comes due.
fn spawn_delayed_loop(state: &AppState) {
    tokio::spawn(delayed::fire_loop(
        Arc::downgrade(&state.delayed),
        Arc::downgrade(&state.rooms),
        Arc::downgrade(&state.key),
        state.config.server.name.clone(),
        std::time::Duration::from_millis(100),
    ));
}

fn spawn_delivery_loops(state: &AppState) {
    if tokio::runtime::Handle::try_current().is_err() {
        return;
    }
    // Cached remote media past its retention is removed, hourly (#828).
    if let Some(days) = state.config.media.remote_retention_days {
        tokio::spawn(media::retention_loop(
            Arc::downgrade(&state.media),
            days,
            std::time::Duration::from_secs(60 * 60),
        ));
    }
    // Presence's clock -- idle, stopped syncing, a peer gone quiet -- at
    // Synapse's cadence. A pass reads only the users not already offline.
    if state.presence.enabled() {
        tokio::spawn(presence::sweep_loop(
            Arc::downgrade(&state.presence),
            Arc::downgrade(&state.rooms),
            Arc::downgrade(&state.federation),
            presence::SWEEP_INTERVAL,
        ));
    }
    // A tenth of a second, the push loop's tick, so a call's departure and
    // its ring land with the same delay. It was a second until #36's
    // comparison against Synapse measured what that cost: a delay landed
    // half a second late at the median, where Synapse's timer landed it in
    // sixty milliseconds. The idle tick reads one row (#350), so ten of
    // them a second cost microseconds.
    spawn_delayed_loop(state);
    // Forks no event merges are merged with dummy events, and the census
    // behind `spindle_rooms_by_forward_extremities` is taken, once a minute
    // -- Synapse's cadence for the same job (#626).
    tokio::spawn(rooms::extremities::merge_loop(
        Arc::downgrade(&state.rooms),
        Arc::downgrade(&state.key),
        rooms::extremities::MergePolicy::of(&state.config.rooms),
        std::time::Duration::from_secs(60),
    ));
    // History retention truncates expired history on a schedule (#817).
    // Off unless `[retention] enabled`: it deletes.
    if state.config.retention.enabled {
        tokio::spawn(rooms::retention_loop(
            Arc::downgrade(&state.rooms),
            Arc::downgrade(&state.metrics),
            state.config.retention.clone(),
        ));
    }
    // Disabled federation leaves queued rows in the outbox and never starts
    // the drain that would only be refused, row by row.
    if state.config.federation.enabled {
        tokio::spawn(federation::drain_outbox(
            Arc::downgrade(&state.store),
            Arc::downgrade(&state.federation),
            state.rooms.outbox(),
            std::time::Duration::from_millis(state.config.federation.retry_base_ms),
        ));
    }
    // Recorded federation gaps fill in the background, a chunk at a time
    // (`inbound::backfill`); nothing to do with federation off.
    if state.config.federation.enabled && state.config.federation.gap_backfill {
        tokio::spawn(inbound::run_backfill(
            inbound::BackfillSources {
                rooms: Arc::downgrade(&state.rooms),
                federation: Arc::downgrade(&state.federation),
                key: Arc::downgrade(&state.key),
                metrics: Arc::downgrade(&state.metrics),
                recovery: Arc::downgrade(&state.recovery),
                backfill: Arc::downgrade(&state.backfill),
                server_name: state.config.server.name.clone(),
            },
            inbound::BackfillSettings::of(&state.config.federation),
        ));
    }
    // Rooms joined with `members_omitted` resync their full state in the
    // background (`inbound::resync`), resuming after a restart. Not tied to
    // `gap_backfill`: a partial room is unusable for its roster until this
    // runs, where an unfilled gap only lacks history.
    if state.config.federation.enabled {
        tokio::spawn(inbound::run_resync(inbound::ResyncSources {
            rooms: Arc::downgrade(&state.rooms),
            federation: Arc::downgrade(&state.federation),
            key: Arc::downgrade(&state.key),
            metrics: Arc::downgrade(&state.metrics),
            recovery: Arc::downgrade(&state.recovery),
            backfill: Arc::downgrade(&state.backfill),
            wake: state.rooms.partial_state_wake(),
            server_name: state.config.server.name.clone(),
            retry: std::time::Duration::from_millis(state.config.federation.retry_base_ms),
        }));
    }
    // Push delivery shares the outbox's retry base for the same reason
    // the appservice push does, below.
    if state.config.push.enabled {
        tokio::spawn(push::deliver_loop(
            push::Sources {
                store: Arc::downgrade(&state.store),
                rooms: Arc::downgrade(&state.rooms),
                pushers: Arc::downgrade(&state.pushers),
                account_data: Arc::downgrade(&state.account_data),
                profiles: Arc::downgrade(&state.profiles),
                gateway: Arc::downgrade(&state.push),
                metrics: Arc::downgrade(&state.metrics),
            },
            std::time::Duration::from_millis(state.config.federation.retry_base_ms),
        ));
    }
    // The appservice push shares the outbox's retry base: both are
    // at-least-once delivery loops, and one knob for "how patient is
    // this server with a peer" is one knob to explain.
    if state
        .appservices
        .all()
        .iter()
        .any(|registration| registration.url.is_some())
    {
        tokio::spawn(appservices::push_loop(
            appservices::PushHandles {
                store: Arc::downgrade(&state.store),
                appservices: Arc::downgrade(&state.appservices),
                rooms: Arc::downgrade(&state.rooms),
                typing: Arc::downgrade(&state.typing),
                devices: Arc::downgrade(&state.devices),
                metrics: Arc::downgrade(&state.metrics),
            },
            state.config.server.name.clone(),
            std::time::Duration::from_millis(state.config.federation.retry_base_ms),
        ));
    }
}

mod passwords;

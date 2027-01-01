//! The `spindle` binary.
//!
//! `main` hands the command line to `commands`, which runs the offline and
//! one-shot commands. Anything it declines starts the server.

mod commands;
mod migrate_command;
mod runtime;

use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use spindle_server::Config;
use spindle_store::FjallStore;
use tokio::net::TcpListener;
use tokio::signal;
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::util::SubscriberInitExt as _;

fn main() -> ExitCode {
    let runtime = match runtime::build() {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("spindle: cannot start the async runtime: {error}");
            return ExitCode::FAILURE;
        }
    };
    runtime.block_on(async {
        if let Some(code) = commands::dispatch().await {
            return code;
        }
        serve().await
    })
}

/// Open the configured store, logging why when it will not open.
fn open_serve_store(config: &Config) -> Option<Arc<FjallStore>> {
    match FjallStore::open_with_cache(&config.storage.path, config.storage.cache_bytes()) {
        Ok(store) => {
            tracing::info!(
                block_cache_bytes = store.cache_capacity(),
                "opened storage at {}",
                config.storage.path.display()
            );
            Some(Arc::new(store))
        }
        Err(error) => {
            tracing::error!(
                "cannot open storage at {}: {error}",
                config.storage.path.display()
            );
            None
        }
    }
}

/// Run the server itself, which is what every argument form above declines
/// to do.
async fn serve() -> ExitCode {
    let path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "spindle.toml".to_owned());

    let config = match Config::load(&path) {
        Ok(config) => config,
        Err(error) => {
            // Before logging is configured, so this goes to stderr directly.
            eprintln!("spindle: {error}");
            return ExitCode::FAILURE;
        }
    };

    let filter = config.logging.filter_directive().to_owned();
    let tracer_provider = match init_logging(&config, filter) {
        Ok(provider) => provider,
        Err(code) => return code,
    };

    // Listened for from here, before the store is opened or anything is
    // bound: a signal that arrives during startup is then kept and
    // answered by draining the moment the server is up, instead of taking
    // the default action and killing the process mid-open.
    let stop = shutdown();

    // Storage opens before the listener. A server that binds first and then
    // discovers it cannot read its own database has already accepted
    // connections it cannot answer.
    let Some(store) = open_serve_store(&config) else {
        return ExitCode::FAILURE;
    };
    let periodic_sync = apply_durability(&store, &config.storage);

    apply_disk_guard(&store, &config.storage);

    let exit_on_write_refused_secs = config.storage.exit_on_write_refused_secs;
    let bind = config.server.bind.clone();
    let name = config.server.name.clone();
    let metrics_bind = config.metrics.bind.clone();
    let federation_bind = config.federation.bind.clone();
    let federation_tls = config
        .federation
        .tls_cert
        .clone()
        .zip(config.federation.tls_key.clone());
    let listener = match TcpListener::bind(&bind).await {
        Ok(listener) => listener,
        Err(error) => {
            tracing::error!("cannot bind {bind}: {error}");
            return ExitCode::FAILURE;
        }
    };

    tracing::info!("spindle listening on {bind} as {name}");
    warn_if_proxy_unset(&bind, &config.server.trusted_proxies);
    warn_if_registration_open(&config, &bind);
    // The key is established before the listener accepts anything. A server
    // that binds and then discovers it cannot sign has already told a client it
    // was ready to take events it cannot create.
    let metrics = Arc::new(spindle_server::metrics::Metrics::new());
    let Some(app) = build_app(config, Arc::clone(&store), Arc::clone(&metrics)) else {
        return ExitCode::FAILURE;
    };
    // into_make_service_with_connect_info, so the rate limiter can see peer
    // addresses. Without it every request looks like it came from nowhere and
    // the per-source limit collapses onto one key.
    let service = app.into_make_service_with_connect_info::<std::net::SocketAddr>();

    // The scrape surface (#166), on its own listener so it is not reachable
    // wherever the client API is. Failing to bind is fatal for the same
    // reason it is for federation: a server configured to be observable
    // that silently is not will be discovered during the incident it was
    // meant to explain. Bound before the federation listener, which holds
    // the router: a failure here exits with no task left holding the store.
    if let Some(metrics_bind) = metrics_bind
        && !serve_metrics(&metrics_bind, metrics).await
    {
        return ExitCode::FAILURE;
    }

    // The federation listener is the same router over TLS: peers speak https
    // to 8448 and check the certificate against our name, so this listener
    // exists exactly when there is TLS material to answer them with. Failing
    // to bind or to load the material is fatal, not a warning — a server
    // configured to federate that silently cannot is worse than one that
    // says so and exits.
    let federation = match federation_bind {
        Some(fed_bind) => {
            match serve_federation(&fed_bind, federation_tls, &name, service.clone()).await {
                Some(listener) => Some(listener),
                None => return ExitCode::FAILURE,
            }
        }
        None => None,
    };

    // One signal drains both listeners. The main one stops accepting and
    // waits for its connections itself; the federation one is told the
    // same and joined below, so that when the store closes no task still
    // holds a copy of the router.
    let federation_handle = federation.as_ref().map(|listener| listener.handle.clone());
    let wedged = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop = stop_on_signal_or_wedge(
        stop,
        Arc::clone(&store),
        exit_on_write_refused_secs,
        Arc::clone(&wedged),
        federation_handle,
    );
    let served = axum::serve(without_delay(listener), service)
        .with_graceful_shutdown(stop)
        .await;
    if let Some(listener) = federation {
        if served.is_err() {
            listener.handle.shutdown();
        }
        if let Err(error) = listener.task.await {
            tracing::error!("federation listener did not stop cleanly: {error}");
        }
    }
    drop(periodic_sync);
    close_store(store).await;
    flush_traces(tracer_provider);
    if wedged.load(std::sync::atomic::Ordering::Acquire) {
        return ExitCode::FAILURE;
    }
    match served {
        Ok(()) => {
            tracing::info!("shut down cleanly");
            ExitCode::SUCCESS
        }
        Err(error) => {
            tracing::error!("server stopped: {error}");
            ExitCode::FAILURE
        }
    }
}

/// The graceful-shutdown future: resolves on a signal, or when the store has
/// refused writes for good (#892), since only a restart reopens it. The wedge
/// case sets `wedged` so the process exits non-zero and is restarted.
fn stop_on_signal_or_wedge(
    stop: impl Future<Output = ()>,
    store: Arc<FjallStore>,
    exit_on_write_refused_secs: u64,
    wedged: Arc<std::sync::atomic::AtomicBool>,
    federation_handle: Option<axum_server::Handle<std::net::SocketAddr>>,
) -> impl Future<Output = ()> {
    let write_refused = spindle_server::write_watchdog::write_refused_for(
        store,
        Duration::from_secs(exit_on_write_refused_secs),
        Duration::from_secs(1),
    );
    async move {
        tokio::select! {
            () = stop => {}
            () = write_refused => {
                tracing::error!(
                    "the store has refused writes for {exit_on_write_refused_secs}s and only a restart reopens it; exiting"
                );
                wedged.store(true, std::sync::atomic::Ordering::Release);
            }
        }
        if let Some(handle) = federation_handle {
            handle.graceful_shutdown(Some(Duration::from_secs(30)));
        }
    }
}

/// Install the log subscriber, and the trace exporter beside it when the
/// config names one.
///
/// The exporter is built before the subscriber so a bad OTLP environment
/// is reported and fails the start, rather than being discovered as a
/// silent absence of traces. Nothing is wired unless the config names it:
/// `docs/telemetry-guidelines.md`. The provider comes back to the caller,
/// who shuts it down last so the shutdown itself is traced.
fn init_logging(
    config: &Config,
    filter: String,
) -> Result<Option<opentelemetry_sdk::trace::SdkTracerProvider>, ExitCode> {
    let tracer_provider = match config.logging.traces {
        Some(spindle_server::config::TraceExporter::Otlp) => {
            match spindle_server::telemetry::otlp_provider() {
                Ok(provider) => Some(provider),
                Err(error) => {
                    eprintln!("spindle: cannot set up the OTLP trace exporter: {error}");
                    return Err(ExitCode::FAILURE);
                }
            }
        }
        None => None,
    };
    let traces = tracer_provider.as_ref().map(|provider| {
        use opentelemetry::trace::TracerProvider as _;
        tracing_opentelemetry::layer().with_tracer(provider.tracer("spindle"))
    });
    tracing_subscriber::registry()
        .with(tracing_subscriber::EnvFilter::new(filter))
        .with(tracing_subscriber::fmt::layer().with_target(false))
        .with(traces)
        .init();
    if tracer_provider.is_some() {
        tracing::info!("exporting traces over OTLP");
    }
    Ok(tracer_provider)
}

/// Last, so the shutdown is traced too: flush what is queued and stop the
/// export thread. The error is logged and not returned -- a collector that
/// went away must not turn a clean stop into a failed one.
fn flush_traces(provider: Option<opentelemetry_sdk::trace::SdkTracerProvider>) {
    if let Some(provider) = provider
        && let Err(error) = provider.shutdown()
    {
        tracing::warn!("trace exporter did not flush: {error}");
    }
}

/// Apply `[storage] durability` to the open store, and start the timer
/// that `relaxed` promises. The guard syncs once more when dropped, so keep
/// it until just before the store closes.
fn apply_durability(
    store: &Arc<FjallStore>,
    storage: &spindle_server::config::StorageConfig,
) -> Option<spindle_store::PeriodicSync> {
    store.set_durability(storage.durability.into());
    (storage.durability == spindle_server::config::DurabilityMode::Relaxed)
        .then(|| store.spawn_periodic_sync(Duration::from_millis(storage.relaxed_sync_interval_ms)))
}

/// Set the disk-pressure guard's levels from `[storage]` (#891) and
/// start the watcher that logs its changes of level.
///
/// The guard itself measures on every write, so a fast fill is refused
/// in real time; the thirty-second poll is only how late the operator's
/// notice of a slow one can be. The watcher holds the store weakly, so
/// it ends with the server and never keeps the store open.
fn apply_disk_guard(store: &Arc<FjallStore>, storage: &spindle_server::config::StorageConfig) {
    store.set_disk_guard(storage.disk_warn_free_bytes, storage.disk_refuse_free_bytes);
    let disk_warn_free_bytes = storage.disk_warn_free_bytes;
    let disk_refuse_free_bytes = storage.disk_refuse_free_bytes;
    tokio::spawn(spindle_server::disk_watchdog::watch_disk_pressure(
        Arc::downgrade(store),
        Duration::from_secs(30),
        move |pressure| match pressure {
            spindle_store::DiskPressure::Ok => {
                tracing::info!("disk pressure cleared: the disk holding the store has room again");
            }
            spindle_store::DiskPressure::Low { free_bytes } => {
                tracing::warn!(
                    "disk space low: {free_bytes} bytes free on the disk holding the store, \
                     under the warning level of {disk_warn_free_bytes}; writes continue, and \
                     are refused under {disk_refuse_free_bytes}"
                );
            }
            spindle_store::DiskPressure::Refusing { free_bytes } => {
                tracing::error!(
                    "disk space critical: {free_bytes} bytes free on the disk holding the \
                     store; writes are refused until space is freed, and reads continue"
                );
            }
        },
    ));
}

/// Close the store here, on the thread that opened it, once nothing else
/// holds it.
///
/// Every listener has been joined by now, so what may still hold the
/// store is a delivery loop inside one pass. The loops hold it only from
/// an upgrade to the end of a read or a write, never across an await, so
/// that pass ends within milliseconds; waiting for it keeps the close out
/// of a task the runtime is about to tear down. fjall's close joins its
/// worker threads, and #292 caught it waiting forever inside exactly such
/// a task.
async fn close_store(mut store: Arc<FjallStore>) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match Arc::try_unwrap(store) {
            Ok(store) => {
                flush_journal(&store);
                drop(store);
                tracing::info!("storage closed");
                return;
            }
            Err(shared) if Instant::now() < deadline => {
                store = shared;
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Err(shared) => {
                tracing::warn!("storage is still in use; it closes with its last holder");
                drop(shared);
                return;
            }
        }
    }
}

/// Spare the next start the replay of a long journal, which is most of the
/// time a restart takes. A failure costs that time and nothing else, so it is
/// logged and the store closes as usual.
fn flush_journal(store: &FjallStore) {
    // The shipped units allow 60 s to stop, and other supervisors 10 s.
    match store.flush_for_close(Duration::from_secs(5)) {
        Ok(true) => tracing::debug!("journal written to a segment"),
        Ok(false) => {}
        Err(error) => {
            tracing::warn!("the next start replays the journal: cannot flush it: {error}");
        }
    }
}

/// The router, or `None` with the reason logged.
fn build_app(
    config: spindle_server::Config,
    store: Arc<FjallStore>,
    metrics: Arc<spindle_server::metrics::Metrics>,
) -> Option<axum::Router> {
    match spindle_server::app_warming(config, store, metrics) {
        Ok(app) => Some(app),
        Err(error) => {
            tracing::error!("cannot build the server: {error}");
            None
        }
    }
}

/// Serve `GET /metrics` on its own listener.
async fn serve_metrics(bind: &str, metrics: Arc<spindle_server::metrics::Metrics>) -> bool {
    let listener = match TcpListener::bind(bind).await {
        Ok(listener) => listener,
        Err(error) => {
            tracing::error!("cannot bind the metrics listener {bind}: {error}");
            return false;
        }
    };
    let app = axum::Router::new().route(
        "/metrics",
        axum::routing::get(move || {
            let metrics = Arc::clone(&metrics);
            async move {
                (
                    [(
                        axum::http::header::CONTENT_TYPE,
                        "text/plain; version=0.0.4; charset=utf-8",
                    )],
                    metrics.render(),
                )
            }
        }),
    );
    tracing::info!("metrics listening on {bind}");
    tokio::spawn(async move {
        if let Err(error) = axum::serve(listener, app).await {
            tracing::error!("metrics listener stopped: {error}");
        }
    });
    true
}

/// The federation listener while it serves: the handle that tells it to
/// drain, and the task to join once it has. Joined rather than abandoned
/// because the task holds a copy of the router, and through it the store,
/// and a task the runtime tears down at exit is the wrong place for the
/// store to close (#292).
struct FederationListener {
    handle: axum_server::Handle<std::net::SocketAddr>,
    task: tokio::task::JoinHandle<()>,
}

/// Bring up the TLS federation listener, spawned beside the main service.
///
/// Returns `None` when the configuration cannot be served — missing TLS
/// material, unloadable PEM, an unparseable bind — because each of those is
/// a server that was told to federate and cannot.
async fn serve_federation(
    bind: &str,
    tls_material: Option<(std::path::PathBuf, std::path::PathBuf)>,
    name: &str,
    service: axum::extract::connect_info::IntoMakeServiceWithConnectInfo<
        axum::Router,
        std::net::SocketAddr,
    >,
) -> Option<FederationListener> {
    let Some((cert, key)) = tls_material else {
        tracing::error!("[federation] bind is set without tls_cert and tls_key");
        return None;
    };
    // The ring provider, installed explicitly: the default provider is
    // aws-lc, whose C build both bloats the image build and links a newer
    // glibc than the runtime image carries. Everything else in the tree
    // (reqwest, ruma) already speaks ring.
    #[expect(
        deprecated,
        reason = "rustls 0.23.48 deprecates ring because it has no post-quantum key exchange; \
                  the replacement is the aws-lc provider avoided above"
    )]
    let provider = rustls::crypto::ring::default_provider();
    if provider.install_default().is_err() {
        tracing::debug!("a rustls crypto provider was already installed");
    }
    let tls = match axum_server::tls_rustls::RustlsConfig::from_pem_file(&cert, &key).await {
        Ok(tls) => tls,
        Err(error) => {
            tracing::error!(
                "cannot load federation TLS material from {} and {}: {error}",
                cert.display(),
                key.display()
            );
            return None;
        }
    };
    let address: std::net::SocketAddr = match bind.parse() {
        Ok(address) => address,
        Err(error) => {
            tracing::error!("cannot parse federation bind {bind}: {error}");
            return None;
        }
    };
    tracing::info!("federation listening on {bind} as {name}");
    let handle = axum_server::Handle::new();
    let task = tokio::spawn({
        let handle = handle.clone();
        async move {
            if let Err(error) = axum_server::bind(address)
                .acceptor(federation_acceptor(tls))
                .handle(handle)
                .serve(service)
                .await
            {
                tracing::error!("federation listener stopped: {error}");
            }
        }
    });
    Some(FederationListener { handle, task })
}

/// Send each write as it is made (`TCP_NODELAY`) on every connection that
/// `listener` accepts.
///
/// Without it the kernel holds a small write back while an earlier one is
/// unacknowledged, and the client's kernel holds that acknowledgement back
/// too, for 40 ms on Linux. HTTP/2 writes an answer in several pieces, and
/// the last one often waited for that timer. The server's own buffers
/// already join what belongs together.
fn without_delay(
    listener: TcpListener,
) -> axum::serve::TapIo<TcpListener, fn(&mut tokio::net::TcpStream)> {
    axum::serve::ListenerExt::tap_io(listener, |stream| {
        if let Err(error) = stream.set_nodelay(true) {
            tracing::debug!("cannot set TCP_NODELAY on a connection: {error}");
        }
    })
}

/// [`without_delay`] and then TLS, for the federation listener.
fn federation_acceptor(
    tls: axum_server::tls_rustls::RustlsConfig,
) -> axum_server::tls_rustls::RustlsAcceptor<axum_server::accept::NoDelayAcceptor> {
    axum_server::tls_rustls::RustlsAcceptor::new(tls)
        .acceptor(axum_server::accept::NoDelayAcceptor::new())
}

/// Resolve on the first shutdown signal.
///
/// Both signals matter: a container runtime sends SIGTERM and waits, and a
/// developer sends SIGINT. Handling only one means the other kills the process
/// where it stands, which is survivable given the log's durability guarantees
/// but discards in-flight requests for no reason.
///
/// The signals are listened for from the call, not from the first poll,
/// which is later than it looks: the server polls this from a task of its
/// own once it is accepting. A signal before that would take the default
/// action; from the call on it is kept until the future is polled.
fn shutdown() -> impl Future<Output = ()> {
    #[cfg(unix)]
    let listen = |kind: signal::unix::SignalKind, name: &str| match signal::unix::signal(kind) {
        Ok(stream) => Some(stream),
        Err(error) => {
            tracing::warn!("cannot listen for {name}: {error}");
            None
        }
    };
    #[cfg(unix)]
    let interrupt = listen(signal::unix::SignalKind::interrupt(), "SIGINT");
    #[cfg(unix)]
    let terminate = listen(signal::unix::SignalKind::terminate(), "SIGTERM");

    async move {
        #[cfg(unix)]
        {
            let interrupt = async move {
                match interrupt {
                    Some(mut stream) => stream.recv().await,
                    None => std::future::pending().await,
                }
            };
            let terminate = async move {
                match terminate {
                    Some(mut stream) => stream.recv().await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                _ = interrupt => tracing::info!("interrupted, draining"),
                _ = terminate => tracing::info!("terminating, draining"),
            }
        }
        #[cfg(not(unix))]
        {
            let _ = signal::ctrl_c().await;
            tracing::info!("interrupted, draining");
        }
    }
}

fn warn_if_registration_open(config: &Config, bind: &str) {
    if !config.open_registration_exposed() {
        return;
    }
    // Recommending the token is deliberate: it is the only control that
    // lets an operator choose who joins. A CAPTCHA only slows bots, so it
    // gets its own wording and does not silence the warning.
    let advice = if config.registration.captcha.is_some() {
        "the CAPTCHA slows bots, but anyone can still register. Set [registration] \
         require_token = true to choose who joins"
    } else {
        "anyone can create accounts and use this server's storage. Set [registration] \
         require_token = true (recommended), or set [registration.captcha] to slow bots"
    };
    tracing::warn!(
        "registration is open to anyone who can reach {bind}: {advice}. A loopback bind \
         behind a proxy that limits sign-ups is also safe"
    );
}

/// A loopback listener almost always sits behind a reverse proxy, and then
/// every client's source limit is the proxy's (#831).
fn warn_if_proxy_unset(bind: &str, trusted: &[spindle_server::client_addr::TrustedProxy]) {
    let loopback = bind
        .parse::<std::net::SocketAddr>()
        .is_ok_and(|address| address.ip().is_loopback());
    if loopback && trusted.is_empty() {
        tracing::warn!(
            "listening on loopback with no [server] trusted_proxies: behind a reverse proxy \
             all clients share one source address and one login and registration limit"
        );
    }
}

#[cfg(test)]
mod tests {
    use axum::serve::Listener as _;
    use axum_server::accept::Accept as _;
    use tokio::net::TcpStream;

    use super::*;

    #[tokio::test]
    async fn a_connection_to_the_main_listener_sends_without_delay() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let mut listener = without_delay(listener);
        let _client = TcpStream::connect(address).await.unwrap();
        let (accepted, _) = listener.accept().await;
        assert!(accepted.nodelay().unwrap());
    }

    #[tokio::test]
    #[expect(deprecated, reason = "ring, as in serve_federation")]
    async fn a_connection_to_the_federation_listener_sends_without_delay() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let issued = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let tls = axum_server::tls_rustls::RustlsConfig::from_pem(
            issued.cert.pem().into_bytes(),
            issued.signing_key.serialize_pem().into_bytes(),
        )
        .await
        .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(issued.cert.der().clone()).unwrap();
        let client = tokio_rustls::TlsConnector::from(Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        ));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let connected = tokio::spawn(async move {
            client
                .connect(
                    "localhost".try_into().unwrap(),
                    TcpStream::connect(address).await.unwrap(),
                )
                .await
                .unwrap()
        });
        let (stream, _) = listener.accept().await.unwrap();
        let (accepted, _) = federation_acceptor(tls).accept(stream, ()).await.unwrap();
        assert!(accepted.get_ref().0.nodelay().unwrap());
        connected.await.unwrap();
    }
}

//! Discovery: the well-known documents, versions, capabilities, auth
//! metadata, and the health and readiness probes.

use crate::config::{Config, SupportConfig};
use crate::errors::MatrixError;
use crate::routes::rtc_transports;
use crate::{AppState, surface};
use axum::{Json, Router, extract::State, http::StatusCode, routing::get};
use serde_json::{Value, json};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/_matrix/client/versions", get(versions))
        .route("/_matrix/client/v3/capabilities", get(capabilities))
        .route("/.well-known/matrix/client", get(well_known_client))
        .route("/.well-known/matrix/support", get(well_known_support))
        .route("/_matrix/client/v1/auth_metadata", get(auth_metadata))
        // The unstable alias is load-bearing: Element Web's js-sdk asks
        // here first, and a deployment serving only the stable path
        // looks to it like a server with no delegation at all.
        .route(
            "/_matrix/client/unstable/org.matrix.msc2965/auth_metadata",
            get(auth_metadata),
        )
        .route("/.well-known/matrix/server", get(well_known_server))
        .route("/health", get(health))
        .route("/ready", get(ready))
}

/// The `/versions` body: what [`surface`] claims.
fn versions_body() -> Value {
    let mut unstable = serde_json::Map::new();
    for (feature, enabled) in surface::UNSTABLE_FEATURES {
        unstable.insert((*feature).to_owned(), json!(enabled));
    }
    json!({
        "versions": surface::spec_version_names(),
        "unstable_features": Value::Object(unstable),
    })
}

/// `GET /_matrix/client/versions`
async fn versions() -> Json<Value> {
    Json(versions_body())
}

/// The `/capabilities` body, for a caller who is a server admin or is not.
///
/// Room-version capability is omitted entirely rather than sent empty: the spec
/// treats a missing capability as "unknown, assume the default", whereas an
/// empty `available` map is a positive claim that no room version works. Until
/// rooms exist (#7) the honest thing is to say nothing, not to say none.
fn capabilities_body(
    config: &Config,
    (max_delay_ms, max_scheduled): (u64, usize),
    passwords: bool,
    is_admin: bool,
) -> Value {
    let mut capabilities = serde_json::Map::new();
    // MSC4140: both limits, which the server must enforce and so must
    // state, under the stable name and the unstable one clients read today.
    let delayed = json!({ "max_delay_ms": max_delay_ms, "max_scheduled": max_scheduled });
    capabilities.insert("m.delayed_events".to_owned(), delayed.clone());
    capabilities.insert("org.matrix.msc4140.delayed_events".to_owned(), delayed);
    if let Some(default) = surface::DEFAULT_ROOM_VERSION {
        let available: serde_json::Map<String, Value> = surface::ROOM_VERSIONS
            .iter()
            .map(|version| {
                let stability = if *version == spindle_core::STATE_DAG_V12 {
                    "unstable"
                } else {
                    "stable"
                };
                ((*version).to_owned(), json!(stability))
            })
            .collect();
        capabilities.insert(
            "m.room_versions".to_owned(),
            json!({ "default": default, "available": Value::Object(available) }),
        );
    }
    capabilities.insert(
        "m.get_login_token".to_owned(),
        json!({ "enabled": passwords }),
    );
    // The spec reads its absence as "can be changed", so only the refusal
    // has to be stated.
    if !passwords {
        capabilities.insert("m.change_password".to_owned(), json!({ "enabled": false }));
    }
    // MSC4267: a leave that also forgets is a server-wide behaviour, not
    // a per-user choice, so this is the same for every caller. The
    // capability is always present -- the MSC gives its absence the same
    // meaning as `false`, and a client should not have to guess.
    let forget = json!({ "enabled": config.rooms.forget_on_leave });
    capabilities.insert("m.forget_forced_upon_leave".to_owned(), forget.clone());
    capabilities.insert(
        "org.matrix.msc4267.forget_forced_upon_leave".to_owned(),
        forget,
    );
    // MSC4323: offered to a server admin only, as the endpoints refuse
    // everyone else, and left out when neither hold is available.
    if is_admin {
        capabilities.insert(
            "m.account_moderation".to_owned(),
            json!({ "suspend": true, "lock": true }),
        );
    }
    // MSC4452: whether the preview endpoint will answer, so a client does
    // not send URLs to an endpoint that refuses them. The same value for
    // every user, under the stable name and the unstable one.
    let preview = json!({ "enabled": config.previews.enabled });
    capabilities.insert("m.preview_url".to_owned(), preview.clone());
    capabilities.insert("io.element.msc4452.preview_url".to_owned(), preview);
    json!({ "capabilities": Value::Object(capabilities) })
}

/// `GET /_matrix/client/v3/capabilities`
async fn capabilities(
    State(state): State<AppState>,
    crate::auth::MaybeAuthenticated(identity): crate::auth::MaybeAuthenticated,
) -> Json<Value> {
    // An anonymous caller and a failed lookup both read as not an admin.
    let is_admin = identity.is_some_and(|identity| {
        crate::admin::is_server_admin(&state, &identity.user_id).unwrap_or(false)
    });
    Json(capabilities_body(
        &state.config,
        state.delayed.limits(),
        state.password_login_enabled(),
        is_admin,
    ))
}

/// How long a well-known document may be reused, in seconds.
///
/// Both documents are configuration this server publishes about itself,
/// and both are read by things that cache. Without a header the caching
/// is somebody else's default, and the defaults are long: the
/// server-server spec tells a peer with no header to assume **24 hours**
/// (capping at 48), and a browser is free to pick a heuristic of its own
/// for the client document. That is the shape of the problem #37 names --
/// an operator changes a setting, restarts, and the change is not visible
/// for a day, from a server that is already serving the new answer.
///
/// An hour is a deliberate trade rather than a spec value, because the
/// spec gives none for the client document and only a default for the
/// other. It bounds propagation to something an operator can wait out
/// while a fetch per peer per hour is nothing next to the traffic a peer
/// already sends. The spec explicitly says a peer should respect the
/// header when it is present, so this shortens the 24-hour default rather
/// than fighting it.
const WELL_KNOWN_MAX_AGE_SECONDS: u32 = 3600;

/// A well-known document, with the caching this server chose.
fn well_known(body: Value) -> ([(axum::http::HeaderName, String); 1], Json<Value>) {
    (
        [(
            axum::http::header::CACHE_CONTROL,
            format!("public, max-age={WELL_KNOWN_MAX_AGE_SECONDS}"),
        )],
        Json(body),
    )
}

/// Where a client signs in and manages its account (MSC2965), as the
/// client well-known document publishes it.
#[derive(Debug, PartialEq, Eq)]
struct AuthLinks {
    issuer: String,
    account: String,
}

impl AuthLinks {
    /// The provider this deployment delegates to. The issuer is published
    /// exactly as configured.
    fn delegated(issuer: &str) -> Self {
        Self {
            issuer: issuer.to_owned(),
            account: format!("{}/account", issuer.trim_end_matches('/')),
        }
    }

    /// The built-in provider is its own issuer, and serves its own
    /// account pages (#607).
    fn builtin(issuer_base: &str, account: String) -> Self {
        Self {
            issuer: format!("{issuer_base}/"),
            account,
        }
    }
}

/// Which provider the client document names: the delegated one wins over
/// the built-in one.
fn published_auth(delegated_issuer: Option<&str>, builtin: Option<AuthLinks>) -> Option<AuthLinks> {
    delegated_issuer.map(AuthLinks::delegated).or(builtin)
}

/// The `/.well-known/matrix/client` body.
fn client_document(base_url: &str, auth: Option<AuthLinks>, foci: Vec<Value>) -> Value {
    let mut body = json!({
        "m.homeserver": { "base_url": base_url },
    });
    // MSC2965: a deployment with a provider names its issuer here, which is
    // how a client knows to speak OIDC before it ever hits /login.
    if let Some(AuthLinks { issuer, account }) = auth {
        body["org.matrix.msc2965.authentication"] = json!({
            "issuer": issuer,
            "account": account,
        });
    }
    // MSC4143 (which absorbed MSC4158): the MatrixRTC backend, named here
    // as well as on `/rtc/transports` because a client discovers calls
    // before it has a token to ask with. Omitted entirely when nothing is
    // configured -- an empty array here would be a positive claim to have
    // no backend, where absence is "this server does not answer that".
    if !foci.is_empty() {
        body["org.matrix.msc4143.rtc_foci"] = Value::Array(foci);
    }
    body
}

/// `GET /.well-known/matrix/client`
async fn well_known_client(
    State(state): State<AppState>,
) -> ([(axum::http::HeaderName, String); 1], Json<Value>) {
    let builtin = state.oidc.is_some().then(|| {
        AuthLinks::builtin(
            &crate::oidc::issuer(&state),
            crate::account::management_uri(&state),
        )
    });
    let auth = published_auth(
        state.delegated.as_ref().map(|delegated| delegated.issuer()),
        builtin,
    );
    well_known(client_document(
        &state.config.client_base_url(),
        auth,
        rtc_transports(&state),
    ))
}

/// The `auth_metadata` refusal of a server with no provider.
fn not_delegated() -> MatrixError {
    MatrixError::new(
        StatusCode::NOT_FOUND,
        "M_UNRECOGNIZED",
        "authentication is not delegated",
    )
}

/// `GET /_matrix/client/v1/auth_metadata`
///
/// MSC2965's discovery endpoint: the provider's own `OpenID Connect`
/// metadata document, relayed. A non-delegated deployment answers 404
/// `M_UNRECOGNIZED` — the endpoint's absence is how a client learns this
/// server does its own auth.
async fn auth_metadata(State(state): State<AppState>) -> Result<Json<Value>, MatrixError> {
    if state.oidc.is_some() {
        return Ok(Json(crate::oidc::metadata(&state)));
    }
    let Some(delegated) = &state.delegated else {
        return Err(not_delegated());
    };
    Ok(Json(delegated.metadata().await?))
}

/// The `/.well-known/matrix/server` body.
fn server_document(server_name: &str) -> Value {
    json!({ "m.server": server_name })
}

/// `GET /.well-known/matrix/server`
///
/// Served so a peer resolving this server name finds the port it actually
/// listens on rather than assuming 8448.
async fn well_known_server(
    State(state): State<AppState>,
) -> ([(axum::http::HeaderName, String); 1], Json<Value>) {
    well_known(server_document(&state.config.server.name))
}

/// Liveness: the process is up.
///
/// Takes no state and no lock -- not the room registry, not a room --
/// and must stay that way: it answers whenever a worker can poll it, and
/// #614 is about making sure one always can, by keeping room work off the
/// async workers. A liveness answer that waited on the work it is meant
/// to see past would get a busy server killed.
async fn health() -> StatusCode {
    StatusCode::OK
}

/// The readiness answer, given whether the store still accepts writes.
fn readiness(accepts_writes: bool) -> StatusCode {
    if accepts_writes {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    }
}

/// Readiness: the process can serve.
///
/// Storage is open, the stream counters resumed and the signing key loaded
/// before the listener accepts anything, so by the time this can answer at
/// all the server can serve every request. It does **not** wait for the
/// startup room warm-up (`spawn_room_warmup`): a room of a million events
/// takes minutes to load, and holding a single-replica deployment out of
/// rotation for that long is an outage bought to avoid a slow first
/// request. A room not yet warm is loaded by the request that needs it,
/// off the async workers.
///
/// What it does wait on is the store: once the engine refuses a write (a
/// full disk, a failing one) it refuses every write after it, and a server
/// that answers `/sync` but fails every `/send` with a 500 is not one to
/// route clients to. A readiness probe that lies is worse than none.
///
/// Liveness stays up on purpose. The process is fine and its disk is not;
/// restarting it onto the same full disk only adds a crash loop to the page.
/// The remedy is in `docs/lifecycle.md`, under "A full disk".
async fn ready(State(state): State<AppState>) -> StatusCode {
    readiness(spindle_store::Store::accepts_writes(state.store.as_ref()))
}

/// The `/.well-known/matrix/support` body.
///
/// Unconfigured, it is a 404 rather than an empty list: the spec reads an
/// empty answer as "nobody", and "not published" is the truer thing to say.
fn support_document(support: Option<&SupportConfig>) -> Result<Value, MatrixError> {
    let Some(support) = support else {
        return Err(MatrixError::new(
            StatusCode::NOT_FOUND,
            "M_NOT_FOUND",
            "this server publishes no support contacts",
        ));
    };
    let contacts: Vec<Value> = support
        .contacts
        .iter()
        .map(|contact| {
            let mut entry = serde_json::Map::new();
            if let Some(matrix_id) = &contact.matrix_id {
                entry.insert("matrix_id".to_owned(), json!(matrix_id));
            }
            if let Some(email) = &contact.email_address {
                entry.insert("email_address".to_owned(), json!(email));
            }
            entry.insert("role".to_owned(), json!(contact.role));
            Value::Object(entry)
        })
        .collect();
    let mut body = serde_json::Map::new();
    body.insert("contacts".to_owned(), Value::Array(contacts));
    if let Some(page) = &support.support_page {
        body.insert("support_page".to_owned(), json!(page));
    }
    Ok(Value::Object(body))
}

/// `GET /.well-known/matrix/support` (spec v1.10)
///
/// Who to contact about this server.
async fn well_known_support(State(state): State<AppState>) -> Result<Json<Value>, MatrixError> {
    support_document(state.config.server.support.as_ref()).map(Json)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: (u64, usize) = (86_400_000, 7);
    const BASE_URL: &str = "https://matrix.example.org";
    const AUTHENTICATION: &str = "org.matrix.msc2965.authentication";
    const RTC_FOCI: &str = "org.matrix.msc4143.rtc_foci";

    /// A minimal configuration with `extra` after the server table's name.
    fn config(extra: &str) -> Config {
        Config::parse(&format!("[server]\nname = \"example.org\"\n{extra}")).unwrap()
    }

    fn capabilities_of(config: &Config, passwords: bool, is_admin: bool) -> Value {
        capabilities_body(config, LIMITS, passwords, is_admin)["capabilities"].clone()
    }

    fn builtin() -> AuthLinks {
        AuthLinks::builtin(BASE_URL, format!("{BASE_URL}/account/"))
    }

    #[track_caller]
    fn assert_refused<T: std::fmt::Debug>(
        result: Result<T, MatrixError>,
        errcode: &str,
        message: &str,
    ) {
        let error = result.unwrap_err();
        assert_eq!(error.status, StatusCode::NOT_FOUND);
        assert_eq!(error.errcode, errcode);
        assert_eq!(error.error, message);
    }

    #[test]
    fn versions_publishes_the_surface_constants() {
        let body = versions_body();
        assert_eq!(body["versions"], json!(surface::spec_version_names()));
        let features = body["unstable_features"].as_object().unwrap();
        assert_eq!(features.len(), surface::UNSTABLE_FEATURES.len());
        for (feature, enabled) in surface::UNSTABLE_FEATURES {
            assert_eq!(features[*feature], json!(enabled), "{feature}");
        }
    }

    #[test]
    fn delayed_event_limits_are_published_under_both_names() {
        let capabilities = capabilities_of(&config(""), true, false);
        let limits = json!({ "max_delay_ms": 86_400_000, "max_scheduled": 7 });
        assert_eq!(capabilities["m.delayed_events"], limits);
        assert_eq!(capabilities["org.matrix.msc4140.delayed_events"], limits);
    }

    #[test]
    fn forget_on_leave_is_published_under_both_names() {
        for enabled in [true, false] {
            let config = config(&format!("[rooms]\nforget_on_leave = {enabled}\n"));
            let capabilities = capabilities_of(&config, true, false);
            let expected = json!({ "enabled": enabled });
            assert_eq!(capabilities["m.forget_forced_upon_leave"], expected);
            assert_eq!(
                capabilities["org.matrix.msc4267.forget_forced_upon_leave"],
                expected
            );
        }
    }

    #[test]
    fn url_previews_are_published_under_both_names() {
        for enabled in [true, false] {
            let config = config(&format!("[previews]\nenabled = {enabled}\n"));
            let capabilities = capabilities_of(&config, true, false);
            let expected = json!({ "enabled": enabled });
            assert_eq!(capabilities["m.preview_url"], expected);
            assert_eq!(capabilities["io.element.msc4452.preview_url"], expected);
        }
    }

    #[test]
    fn without_password_login_both_password_capabilities_are_refused() {
        let capabilities = capabilities_of(&config(""), false, false);
        assert_eq!(
            capabilities["m.get_login_token"],
            json!({ "enabled": false })
        );
        assert_eq!(
            capabilities["m.change_password"],
            json!({ "enabled": false })
        );
    }

    #[test]
    fn with_password_login_change_password_is_left_out() {
        let capabilities = capabilities_of(&config(""), true, false);
        assert_eq!(
            capabilities["m.get_login_token"],
            json!({ "enabled": true })
        );
        assert_eq!(capabilities.get("m.change_password"), None);
    }

    #[test]
    fn account_moderation_is_offered_to_an_admin_only() {
        let config = config("");
        assert_eq!(
            capabilities_of(&config, true, true)["m.account_moderation"],
            json!({ "suspend": true, "lock": true })
        );
        assert_eq!(
            capabilities_of(&config, true, false).get("m.account_moderation"),
            None
        );
    }

    #[test]
    fn only_the_state_dag_room_version_is_unstable() {
        let capabilities = capabilities_of(&config(""), true, false);
        let room_versions = &capabilities["m.room_versions"];
        let available = room_versions["available"].as_object().unwrap();
        assert_eq!(
            room_versions["default"],
            json!(surface::DEFAULT_ROOM_VERSION)
        );
        assert!(available.contains_key(room_versions["default"].as_str().unwrap()));
        assert_eq!(available.len(), surface::ROOM_VERSIONS.len());
        for version in surface::ROOM_VERSIONS {
            let expected = if *version == spindle_core::STATE_DAG_V12 {
                "unstable"
            } else {
                "stable"
            };
            assert_eq!(available[*version], expected, "{version}");
        }
    }

    #[test]
    fn a_delegated_issuer_is_published_exactly_as_configured() {
        for issuer in ["https://auth.example.org", "https://auth.example.org/"] {
            let links = published_auth(Some(issuer), None);
            assert_eq!(
                client_document(BASE_URL, links, Vec::new())[AUTHENTICATION],
                json!({
                    "issuer": issuer,
                    "account": "https://auth.example.org/account",
                })
            );
        }
    }

    #[test]
    fn the_builtin_provider_is_published_with_its_account_pages() {
        let links = published_auth(None, Some(builtin()));
        assert_eq!(
            client_document(BASE_URL, links, Vec::new())[AUTHENTICATION],
            json!({
                "issuer": "https://matrix.example.org/",
                "account": "https://matrix.example.org/account/",
            })
        );
    }

    #[test]
    fn the_delegated_provider_wins_over_the_builtin_one() {
        let issuer = "https://auth.example.org/";
        assert_eq!(
            published_auth(Some(issuer), Some(builtin())),
            Some(AuthLinks::delegated(issuer))
        );
    }

    #[test]
    fn without_a_provider_or_foci_only_the_homeserver_is_published() {
        assert_eq!(
            client_document(BASE_URL, published_auth(None, None), Vec::new()),
            json!({ "m.homeserver": { "base_url": BASE_URL } })
        );
    }

    #[test]
    fn configured_foci_are_published() {
        let foci = vec![json!({
            "type": "livekit",
            "livekit_service_url": "https://rtc.example.org",
        })];
        assert_eq!(
            client_document(BASE_URL, None, foci.clone()),
            json!({ "m.homeserver": { "base_url": BASE_URL }, RTC_FOCI: foci })
        );
    }

    #[test]
    fn the_server_document_names_this_server() {
        assert_eq!(
            server_document("example.org:8449"),
            json!({ "m.server": "example.org:8449" })
        );
    }

    #[test]
    fn a_well_known_document_may_be_reused_for_an_hour() {
        let ([(name, value)], Json(body)) = well_known(json!({ "a": 1 }));
        assert_eq!(name, axum::http::header::CACHE_CONTROL);
        assert_eq!(value, "public, max-age=3600");
        assert_eq!(body, json!({ "a": 1 }));
    }

    #[test]
    fn unconfigured_support_is_not_found() {
        assert_refused(
            support_document(config("").server.support.as_ref()),
            "M_NOT_FOUND",
            "this server publishes no support contacts",
        );
    }

    #[test]
    fn support_leaves_out_the_fields_that_are_not_set() {
        let config = config(
            "[server.support]\n\
             [[server.support.contacts]]\n\
             role = \"m.role.admin\"\n\
             matrix_id = \"@admin:example.org\"\n\
             [[server.support.contacts]]\n\
             role = \"m.role.security\"\n\
             email_address = \"security@example.org\"\n",
        );
        assert_eq!(
            support_document(config.server.support.as_ref()).unwrap(),
            json!({ "contacts": [
                { "matrix_id": "@admin:example.org", "role": "m.role.admin" },
                { "email_address": "security@example.org", "role": "m.role.security" },
            ] })
        );
    }

    #[test]
    fn a_support_page_needs_no_contacts() {
        let config = config("[server.support]\nsupport_page = \"https://example.org/help\"\n");
        assert_eq!(
            support_document(config.server.support.as_ref()).unwrap(),
            json!({ "contacts": [], "support_page": "https://example.org/help" })
        );
    }

    #[test]
    fn auth_metadata_without_a_provider_is_unrecognized() {
        assert_refused::<()>(
            Err(not_delegated()),
            "M_UNRECOGNIZED",
            "authentication is not delegated",
        );
    }

    #[test]
    fn readiness_follows_whether_the_store_accepts_writes() {
        assert_eq!(readiness(true), StatusCode::OK);
        assert_eq!(readiness(false), StatusCode::SERVICE_UNAVAILABLE);
    }
}

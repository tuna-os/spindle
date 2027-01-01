//! MSC3983/3984: for a user who exists only through an appservice, the
//! service's key store is the real one — so key claims and key queries
//! the homeserver cannot answer are proxied to it.
//!
//! What the suite pins: a one-time-key claim the store has nothing for
//! reaches the service (algorithms as a list, `hs_token` attached) and
//! its answer reaches the caller; a key query for an unknown ghost is
//! answered by the service; a locally stored key wins without a proxy
//! call; and an unclaimed user is never proxied at all.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::serve::ListenerExt as _;

use serde_json::{Value, json};
use spindle_store::FjallStore;
use tempfile::TempDir;

const AS_TOKEN: &str = "as_secret_token_for_tests";
const HS_TOKEN: &str = "hs_secret_token_for_tests";

/// The mock bridge's key half: records what it was asked, answers from
/// a fixed script.
#[derive(Clone, Default)]
struct KeyService {
    claims: Arc<Mutex<Vec<(String, Value)>>>,
    queries: Arc<Mutex<Vec<(String, Value)>>>,
    connections: Arc<AtomicUsize>,
}

impl KeyService {
    async fn serve() -> (Self, String) {
        let service = Self::default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let app = axum::Router::new()
            .route(
                "/_matrix/app/v1/unstable/org.matrix.msc3983/keys/claim",
                axum::routing::post(
                    |axum::extract::State(state): axum::extract::State<KeyService>,
                     request: axum::http::Request<axum::body::Body>| async move {
                        let (authorization, body) = split(request).await;
                        state
                            .claims
                            .lock()
                            .unwrap()
                            .push((authorization, body.clone()));
                        // Answer a key for whatever was asked, bare-map
                        // shape per the MSC.
                        let mut out = serde_json::Map::new();
                        for (user, devices) in body.as_object().into_iter().flatten() {
                            if user.contains("silent") {
                                continue;
                            }
                            let mut per_user = serde_json::Map::new();
                            for (device, _) in devices.as_object().into_iter().flatten() {
                                if device == "EMPTY" {
                                    continue;
                                }
                                per_user.insert(
                                    device.clone(),
                                    json!({ "signed_curve25519:FROMAS": { "key": "as_key" } }),
                                );
                            }
                            out.insert(user.clone(), Value::Object(per_user));
                        }
                        axum::Json(Value::Object(out))
                    },
                ),
            )
            .route(
                "/_matrix/app/v1/unstable/org.matrix.msc3984/keys/query",
                axum::routing::post(
                    |axum::extract::State(state): axum::extract::State<KeyService>,
                     request: axum::http::Request<axum::body::Body>| async move {
                        let (authorization, body) = split(request).await;
                        state
                            .queries
                            .lock()
                            .unwrap()
                            .push((authorization, body.clone()));
                        let mut out = serde_json::Map::new();
                        for (user, _) in body["device_keys"].as_object().into_iter().flatten() {
                            if user.contains("silent") {
                                continue;
                            }
                            out.insert(
                                user.clone(),
                                json!({ "GHOSTDEV": {
                                    "user_id": user,
                                    "device_id": "GHOSTDEV",
                                    "algorithms": ["m.olm.v1.curve25519-aes-sha2"],
                                    "keys": { "curve25519:GHOSTDEV": "as_identity" },
                                    "signatures": {},
                                }}),
                            );
                        }
                        axum::Json(json!({ "device_keys": out }))
                    },
                ),
            )
            .with_state(service.clone());
        let connections = Arc::clone(&service.connections);
        let listener = listener.tap_io(move |_| {
            connections.fetch_add(1, Ordering::SeqCst);
        });
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (service, url)
    }

    fn claims(&self) -> Vec<(String, Value)> {
        self.claims.lock().unwrap().clone()
    }

    fn queries(&self) -> Vec<(String, Value)> {
        self.queries.lock().unwrap().clone()
    }
}

async fn split(request: axum::http::Request<axum::body::Body>) -> (String, Value) {
    let authorization = request
        .headers()
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    let bytes = axum::body::to_bytes(request.into_body(), 1024 * 1024)
        .await
        .unwrap_or_default();
    (
        authorization,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

struct Instance {
    _dir: TempDir,
    _reg_dir: TempDir,
    name: String,
    client: reqwest::Client,
}

impl Instance {
    async fn start(as_url: &str) -> Instance {
        Self::start_beside(as_url, None).await
    }

    /// With a second service at `other_url`, for the users `@_other_*`.
    async fn start_beside(as_url: &str, other_url: Option<&str>) -> Instance {
        let reg_dir = TempDir::new().unwrap();
        let mut registrations = Vec::new();
        if let Some(other_url) = other_url {
            let path = reg_dir.path().join("other.yaml");
            std::fs::write(
                &path,
                format!(
                    "id: other\nurl: \"{other_url}\"\nas_token: other_as\nhs_token: other_hs\n\
                     sender_localpart: _other_bot\n\
                     namespaces:\n  users:\n    - exclusive: true\n      regex: \"@_other_.*:.*\"\n"
                ),
            )
            .unwrap();
            registrations.push(format!("\"{}\"", path.display()));
        }
        let reg_path = reg_dir.path().join("bridge.yaml");
        std::fs::write(
            &reg_path,
            format!(
                "id: testbridge\nurl: \"{as_url}\"\nas_token: {AS_TOKEN}\n\
                 hs_token: {HS_TOKEN}\nsender_localpart: _bridge_bot\n\
                 io.element.msc4190: true\n\
                 namespaces:\n  users:\n    - exclusive: true\n      regex: \"@_bridge_.*:.*\"\n"
            ),
        )
        .unwrap();
        registrations.push(format!("\"{}\"", reg_path.display()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let name = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
        let dir = TempDir::new().unwrap();
        let store = Arc::new(FjallStore::open(dir.path()).unwrap());
        let config = spindle_server::Config::parse(&format!(
            "[server]\nname = \"{name}\"\n[ratelimit]\nenabled = false\n\
             [appservices]\nregistrations = [{}]\n",
            registrations.join(", ")
        ))
        .unwrap();
        let app = spindle_server::app(config, store).expect("the app builds");
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Instance {
            _dir: dir,
            _reg_dir: reg_dir,
            name,
            client: reqwest::Client::new(),
        }
    }

    async fn send(
        &self,
        method: reqwest::Method,
        path: &str,
        token: &str,
        body: &Value,
    ) -> (u16, Value) {
        let response = self
            .client
            .request(method, format!("http://{}{path}", self.name))
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .body(body.to_string())
            .send()
            .await
            .unwrap();
        let status = response.status().as_u16();
        let body = response
            .bytes()
            .await
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or(Value::Null);
        (status, body)
    }

    async fn register(&self, username: &str) -> String {
        let (status, body) = self
            .send(
                reqwest::Method::POST,
                "/_matrix/client/v3/register",
                "",
                &json!({
                    "username": username,
                    "password": "hunter2",
                    "auth": { "type": "m.login.dummy", "session": "register" },
                }),
            )
            .await;
        assert_eq!(status, 200, "{body}");
        body["access_token"].as_str().unwrap().to_owned()
    }

    /// A ghost with an MSC4190-minted device, provisioned the bridge way.
    async fn ghost_with_device(&self, ghost: &str) {
        let (status, body) = self
            .send(
                reqwest::Method::POST,
                "/_matrix/client/v3/register",
                AS_TOKEN,
                &json!({
                    "type": "m.login.application_service",
                    "username": ghost.strip_prefix('@').unwrap().split(':').next().unwrap(),
                }),
            )
            .await;
        assert_eq!(status, 200, "{body}");
        let (status, body) = self
            .send(
                reqwest::Method::PUT,
                &format!("/_matrix/client/v3/devices/GHOSTDEV?user_id={ghost}"),
                AS_TOKEN,
                &json!({}),
            )
            .await;
        assert_eq!(status, 201, "{body}");
    }
}

#[tokio::test]
async fn a_dry_claim_reaches_the_service_and_its_key_reaches_the_caller() {
    let (service, as_url) = KeyService::serve().await;
    let server = Instance::start(&as_url).await;
    let ghost = format!("@_bridge_dry:{}", server.name);
    server.ghost_with_device(&ghost).await;
    let alice = server.register("alice").await;

    let (status, body) = server
        .send(
            reqwest::Method::POST,
            "/_matrix/client/v3/keys/claim",
            &alice,
            &json!({ "one_time_keys": { &ghost: { "GHOSTDEV": "signed_curve25519" } } }),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body["one_time_keys"][&ghost]["GHOSTDEV"]["signed_curve25519:FROMAS"]["key"], "as_key",
        "the service's key came through: {body}"
    );

    let claims = service.claims();
    assert_eq!(claims.len(), 1, "exactly one proxy call");
    let (authorization, asked) = &claims[0];
    assert_eq!(authorization, &format!("Bearer {HS_TOKEN}"));
    assert_eq!(
        asked[&ghost]["GHOSTDEV"],
        json!(["signed_curve25519"]),
        "algorithms travel as a list, per the MSC: {asked}"
    );
}

#[tokio::test]
async fn a_query_for_an_unknown_ghost_is_answered_by_the_service() {
    let (service, as_url) = KeyService::serve().await;
    let server = Instance::start(&as_url).await;
    let ghost = format!("@_bridge_blank:{}", server.name);
    server.ghost_with_device(&ghost).await;
    let alice = server.register("alice").await;

    let (status, body) = server
        .send(
            reqwest::Method::POST,
            "/_matrix/client/v3/keys/query",
            &alice,
            &json!({ "device_keys": { &ghost: [] } }),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body["device_keys"][&ghost]["GHOSTDEV"]["keys"]["curve25519:GHOSTDEV"], "as_identity",
        "the service answered for its ghost: {body}"
    );
    assert_eq!(service.queries().len(), 1);
}

#[tokio::test]
async fn a_locally_stored_key_wins_without_a_proxy_call() {
    let (service, as_url) = KeyService::serve().await;
    let server = Instance::start(&as_url).await;
    let ghost = format!("@_bridge_stocked:{}", server.name);
    server.ghost_with_device(&ghost).await;

    // The bridge stocks the homeserver the ordinary way (MSC3202 device
    // masquerade), so the store has both identity and one-time keys.
    let (status, body) = server
        .send(
            reqwest::Method::POST,
            &format!(
                "/_matrix/client/v3/keys/upload?user_id={ghost}&org.matrix.msc3202.device_id=GHOSTDEV"
            ),
            AS_TOKEN,
            &json!({
                "device_keys": {
                    "user_id": ghost, "device_id": "GHOSTDEV",
                    "algorithms": [], "keys": { "curve25519:GHOSTDEV": "local_identity" },
                    "signatures": {},
                },
                "one_time_keys": { "signed_curve25519:LOCAL": { "key": "local_key" } },
            }),
        )
        .await;
    assert_eq!(status, 200, "{body}");

    let alice = server.register("alice").await;
    let (_, body) = server
        .send(
            reqwest::Method::POST,
            "/_matrix/client/v3/keys/claim",
            &alice,
            &json!({ "one_time_keys": { &ghost: { "GHOSTDEV": "signed_curve25519" } } }),
        )
        .await;
    assert_eq!(
        body["one_time_keys"][&ghost]["GHOSTDEV"]["signed_curve25519:LOCAL"]["key"], "local_key",
        "{body}"
    );
    let (_, body) = server
        .send(
            reqwest::Method::POST,
            "/_matrix/client/v3/keys/query",
            &alice,
            &json!({ "device_keys": { &ghost: [] } }),
        )
        .await;
    assert_eq!(
        body["device_keys"][&ghost]["GHOSTDEV"]["keys"]["curve25519:GHOSTDEV"], "local_identity",
        "{body}"
    );
    assert!(
        service.claims().is_empty() && service.queries().is_empty(),
        "the store answered, so the service was never asked"
    );
}

#[tokio::test]
async fn an_unclaimed_user_is_never_proxied() {
    let (service, as_url) = KeyService::serve().await;
    let server = Instance::start(&as_url).await;
    let alice = server.register("alice").await;
    let bob = format!("@bob:{}", server.name);
    server.register("bob").await;

    let (status, body) = server
        .send(
            reqwest::Method::POST,
            "/_matrix/client/v3/keys/claim",
            &alice,
            &json!({ "one_time_keys": { &bob: { "SOMEDEV": "signed_curve25519" } } }),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body["one_time_keys"],
        json!({}),
        "no keys, honestly: {body}"
    );
    assert!(
        service.claims().is_empty(),
        "a user outside every namespace is nobody's to answer for"
    );
}

/// A service is asked about all of its users in one request, over one
/// connection however many requests there are, and the answer to each user
/// is what it was when they were asked about one by one.
#[tokio::test]
async fn a_service_is_asked_about_all_its_users_at_once() {
    let (service, as_url) = KeyService::serve().await;
    let (other, other_url) = KeyService::serve().await;
    let server = Instance::start_beside(&as_url, Some(&other_url)).await;
    let alice = server.register("alice").await;
    let name = &server.name;
    let id = |localpart: &str| format!("@{localpart}:{name}");
    let users: Vec<String> = (0..20)
        .map(|number| id(&format!("_bridge_{number:02}")))
        .collect();

    let mut wanted = serde_json::Map::new();
    for user in &users {
        wanted.insert(user.clone(), json!([]));
    }
    wanted.insert(id("_bridge_silent"), json!([]));
    wanted.insert(id("_other_one"), json!(["GHOSTDEV"]));
    wanted.insert(id("nobody"), json!([]));
    let body = json!({ "device_keys": wanted });
    let mut answers = Vec::new();
    for _ in 0..3 {
        let path = "/_matrix/client/v3/keys/query";
        let (status, answer) = server
            .send(reqwest::Method::POST, path, &alice, &body)
            .await;
        assert_eq!(status, 200, "{answer}");
        answers.push(answer);
    }
    let found = &answers[0]["device_keys"];
    assert_eq!(found.as_object().unwrap().len(), 23, "{found}");
    for user in users.iter().chain([&id("_other_one")]) {
        assert_eq!(found[user]["GHOSTDEV"]["user_id"], json!(user), "{found}");
    }
    for unknown in [id("_bridge_silent"), id("nobody")] {
        assert_eq!(found[&unknown], json!({}), "{unknown}");
    }

    let mut wanted = serde_json::Map::new();
    for user in &users {
        let devices = json!({ "ONE": "signed_curve25519", "TWO": "signed_curve25519", "EMPTY": "signed_curve25519" });
        wanted.insert(user.clone(), devices);
    }
    wanted.insert(id("_bridge_silent"), json!({ "ONE": "signed_curve25519" }));
    wanted.insert(id("_other_one"), json!({ "ONE": "signed_curve25519" }));
    wanted.insert(id("nobody"), json!({ "ONE": "signed_curve25519" }));
    let body = json!({ "one_time_keys": wanted });
    let path = "/_matrix/client/v3/keys/claim";
    let (status, answer) = server
        .send(reqwest::Method::POST, path, &alice, &body)
        .await;
    assert_eq!(status, 200, "{answer}");
    let key = json!({ "signed_curve25519:FROMAS": { "key": "as_key" } });
    let mut expected = serde_json::Map::new();
    for user in &users {
        expected.insert(user.clone(), json!({ "ONE": key, "TWO": key }));
    }
    expected.insert(id("_other_one"), json!({ "ONE": key }));
    assert_eq!(answer["one_time_keys"], Value::Object(expected));
    assert_eq!(answer["failures"], json!({}));

    // Nobody is told of another's users.
    for (_, asked) in other.claims() {
        assert_eq!(asked.as_object().unwrap().len(), 1, "{asked}");
    }
    let counts = |service: &KeyService| {
        (
            service.queries().len(),
            service.claims().len(),
            service.connections.load(Ordering::SeqCst),
        )
    };
    assert_eq!(
        (counts(&service), counts(&other)),
        ((3, 1, 1), (3, 1, 1)),
        "(queries, claims, connections) of each service, for 3 queries and a claim"
    );
}

/// A service that takes the request and never answers costs the client the
/// `timeout` it asked for, once, and takes nobody else's keys with it.
#[tokio::test]
async fn a_service_that_never_answers_is_waited_for_once() {
    let (_service, as_url) = KeyService::serve().await;
    let stalled = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stalled_url = format!("http://{}", stalled.local_addr().unwrap());
    let asked = Arc::new(AtomicUsize::new(0));
    tokio::spawn({
        let asked = Arc::clone(&asked);
        async move {
            let mut held = Vec::new();
            loop {
                held.push(stalled.accept().await.unwrap());
                asked.fetch_add(1, Ordering::SeqCst);
            }
        }
    });
    let server = Instance::start_beside(&as_url, Some(&stalled_url)).await;
    let alice = server.register("alice").await;
    let ghost = format!("@_bridge_here:{}", server.name);
    let lost = |number: u32| format!("@_other_{number}:{}", server.name);

    let body = json!({
        "timeout": 1_000,
        "device_keys": { &ghost: [], lost(1): [], lost(2): [], lost(3): [] },
    });
    let path = "/_matrix/client/v3/keys/query";
    let (status, answer) = server
        .send(reqwest::Method::POST, path, &alice, &body)
        .await;
    assert_eq!(status, 200, "{answer}");
    assert_eq!(
        answer["device_keys"][&ghost]["GHOSTDEV"]["user_id"],
        json!(ghost)
    );
    assert_eq!(answer["device_keys"][lost(2)], json!({}));
    assert_eq!(asked.load(Ordering::SeqCst), 1, "requests for the query");

    let device = json!({ "GHOSTDEV": "signed_curve25519" });
    let body = json!({
        "timeout": 1_000,
        "one_time_keys": { &ghost: device, lost(1): device, lost(2): device },
    });
    let path = "/_matrix/client/v3/keys/claim";
    let (status, answer) = server
        .send(reqwest::Method::POST, path, &alice, &body)
        .await;
    assert_eq!(status, 200, "{answer}");
    let keys = answer["one_time_keys"].as_object().unwrap();
    assert_eq!(keys.keys().collect::<Vec<_>>(), [&ghost]);
    assert_eq!(asked.load(Ordering::SeqCst), 2, "and one for the claim");
}

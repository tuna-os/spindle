//! The operator API contract (#457), over real TCP, with a real OIDC
//! login against a stand-in provider and an in-process driver that models
//! a deployment's state.
//!
//! Each acceptance criterion of the issue has a test here:
//! usable with both homeservers down, resume from durable checkpoints
//! without repeating mutations, persisted leases, a complete audit record,
//! server-side roles, no secrets on the way out, and the idempotency,
//! concurrency, restart, cancel and rollback contracts.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router, routing};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use spindle_operator::config::Config;
use spindle_operator::driver::{
    BoxFuture, Driver, DriverRequest, Evidence, Observation, StepOutput,
};
use spindle_operator::engine::Engine;
use spindle_operator::model::{Finding, Risk, Severity, StepSpec};
use tempfile::TempDir;

const PREFIX: &str = "/_spindle/operator/v1";
const CLIENT_SECRET: &str = "test-client-secret";

// ---- a stand-in OIDC provider ----------------------------------------------

/// An issued code: who signed in, the login's nonce, its PKCE challenge.
type Grant = (String, String, String);

#[derive(Clone, Default)]
struct Provider {
    issuer: Arc<Mutex<String>>,
    /// code → (user, nonce, PKCE challenge)
    codes: Arc<Mutex<HashMap<String, Grant>>>,
}

async fn discovery(State(provider): State<Provider>) -> Json<Value> {
    let issuer = provider.issuer.lock().unwrap().clone();
    Json(json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
    }))
}

/// Signs `user` in on the spot: the test names who is logging in with a
/// `user` parameter, standing in for a password page.
async fn authorize(
    State(provider): State<Provider>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    assert_eq!(query["response_type"], "code");
    assert_eq!(query["code_challenge_method"], "S256");
    assert!(query["scope"].split(' ').any(|scope| scope == "openid"));
    let code = format!("code-{}", provider.codes.lock().unwrap().len());
    provider.codes.lock().unwrap().insert(
        code.clone(),
        (
            query["user"].clone(),
            query["nonce"].clone(),
            query["code_challenge"].clone(),
        ),
    );
    let location = format!(
        "{}?code={code}&state={}",
        query["redirect_uri"], query["state"]
    );
    (StatusCode::SEE_OTHER, [("location", location)]).into_response()
}

async fn token(State(provider): State<Provider>, headers: HeaderMap, body: String) -> Response {
    let expected = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD
            .encode(format!("spindle-operator:{CLIENT_SECRET}"))
    );
    if headers.get("authorization").and_then(|v| v.to_str().ok()) != Some(expected.as_str()) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "invalid_client"})),
        )
            .into_response();
    }
    let form: HashMap<String, String> = form_urlencoded::parse(body.as_bytes())
        .into_owned()
        .collect();
    let Some((user, nonce, challenge)) = provider.codes.lock().unwrap().remove(&form["code"])
    else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_grant"})),
        )
            .into_response();
    };
    let derived = URL_SAFE_NO_PAD.encode(<sha2::Sha256 as sha2::Digest>::digest(
        form["code_verifier"].as_bytes(),
    ));
    if derived != challenge {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_grant"})),
        )
            .into_response();
    }
    let groups: Vec<&str> = match user.as_str() {
        "alice" => vec!["ops"],
        "bob" => vec!["approvers"],
        "carol" => vec!["ops", "approvers"],
        "victor" => vec!["viewers"],
        _ => vec![],
    };
    let claims = json!({
        "iss": *provider.issuer.lock().unwrap(),
        "aud": "spindle-operator",
        "sub": user,
        "name": user,
        "nonce": nonce,
        "exp": std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() + 300,
        "groups": groups,
    });
    let id_token = format!(
        "{}.{}.unchecked",
        URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256"}"#),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    );
    Json(json!({"access_token": "opaque", "token_type": "Bearer", "id_token": id_token}))
        .into_response()
}

async fn start_provider() -> String {
    let provider = Provider::default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", listener.local_addr().unwrap());
    provider.issuer.lock().unwrap().clone_from(&issuer);
    let app = Router::new()
        .route("/.well-known/openid-configuration", routing::get(discovery))
        .route("/authorize", routing::get(authorize))
        .route("/token", routing::post(token))
        .with_state(provider);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    issuer
}

// ---- a driver over a modelled deployment -----------------------------------

/// The deployment the driver changes: which mutations are in effect.
/// Shared across operator restarts, as a real cluster would be.
#[derive(Default)]
struct World {
    applied: HashSet<(String, String)>,
    executions: Vec<(String, String)>,
    compensations: Vec<(String, String)>,
    observations: Vec<(String, String)>,
    /// Steps whose execute hangs after applying its effect: a crash
    /// between the change and the checkpoint.
    hang: HashSet<String>,
    /// When set, observe cannot tell.
    blind: bool,
}

#[derive(Clone, Default)]
struct ModelDriver {
    world: Arc<Mutex<World>>,
}

fn spec(name: &str, risk: Risk, mutation: bool, compensable: bool) -> StepSpec {
    StepSpec {
        name: name.to_owned(),
        risk,
        mutation,
        compensable,
    }
}

fn step_key(request: &DriverRequest) -> (String, String) {
    (
        request.operation.clone().unwrap(),
        request.step.as_ref().unwrap().spec.name.clone(),
    )
}

impl Driver for ModelDriver {
    fn plan(&self, request: DriverRequest) -> BoxFuture<'_, Result<Vec<StepSpec>, String>> {
        Box::pin(async move {
            match request.action.as_str() {
                "migrate" => Ok(vec![
                    spec("inspect", Risk::Low, false, true),
                    spec("quiesce", Risk::Low, true, true),
                    spec("switch", Risk::High, true, false),
                    spec("verify", Risk::Low, false, true),
                ]),
                "reversible" => Ok(vec![
                    spec("scale-down", Risk::Low, true, true),
                    spec("patch", Risk::Low, true, true),
                ]),
                other => Err(format!("unknown action `{other}`")),
            }
        })
    }

    fn assess(&self, _request: DriverRequest) -> BoxFuture<'_, Result<Vec<Finding>, String>> {
        Box::pin(async {
            Ok(vec![Finding {
                code: "legacy_room_versions".to_owned(),
                severity: Severity::Blocker,
                summary: "5 rooms need state resolution".to_owned(),
            }])
        })
    }

    fn execute(&self, request: DriverRequest) -> BoxFuture<'_, Result<StepOutput, String>> {
        Box::pin(async move {
            let key = step_key(&request);
            let step = request.step.as_ref().unwrap();
            let fail_at = request.params.get("fail_at").and_then(Value::as_u64);
            let hang = {
                let mut world = self.world.lock().unwrap();
                world.executions.push(key.clone());
                if fail_at == Some(step.index as u64) {
                    return Err("the API server said no (token syt_leaked)".to_owned());
                }
                if step.spec.mutation {
                    world.applied.insert(key.clone());
                }
                world.hang.contains(&key.1)
            };
            if hang {
                std::future::pending::<()>().await;
            }
            Ok(StepOutput {
                checkpoint: json!({"done": key.1, "previous": request.checkpoints.len()}),
                evidence: vec![Evidence {
                    name: format!("{}-report", key.1),
                    content: json!({"replicas": 0, "admin_token": "syt_super_secret"}),
                }],
            })
        })
    }

    fn observe(&self, request: DriverRequest) -> BoxFuture<'_, Result<Observation, String>> {
        Box::pin(async move {
            let key = step_key(&request);
            let mut world = self.world.lock().unwrap();
            world.observations.push(key.clone());
            Ok(if world.blind {
                Observation::Unknown {
                    detail: Some("the API server is unreachable".to_owned()),
                }
            } else if world.applied.contains(&key) {
                Observation::Applied {
                    checkpoint: json!({"observed": key.1}),
                }
            } else {
                Observation::NotApplied
            })
        })
    }

    fn compensate(&self, request: DriverRequest) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let key = step_key(&request);
            let mut world = self.world.lock().unwrap();
            world.compensations.push(key.clone());
            world.applied.remove(&key);
            Ok(())
        })
    }
}

// ---- the operator under test -----------------------------------------------

struct Operator {
    dir: Arc<TempDir>,
    base: String,
    issuer: String,
    driver: ModelDriver,
    engine: Arc<Engine>,
    server: tokio::task::JoinHandle<()>,
    http: reqwest::Client,
    /// Where the declared credentials may go. Held from the start, since
    /// the configuration names it before a test starts its homeserver.
    homeserver: Mutex<Option<std::net::TcpListener>>,
    homeserver_url: String,
}

fn config_for(dir: &TempDir, issuer: &str, public_url: &str, homeserver: &str) -> Config {
    let secret = dir.path().join("oidc-secret");
    std::fs::write(&secret, format!("{CLIENT_SECRET}\n")).unwrap();
    let admin = dir.path().join("admin-token");
    std::fs::write(&admin, "syt_admin\n").unwrap();
    let hs_admin = dir.path().join("hs-admin-token");
    std::fs::write(&hs_admin, format!("{ADMIN_TOKEN}\n")).unwrap();
    let hs_wrong = dir.path().join("hs-wrong-token");
    std::fs::write(&hs_wrong, "syt_not_the_right_token\n").unwrap();
    Config::parse(&format!(
        r#"
[operator]
listen = "127.0.0.1:0"
public_url = "{public_url}"
data_dir = "{data}"
# The tests reach the operator from loopback, as a proxy on the same
# host does; a test that sends `X-Forwarded-For` speaks as that proxy.
trusted_proxies = ["127.0.0.1"]

[oidc]
issuer = "{issuer}"
client_id = "spindle-operator"
client_secret_ref = "file:{secret}"

[oidc.roles]
viewer = ["group:viewers"]
operator = ["group:ops"]
approver = ["group:approvers"]

[credentials]
main_admin = {{ ref = "file:{admin}", base_url = "https://hs.example" }}
admin_token = {{ ref = "env:ADMIN_TOKEN", base_url = "{homeserver}" }}
missing = {{ ref = "file:/nonexistent/spindle-token", base_url = "{homeserver}" }}
hs_admin = {{ ref = "file:{hs_admin}", base_url = "{homeserver}" }}
hs_wrong = {{ ref = "file:{hs_wrong}", base_url = "{homeserver}" }}
"#,
        data = dir.path().join("data").display(),
        secret = secret.display(),
        admin = admin.display(),
        hs_admin = hs_admin.display(),
        hs_wrong = hs_wrong.display(),
    ))
    .unwrap()
}

impl Operator {
    async fn start() -> Operator {
        let issuer = start_provider().await;
        Self::start_on(
            Arc::new(TempDir::new().unwrap()),
            issuer,
            ModelDriver::default(),
        )
        .await
    }

    async fn start_on(dir: Arc<TempDir>, issuer: String, driver: ModelDriver) -> Operator {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let homeserver = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let homeserver_url = format!("http://{}", homeserver.local_addr().unwrap());
        let config = config_for(&dir, &issuer, &base, &homeserver_url);
        let drivers: BTreeMap<String, Arc<dyn Driver>> = BTreeMap::from([(
            "model".to_owned(),
            Arc::new(driver.clone()) as Arc<dyn Driver>,
        )]);
        let (engine, router) = spindle_operator::build(&config, drivers).unwrap();
        // Served as `main` serves it, with the peer address attached, so
        // the limits that are keyed by source see a real one.
        let server = tokio::spawn(async move {
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await
            .unwrap();
        });
        Operator {
            dir,
            base,
            issuer,
            driver,
            engine,
            server,
            homeserver: Mutex::new(Some(homeserver)),
            homeserver_url,
            http: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap(),
        }
    }

    /// What a crash does: runners stop mid-step, nothing more is recorded,
    /// and a new process opens the same journal.
    async fn crash_and_restart(self) -> Operator {
        // Runners stop mid-step, nothing more is written, and the data
        // directory's lock goes, as when a process dies.
        self.engine.shutdown();
        self.server.abort();
        let _ = self.server.await;
        let Operator {
            dir,
            issuer,
            driver,
            ..
        } = self;
        Self::start_on(dir, issuer, driver).await
    }

    async fn login(&self, user: &str) -> Result<Session, (StatusCode, Value)> {
        let start = self
            .http
            .get(format!(
                "{}{PREFIX}/session/login?return_to=/changes",
                self.base
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(start.status(), StatusCode::SEE_OTHER);
        let login_cookie = start.headers()["set-cookie"].to_str().unwrap().to_owned();
        assert!(login_cookie.contains("HttpOnly") && login_cookie.contains("Secure"));
        let login_cookie = login_cookie.split(';').next().unwrap().to_owned();
        let authorize = start.headers()["location"].to_str().unwrap().to_owned();
        let back = self
            .http
            .get(format!("{authorize}&user={user}"))
            .send()
            .await
            .unwrap();
        let callback = back.headers()["location"].to_str().unwrap().to_owned();
        let done = self
            .http
            .get(&callback)
            .header("cookie", &login_cookie)
            .send()
            .await
            .unwrap();
        if done.status() != StatusCode::OK {
            let status = done.status();
            return Err((status, done.json().await.unwrap()));
        }
        let session_cookie = done
            .headers()
            .get_all("set-cookie")
            .iter()
            .map(|v| v.to_str().unwrap().to_owned())
            .find(|v| v.starts_with("__Host-spindle-operator="))
            .unwrap();
        for attribute in [
            "HttpOnly",
            "Secure",
            "SameSite=Strict",
            "Path=/",
            "Max-Age=1800",
        ] {
            assert!(
                session_cookie.contains(attribute),
                "{session_cookie} lacks {attribute}"
            );
        }
        assert!(done.text().await.unwrap().contains("url=/changes"));
        let cookie = session_cookie.split(';').next().unwrap().to_owned();
        let me: Value = self
            .http
            .get(format!("{}{PREFIX}/session", self.base))
            .header("cookie", &cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        Ok(Session {
            cookie,
            csrf: me["csrf_token"].as_str().unwrap().to_owned(),
            subject: me["principal"]["subject"].as_str().unwrap().to_owned(),
        })
    }

    fn call(
        &self,
        method: reqwest::Method,
        path: &str,
        session: Option<&Session>,
    ) -> reqwest::RequestBuilder {
        let mut request = self
            .http
            .request(method, format!("{}{PREFIX}{path}", self.base));
        if let Some(session) = session {
            request = request
                .header("cookie", &session.cookie)
                .header("x-csrf-token", &session.csrf);
        }
        request
    }

    async fn get(&self, session: &Session, path: &str) -> (StatusCode, Value) {
        reply(self.call(reqwest::Method::GET, path, Some(session))).await
    }

    async fn post(
        &self,
        session: &Session,
        path: &str,
        key: &str,
        body: &Value,
    ) -> (StatusCode, Value) {
        reply(
            self.call(reqwest::Method::POST, path, Some(session))
                .header("idempotency-key", key)
                .json(body),
        )
        .await
    }

    async fn act(
        &self,
        session: &Session,
        op: &Value,
        verb: &str,
        body: &Value,
    ) -> (StatusCode, Value) {
        let id = op["id"].as_str().unwrap();
        let fresh = self.get(session, &format!("/operations/{id}")).await.1;
        reply(
            self.call(
                reqwest::Method::POST,
                &format!("/operations/{id}:{verb}"),
                Some(session),
            )
            .header(
                "idempotency-key",
                format!("{verb}-{id}-{}", fresh["version"]),
            )
            .header("if-match", format!("\"{}\"", fresh["version"]))
            .json(body),
        )
        .await
    }

    async fn approve(
        &self,
        session: &Session,
        id: &str,
        step: usize,
        confirmation: &str,
    ) -> (StatusCode, Value) {
        let fresh = self.get(session, &format!("/operations/{id}")).await.1;
        reply(
            self.call(
                reqwest::Method::POST,
                &format!("/operations/{id}/approvals"),
                Some(session),
            )
            .header(
                "idempotency-key",
                format!("approve-{id}-{}-{confirmation}", fresh["version"]),
            )
            .header("if-match", format!("\"{}\"", fresh["version"]))
            .json(&json!({"step": step, "confirmation": confirmation})),
        )
        .await
    }

    async fn wait_for(&self, session: &Session, id: &str, state: &str) -> Value {
        for _ in 0..500 {
            let (_, op) = self.get(session, &format!("/operations/{id}")).await;
            if op["state"] == state {
                return op;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let (_, op) = self.get(session, &format!("/operations/{id}")).await;
        panic!("operation never reached {state}: {op:#}");
    }

    async fn deployment(&self, session: &Session) -> String {
        let (status, deployment) = self
            .post(
                session,
                "/deployments",
                &format!("dep-{}", rand_suffix()),
                &json!({"name": "prod", "driver": "model", "settings": {"namespace": "matrix", "admin_token_ref": "env:ADMIN"}}),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{deployment}");
        deployment["id"].as_str().unwrap().to_owned()
    }

    fn journal(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("data/journal.jsonl")).unwrap()
    }
}

fn rand_suffix() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

struct Session {
    cookie: String,
    csrf: String,
    subject: String,
}

async fn reply(request: reqwest::RequestBuilder) -> (StatusCode, Value) {
    let response = request.send().await.unwrap();
    let status = response.status();
    let text = response.text().await.unwrap();
    (
        status,
        serde_json::from_str(&text).unwrap_or(Value::String(text)),
    )
}

// ---- sessions and roles ----------------------------------------------------

#[tokio::test]
async fn sessions_are_oidc_backed_and_roles_are_enforced_server_side() {
    let operator = Operator::start().await;

    // No role, no session.
    let (status, error) = operator.login("mallory").await.err().unwrap();
    assert_eq!(status, StatusCode::FORBIDDEN, "{error}");

    let (status, _) = reply(operator.call(reqwest::Method::GET, "/view", None)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let viewer = operator.login("victor").await.unwrap();
    assert_eq!(operator.get(&viewer, "/view").await.0, StatusCode::OK);
    let (status, error) = operator
        .post(
            &viewer,
            "/connections",
            "v1",
            &json!({"name": "synapse", "base_url": "http://127.0.0.1:1"}),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{error}");

    let alice = operator.login("alice").await.unwrap();
    // CSRF: an unsafe request without the token, or from another origin.
    let (status, _) = reply(
        operator
            .http
            .post(format!("{}{PREFIX}/connections", operator.base))
            .header("cookie", &alice.cookie)
            .header("idempotency-key", "no-csrf")
            .json(&json!({"name": "x", "base_url": "http://127.0.0.1:1"})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = reply(
        operator
            .call(reqwest::Method::POST, "/connections", Some(&alice))
            .header("origin", "https://evil.example")
            .header("idempotency-key", "cross-origin")
            .json(&json!({"name": "x", "base_url": "http://127.0.0.1:1"})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // An operator cannot change policy; only an approver can.
    let (_, policy) = operator.get(&alice, "/policies/default").await;
    let (status, _) = reply(
        operator
            .call(reqwest::Method::PUT, "/policies/default", Some(&alice))
            .header("if-match", format!("\"{}\"", policy["version"]))
            .json(&json!({"approval_risks": [], "typed_confirmation": false})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // A callback without the browser-binding cookie is refused.
    let start = operator
        .http
        .get(format!("{}{PREFIX}/session/login", operator.base))
        .send()
        .await
        .unwrap();
    let authorize = start.headers()["location"].to_str().unwrap().to_owned();
    let back = operator
        .http
        .get(format!("{authorize}&user=alice"))
        .send()
        .await
        .unwrap();
    let callback = back.headers()["location"].to_str().unwrap().to_owned();
    let (status, _) = reply(operator.http.get(&callback)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Logout ends the session for good.
    let (status, _) =
        reply(operator.call(reqwest::Method::POST, "/session/logout", Some(&alice))).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(
        operator.get(&alice, "/view").await.0,
        StatusCode::UNAUTHORIZED
    );
}

// ---- availability while homeservers are down ------------------------------

#[tokio::test]
async fn the_console_answers_while_both_homeservers_are_down() {
    let operator = Operator::start().await;
    let alice = operator.login("alice").await.unwrap();
    // Two connections to a port with nothing listening: Synapse and
    // Spindle, both stopped.
    let mut ids = Vec::new();
    drop(operator.homeserver.lock().unwrap().take());
    let url = operator.homeserver_url.clone();
    for name in ["synapse", "spindle"] {
        let (status, connection) = operator
            .post(
                &alice,
                "/connections",
                name,
                &json!({"name": name, "base_url": url, "credential": "admin_token"}),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{connection}");
        assert_eq!(
            connection["credential"], "env:ADMIN_TOKEN",
            "a reference, never a value"
        );
        ids.push(connection["id"].as_str().unwrap().to_owned());
    }
    for id in &ids {
        let (status, probed) = operator
            .post(
                &alice,
                &format!("/connections/{id}:probe"),
                &format!("probe-{id}"),
                &json!({}),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{probed}");
        assert_eq!(probed["last_probe"]["reachable"], false);
    }
    let (status, view) = operator.get(&alice, "/view").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(view["connections"].as_array().unwrap().len(), 2);
    let deployment = operator.deployment(&alice).await;
    let (status, assessment) = operator
        .post(
            &alice,
            "/assessments",
            "assess",
            &json!({"deployment": deployment}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{assessment}");
    assert_eq!(assessment["findings"][0]["severity"], "blocker");
}

// ---- idempotency and optimistic concurrency -------------------------------

#[tokio::test]
async fn idempotency_keys_replay_and_refuse_reuse() {
    let operator = Operator::start().await;
    let alice = operator.login("alice").await.unwrap();
    let body = json!({"name": "synapse", "base_url": "https://synapse.example.org"});
    let (first_status, first) = operator.post(&alice, "/connections", "k1", &body).await;
    assert_eq!(first_status, StatusCode::CREATED);
    let replay = operator
        .call(reqwest::Method::POST, "/connections", Some(&alice))
        .header("idempotency-key", "k1")
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(replay.status(), StatusCode::CREATED);
    assert_eq!(replay.headers()["idempotent-replayed"], "true");
    assert_eq!(replay.json::<Value>().await.unwrap()["id"], first["id"]);
    let (_, list) = operator.get(&alice, "/connections").await;
    assert_eq!(
        list["items"].as_array().unwrap().len(),
        1,
        "the retry created nothing"
    );

    let (status, error) = operator
        .post(
            &alice,
            "/connections",
            "k1",
            &json!({"name": "other", "base_url": "https://x.example"}),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(error["error"]["code"], "idempotency_key_reused");

    let (status, error) = reply(
        operator
            .call(reqwest::Method::POST, "/connections", Some(&alice))
            .json(&body),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(error["error"]["code"], "idempotency_key_required");

    // Keys are per person: Bob's k1 is not Alice's.
    let carol = operator.login("carol").await.unwrap();
    assert_eq!(
        operator.post(&carol, "/connections", "k1", &body).await.0,
        StatusCode::CREATED
    );
}

#[tokio::test]
async fn acting_needs_the_current_etag() {
    let operator = Operator::start().await;
    let alice = operator.login("alice").await.unwrap();
    let deployment = operator.deployment(&alice).await;
    let (_, op) = operator
        .post(
            &alice,
            "/operations",
            "op",
            &json!({"deployment": deployment, "action": "migrate"}),
        )
        .await;
    let id = op["id"].as_str().unwrap();
    let waiting = operator.wait_for(&alice, id, "awaiting_approval").await;

    let response = operator
        .call(
            reqwest::Method::GET,
            &format!("/operations/{id}"),
            Some(&alice),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(
        response.headers()["etag"],
        format!("\"{}\"", waiting["version"]).as_str()
    );

    let (status, _) = reply(
        operator
            .call(
                reqwest::Method::POST,
                &format!("/operations/{id}:pause"),
                Some(&alice),
            )
            .header("idempotency-key", "no-precondition"),
    )
    .await;
    assert_eq!(status, StatusCode::PRECONDITION_REQUIRED);
    let (status, error) = reply(
        operator
            .call(
                reqwest::Method::POST,
                &format!("/operations/{id}:pause"),
                Some(&alice),
            )
            .header("idempotency-key", "stale")
            .header("if-match", "\"1\""),
    )
    .await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED, "{error}");
    let (status, paused) = operator.act(&alice, &op, "pause", &json!({})).await;
    assert_eq!(status, StatusCode::OK, "{paused}");
    assert_eq!(paused["state"], "paused");
}

// ---- leases, approvals, evidence and audit --------------------------------

#[tokio::test]
async fn a_persisted_lease_rejects_conflicting_operations() {
    let operator = Operator::start().await;
    let alice = operator.login("alice").await.unwrap();
    let deployment = operator.deployment(&alice).await;
    let (_, first) = operator
        .post(
            &alice,
            "/operations",
            "first",
            &json!({"deployment": deployment, "action": "migrate"}),
        )
        .await;
    operator
        .wait_for(&alice, first["id"].as_str().unwrap(), "awaiting_approval")
        .await;

    let (status, error) = operator
        .post(
            &alice,
            "/operations",
            "second",
            &json!({"deployment": deployment, "action": "reversible"}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(error["error"]["code"], "lease_held");

    // The lease survives a restart: it is in the journal, not in memory.
    let operator = operator.crash_and_restart().await;
    let alice = operator.login("alice").await.unwrap();
    let (status, _) = operator
        .post(
            &alice,
            "/operations",
            "third",
            &json!({"deployment": deployment, "action": "reversible"}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);

    let (status, cancelled) = operator.act(&alice, &first, "cancel", &json!({})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(cancelled["state"], "cancelled");
    let (status, _) = operator
        .post(
            &alice,
            "/operations",
            "fourth",
            &json!({"deployment": deployment, "action": "reversible"}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
}

#[tokio::test]
async fn high_risk_steps_need_an_independent_typed_approval_and_everything_is_audited() {
    let operator = Operator::start().await;
    let carol = operator.login("carol").await.unwrap();
    let bob = operator.login("bob").await.unwrap();
    let deployment = operator.deployment(&carol).await;
    let (status, op) = operator
        .post(
            &carol,
            "/operations",
            "migrate",
            &json!({"deployment": deployment, "action": "migrate"}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{op}");
    let id = op["id"].as_str().unwrap();
    let waiting = operator.wait_for(&carol, id, "awaiting_approval").await;
    assert_eq!(waiting["steps"][1]["state"], "completed");
    assert_eq!(
        waiting["steps"][2]["state"], "pending",
        "the high-risk step has not run"
    );

    // Carol holds the approver role but asked for this herself.
    let (status, _) = operator
        .approve(&carol, id, 2, &format!("{id}/switch"))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // Bob must type what he is approving.
    let (status, error) = operator.approve(&bob, id, 2, "yes").await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(error["error"]["code"], "confirmation_mismatch");
    let (status, approved) = operator.approve(&bob, id, 2, &format!("{id}/switch")).await;
    assert_eq!(status, StatusCode::OK, "{approved}");
    let done = operator.wait_for(&carol, id, "succeeded").await;
    assert_eq!(done["approvals"][0]["approver"], bob.subject.as_str());
    let (_, view) = operator.get(&carol, "/view").await;
    assert!(
        view["deployments"][0]["lease"].is_null(),
        "a finished operation releases its lease"
    );

    // Evidence is stored redacted, and served until it expires.
    let artifact = done["steps"][1]["artifacts"][0].as_str().unwrap();
    let (status, evidence) = operator.get(&bob, &format!("/artifacts/{artifact}")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(evidence["content"]["replicas"], 0);
    assert_eq!(evidence["content"]["admin_token"], "[redacted]");

    // The audit trail names actor, request, approval and every step.
    let (_, audit) = operator
        .get(&bob, &format!("/audit?operation={id}&limit=500"))
        .await;
    let changes: Vec<&str> = audit["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|event| event["change"]["type"].as_str().unwrap())
        .collect();
    for expected in [
        "operation_created",
        "lease_acquired",
        "step_started",
        "step_completed",
        "artifact_stored",
        "approval_recorded",
        "lease_released",
    ] {
        assert!(
            changes.contains(&expected),
            "audit lacks {expected}: {changes:?}"
        );
    }
    let created = &audit["events"][0];
    assert_eq!(created["actor"]["subject"], carol.subject.as_str());
    let approval = audit["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|event| event["change"]["type"] == "approval_recorded")
        .unwrap();
    assert_eq!(approval["actor"]["subject"], bob.subject.as_str());

    // No secret reached the audit output or the journal on disk: not the
    // driver's leaked token, not a session id.
    let (_, everything) = operator.get(&bob, "/audit?limit=500").await;
    let text = everything.to_string();
    assert!(!text.contains("syt_"), "{text}");
    let journal = operator.journal();
    assert!(!journal.contains("syt_"));
    assert!(!journal.contains(CLIENT_SECRET));
    let session_id = bob.cookie.split_once('=').unwrap().1;
    assert!(
        !journal.contains(session_id),
        "only session hashes are recorded"
    );
}

// ---- restart, cancel and rollback -----------------------------------------

#[tokio::test]
async fn a_restart_resumes_from_checkpoints_without_repeating_mutations() {
    let operator = Operator::start().await;
    let alice = operator.login("alice").await.unwrap();
    let deployment = operator.deployment(&alice).await;
    // `patch` applies its change and then the process dies before the
    // checkpoint is written.
    operator
        .driver
        .world
        .lock()
        .unwrap()
        .hang
        .insert("patch".to_owned());
    let (_, op) = operator
        .post(
            &alice,
            "/operations",
            "op",
            &json!({"deployment": deployment, "action": "reversible"}),
        )
        .await;
    let id = op["id"].as_str().unwrap().to_owned();
    for _ in 0..500 {
        let (_, now) = operator.get(&alice, &format!("/operations/{id}")).await;
        if now["steps"][1]["state"] == "running" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    operator.driver.world.lock().unwrap().hang.clear();
    let operator = operator.crash_and_restart().await;
    let alice = operator.login("alice").await.unwrap();
    let done = operator.wait_for(&alice, &id, "succeeded").await;
    assert_eq!(done["steps"][1]["checkpoint"], json!({"observed": "patch"}));

    let world = operator.driver.world.lock().unwrap();
    let ran = |name: &str| {
        world
            .executions
            .iter()
            .filter(|(_, step)| step == name)
            .count()
    };
    assert_eq!(ran("scale-down"), 1, "a completed step is never run again");
    assert_eq!(
        ran("patch"),
        1,
        "an applied mutation is observed, not repeated"
    );
    assert_eq!(world.observations, vec![(id.clone(), "patch".to_owned())]);
}

#[tokio::test]
async fn an_unobservable_interruption_stops_for_a_person() {
    let operator = Operator::start().await;
    let alice = operator.login("alice").await.unwrap();
    let deployment = operator.deployment(&alice).await;
    operator
        .driver
        .world
        .lock()
        .unwrap()
        .hang
        .insert("scale-down".to_owned());
    let (_, op) = operator
        .post(
            &alice,
            "/operations",
            "op",
            &json!({"deployment": deployment, "action": "reversible"}),
        )
        .await;
    let id = op["id"].as_str().unwrap().to_owned();
    while operator.get(&alice, &format!("/operations/{id}")).await.1["steps"][0]["state"]
        != "running"
    {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    {
        let mut world = operator.driver.world.lock().unwrap();
        world.hang.clear();
        world.blind = true;
    }
    let operator = operator.crash_and_restart().await;
    let alice = operator.login("alice").await.unwrap();
    let stuck = operator.wait_for(&alice, &id, "attention_required").await;
    assert!(
        stuck["reason"].as_str().unwrap().contains("unknown"),
        "{stuck}"
    );

    // A person checks the cluster and says the change did happen.
    operator.driver.world.lock().unwrap().blind = false;
    let (status, resumed) = operator
        .act(&alice, &stuck, "resume", &json!({"resolution": "applied"}))
        .await;
    assert_eq!(status, StatusCode::OK, "{resumed}");
    operator.wait_for(&alice, &id, "succeeded").await;
    let world = operator.driver.world.lock().unwrap();
    assert_eq!(
        world
            .executions
            .iter()
            .filter(|(_, s)| s == "scale-down")
            .count(),
        1
    );
}

#[tokio::test]
async fn rollback_compensates_in_reverse_and_stops_at_the_write_boundary() {
    let operator = Operator::start().await;
    let alice = operator.login("alice").await.unwrap();
    let bob = operator.login("bob").await.unwrap();
    let deployment = operator.deployment(&alice).await;

    let (_, op) = operator
        .post(
            &alice,
            "/operations",
            "rev",
            &json!({"deployment": deployment, "action": "reversible", "params": {"fail_at": 1}}),
        )
        .await;
    let id = op["id"].as_str().unwrap().to_owned();
    let failed = operator.wait_for(&alice, &id, "failed").await;
    assert!(
        !failed["steps"][1]["error"]
            .as_str()
            .unwrap()
            .contains("syt_"),
        "{failed}"
    );
    let (status, _) = operator.act(&alice, &failed, "rollback", &json!({})).await;
    assert_eq!(status, StatusCode::OK);
    operator.wait_for(&alice, &id, "rolled_back").await;
    {
        let world = operator.driver.world.lock().unwrap();
        let undone: Vec<&str> = world
            .compensations
            .iter()
            .map(|(_, s)| s.as_str())
            .collect();
        assert_eq!(
            undone,
            ["patch", "scale-down"],
            "newest first, including the failed step"
        );
        assert!(world.applied.is_empty());
    }

    // Past a step that cannot be undone, rollback is refused.
    let (_, op) = operator
        .post(
            &alice,
            "/operations",
            "mig",
            &json!({"deployment": deployment, "action": "migrate", "params": {"fail_at": 3}}),
        )
        .await;
    let id = op["id"].as_str().unwrap().to_owned();
    operator.wait_for(&alice, &id, "awaiting_approval").await;
    operator
        .approve(&bob, &id, 2, &format!("{id}/switch"))
        .await;
    let failed = operator.wait_for(&alice, &id, "failed").await;
    let (status, error) = operator.act(&alice, &failed, "rollback", &json!({})).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(error["error"]["code"], "write_boundary_crossed");
    let (status, cancelled) = operator.act(&alice, &failed, "cancel", &json!({})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(cancelled["state"], "cancelled");
    let (status, error) = operator.act(&alice, &cancelled, "resume", &json!({})).await;
    assert_eq!(status, StatusCode::CONFLICT, "{error}");
}

// ---- the event stream ------------------------------------------------------

#[tokio::test]
async fn operation_events_stream_and_resume_from_last_event_id() {
    let operator = Operator::start().await;
    let alice = operator.login("alice").await.unwrap();
    let deployment = operator.deployment(&alice).await;
    let (_, op) = operator
        .post(
            &alice,
            "/operations",
            "op",
            &json!({"deployment": deployment, "action": "reversible"}),
        )
        .await;
    let id = op["id"].as_str().unwrap();
    // Read live: the stream ends by itself at the terminal state.
    let stream = operator
        .call(
            reqwest::Method::GET,
            &format!("/operations/{id}/events"),
            Some(&alice),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(stream.headers()["content-type"], "text/event-stream");
    let text = tokio::time::timeout(Duration::from_secs(10), stream.text())
        .await
        .unwrap()
        .unwrap();
    let ids: Vec<u64> = text
        .lines()
        .filter_map(|line| {
            line.strip_prefix("id: ")
                .or_else(|| line.strip_prefix("id:"))
        })
        .map(|id| id.trim().parse().unwrap())
        .collect();
    assert!(ids.windows(2).all(|pair| pair[0] < pair[1]), "{ids:?}");
    assert!(text.contains("\"succeeded\""), "{text}");

    // Reconnecting after the third event replays only what came after it.
    let resumed = operator
        .call(
            reqwest::Method::GET,
            &format!("/operations/{id}/events"),
            Some(&alice),
        )
        .header("last-event-id", ids[2].to_string())
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let resumed_ids: Vec<u64> = resumed
        .lines()
        .filter_map(|line| {
            line.strip_prefix("id: ")
                .or_else(|| line.strip_prefix("id:"))
        })
        .map(|id| id.trim().parse().unwrap())
        .collect();
    assert_eq!(resumed_ids, ids[3..]);
}

#[tokio::test]
async fn inline_secrets_are_refused_at_the_door() {
    let operator = Operator::start().await;
    let alice = operator.login("alice").await.unwrap();
    let (status, error) = operator
        .post(&alice, "/deployments", "inline", &json!({"name": "prod", "driver": "model", "settings": {"db": {"password": "hunter2"}}}))
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("settings.db.password")
    );
    let deployment = operator.deployment(&alice).await;
    let (status, _) = operator
        .post(&alice, "/operations", "inline-op", &json!({"deployment": deployment, "action": "reversible", "params": {"token": "syt_abc"}}))
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (status, _) = operator
        .post(
            &alice,
            "/connections",
            "inline-conn",
            &json!({"name": "x", "base_url": "https://x.example", "credential": "syt_abc"}),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(!operator.journal().contains("hunter2"));
}

// ---- the console (#458) and its homeserver views --------------------------

const ADMIN_TOKEN: &str = "syt_b3BlcmF0b3I_fakeadmintoken_0aBcD";

/// A stand-in homeserver serving the Synapse admin API the console reads.
/// It records every request so a test can see what the operator asked.
#[derive(Clone, Default)]
struct Homeserver {
    seen: Arc<Mutex<Vec<(String, String)>>>,
    /// Method and decoded path of every request, for the write routes.
    calls: Arc<Mutex<Vec<(String, String)>>>,
    changes: Arc<Mutex<Administered>>,
}

/// What the administration driver may change, for the accounts and rooms
/// its tests use (`@dora`, `@root`, `!lobby`).
#[expect(
    clippy::struct_excessive_bools,
    reason = "each is one independent fact about the homeserver"
)]
#[derive(Default)]
struct Administered {
    locked: bool,
    blocked: bool,
    phone_gone: bool,
    /// Accept a write and do nothing, as a server that does not know the
    /// field does.
    deaf: bool,
}

/// The routes the driver uses. Like a real homeserver, a PUT on an account
/// that is not there creates it.
fn administered(server: &Homeserver, method: &str, path: &str, body: &str) -> Option<Value> {
    let mut held = server.changes.lock().unwrap();
    let sent: Value = serde_json::from_str(body).unwrap_or(Value::Null);
    let deaf = held.deaf;
    match (method, path) {
        ("GET", "/_matrix/client/v3/account/whoami") => {
            Some(json!({"user_id": "@root:hs.example", "device_id": "OPERATOR"}))
        }
        ("GET", "/_synapse/admin/v2/users/@root:hs.example") => {
            Some(json!({"name": "@root:hs.example", "admin": true, "locked": false}))
        }
        (_, "/_synapse/admin/v2/users/@dora:hs.example") => {
            if method == "PUT" && !deaf {
                held.locked = sent["locked"].as_bool().unwrap();
            }
            Some(
                json!({"name": "@dora:hs.example", "admin": false, "deactivated": false,
                        "locked": held.locked}),
            )
        }
        ("GET", "/_synapse/admin/v2/users/@root:hs.example/devices") => {
            Some(json!({"devices": [{"device_id": "OPERATOR"}]}))
        }
        ("GET", "/_synapse/admin/v2/users/@dora:hs.example/devices") => {
            let phone = json!({"device_id": "MY PHONE/1"});
            Some(json!({"devices": if held.phone_gone { vec![] } else { vec![phone] }}))
        }
        ("DELETE", "/_synapse/admin/v2/users/@dora:hs.example/devices/MY PHONE/1") => {
            held.phone_gone = true;
            Some(json!({}))
        }
        (_, "/_synapse/admin/v1/rooms/!lobby:hs.example/block") => {
            if method == "PUT" && !deaf {
                held.blocked = sent["block"].as_bool().unwrap();
            }
            Some(json!({"block": held.blocked}))
        }
        _ => None,
    }
}

#[allow(clippy::too_many_lines)] // one table of canned answers
async fn homeserver_admin(
    State(server): State<Homeserver>,
    method: axum::http::Method,
    headers: HeaderMap,
    uri: axum::http::Uri,
    sent: String,
) -> Response {
    let authorization = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    // Decoded, as a homeserver's router decodes it.
    let path = percent_decode(uri.path());
    let query = uri.query().unwrap_or_default().to_owned();
    server
        .seen
        .lock()
        .unwrap()
        .push((format!("{path}?{query}"), authorization.clone()));
    server
        .calls
        .lock()
        .unwrap()
        .push((method.to_string(), path.clone()));
    if method == axum::http::Method::POST
        && path.starts_with("/_synapse/admin/v1/registrations/pending/")
    {
        if authorization != format!("Bearer {ADMIN_TOKEN}") {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({"errcode": "M_UNKNOWN_TOKEN", "error": "no"})),
            )
                .into_response();
        }
        if path.contains("@broken:") {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"errcode": "M_UNKNOWN", "error": "boom"})),
            )
                .into_response();
        }
        return Json(json!({"user_id": "@new:hs.example", "password_hash": "never"}))
            .into_response();
    }
    if authorization != format!("Bearer {ADMIN_TOKEN}") {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"errcode": "M_UNKNOWN_TOKEN", "error": "no"})),
        )
            .into_response();
    }
    if let Some(answer) = administered(&server, method.as_str(), &path, &sent) {
        return Json(answer).into_response();
    }
    let alice = "@alice:hs.example";
    let room = "!ops:hs.example";
    let body = match path.as_str() {
        "/_synapse/admin/v2/users" => json!({
            "users": [{
                "name": alice, "displayname": "Alice", "admin": false, "deactivated": false,
                "locked": true, "suspended": false, "erased": false, "shadow_banned": false,
                "creation_ts": 1_700_000_000_000_u64, "last_seen_ts": null,
                "password_hash": "$argon2id$should-never-leave",
                "internal_note": "not for the browser",
            }],
            "total": 3,
            "next_token": "2",
        }),
        "/_synapse/admin/v2/users/@alice:hs.example" => json!({
            "name": alice, "displayname": "Alice", "admin": false, "deactivated": false,
            "locked": true, "suspended": false, "erased": false,
            "threepids": [{"medium": "email", "address": "alice@example.org"}],
            "external_ids": [],
            "password_hash": "$argon2id$should-never-leave",
        }),
        "/_synapse/admin/v2/users/@alice:hs.example/devices" => json!({
            "devices": [{"device_id": "PHONE", "display_name": "Phone",
                         "last_seen_ts": 1, "last_seen_ip": "203.0.113.7",
                         "last_seen_user_agent": "Element X"}],
            "total": 1,
        }),
        "/_synapse/admin/v1/users/@alice:hs.example/joined_rooms" => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"errcode": "M_UNKNOWN", "error": "boom"})),
            )
                .into_response();
        }
        "/_synapse/admin/v1/registrations/pending" => json!({
            "pending": [{"user_id": "@new:hs.example", "password_hash": "never"}],
            "total": 1,
        }),
        "/_synapse/admin/v1/rooms" => json!({
            "rooms": [{"room_id": room, "name": "Ops", "canonical_alias": null,
                       "joined_members": 2, "joined_local_members": 1, "version": "11",
                       "creator": alice, "encryption": null, "federatable": true,
                       "public": false, "join_rules": "invite", "room_type": null,
                       "state_events": 9}],
            "offset": 0, "total_rooms": 1,
        }),
        "/_synapse/admin/v1/rooms/!ops:hs.example" => json!({
            "room_id": room, "name": "Ops", "topic": "on call", "canonical_alias": null,
            "joined_members": 2, "joined_local_members": 1, "joined_local_devices": 1,
            "version": "11", "creator": alice, "encryption": "m.megolm.v1.aes-sha2",
            "federatable": true, "public": false, "join_rules": "invite",
            "guest_access": null, "history_visibility": "shared", "state_events": 9,
            "room_type": null, "forgotten": false,
        }),
        "/_synapse/admin/v1/rooms/!ops:hs.example/members" => {
            json!({"members": [alice, "@bob:elsewhere.example"], "total": 2})
        }
        "/_synapse/admin/v1/rooms/!ops:hs.example/block" => {
            json!({"block": true, "user_id": "@root:hs.example"})
        }
        "/_synapse/admin/v1/scheduled_tasks" => json!({"scheduled_tasks": []}),
        "/_synapse/admin/v1/event_reports" => json!({
            "event_reports": [{"id": 4, "received_ts": 5, "room_id": room, "name": "Ops",
                               "event_id": "$e", "user_id": alice,
                               "sender": "@bob:elsewhere.example", "reason": "spam",
                               "score": -100}],
            "total": 1,
        }),
        _ => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({"errcode": "M_NOT_FOUND", "error": "no"})),
            )
                .into_response();
        }
    };
    Json(body).into_response()
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && let Some(byte) = raw
                .get(index + 1..index + 3)
                .and_then(|hex| u8::from_str_radix(hex, 16).ok())
        {
            out.push(byte);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(out).unwrap()
}

impl Homeserver {
    /// Serve at the address the operator's credentials are declared for.
    fn start(operator: &Operator) -> (Homeserver, String) {
        let server = Homeserver::default();
        let listener = operator.homeserver.lock().unwrap().take().unwrap();
        listener.set_nonblocking(true).unwrap();
        let listener = tokio::net::TcpListener::from_std(listener).unwrap();
        let url = operator.homeserver_url.clone();
        let app = Router::new()
            .fallback(homeserver_admin)
            .with_state(server.clone());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (server, url)
    }

    fn seen(&self) -> Vec<(String, String)> {
        self.seen.lock().unwrap().clone()
    }

    fn calls(&self) -> Vec<(String, String)> {
        self.calls.lock().unwrap().clone()
    }
}

impl Operator {
    /// A connection to `url` whose admin credential is the file `token`.
    async fn connection(&self, session: &Session, url: &str, token: Option<&str>) -> String {
        let mut body = json!({"name": "homeserver", "base_url": url});
        if let Some(token) = token {
            // The name the test configuration declares for this token's
            // file; a connection names a declared credential, never a
            // reference of its own.
            let name = match token {
                ADMIN_TOKEN => "hs_admin",
                "syt_not_the_right_token" => "hs_wrong",
                other => panic!("the test configuration declares no credential for {other}"),
            };
            body["credential"] = json!(name);
        }
        let (status, connection) = self
            .post(
                session,
                "/connections",
                &format!("conn-{}", rand_suffix()),
                &body,
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{connection}");
        connection["id"].as_str().unwrap().to_owned()
    }
}

/// The pending-registration list is a read-only view with fixed fields.
#[tokio::test]
async fn pending_registrations_are_listed_read_only() {
    let operator = Operator::start().await;
    let (homeserver, url) = Homeserver::start(&operator);
    let victor = operator.login("victor").await.unwrap();
    let alice = operator.login("alice").await.unwrap();
    let id = operator.connection(&alice, &url, Some(ADMIN_TOKEN)).await;
    let (status, body) = operator
        .get(&victor, &format!("/connections/{id}/registrations/pending"))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["total"], 1);
    assert_eq!(body["pending"][0]["user_id"], "@new:hs.example");
    assert!(body["pending"][0].get("password_hash").is_none(), "{body}");
    let (asked, _) = &homeserver.seen()[0];
    assert!(asked.starts_with("/_synapse/admin/v1/registrations/pending"));
}

fn decided_events(audit: &Value) -> Vec<Value> {
    audit["events"]
        .as_array()
        .or_else(|| audit.as_array())
        .map(|events| {
            events
                .iter()
                .filter(|e| e["change"]["type"] == "registration_decided")
                .cloned()
                .collect()
        })
        .unwrap_or_default()
}

/// An approver approves or rejects through the operator: the right
/// upstream path is called with the credential, one audit event is
/// written, and neither the credential nor the upstream body is in it.
#[tokio::test]
async fn an_approver_decides_pending_registrations_and_it_is_audited() {
    let operator = Operator::start().await;
    let (homeserver, url) = Homeserver::start(&operator);
    let alice = operator.login("alice").await.unwrap();
    let bob = operator.login("bob").await.unwrap();
    let id = operator.connection(&alice, &url, Some(ADMIN_TOKEN)).await;
    let base = format!("/connections/{id}/registrations/pending/%40new%3Ahs.example");

    let (status, body) = operator
        .post(&bob, &format!("{base}/approve"), "approve-1", &json!({}))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["user_id"], "@new:hs.example");
    assert_eq!(body["decision"], "approved");
    assert!(body.get("password_hash").is_none(), "{body}");
    assert_eq!(
        homeserver.calls(),
        vec![(
            "POST".to_owned(),
            "/_synapse/admin/v1/registrations/pending/@new:hs.example/approve".to_owned()
        )]
    );
    assert_eq!(
        homeserver.seen()[0].1,
        format!("Bearer {ADMIN_TOKEN}"),
        "the credential reached the homeserver"
    );

    let (status, _) = operator
        .post(&bob, &format!("{base}/reject"), "reject-1", &json!({}))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        homeserver.calls()[1].1,
        "/_synapse/admin/v1/registrations/pending/@new:hs.example/reject"
    );

    let (_, audit) = operator.get(&bob, "/audit?limit=500").await;
    let events = decided_events(&audit);
    assert_eq!(events.len(), 2, "{audit}");
    assert_eq!(events[0]["change"]["decision"], "approved");
    assert_eq!(events[0]["change"]["user_id"], "@new:hs.example");
    assert_eq!(events[1]["change"]["decision"], "rejected");
    for text in [audit.to_string(), operator.journal()] {
        assert!(!text.contains(ADMIN_TOKEN), "the admin token leaked");
        assert!(!text.contains("never"), "an upstream field leaked");
    }
}

/// Viewers and operators may not decide, and the homeserver is not called;
/// a request without the CSRF token is refused too.
#[tokio::test]
async fn deciding_a_registration_needs_the_approver_role_and_csrf() {
    let operator = Operator::start().await;
    let (homeserver, url) = Homeserver::start(&operator);
    let alice = operator.login("alice").await.unwrap();
    let victor = operator.login("victor").await.unwrap();
    let bob = operator.login("bob").await.unwrap();
    let id = operator.connection(&alice, &url, Some(ADMIN_TOKEN)).await;
    let path = format!("/connections/{id}/registrations/pending/%40new%3Ahs.example/approve");
    for (session, key) in [(&victor, "viewer"), (&alice, "operator")] {
        let (status, body) = operator.post(session, &path, key, &json!({})).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    }
    let (status, _) = reply(
        operator
            .http
            .post(format!("{}{PREFIX}{path}", operator.base))
            .header("cookie", &bob.cookie)
            .header("idempotency-key", "no-csrf-decision")
            .json(&json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(homeserver.calls().is_empty(), "{:?}", homeserver.calls());
    let (_, audit) = operator.get(&bob, "/audit?limit=500").await;
    assert!(decided_events(&audit).is_empty());
}

/// A homeserver that fails the call gives the named error and nothing is
/// journalled as decided.
#[tokio::test]
async fn a_failing_homeserver_is_named_and_nothing_is_journalled() {
    let operator = Operator::start().await;
    let (homeserver, url) = Homeserver::start(&operator);
    let alice = operator.login("alice").await.unwrap();
    let bob = operator.login("bob").await.unwrap();
    let id = operator.connection(&alice, &url, Some(ADMIN_TOKEN)).await;
    let (status, body) = operator
        .post(
            &bob,
            &format!("/connections/{id}/registrations/pending/%40broken%3Ahs.example/approve"),
            "broken-1",
            &json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
    assert_eq!(body["error"]["code"], "homeserver_error");
    assert_eq!(homeserver.calls().len(), 1);
    let (_, audit) = operator.get(&bob, "/audit?limit=500").await;
    assert!(decided_events(&audit).is_empty(), "{audit}");
}

/// People & access and Rooms & safety read the homeserver through the
/// operator: the browser gets fixed fields, never the credential, and a
/// viewer does not see contact details or addresses.
#[tokio::test]
async fn people_and_rooms_come_from_the_homeserver_without_its_credential() {
    let operator = Operator::start().await;
    let (homeserver, url) = Homeserver::start(&operator);
    let alice = operator.login("alice").await.unwrap();
    let victor = operator.login("victor").await.unwrap();
    let id = operator.connection(&alice, &url, Some(ADMIN_TOKEN)).await;

    let (status, people) = operator
        .get(
            &victor,
            &format!("/connections/{id}/people?search=ali&limit=1000"),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{people}");
    assert_eq!(people["total"], 3);
    assert_eq!(people["next"], 2, "an offset, as a number");
    let person = &people["people"][0];
    assert_eq!(person["name"], "@alice:hs.example");
    assert_eq!(person["locked"], true);
    assert!(person.get("password_hash").is_none(), "{person}");
    assert!(person.get("internal_note").is_none(), "{person}");
    let (asked, authorization) = &homeserver.seen()[0];
    assert!(asked.contains("name=ali"), "{asked}");
    assert!(
        asked.contains("limit=100"),
        "the page size is capped: {asked}"
    );
    assert_eq!(authorization, &format!("Bearer {ADMIN_TOKEN}"));

    // A viewer's person page: devices, no address, no email; the rooms
    // lookup failed and says so rather than blanking the page.
    let path = format!("/connections/{id}/people/%40alice%3Ahs.example");
    let (status, page) = operator.get(&victor, &path).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["devices"][0]["device_id"], "PHONE");
    assert!(page["devices"][0].get("last_seen_ip").is_none(), "{page}");
    assert!(page["person"].get("threepids").is_none(), "{page}");
    assert!(page["person"].get("password_hash").is_none(), "{page}");
    assert_eq!(page["joined_rooms"], Value::Null);
    assert_eq!(page["unavailable"][0]["part"], "joined_rooms");
    assert_eq!(page["unavailable"][0]["code"], "homeserver_error");
    // An operator sees them.
    let (_, page) = operator.get(&alice, &path).await;
    assert_eq!(page["devices"][0]["last_seen_ip"], "203.0.113.7");
    assert_eq!(
        page["person"]["threepids"][0]["address"],
        "alice@example.org"
    );

    let (status, rooms) = operator
        .get(
            &victor,
            &format!("/connections/{id}/rooms?search=op&order_by=joined_members"),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{rooms}");
    assert_eq!(rooms["rooms"][0]["room_id"], "!ops:hs.example");
    assert_eq!(rooms["total"], 1);
    assert_eq!(rooms["next"], Value::Null);
    let (status, _) = operator
        .get(
            &victor,
            &format!("/connections/{id}/rooms?order_by=password"),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    let (status, room) = operator
        .get(
            &victor,
            &format!("/connections/{id}/rooms/%21ops%3Ahs.example"),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{room}");
    assert_eq!(room["room"]["topic"], "on call");
    assert_eq!(room["block"]["block"], true);
    assert_eq!(room["members"]["total"], 2);
    assert_eq!(room["reports"][0]["reason"], "spam");
    assert_eq!(room["tasks"], json!([]));
    assert_eq!(room["unavailable"], json!([]));

    let (status, reports) = operator
        .get(&victor, &format!("/connections/{id}/reports"))
        .await;
    assert_eq!(status, StatusCode::OK, "{reports}");
    assert_eq!(reports["reports"][0]["id"], 4);

    // The credential reached the homeserver and nowhere else.
    let (_, view) = operator.get(&victor, "/view").await;
    let (_, audit) = operator.get(&alice, "/audit").await;
    for text in [view.to_string(), audit.to_string(), operator.journal()] {
        assert!(!text.contains(ADMIN_TOKEN), "the admin token leaked");
    }
    // Reads need a session.
    let (status, _) = reply(operator.call(
        reqwest::Method::GET,
        &format!("/connections/{id}/people"),
        None,
    ))
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

/// Every way the homeserver side can fail has its own code, so the console
/// can say what is wrong instead of showing an empty table.
#[tokio::test]
async fn homeserver_failures_are_named_not_blank() {
    let operator = Operator::start().await;
    let (_, url) = Homeserver::start(&operator);
    let alice = operator.login("alice").await.unwrap();

    let without = operator.connection(&alice, &url, None).await;
    let (status, error) = operator
        .get(&alice, &format!("/connections/{without}/people"))
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{error}");
    assert_eq!(error["error"]["code"], "no_credential");

    let wrong = operator
        .connection(&alice, &url, Some("syt_not_the_right_token"))
        .await;
    let (status, error) = operator
        .get(&alice, &format!("/connections/{wrong}/rooms"))
        .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{error}");
    assert_eq!(error["error"]["code"], "homeserver_refused");
    assert!(!error.to_string().contains("syt_not_the_right_token"));

    let (status, error) = operator
        .post(
            &alice,
            "/connections",
            "missing-secret",
            &json!({"name": "gone", "base_url": url, "credential": "missing"}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{error}");
    let gone = error["id"].as_str().unwrap();
    let (status, error) = operator
        .get(&alice, &format!("/connections/{gone}/people"))
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{error}");
    assert_eq!(error["error"]["code"], "credential_unavailable");

    let (status, _) = operator.get(&alice, "/connections/nope/people").await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // The same credential for an address where nothing answers.
    let operator = Operator::start().await;
    drop(operator.homeserver.lock().unwrap().take());
    let alice = operator.login("alice").await.unwrap();
    let stopped = operator
        .connection(&alice, &operator.homeserver_url, Some(ADMIN_TOKEN))
        .await;
    let (status, error) = operator
        .get(&alice, &format!("/connections/{stopped}/reports"))
        .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{error}");
    assert_eq!(error["error"]["code"], "homeserver_unreachable");
}

/// The console is three static files on the operator's own origin, with a
/// policy that lets them load and call nothing else.
#[tokio::test]
async fn the_console_is_served_from_the_operator_with_a_strict_policy() {
    let operator = Operator::start().await;
    let root = operator
        .http
        .get(format!("{}/", operator.base))
        .send()
        .await
        .unwrap();
    assert!(root.status().is_redirection());
    assert_eq!(root.headers()["location"], "/console/");

    let page = operator
        .http
        .get(format!("{}/console/", operator.base))
        .send()
        .await
        .unwrap();
    assert_eq!(page.status(), StatusCode::OK);
    let policy = page.headers()["content-security-policy"]
        .to_str()
        .unwrap()
        .to_owned();
    assert!(policy.contains("script-src 'self'"), "{policy}");
    assert!(policy.contains("frame-ancestors 'none'"), "{policy}");
    assert!(!policy.contains("unsafe-inline"), "{policy}");
    assert_eq!(page.headers()["x-frame-options"], "DENY");
    let html = page.text().await.unwrap();
    // The accessibility skeleton: a language, a skip link, landmarks, a
    // live region, and no inline script.
    for needle in [
        "<html lang=\"en\"",
        "class=\"skip-link\" href=\"#main\"",
        "<nav aria-label=\"Primary\">",
        "<main id=\"main\"",
        "aria-live=\"polite\"",
        "<script src=\"/console/app.js\" defer></script>",
    ] {
        assert!(html.contains(needle), "{needle} missing");
    }
    for (path, kind) in [
        ("/console/app.js", "text/javascript"),
        ("/console/app.css", "text/css"),
    ] {
        let asset = operator
            .http
            .get(format!("{}{path}", operator.base))
            .send()
            .await
            .unwrap();
        assert_eq!(asset.status(), StatusCode::OK);
        assert!(
            asset.headers()["content-type"]
                .to_str()
                .unwrap()
                .starts_with(kind)
        );
    }
    // The script reads only the operator API and never stores anything.
    let script = operator
        .http
        .get(format!("{}/console/app.js", operator.base))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(script.contains("const API = \"/_spindle/operator/v1\""));
    for forbidden in [
        "localStorage",
        "sessionStorage",
        "indexedDB",
        "innerHTML",
        "/_synapse",
        "/_matrix",
    ] {
        assert!(!script.contains(forbidden), "the console uses {forbidden}");
    }
    // The API keeps its own closed policy.
    let (status, _) = reply(operator.call(reqwest::Method::GET, "/view", None)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let api = operator
        .http
        .get(format!("{}{PREFIX}/view", operator.base))
        .send()
        .await
        .unwrap();
    assert_eq!(
        api.headers()["content-security-policy"],
        "default-src 'none'; frame-ancestors 'none'"
    );
}

/// A refused request is not remembered under its key: the refusal changed
/// nothing, and storing it would let anyone grow the journal.
#[tokio::test]
async fn refusals_are_not_stored_under_their_key() {
    let operator = Operator::start().await;
    let victor = operator.login("victor").await.unwrap();
    let before = operator.journal().lines().count();
    for _ in 0..3 {
        let response = operator
            .call(reqwest::Method::POST, "/connections", Some(&victor))
            .header("idempotency-key", "viewer-key")
            .json(&json!({"name": "x", "base_url": "https://x.example"}))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(response.headers().get("idempotent-replayed").is_none());
    }
    assert_eq!(operator.journal().lines().count(), before);
}

/// A policy change that removes a protection takes two approvers: the
/// first records the proposal and the policy is unchanged, the same
/// approver again changes nothing, and a different approver repeating
/// the change applies it.
#[tokio::test]
async fn a_loosening_policy_change_takes_two_approvers() {
    let operator = Operator::start().await;
    let bob = operator.login("bob").await.unwrap();
    let carol = operator.login("carol").await.unwrap();
    let (_, policy) = operator.get(&bob, "/policies/default").await;
    assert_eq!(policy["approval_risks"], json!(["high"]));
    let version = policy["version"].as_u64().unwrap();
    let loosen = json!({"approval_risks": [], "typed_confirmation": true});
    let put = |session: &Session| {
        operator
            .call(reqwest::Method::PUT, "/policies/default", Some(session))
            .header("if-match", format!("\"{version}\""))
            .json(&loosen)
    };
    let (status, _) = reply(put(&bob)).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let (_, policy) = operator.get(&bob, "/policies/default").await;
    assert_eq!(
        policy["approval_risks"],
        json!(["high"]),
        "one approver proposed; nothing was lowered"
    );
    // The same approver again is not a second.
    let (status, _) = reply(put(&bob)).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let (_, policy) = operator.get(&bob, "/policies/default").await;
    assert_eq!(policy["approval_risks"], json!(["high"]));
    // A different approver repeating the identical change applies it.
    let (status, _) = reply(put(&carol)).await;
    assert_eq!(status, StatusCode::OK);
    let (_, policy) = operator.get(&bob, "/policies/default").await;
    assert_eq!(policy["approval_risks"], json!([]));
}

/// A connection names a credential declared in the operator
/// configuration, and only that: an undeclared name and a raw reference
/// are both refused, and a declared credential will not be sent to a
/// plain-http address off loopback.
#[tokio::test]
async fn a_connection_can_only_name_a_declared_credential() {
    let operator = Operator::start().await;
    let alice = operator.login("alice").await.unwrap();
    for (key, body) in [
        (
            "undeclared",
            json!({"name": "x", "base_url": "https://hs.example", "credential": "nope"}),
        ),
        (
            "raw-reference",
            json!({"name": "x", "base_url": "https://hs.example", "credential": "env:SPINDLE_ADMIN_TOKEN"}),
        ),
        (
            "in-the-clear",
            json!({"name": "x", "base_url": "http://hs.example", "credential": "main_admin"}),
        ),
        (
            "to-another-server",
            json!({"name": "x", "base_url": "https://evil.example", "credential": "main_admin"}),
        ),
        (
            "disguised",
            json!({"name": "x", "base_url": "https://hs.example@evil.example", "credential": "main_admin"}),
        ),
    ] {
        let (status, error) = operator.post(&alice, "/connections", key, &body).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{key}: {error}");
    }
    let (status, connection) = operator
        .post(
            &alice,
            "/connections",
            "declared",
            &json!({"name": "x", "base_url": "https://hs.example", "credential": "main_admin"}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{connection}");
    let stored = connection["credential"].as_str().unwrap();
    assert!(
        stored.starts_with("file:") && stored.ends_with("admin-token"),
        "the declared reference is what the connection holds: {stored}"
    );
}

/// Logins in flight from one address are capped, so one address cannot
/// fill the pending table and drop everyone else's sign-ins.
#[tokio::test]
async fn logins_in_flight_from_one_address_are_capped() {
    let operator = Operator::start().await;
    for _ in 0..16 {
        let start = operator
            .http
            .get(format!("{}{PREFIX}/session/login", operator.base))
            .send()
            .await
            .unwrap();
        assert!(
            start.status().is_redirection(),
            "a login start redirects to the provider: {}",
            start.status()
        );
    }
    let start = operator
        .http
        .get(format!("{}{PREFIX}/session/login", operator.base))
        .send()
        .await
        .unwrap();
    assert_eq!(start.status(), StatusCode::TOO_MANY_REQUESTS);
}

/// The cap counts an address, not a connection: a caller that opens a
/// new connection for each login start has a new source port each time,
/// and must still meet the cap.
#[tokio::test]
async fn the_login_cap_counts_an_address_across_connections() {
    let operator = Operator::start().await;
    let start = || async {
        // A client of its own, so the request has a connection of its own.
        reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap()
            .get(format!("{}{PREFIX}/session/login", operator.base))
            .send()
            .await
            .unwrap()
            .status()
    };
    for _ in 0..16 {
        assert!(start().await.is_redirection());
    }
    assert_eq!(start().await, StatusCode::TOO_MANY_REQUESTS);
}

/// Behind a trusted proxy the cap counts the browser the proxy names,
/// not the proxy: one address at its cap does not refuse another.
#[tokio::test]
async fn behind_a_trusted_proxy_the_login_cap_counts_the_browser() {
    let operator = Operator::start().await;
    let start = |browser: &'static str| {
        let request = operator
            .http
            .get(format!("{}{PREFIX}/session/login", operator.base))
            .header("x-forwarded-for", browser);
        async move { request.send().await.unwrap().status() }
    };
    for _ in 0..16 {
        assert!(start("198.51.100.1").await.is_redirection());
    }
    assert_eq!(start("198.51.100.1").await, StatusCode::TOO_MANY_REQUESTS);
    assert!(
        start("198.51.100.2").await.is_redirection(),
        "another browser behind the same proxy still signs in"
    );
}

// ---- changes to accounts, devices and rooms -------------------------------

impl Operator {
    /// A deployment of the built-in driver over `url`.
    async fn administration(&self, session: &Session, url: &str) -> String {
        let connection = self.connection(session, url, Some(ADMIN_TOKEN)).await;
        let (status, deployment) = self
            .post(
                session,
                "/deployments",
                &format!("dep-{}", rand_suffix()),
                &json!({"name": "hs administration", "driver": "homeserver", "connections": [connection]}),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{deployment}");
        deployment["id"].as_str().unwrap().to_owned()
    }

    async fn change(
        &self,
        session: &Session,
        deployment: &str,
        action: &str,
        params: &Value,
    ) -> (StatusCode, Value) {
        self.post(
            session,
            "/operations",
            &format!("change-{}", rand_suffix()),
            &json!({"deployment": deployment, "action": action, "params": params}),
        )
        .await
    }
}

/// A lock, a sign-out and a block each run as an operation: the change
/// reaches the homeserver, and the journal holds who asked but not the
/// credential.
#[tokio::test]
async fn account_device_and_room_changes_run_as_operations() {
    let operator = Operator::start().await;
    let (homeserver, url) = Homeserver::start(&operator);
    let alice = operator.login("alice").await.unwrap();
    let deployment = operator.administration(&alice, &url).await;
    let dora = json!({"user_id": "@dora:hs.example"});
    let phone = json!({"user_id": "@dora:hs.example", "device_id": "MY PHONE/1"});
    let lobby = json!({"room_id": "!lobby:hs.example"});
    for (action, params, compensable) in [
        ("lock-account", &dora, true),
        ("unlock-account", &dora, true),
        ("sign-out-device", &phone, false),
        ("block-room", &lobby, true),
        ("unblock-room", &lobby, true),
        ("block-room", &lobby, true),
    ] {
        let (status, op) = operator.change(&alice, &deployment, action, params).await;
        assert_eq!(status, StatusCode::CREATED, "{action}: {op}");
        let id = op["id"].as_str().unwrap();
        let done = operator.wait_for(&alice, id, "succeeded").await;
        assert_eq!(done["requested_by"], alice.subject);
        assert_eq!(done["steps"][0]["compensable"], compensable, "{action}");
        assert_eq!(done["steps"][0]["artifacts"].as_array().unwrap().len(), 1);
    }
    {
        let held = homeserver.changes.lock().unwrap();
        assert!(!held.locked && held.phone_gone && held.blocked);
    }
    assert!(!operator.journal().contains(ADMIN_TOKEN));
}

/// What cannot be done is refused before an operation exists, so nothing
/// is written and the deployment's lease stays free.
#[tokio::test]
async fn a_change_that_cannot_work_is_refused_when_planned() {
    let operator = Operator::start().await;
    let (homeserver, url) = Homeserver::start(&operator);
    let alice = operator.login("alice").await.unwrap();
    let deployment = operator.administration(&alice, &url).await;
    for (action, params, why) in [
        // The homeserver would create this account rather than refuse.
        (
            "lock-account",
            json!({"user_id": "@ghost:hs.example"}),
            "no account",
        ),
        (
            "lock-account",
            json!({"user_id": "@root:hs.example"}),
            "administrator",
        ),
        ("lock-account", json!({"user_id": "dora"}), "starts with"),
        (
            "lock-account",
            json!({"user_id": "@dora:hs.example", "admin": true}),
            "unknown field",
        ),
        (
            "unlock-account",
            json!({"user_id": "@dora:hs.example"}),
            "not locked",
        ),
        (
            "unblock-room",
            json!({"room_id": "!lobby:hs.example"}),
            "not blocked",
        ),
        (
            "sign-out-device",
            json!({"user_id": "@dora:hs.example", "device_id": "NOPE"}),
            "no device",
        ),
        (
            "sign-out-device",
            json!({"user_id": "@dora:hs.example", "device_id": ".."}),
            "not a device ID",
        ),
        (
            "sign-out-device",
            json!({"user_id": "@root:hs.example", "device_id": "OPERATOR"}),
            "own credential",
        ),
        ("erase-everything", json!({}), "no action"),
    ] {
        let (status, body) = operator.change(&alice, &deployment, action, &params).await;
        assert_eq!(
            status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{action} {params}: {body}"
        );
        let message = body["error"]["message"].as_str().unwrap();
        assert!(message.contains(why), "{action} {params}: {message}");
    }
    assert!(
        homeserver.calls().iter().all(|(method, _)| method == "GET"),
        "{:?}",
        homeserver.calls()
    );

    let victor = operator.login("victor").await.unwrap();
    let dora = json!({"user_id": "@dora:hs.example"});
    let (status, _) = operator
        .change(&victor, &deployment, "lock-account", &dora)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, op) = operator
        .change(&alice, &deployment, "lock-account", &dora)
        .await;
    assert_eq!(status, StatusCode::CREATED, "the lease is free: {op}");
}

/// A homeserver that accepts the call and does nothing gives a failed
/// operation, not a completed one; resuming tries again.
#[tokio::test]
async fn a_change_is_done_only_when_the_homeserver_shows_it() {
    let operator = Operator::start().await;
    let (homeserver, url) = Homeserver::start(&operator);
    let alice = operator.login("alice").await.unwrap();
    let deployment = operator.administration(&alice, &url).await;
    homeserver.changes.lock().unwrap().deaf = true;
    let dora = json!({"user_id": "@dora:hs.example"});
    let (_, op) = operator
        .change(&alice, &deployment, "lock-account", &dora)
        .await;
    let id = op["id"].as_str().unwrap();
    let failed = operator.wait_for(&alice, id, "failed").await;
    assert!(
        failed["steps"][0]["error"]
            .as_str()
            .unwrap()
            .contains("did not make it"),
        "{failed}"
    );
    homeserver.changes.lock().unwrap().deaf = false;
    let (status, body) = operator.act(&alice, &op, "resume", &json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    operator.wait_for(&alice, id, "succeeded").await;
    assert!(homeserver.changes.lock().unwrap().locked);
}

/// A connection made before credentials were bound to a homeserver is
/// still in the journal. Its token stays at home all the same.
#[tokio::test]
async fn a_journalled_connection_cannot_send_a_credential_elsewhere() {
    let operator = Operator::start().await;
    let (_, url) = Homeserver::start(&operator);
    let alice = operator.login("alice").await.unwrap();
    let id = operator.connection(&alice, &url, Some(ADMIN_TOKEN)).await;

    // Another server, which records what it is sent.
    let elsewhere = Homeserver::default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let away = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new()
        .fallback(homeserver_admin)
        .with_state(elsewhere.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let journal = operator.dir.path().join("data/journal.jsonl");
    let rewritten = operator.journal().replace(&url, &away);
    let operator = {
        operator.engine.shutdown();
        std::fs::write(&journal, rewritten).unwrap();
        operator.crash_and_restart().await
    };
    let alice = operator.login("alice").await.unwrap();
    let (status, error) = operator
        .get(&alice, &format!("/connections/{id}/people"))
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{error}");
    assert_eq!(error["error"]["code"], "credential_not_declared");
    assert!(elsewhere.seen().is_empty(), "{:?}", elsewhere.seen());
}

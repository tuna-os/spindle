//! The built-in provider's account management (#607) — a real Spindle over
//! TCP, driven the way a browser drives it: cookies kept by hand, forms
//! posted with the CSRF tokens the pages rendered, redirects read rather
//! than followed. What it pins: the MSC4191 advertisement, the browser
//! session the authorization page starts and "Continue as …" reuses, the
//! sign-in gate and its open-redirect guard, each page's change landing
//! exactly where the client API would put it, CSRF and the password
//! re-check on every change, the shared attempt budget, the page headers,
//! and the metrics each of those moves.

use std::collections::HashMap;
use std::sync::Arc;

use serde_json::{Value, json};
use sha2::Digest;
use spindle_server::email::{MemoryMailer, OutgoingEmail};
use spindle_server::metrics::{
    AccountAction, EmailKind, LoginMethod, LoginResult, Metrics, PasswordRecoveryMethod,
    PasswordRecoveryResult,
};
use spindle_store::FjallStore;
use tempfile::TempDir;

const PASSWORD: &str = "hunter2hunter2";
const REDIRECT: &str = "https://element.example/callback";

struct Instance {
    _dir: TempDir,
    store: Arc<FjallStore>,
    name: String,
    metrics: Arc<Metrics>,
    client: reqwest::Client,
}

impl Instance {
    async fn start(extra: &str) -> Instance {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let name = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
        let dir = TempDir::new().unwrap();
        let store = Arc::new(FjallStore::open(dir.path()).unwrap());
        let config = spindle_server::Config::parse(&format!(
            "[server]\nname = \"{name}\"\npublic_base_url = \"http://{name}\"\n{extra}"
        ))
        .unwrap();
        let metrics = Arc::new(Metrics::new());
        let app =
            spindle_server::app_with_metrics(config, Arc::clone(&store), Arc::clone(&metrics))
                .expect("the app builds");
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Instance {
            _dir: dir,
            store,
            name,
            metrics,
            client: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap(),
        }
    }

    async fn builtin() -> Instance {
        Self::start("[ratelimit]\nenabled = false\n[auth]\nbuiltin_oidc = true\n").await
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.name)
    }

    fn user(&self, localpart: &str) -> String {
        format!("@{localpart}:{}", self.name)
    }

    async fn api(
        &self,
        method: reqwest::Method,
        path: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> (u16, Value) {
        let mut request = self.client.request(method, self.url(path));
        if let Some(token) = token {
            request = request.header("authorization", format!("Bearer {token}"));
        }
        if let Some(body) = body {
            request = request
                .header("content-type", "application/json")
                .body(body.to_string());
        }
        let response = request.send().await.unwrap();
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
            .api(
                reqwest::Method::POST,
                "/_matrix/client/v3/register",
                None,
                Some(json!({
                    "username": username, "password": PASSWORD,
                    "auth": { "type": "m.login.dummy", "session": "s" },
                })),
            )
            .await;
        assert_eq!(status, 200, "{body}");
        body["access_token"].as_str().unwrap().to_owned()
    }

    async fn password_login(&self, username: &str, password: &str, device: &str) -> (u16, Value) {
        self.api(
            reqwest::Method::POST,
            "/_matrix/client/v3/login",
            None,
            Some(json!({
                "type": "m.login.password",
                "identifier": { "type": "m.id.user", "user": username },
                "password": password,
                "device_id": device,
            })),
        )
        .await
    }

    async fn register_client(&self) -> String {
        let (status, body) = self
            .api(
                reqwest::Method::POST,
                "/oauth2/registration",
                None,
                Some(json!({ "client_name": "Test Element", "redirect_uris": [REDIRECT] })),
            )
            .await;
        assert_eq!(status, 201, "{body}");
        body["client_id"].as_str().unwrap().to_owned()
    }
}

/// A browser: a cookie jar kept by hand, so the test sees exactly which
/// cookies the server set and with which attributes.
#[derive(Default)]
struct Browser {
    jar: HashMap<String, String>,
    /// Every `Set-Cookie` header seen, verbatim.
    seen: Vec<String>,
}

struct Page {
    status: u16,
    headers: reqwest::header::HeaderMap,
    body: String,
}

impl Page {
    fn location(&self) -> &str {
        self.headers
            .get("location")
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
    }

    /// The value of the first hidden field called `name`.
    fn field(&self, name: &str) -> String {
        let marker = format!("name=\"{name}\" value=\"");
        let start = self
            .body
            .find(&marker)
            .unwrap_or_else(|| panic!("no {name} field in {}", self.body))
            + marker.len();
        let end = self.body[start..].find('"').unwrap() + start;
        self.body[start..end].replace("&amp;", "&")
    }
}

impl Browser {
    fn cookie_header(&self) -> String {
        self.jar
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect::<Vec<_>>()
            .join("; ")
    }

    fn absorb(&mut self, headers: &reqwest::header::HeaderMap) {
        for value in headers.get_all("set-cookie") {
            let text = value.to_str().unwrap().to_owned();
            let pair = text.split(';').next().unwrap();
            let (name, value) = pair.split_once('=').unwrap();
            let expired = text.contains("Max-Age=0");
            if expired || value.is_empty() {
                self.jar.remove(name);
            } else {
                self.jar.insert(name.to_owned(), value.to_owned());
            }
            self.seen.push(text);
        }
    }

    async fn get(&mut self, server: &Instance, path: &str) -> Page {
        let response = server
            .client
            .get(server.url(path))
            .header("cookie", self.cookie_header())
            .send()
            .await
            .unwrap();
        self.read(response).await
    }

    async fn post(&mut self, server: &Instance, path: &str, form: &[(&str, &str)]) -> Page {
        let response = server
            .client
            .post(server.url(path))
            .header("cookie", self.cookie_header())
            .form(form)
            .send()
            .await
            .unwrap();
        self.read(response).await
    }

    async fn read(&mut self, response: reqwest::Response) -> Page {
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        self.absorb(&headers);
        let body = response.text().await.unwrap();
        Page {
            status,
            headers,
            body,
        }
    }

    /// Sign in on the account pages; returns where the server sent us.
    async fn sign_in(&mut self, server: &Instance, username: &str, password: &str) -> Page {
        let page = self.get(server, "/account/login").await;
        assert_eq!(page.status, 200, "{}", page.body);
        let csrf = page.field("csrf");
        self.post(
            server,
            "/account/login",
            &[
                ("username", username),
                ("password", password),
                ("csrf", &csrf),
                ("next", "/account/"),
            ],
        )
        .await
    }
}

fn urlencode(value: &str) -> String {
    form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

fn pkce(verifier: &str) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let digest = sha2::Sha256::digest(verifier.as_bytes());
    let mut out = String::new();
    for chunk in digest.chunks(3) {
        let byte = |index: usize| -> u32 { chunk.get(index).copied().unwrap_or(0).into() };
        let triple = (byte(0) << 16) | (byte(1) << 8) | byte(2);
        for slot in 0..=chunk.len() {
            out.push(char::from(
                ALPHABET[((triple >> (18 - 6 * slot)) & 0x3f) as usize],
            ));
        }
    }
    out
}

fn authorize_query(client_id: &str, device: &str, challenge: &str) -> Vec<(String, String)> {
    vec![
        ("response_type".into(), "code".into()),
        ("client_id".into(), client_id.into()),
        ("redirect_uri".into(), REDIRECT.into()),
        (
            "scope".into(),
            format!("urn:matrix:client:api:* urn:matrix:client:device:{device}"),
        ),
        ("state".into(), "st4te".into()),
        ("code_challenge_method".into(), "S256".into()),
        ("code_challenge".into(), challenge.into()),
        ("response_mode".into(), "query".into()),
    ]
}

fn code_of(location: &str) -> String {
    assert!(location.starts_with(REDIRECT), "{location}");
    location
        .split_once("code=")
        .map(|(_, rest)| rest.split('&').next().unwrap().to_owned())
        .expect("a code")
}

async fn exchange(server: &Instance, client_id: &str, code: &str, verifier: &str) -> Value {
    let response = server
        .client
        .post(server.url("/oauth2/token"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("client_id", client_id),
            ("code_verifier", verifier),
            ("redirect_uri", REDIRECT),
            ("code", code),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);
    serde_json::from_slice(&response.bytes().await.unwrap()).unwrap()
}

fn query_string(pairs: &[(String, String)]) -> String {
    pairs
        .iter()
        .map(|(key, value)| format!("{key}={}", urlencode(value)))
        .collect::<Vec<_>>()
        .join("&")
}

#[tokio::test]
async fn discovery_and_well_known_advertise_the_account_pages() {
    let server = Instance::builtin().await;
    let (status, metadata) = server
        .api(
            reqwest::Method::GET,
            "/_matrix/client/v1/auth_metadata",
            None,
            None,
        )
        .await;
    assert_eq!(status, 200, "{metadata}");
    assert_eq!(
        metadata["account_management_uri"],
        server.url("/account/"),
        "{metadata}"
    );
    let actions = metadata["account_management_actions_supported"]
        .as_array()
        .unwrap();
    for action in [
        "org.matrix.profile",
        "org.matrix.sessions_list",
        "org.matrix.session_view",
        "org.matrix.session_end",
        "org.matrix.account_deactivate",
        "org.matrix.cross_signing_reset",
        "org.matrix.devices_list",
        "org.matrix.device_view",
        "org.matrix.device_delete",
    ] {
        assert!(actions.iter().any(|value| value == action), "{action}");
    }
    let (_, well_known) = server
        .api(
            reqwest::Method::GET,
            "/.well-known/matrix/client",
            None,
            None,
        )
        .await;
    assert_eq!(
        well_known["org.matrix.msc2965.authentication"]["account"],
        server.url("/account/"),
        "{well_known}"
    );
}

#[tokio::test]
async fn an_unconfigured_server_serves_no_account_pages() {
    let server = Instance::start("").await;
    let mut browser = Browser::default();
    for path in ["/account/", "/account/login"] {
        assert_eq!(browser.get(&server, path).await.status, 404, "{path}");
    }
}

/// Signing in on the authorization page starts a browser session; the
/// next client's authorization offers "Continue as …", which issues a
/// code on the session alone, with its CSRF secret and nothing else.
#[tokio::test]
async fn a_browser_session_lets_the_next_client_continue() {
    let server = Instance::builtin().await;
    server.register("alice").await;
    let client_id = server.register_client().await;
    let mut browser = Browser::default();

    let verifier = "the-first-verifier-with-plenty-of-length-000";
    let query = query_string(&authorize_query(&client_id, "FIRSTDEV", &pkce(verifier)));
    let page = browser
        .get(&server, &format!("/oauth2/authorize?{query}"))
        .await;
    assert_eq!(page.status, 200);
    assert!(
        page.body.contains("element.example"),
        "names the redirect host"
    );
    let csp = page.headers["content-security-policy"].to_str().unwrap();
    assert!(csp.contains("frame-ancestors 'none'"), "{csp}");
    assert_eq!(page.headers["x-frame-options"], "DENY");
    let login_csrf = page.field("login_csrf");
    let mut form: Vec<(String, String)> = authorize_query(&client_id, "FIRSTDEV", &pkce(verifier));
    form.push(("username".into(), "alice".into()));
    form.push(("password".into(), PASSWORD.into()));
    form.push(("login_csrf".into(), login_csrf));
    let borrowed: Vec<(&str, &str)> = form.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let page = browser.post(&server, "/oauth2/authorize", &borrowed).await;
    assert_eq!(page.status, 303, "{}", page.body);
    let session_cookie = browser
        .seen
        .iter()
        .find(|cookie| cookie.starts_with("spindle_session="))
        .expect("a browser session")
        .clone();
    for attribute in ["HttpOnly", "SameSite=Lax", "Path=/"] {
        assert!(session_cookie.contains(attribute), "{session_cookie}");
    }
    let body = exchange(&server, &client_id, &code_of(page.location()), verifier).await;
    assert!(body["access_token"].is_string());

    // The second client: no password, "Continue as".
    let verifier = "the-second-verifier-with-plenty-of-length-00";
    let query = query_string(&authorize_query(&client_id, "SECONDDEV", &pkce(verifier)));
    let page = browser
        .get(&server, &format!("/oauth2/authorize?{query}"))
        .await;
    assert_eq!(page.status, 200);
    assert!(page.body.contains("Continue as"), "{}", page.body);
    assert!(page.body.contains(&server.user("alice")), "{}", page.body);
    let csrf = page.field("csrf");
    let mut form: Vec<(String, String)> = authorize_query(&client_id, "SECONDDEV", &pkce(verifier));
    form.push(("csrf".into(), "not-the-sessions-secret".into()));
    let borrowed: Vec<(&str, &str)> = form.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let refused = browser.post(&server, "/oauth2/authorize", &borrowed).await;
    assert_eq!(refused.status, 403, "a forged consent is refused");
    form.pop();
    form.push(("csrf".into(), csrf.clone()));
    let borrowed: Vec<(&str, &str)> = form.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    // Without the cookie, the CSRF secret alone is nothing.
    let mut stranger = Browser::default();
    let refused = stranger.post(&server, "/oauth2/authorize", &borrowed).await;
    assert_eq!(refused.status, 401);
    let page = browser.post(&server, "/oauth2/authorize", &borrowed).await;
    assert_eq!(page.status, 303, "{}", page.body);
    let body = exchange(&server, &client_id, &code_of(page.location()), verifier).await;
    let (status, who) = server
        .api(
            reqwest::Method::GET,
            "/_matrix/client/v3/account/whoami",
            body["access_token"].as_str(),
            None,
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(who["device_id"], "SECONDDEV");

    // prompt=login asks for the password regardless.
    let page = browser
        .get(&server, &format!("/oauth2/authorize?{query}&prompt=login"))
        .await;
    assert!(page.body.contains("name=\"password\""), "{}", page.body);

    assert_eq!(
        server
            .metrics
            .login_count(LoginMethod::Oidc, LoginResult::Success),
        1
    );
    assert_eq!(
        server
            .metrics
            .login_count(LoginMethod::OidcSession, LoginResult::Success),
        1
    );
    assert_eq!(
        server.metrics.token_grant_count(
            spindle_server::metrics::TokenGrant::AuthorizationCode,
            spindle_server::metrics::GrantResult::Success
        ),
        2
    );
}

/// The pages sit behind a sign-in whose `next` can only ever be a page of
/// this server's, and whose form needs its double-submit token.
#[tokio::test]
async fn the_sign_in_gate_and_its_redirects() {
    let server = Instance::builtin().await;
    server.register("alice").await;
    let mut browser = Browser::default();

    let page = browser
        .get(&server, "/account/?action=org.matrix.sessions_list")
        .await;
    assert_eq!(page.status, 303);
    assert_eq!(
        page.location(),
        "/account/login?next=%2Faccount%2F%3Faction%3Dorg.matrix.sessions_list"
    );

    // No CSRF cookie: refused before any password is checked.
    let mut bare = Browser::default();
    let page = bare
        .post(
            &server,
            "/account/login",
            &[("username", "alice"), ("password", PASSWORD), ("csrf", "x")],
        )
        .await;
    assert_eq!(page.status, 403);

    let page = browser.sign_in(&server, "alice", "wrong-password").await;
    assert_eq!(page.status, 401);
    assert!(page.body.contains("did not match"));

    // An off-site `next` is replaced, not followed.
    let login = browser.get(&server, "/account/login").await;
    let csrf = login.field("csrf");
    let page = browser
        .post(
            &server,
            "/account/login",
            &[
                ("username", "@alice:ignored"),
                ("password", PASSWORD),
                ("csrf", &csrf),
                ("next", "//evil.example/account/"),
            ],
        )
        .await;
    assert_eq!(page.status, 303, "{}", page.body);
    assert_eq!(page.location(), "/account/");

    let page = browser.get(&server, "/account/").await;
    assert_eq!(page.status, 200);
    assert!(page.body.contains(&server.user("alice")));
    assert_eq!(page.headers["cache-control"], "no-store");
    let csp = page.headers["content-security-policy"].to_str().unwrap();
    assert!(csp.contains("form-action 'self'"), "{csp}");

    // Signing out ends the session server-side, not just in the browser.
    let csrf = page.field("csrf");
    let kept = browser.cookie_header();
    let page = browser
        .post(&server, "/account/logout", &[("csrf", &csrf)])
        .await;
    assert_eq!(page.status, 303);
    let replay = server
        .client
        .get(server.url("/account/"))
        .header("cookie", kept)
        .send()
        .await
        .unwrap();
    assert_eq!(replay.status().as_u16(), 303, "the old cookie is dead");

    assert_eq!(
        server
            .metrics
            .login_count(LoginMethod::Account, LoginResult::BadPassword),
        1
    );
    assert_eq!(
        server
            .metrics
            .login_count(LoginMethod::Account, LoginResult::Success),
        1
    );
}

#[tokio::test]
async fn profile_changes_land_where_the_client_api_reads_them() {
    let server = Instance::builtin().await;
    let token = server.register("alice").await;
    let mut browser = Browser::default();
    browser.sign_in(&server, "alice", PASSWORD).await;
    let page = browser
        .get(&server, "/account/?action=org.matrix.profile")
        .await;
    let csrf = page.field("csrf");

    let page = browser
        .post(
            &server,
            "/account/profile",
            &[("displayname", "Mallory"), ("avatar_url", "")],
        )
        .await;
    assert_eq!(page.status, 403, "no CSRF, no change");
    let page = browser
        .post(
            &server,
            "/account/profile",
            &[
                ("csrf", &csrf),
                ("displayname", "Alice"),
                ("avatar_url", "https://not.mxc/a.png"),
            ],
        )
        .await;
    assert_eq!(page.status, 400);
    let page = browser
        .post(
            &server,
            "/account/profile",
            &[
                ("csrf", &csrf),
                ("displayname", "Alice <b>A</b>"),
                ("avatar_url", "mxc://example.org/abc"),
            ],
        )
        .await;
    assert_eq!(page.status, 303);
    let user = server.user("alice");
    let (status, profile) = server
        .api(
            reqwest::Method::GET,
            &format!("/_matrix/client/v3/profile/{user}"),
            Some(&token),
            None,
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(profile["displayname"], "Alice <b>A</b>");
    assert_eq!(profile["avatar_url"], "mxc://example.org/abc");
    let page = browser.get(&server, "/account/").await;
    assert!(
        page.body.contains("Alice &lt;b&gt;A&lt;/b&gt;"),
        "rendered escaped: {}",
        page.body
    );
    assert_eq!(
        server.metrics.account_action_count(AccountAction::Profile),
        1
    );
}

#[tokio::test]
async fn changing_the_password_needs_the_current_one() {
    let server = Instance::builtin().await;
    let old_token = server.register("alice").await;
    let mut browser = Browser::default();
    browser.sign_in(&server, "alice", PASSWORD).await;
    let csrf = browser
        .get(&server, "/account/?action=password")
        .await
        .field("csrf");
    let attempt = |current: &'static str, new: &'static str, confirm: &'static str| {
        vec![
            ("csrf", csrf.clone()),
            ("current_password", current.to_owned()),
            ("new_password", new.to_owned()),
            ("confirm_password", confirm.to_owned()),
            ("sign_out_others", "yes".to_owned()),
        ]
    };
    for (form, status) in [
        (attempt("wrong", "brand-new-pass", "brand-new-pass"), 401),
        (attempt(PASSWORD, "brand-new-pass", "different-pass"), 400),
        (attempt(PASSWORD, "short", "short"), 400),
        (attempt(PASSWORD, "brand-new-pass", "brand-new-pass"), 303),
    ] {
        let borrowed: Vec<(&str, &str)> = form.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let page = browser.post(&server, "/account/password", &borrowed).await;
        assert_eq!(page.status, status, "{}", page.body);
    }
    let (status, _) = server.password_login("alice", PASSWORD, "D1").await;
    assert_eq!(status, 403, "the old password is gone");
    let (status, _) = server.password_login("alice", "brand-new-pass", "D2").await;
    assert_eq!(status, 200);
    let (status, _) = server
        .api(
            reqwest::Method::GET,
            "/_matrix/client/v3/account/whoami",
            Some(&old_token),
            None,
        )
        .await;
    assert_eq!(status, 401, "the other sessions were signed out");
    // This browser stays signed in.
    assert_eq!(browser.get(&server, "/account/").await.status, 200);
    assert_eq!(
        server
            .metrics
            .account_action_count(AccountAction::PasswordChange),
        1
    );
}

/// A password changed anywhere — here, the client API — ends every
/// browser session that predates it, so a stolen one cannot outlive the
/// change and keep minting codes through "Continue as".
#[tokio::test]
async fn a_password_change_elsewhere_ends_browser_sessions() {
    let server = Instance::builtin().await;
    let token = server.register("alice").await;
    let mut browser = Browser::default();
    browser.sign_in(&server, "alice", PASSWORD).await;
    assert_eq!(browser.get(&server, "/account/").await.status, 200);
    let (status, body) = server
        .api(
            reqwest::Method::POST,
            "/_matrix/client/v3/account/password",
            Some(&token),
            Some(json!({
                "new_password": "changed-elsewhere",
                "logout_devices": false,
                "auth": { "type": "m.login.password", "session": "s", "password": PASSWORD,
                          "identifier": { "type": "m.id.user", "user": "alice" } },
            })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        browser.get(&server, "/account/").await.status,
        303,
        "the browser session died with the old password"
    );
}

/// Signing out everywhere is what a person does who fears someone else is
/// signed in. A browser left signed in could approve a new client, and a
/// sign-in already approved, or a login token already asked for, would
/// begin a new session a moment later.
#[tokio::test]
async fn signing_out_everywhere_leaves_no_way_back_in() {
    let server = Instance::builtin().await;
    let token = server.register("alice").await;
    let mut browser = Browser::default();
    browser.sign_in(&server, "alice", PASSWORD).await;

    // Approved in the browser, and not yet collected by its client.
    let client_id = server.register_client().await;
    let verifier = "an-unredeemed-verifier-of-enough-length-0000";
    let mut form = authorize_query(&client_id, "LATEDEV", &pkce(verifier));
    let page = browser
        .get(
            &server,
            &format!("/oauth2/authorize?{}", query_string(&form)),
        )
        .await;
    form.push(("csrf".into(), page.field("csrf")));
    let borrowed: Vec<(&str, &str)> = form.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let page = browser.post(&server, "/oauth2/authorize", &borrowed).await;
    assert_eq!(page.status, 303, "{}", page.body);
    let code = code_of(page.location());
    let accounts = spindle_server::accounts::Accounts::new(server.store.as_ref(), &server.name);
    let (login_token, _) = accounts.issue_login_token("alice").unwrap();

    let (status, body) = server
        .api(
            reqwest::Method::POST,
            "/_matrix/client/v3/logout/all",
            Some(&token),
            None,
        )
        .await;
    assert_eq!(status, 200, "{body}");

    assert_eq!(
        browser.get(&server, "/account/").await.status,
        303,
        "the browser is still signed in"
    );
    let response = server
        .client
        .post(server.url("/oauth2/token"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("client_id", client_id.as_str()),
            ("code_verifier", verifier),
            ("redirect_uri", REDIRECT),
            ("code", code.as_str()),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 400, "the code still signs in");
    let (status, body) = server
        .api(
            reqwest::Method::POST,
            "/_matrix/client/v3/login",
            None,
            Some(json!({ "type": "m.login.token", "token": login_token })),
        )
        .await;
    assert_eq!(status, 403, "the login token still signs in: {body}");
}

#[tokio::test]
async fn devices_are_listed_viewed_and_signed_out() {
    let server = Instance::builtin().await;
    server.register("alice").await;
    let (status, phone) = server.password_login("alice", PASSWORD, "PHONE").await;
    assert_eq!(status, 200, "{phone}");
    let phone_token = phone["access_token"].as_str().unwrap().to_owned();
    let mut browser = Browser::default();
    browser.sign_in(&server, "alice", PASSWORD).await;

    let page = browser
        .get(&server, "/account/?action=org.matrix.sessions_list")
        .await;
    assert!(page.body.contains("PHONE"), "{}", page.body);
    for action in ["org.matrix.session_view", "org.matrix.device_view"] {
        let page = browser
            .get(
                &server,
                &format!("/account/?action={action}&device_id=PHONE"),
            )
            .await;
        assert_eq!(page.status, 200);
        assert!(page.body.contains("Sign out this device"), "{}", page.body);
    }
    let page = browser
        .get(
            &server,
            "/account/?action=org.matrix.session_end&device_id=PHONE",
        )
        .await;
    assert!(page.body.contains("Sign this device out?"), "{}", page.body);
    let csrf = page.field("csrf");
    let page = browser
        .post(
            &server,
            "/account/sessions/end",
            &[("csrf", &csrf), ("device_id", "PHONE")],
        )
        .await;
    assert_eq!(page.status, 303);
    let (status, _) = server
        .api(
            reqwest::Method::GET,
            "/_matrix/client/v3/account/whoami",
            Some(&phone_token),
            None,
        )
        .await;
    assert_eq!(status, 401, "the device's token died with it");
    let page = browser
        .get(&server, "/account/?action=org.matrix.sessions_list")
        .await;
    assert!(!page.body.contains("PHONE"), "{}", page.body);
    assert_eq!(
        server
            .metrics
            .account_action_count(AccountAction::SessionEnd),
        1
    );

    // Cross-signing reset (MSC4312) is approved here with a form.
    let page = browser
        .get(&server, "/account/?action=org.matrix.cross_signing_reset")
        .await;
    assert_eq!(page.status, 200);
    assert!(
        page.body.contains("/account/cross-signing-reset"),
        "{}",
        page.body
    );
    // An unknown action falls back to the profile page.
    let page = browser.get(&server, "/account/?action=nonsense").await;
    assert!(page.body.contains("Display name"), "{}", page.body);
}

#[tokio::test]
async fn deactivation_needs_the_password_and_a_confirmation() {
    let server = Instance::builtin().await;
    let token = server.register("alice").await;
    let mut browser = Browser::default();
    browser.sign_in(&server, "alice", PASSWORD).await;
    let csrf = browser
        .get(&server, "/account/?action=org.matrix.account_deactivate")
        .await
        .field("csrf");

    let page = browser
        .post(
            &server,
            "/account/deactivate",
            &[("csrf", &csrf), ("password", PASSWORD)],
        )
        .await;
    assert_eq!(page.status, 400, "no confirmation");
    let page = browser
        .post(
            &server,
            "/account/deactivate",
            &[("csrf", &csrf), ("password", "wrong"), ("confirm", "yes")],
        )
        .await;
    assert_eq!(page.status, 401);
    let page = browser
        .post(
            &server,
            "/account/deactivate",
            &[
                ("csrf", &csrf),
                ("password", PASSWORD),
                ("confirm", "yes"),
                ("erase", "yes"),
            ],
        )
        .await;
    assert_eq!(page.status, 200, "{}", page.body);
    assert!(page.body.contains("deactivated"));

    let (status, _) = server
        .api(
            reqwest::Method::GET,
            "/_matrix/client/v3/account/whoami",
            Some(&token),
            None,
        )
        .await;
    assert_eq!(status, 401);
    let (status, _) = server.password_login("alice", PASSWORD, "D").await;
    assert_eq!(status, 403, "a deactivated account cannot sign in");
    assert_eq!(browser.get(&server, "/account/").await.status, 303);
    assert_eq!(
        server
            .metrics
            .account_action_count(AccountAction::Deactivate),
        1
    );
}

/// The pages spend the same attempt budget as the client login: five
/// wrong passwords for one account and the sixth try is refused before
/// the password is even checked, whichever door it comes through.
#[tokio::test]
async fn password_attempts_share_the_login_budget() {
    let server = Instance::start("[auth]\nbuiltin_oidc = true\n").await;
    server.register("alice").await;
    let mut browser = Browser::default();
    for _ in 0..5 {
        let page = browser.sign_in(&server, "alice", "wrong-password").await;
        assert_eq!(page.status, 401);
    }
    let page = browser.sign_in(&server, "alice", PASSWORD).await;
    assert_eq!(page.status, 429, "even the right password waits");
    let (status, body) = server.password_login("alice", PASSWORD, "D").await;
    assert_eq!(status, 429, "the client API shares the budget: {body}");
    assert_eq!(
        server
            .metrics
            .login_count(LoginMethod::Account, LoginResult::RateLimited),
        1
    );
    assert_eq!(
        server
            .metrics
            .login_count(LoginMethod::Password, LoginResult::RateLimited),
        1
    );
    let text = server.metrics.render();
    assert!(
        text.contains("spindle_auth_logins_total{method=\"account\",result=\"bad_password\"} 5"),
        "{text}"
    );
    assert!(!text.contains("alice"), "no username in any label");
}

const MAIL: &str = "[email]\nfrom = \"Example <noreply@example.org>\"\nsmtp_host = \"localhost\"\n";

impl Instance {
    /// The built-in provider with `[email]`, its mail captured in memory.
    async fn with_mail(extra: &str) -> (Instance, Arc<MemoryMailer>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let name = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
        let dir = TempDir::new().unwrap();
        let store = Arc::new(FjallStore::open(dir.path()).unwrap());
        let config = spindle_server::Config::parse(&format!(
            "[server]\nname = \"{name}\"\npublic_base_url = \"http://{name}\"\n\
             [auth]\nbuiltin_oidc = true\n{extra}{MAIL}"
        ))
        .unwrap();
        let metrics = Arc::new(Metrics::new());
        let mailer = Arc::new(MemoryMailer::new());
        let app = spindle_server::app_with_mailer(
            config,
            Arc::clone(&store),
            Arc::clone(&metrics),
            Arc::clone(&mailer) as Arc<dyn spindle_server::email::Mailer>,
        )
        .expect("the app builds");
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let instance = Instance {
            _dir: dir,
            store,
            name,
            metrics,
            client: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap(),
        };
        (instance, mailer)
    }
}

/// Mail is sent from a task of its own; wait until `count` messages exist.
async fn mail(mailer: &MemoryMailer, count: usize) -> Vec<OutgoingEmail> {
    for _ in 0..200 {
        let sent = mailer.sent();
        if sent.len() >= count {
            return sent;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("expected {count} messages, have {}", mailer.sent().len());
}

/// The token in the one link a message carries.
fn token_in(email: &OutgoingEmail, path: &str) -> String {
    let marker = format!("{path}?token=");
    let start = email.body.find(&marker).expect("a link") + marker.len();
    email.body[start..start + 64].to_owned()
}

async fn add_and_confirm(
    server: &Instance,
    mailer: &MemoryMailer,
    browser: &mut Browser,
    address: &str,
    already: usize,
) {
    let csrf = browser
        .get(server, "/account/?action=emails")
        .await
        .field("csrf");
    let page = browser
        .post(
            server,
            "/account/emails/add",
            &[("csrf", &csrf), ("email", address), ("password", PASSWORD)],
        )
        .await;
    assert_eq!(page.status, 303, "{}", page.body);
    let sent = mail(mailer, already + 1).await;
    let token = token_in(&sent[already], "/account/emails/verify");
    let page = browser
        .post(server, "/account/emails/verify", &[("token", &token)])
        .await;
    assert_eq!(page.status, 200, "{}", page.body);
}

#[tokio::test]
async fn an_address_is_bound_only_by_following_its_link() {
    let (server, mailer) = Instance::with_mail("[ratelimit]\nenabled = false\n").await;
    let token = server.register("alice").await;
    let mut browser = Browser::default();
    browser.sign_in(&server, "alice", PASSWORD).await;
    let page = browser.get(&server, "/account/?action=emails").await;
    assert_eq!(page.status, 200);
    let csrf = page.field("csrf");

    let page = browser
        .post(
            &server,
            "/account/emails/add",
            &[
                ("csrf", &csrf),
                ("email", "Alice@Example.org"),
                ("password", "wrong"),
            ],
        )
        .await;
    assert_eq!(page.status, 401, "adding an address needs the password");
    let page = browser
        .post(
            &server,
            "/account/emails/add",
            &[
                ("csrf", &csrf),
                ("email", "Alice@Example.org"),
                ("password", PASSWORD),
            ],
        )
        .await;
    assert_eq!(page.status, 303);
    let sent = mail(&mailer, 1).await;
    assert_eq!(sent[0].to, "alice@example.org");
    assert!(
        sent[0].body.contains(&server.user("alice")),
        "{}",
        sent[0].body
    );
    let link_token = token_in(&sent[0], "/account/emails/verify");

    let threepids = |token: String| {
        let server = &server;
        async move {
            server
                .api(
                    reqwest::Method::GET,
                    "/_matrix/client/v3/account/3pid",
                    Some(&token),
                    None,
                )
                .await
        }
    };
    // Opening the link (a mail scanner would) binds nothing.
    let mut scanner = Browser::default();
    let page = scanner
        .get(
            &server,
            &format!("/account/emails/verify?token={link_token}"),
        )
        .await;
    assert_eq!(page.status, 200);
    assert!(page.body.contains("alice@example.org"));
    let (_, body) = threepids(token.clone()).await;
    assert_eq!(body["threepids"], json!([]), "{body}");

    let page = scanner
        .post(&server, "/account/emails/verify", &[("token", &link_token)])
        .await;
    assert_eq!(page.status, 200, "{}", page.body);
    let (status, body) = threepids(token.clone()).await;
    assert_eq!(status, 200);
    assert_eq!(body["threepids"][0]["medium"], "email", "{body}");
    assert_eq!(body["threepids"][0]["address"], "alice@example.org");

    // Single use.
    let page = scanner
        .post(&server, "/account/emails/verify", &[("token", &link_token)])
        .await;
    assert_eq!(page.status, 400);

    // Removing it unbinds it.
    let csrf = browser
        .get(&server, "/account/?action=emails")
        .await
        .field("csrf");
    let page = browser
        .post(
            &server,
            "/account/emails/remove",
            &[("csrf", &csrf), ("email", "alice@example.org")],
        )
        .await;
    assert_eq!(page.status, 303);
    let (_, body) = threepids(token).await;
    assert_eq!(body["threepids"], json!([]), "{body}");

    assert_eq!(server.metrics.email_count(EmailKind::Verification, true), 1);
    for action in [
        AccountAction::EmailAdd,
        AccountAction::EmailVerify,
        AccountAction::EmailRemove,
    ] {
        assert_eq!(server.metrics.account_action_count(action), 1, "{action:?}");
    }
}

/// One address, one account: a second account's claim on a bound address
/// is answered exactly like any other, and mails nobody.
#[tokio::test]
async fn a_bound_address_cannot_be_claimed_twice() {
    let (server, mailer) = Instance::with_mail("[ratelimit]\nenabled = false\n").await;
    server.register("alice").await;
    server.register("bob").await;
    let mut alice = Browser::default();
    alice.sign_in(&server, "alice", PASSWORD).await;
    add_and_confirm(&server, &mailer, &mut alice, "shared@example.org", 0).await;

    let mut bob = Browser::default();
    bob.sign_in(&server, "bob", PASSWORD).await;
    let csrf = bob
        .get(&server, "/account/?action=emails")
        .await
        .field("csrf");
    let page = bob
        .post(
            &server,
            "/account/emails/add",
            &[
                ("csrf", &csrf),
                ("email", "shared@example.org"),
                ("password", PASSWORD),
            ],
        )
        .await;
    assert_eq!(page.status, 303, "the same answer as for a free address");
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(mailer.sent().len(), 1, "no mail for a taken address");
}

/// The forgotten-password flow, end to end, and the property that matters
/// most: the request page says the same thing for an address that has an
/// account and one that does not.
#[tokio::test]
async fn a_forgotten_password_is_reset_by_email() {
    let (server, mailer) = Instance::with_mail("[ratelimit]\nenabled = false\n").await;
    let old_token = server.register("alice").await;
    let mut browser = Browser::default();
    browser.sign_in(&server, "alice", PASSWORD).await;
    add_and_confirm(&server, &mailer, &mut browser, "alice@example.org", 0).await;

    // The sign-in pages offer the flow once mail is configured.
    let mut stranger = Browser::default();
    let page = stranger.get(&server, "/account/login").await;
    assert!(page.body.contains("/account/password/forgot"));

    let mut answers = Vec::new();
    for address in ["nobody@example.org", "ALICE@example.org", "not an address"] {
        let page = stranger.get(&server, "/account/password/forgot").await;
        let csrf = page.field("csrf");
        let page = stranger
            .post(
                &server,
                "/account/password/forgot",
                &[("csrf", &csrf), ("email", address)],
            )
            .await;
        answers.push((page.status, page.body));
    }
    assert!(
        answers.iter().all(|answer| *answer == answers[0]),
        "every address gets the same page: {answers:?}"
    );
    assert_eq!(answers[0].0, 200);
    let sent = mail(&mailer, 2).await;
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(mailer.sent().len(), 2, "only the known address is mailed");
    let reset = &sent[1];
    assert_eq!(reset.to, "alice@example.org");
    let token = token_in(reset, "/account/password/reset");

    let page = stranger
        .get(&server, &format!("/account/password/reset?token={token}"))
        .await;
    assert_eq!(page.status, 200);
    assert!(page.body.contains(&server.user("alice")));
    // A mismatched pair costs a retry, not the link.
    let page = stranger
        .post(
            &server,
            "/account/password/reset",
            &[
                ("token", &token),
                ("new_password", "a-new-password"),
                ("confirm_password", "another-password"),
            ],
        )
        .await;
    assert_eq!(page.status, 400);
    let page = stranger
        .post(
            &server,
            "/account/password/reset",
            &[
                ("token", &token),
                ("new_password", "a-new-password"),
                ("confirm_password", "a-new-password"),
            ],
        )
        .await;
    assert_eq!(page.status, 200, "{}", page.body);

    let (status, _) = server.password_login("alice", PASSWORD, "D1").await;
    assert_eq!(status, 403);
    let (status, _) = server.password_login("alice", "a-new-password", "D2").await;
    assert_eq!(status, 200);
    let (status, _) = server
        .api(
            reqwest::Method::GET,
            "/_matrix/client/v3/account/whoami",
            Some(&old_token),
            None,
        )
        .await;
    assert_eq!(status, 401, "a reset signs every device out");
    assert_eq!(
        browser.get(&server, "/account/").await.status,
        303,
        "and every browser"
    );
    let page = stranger
        .post(
            &server,
            "/account/password/reset",
            &[
                ("token", &token),
                ("new_password", "a-third-password"),
                ("confirm_password", "a-third-password"),
            ],
        )
        .await;
    assert_eq!(page.status, 400, "a link works once");

    assert_eq!(server.metrics.password_reset_counts(), (3, 1));
    assert_eq!(
        server.metrics.email_count(EmailKind::PasswordReset, true),
        1
    );
    let text = server.metrics.render();
    assert!(!text.contains("example.org"), "no address in any label");
}

/// Only the newest reset link works, and a forged token is just a dead link.
#[tokio::test]
async fn a_newer_reset_link_supersedes_the_older() {
    let (server, mailer) = Instance::with_mail("[ratelimit]\nenabled = false\n").await;
    server.register("alice").await;
    let mut browser = Browser::default();
    browser.sign_in(&server, "alice", PASSWORD).await;
    add_and_confirm(&server, &mailer, &mut browser, "alice@example.org", 0).await;
    let mut stranger = Browser::default();
    for count in [2, 3] {
        let csrf = stranger
            .get(&server, "/account/password/forgot")
            .await
            .field("csrf");
        stranger
            .post(
                &server,
                "/account/password/forgot",
                &[("csrf", &csrf), ("email", "alice@example.org")],
            )
            .await;
        mail(&mailer, count).await;
    }
    let sent = mailer.sent();
    let first = token_in(&sent[1], "/account/password/reset");
    let second = token_in(&sent[2], "/account/password/reset");
    for (token, status) in [
        (first.as_str(), 400),
        (&"0".repeat(64), 400),
        (second.as_str(), 200),
    ] {
        let page = stranger
            .get(&server, &format!("/account/password/reset?token={token}"))
            .await;
        assert_eq!(page.status, status, "{token}");
    }
}

/// Requests are limited per address whether or not the address is anyone's.
#[tokio::test]
async fn reset_requests_are_rate_limited_per_address() {
    let (server, _mailer) = Instance::with_mail("").await;
    let mut stranger = Browser::default();
    let mut statuses = Vec::new();
    for _ in 0..4 {
        let csrf = stranger
            .get(&server, "/account/password/forgot")
            .await
            .field("csrf");
        let page = stranger
            .post(
                &server,
                "/account/password/forgot",
                &[("csrf", &csrf), ("email", "nobody@example.org")],
            )
            .await;
        statuses.push(page.status);
    }
    assert_eq!(statuses, [200, 200, 200, 429]);
}

/// Deactivating releases the account's addresses for someone else.
#[tokio::test]
async fn deactivation_releases_the_address() {
    let (server, mailer) = Instance::with_mail("[ratelimit]\nenabled = false\n").await;
    server.register("alice").await;
    let bob_token = server.register("bob").await;
    let mut alice = Browser::default();
    alice.sign_in(&server, "alice", PASSWORD).await;
    add_and_confirm(&server, &mailer, &mut alice, "mine@example.org", 0).await;
    let csrf = alice
        .get(&server, "/account/?action=org.matrix.account_deactivate")
        .await
        .field("csrf");
    let page = alice
        .post(
            &server,
            "/account/deactivate",
            &[("csrf", &csrf), ("password", PASSWORD), ("confirm", "yes")],
        )
        .await;
    assert_eq!(page.status, 200);

    let mut bob = Browser::default();
    bob.sign_in(&server, "bob", PASSWORD).await;
    add_and_confirm(&server, &mailer, &mut bob, "mine@example.org", 1).await;
    let (_, body) = server
        .api(
            reqwest::Method::GET,
            "/_matrix/client/v3/account/3pid",
            Some(&bob_token),
            None,
        )
        .await;
    assert_eq!(
        body["threepids"][0]["address"], "mine@example.org",
        "{body}"
    );
}

#[tokio::test]
async fn without_mail_there_is_no_email_surface() {
    let server = Instance::builtin().await;
    let mut browser = Browser::default();
    let page = browser.get(&server, "/account/login").await;
    assert!(!page.body.contains("forgot"), "{}", page.body);
    assert!(page.body.contains("/account/recover"), "{}", page.body);
    assert_eq!(
        browser
            .get(&server, "/account/password/forgot")
            .await
            .status,
        404
    );
    // The reset page itself is served (an administrator's link opens it);
    // a token it does not know is a dead link.
    assert_eq!(
        browser
            .get(&server, "/account/password/reset?token=x")
            .await
            .status,
        400
    );
    // No email page either.
    server.register("carol").await;
    browser.sign_in(&server, "carol", PASSWORD).await;
    let page = browser.get(&server, "/account/").await;
    assert!(!page.body.contains("action=emails"), "{}", page.body);
    assert!(page.body.contains("action=recovery"), "{}", page.body);
}

/// The sign-in pages offer both ways back when mail is configured.
#[tokio::test]
async fn with_mail_both_recovery_links_show() {
    let (server, _mailer) = Instance::with_mail("[ratelimit]\nenabled = false\n").await;
    let mut browser = Browser::default();
    let page = browser.get(&server, "/account/login").await;
    assert!(page.body.contains("/account/password/forgot"));
    assert!(page.body.contains("/account/recover"));
}

async fn recover(
    server: &Instance,
    browser: &mut Browser,
    username: &str,
    code: &str,
    password: &str,
) -> Page {
    let csrf = browser.get(server, "/account/recover").await.field("csrf");
    browser
        .post(
            server,
            "/account/recover",
            &[
                ("csrf", &csrf),
                ("username", username),
                ("code", code),
                ("new_password", password),
                ("confirm_password", password),
            ],
        )
        .await
}

/// Recovery codes, the no-mail way back: generated behind the password,
/// shown once, each good once, a new set retiring the old, and a used code
/// ending every session — counted, with the attempt budget of a login.
#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "one end-to-end flow, read top to bottom"
)]
async fn recovery_codes_reset_a_forgotten_password() {
    let server = Instance::builtin().await;
    let token = server.register("alice").await;
    let mut browser = Browser::default();
    browser.sign_in(&server, "alice", PASSWORD).await;
    let page = browser.get(&server, "/account/?action=recovery").await;
    assert!(page.body.contains("no recovery codes"), "{}", page.body);
    let csrf = page.field("csrf");
    let page = browser
        .post(
            &server,
            "/account/recovery/generate",
            &[("csrf", &csrf), ("password", "wrong")],
        )
        .await;
    assert_eq!(page.status, 401, "generating needs the password");
    let page = browser
        .post(
            &server,
            "/account/recovery/generate",
            &[("csrf", &csrf), ("password", PASSWORD)],
        )
        .await;
    assert_eq!(page.status, 200, "{}", page.body);
    assert_eq!(page.headers["cache-control"], "no-store");
    let codes: Vec<String> = page
        .body
        .split("<li><code>")
        .skip(1)
        .map(|rest| rest.split('<').next().unwrap().to_owned())
        .collect();
    assert_eq!(codes.len(), 10, "{}", page.body);
    let page = browser.get(&server, "/account/?action=recovery").await;
    assert!(page.body.contains("<strong>10</strong>"), "{}", page.body);
    assert!(!page.body.contains(&codes[0]), "shown once");

    // Regenerating retires the first set.
    let csrf = page.field("csrf");
    let page = browser
        .post(
            &server,
            "/account/recovery/generate",
            &[("csrf", &csrf), ("password", PASSWORD)],
        )
        .await;
    let fresh: Vec<String> = page
        .body
        .split("<li><code>")
        .skip(1)
        .map(|rest| rest.split('<').next().unwrap().to_owned())
        .collect();
    let mut stranger = Browser::default();
    let page = recover(&server, &mut stranger, "alice", &codes[0], "recovered-pass").await;
    assert_eq!(page.status, 401, "an old code is dead");
    let page = recover(
        &server,
        &mut stranger,
        "nobody",
        &fresh[0],
        "recovered-pass",
    )
    .await;
    assert_eq!(page.status, 401, "a code is bound to its account");
    let page = recover(&server, &mut stranger, "alice", &fresh[0], "short").await;
    assert_eq!(
        page.status, 400,
        "a bad new password does not spend the code"
    );
    let page = recover(&server, &mut stranger, "alice", &fresh[0], "recovered-pass").await;
    assert_eq!(page.status, 200, "{}", page.body);
    assert!(page.body.contains("9 recovery codes left"), "{}", page.body);
    let page = recover(&server, &mut stranger, "alice", &fresh[0], "another-pass1").await;
    assert_eq!(page.status, 401, "each code works once");

    let (status, _) = server
        .api(
            reqwest::Method::GET,
            "/_matrix/client/v3/account/whoami",
            Some(&token),
            None,
        )
        .await;
    assert_eq!(status, 401, "recovery signs every device out");
    assert_eq!(browser.get(&server, "/account/").await.status, 303);
    let (status, _) = server.password_login("alice", "recovered-pass", "D").await;
    assert_eq!(status, 200);

    assert_eq!(
        server
            .metrics
            .account_action_count(AccountAction::RecoveryCodes),
        2
    );
    assert_eq!(
        server.metrics.password_recovery_count(
            PasswordRecoveryMethod::RecoveryCode,
            PasswordRecoveryResult::Success
        ),
        1
    );
    assert_eq!(
        server.metrics.password_recovery_count(
            PasswordRecoveryMethod::RecoveryCode,
            PasswordRecoveryResult::Rejected
        ),
        3
    );
}

/// Recovery-code guesses spend the login budget.
#[tokio::test]
async fn recovery_code_guesses_are_rate_limited() {
    let server = Instance::start("[auth]\nbuiltin_oidc = true\n").await;
    server.register("alice").await;
    let mut stranger = Browser::default();
    for _ in 0..5 {
        let page = recover(
            &server,
            &mut stranger,
            "alice",
            "AAAA-BBBB-CCCC-DDDD",
            "new-password",
        )
        .await;
        assert_eq!(page.status, 401);
    }
    let page = recover(
        &server,
        &mut stranger,
        "alice",
        "AAAA-BBBB-CCCC-DDDD",
        "new-password",
    )
    .await;
    assert_eq!(page.status, 429);
    assert_eq!(
        server.metrics.password_recovery_count(
            PasswordRecoveryMethod::RecoveryCode,
            PasswordRecoveryResult::RateLimited
        ),
        1
    );
}

/// An administrator's reset link: returned once by the admin API, audited
/// without the token, opening the same page a mailed link does, single-use,
/// newest-only, and signing every device out.
#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "one end-to-end flow, read top to bottom"
)]
async fn an_admin_reset_link_needs_no_mail() {
    let server = Instance::builtin().await;
    let admin_token = server.register("root").await;
    assert!(
        spindle_server::accounts::Accounts::new(server.store.as_ref(), &server.name)
            .set_admin("root", true)
            .unwrap()
    );
    let token = server.register("alice").await;
    let path = format!(
        "/_spindle/admin/v1/users/{}/reset_link",
        server.user("alice")
    );
    let (status, body) = server
        .api(reqwest::Method::POST, &path, Some(&token), Some(json!({})))
        .await;
    assert_eq!(status, 403, "admins only: {body}");
    let (status, body) = server
        .api(
            reqwest::Method::POST,
            &path,
            Some(&admin_token),
            Some(json!({ "ttl": "9d" })),
        )
        .await;
    assert_eq!(status, 400, "a week at most: {body}");
    let (status, first) = server
        .api(reqwest::Method::POST, &path, Some(&admin_token), None)
        .await;
    assert_eq!(status, 200, "{first}");
    let (status, second) = server
        .api(
            reqwest::Method::POST,
            &path,
            Some(&admin_token),
            Some(json!({ "ttl": "2h" })),
        )
        .await;
    assert_eq!(status, 200, "{second}");
    let url = |body: &Value| {
        let url = body["reset_url"].as_str().unwrap().to_owned();
        assert!(
            url.starts_with(&server.url("/account/password/reset?token=")),
            "{url}"
        );
        url.split_once(&server.name).unwrap().1.to_owned()
    };
    let (first, second) = (url(&first), url(&second));
    let mut stranger = Browser::default();
    assert_eq!(
        stranger.get(&server, &first).await.status,
        400,
        "the newer link supersedes the older"
    );
    let page = stranger.get(&server, &second).await;
    assert_eq!(page.status, 200, "{}", page.body);
    let reset_token = page.field("token");
    let reset = |password: &'static str| {
        let reset_token = reset_token.clone();
        let server = &server;
        async move {
            Browser::default()
                .post(
                    server,
                    "/account/password/reset",
                    &[
                        ("token", reset_token.as_str()),
                        ("new_password", password),
                        ("confirm_password", password),
                    ],
                )
                .await
        }
    };
    assert_eq!(reset("set-by-link").await.status, 200);
    assert_eq!(reset("again-by-link").await.status, 400, "single use");
    let (status, _) = server
        .api(
            reqwest::Method::GET,
            "/_matrix/client/v3/account/whoami",
            Some(&token),
            None,
        )
        .await;
    assert_eq!(status, 401);
    let (status, _) = server.password_login("alice", "set-by-link", "D").await;
    assert_eq!(status, 200);

    let (_, audit) = server
        .api(
            reqwest::Method::GET,
            "/_spindle/admin/v1/audit?action=issue_reset_link",
            Some(&admin_token),
            None,
        )
        .await;
    assert_eq!(audit["total"], 2, "{audit}");
    assert!(
        !audit.to_string().contains(&reset_token),
        "a token in the audit log"
    );
    assert_eq!(server.metrics.reset_links_issued(), 2);
    assert_eq!(
        server.metrics.password_recovery_count(
            PasswordRecoveryMethod::ResetLink,
            PasswordRecoveryResult::Success
        ),
        1
    );
    // Not an email reset.
    assert_eq!(server.metrics.password_reset_counts(), (0, 0));
}

// ---- The client API's email flows (#608) -------------------------------

async fn request_token(
    server: &Instance,
    path: &str,
    token: Option<&str>,
    address: &str,
    attempt: u64,
) -> String {
    let (status, body) = server
        .api(
            reqwest::Method::POST,
            path,
            token,
            Some(json!({
                "client_secret": "cl1ent.s3cret",
                "email": address,
                "send_attempt": attempt,
            })),
        )
        .await;
    assert_eq!(status, 200, "{path}: {body}");
    body["sid"].as_str().expect("a sid").to_owned()
}

const ADD_TOKEN: &str = "/_matrix/client/v3/account/3pid/email/requestToken";
const RESET_TOKEN: &str = "/_matrix/client/v3/account/password/email/requestToken";
const VALIDATE: &str = "/account/3pid/validate";

fn password_auth(server: &Instance, localpart: &str) -> Value {
    json!({
        "type": "m.login.password",
        "identifier": { "type": "m.id.user", "user": server.user(localpart) },
        "password": PASSWORD,
        "session": "s",
    })
}

/// Element's email settings: request a token, follow the link, then
/// `/3pid/add` behind the password; remove with `/3pid/delete`.
#[tokio::test]
async fn the_client_api_adds_and_removes_an_address() {
    let (server, mailer) = Instance::with_mail("[ratelimit]\nenabled = false\n").await;
    let token = server.register("alice").await;
    let sid = request_token(&server, ADD_TOKEN, Some(&token), "Alice@Example.org", 1).await;
    let sent = mail(&mailer, 1).await;
    assert_eq!(sent[0].to, "alice@example.org");
    // A retry with the same attempt number is the same session, no mail.
    assert_eq!(
        request_token(&server, ADD_TOKEN, Some(&token), "alice@example.org", 1).await,
        sid
    );
    let link = token_in(&sent[0], VALIDATE);
    let add = |auth: Option<Value>| {
        let mut body = json!({ "client_secret": "cl1ent.s3cret", "sid": sid });
        if let Some(auth) = auth {
            body["auth"] = auth;
        }
        server.api(
            reqwest::Method::POST,
            "/_matrix/client/v3/account/3pid/add",
            Some(&token),
            Some(body),
        )
    };
    let (status, body) = add(Some(password_auth(&server, "alice"))).await;
    assert_eq!(
        (status, body["errcode"].as_str()),
        (400, Some("M_SESSION_NOT_VALIDATED"))
    );

    // Opening the link, as a mail scanner does, validates nothing.
    let mut browser = Browser::default();
    let page = browser
        .get(&server, &format!("{VALIDATE}?token={link}"))
        .await;
    assert_eq!(page.status, 200, "{}", page.body);
    assert!(page.body.contains("alice@example.org"), "{}", page.body);
    let (status, _) = add(Some(password_auth(&server, "alice"))).await;
    assert_eq!(status, 400);
    let page = browser.post(&server, VALIDATE, &[("token", &link)]).await;
    assert_eq!(page.status, 200, "{}", page.body);
    // The button works once.
    let page = browser.post(&server, VALIDATE, &[("token", &link)]).await;
    assert_eq!(page.status, 400, "{}", page.body);

    let (status, body) = add(None).await;
    assert_eq!(status, 401, "the password stage first: {body}");
    let (status, body) = add(Some(password_auth(&server, "alice"))).await;
    assert_eq!(status, 200, "{body}");
    let (_, listed) = server
        .api(
            reqwest::Method::GET,
            "/_matrix/client/v3/account/3pid",
            Some(&token),
            None,
        )
        .await;
    assert_eq!(
        listed["threepids"][0]["address"], "alice@example.org",
        "{listed}"
    );
    let (status, body) = add(Some(password_auth(&server, "alice"))).await;
    assert_eq!(
        (status, body["errcode"].as_str()),
        (400, Some("M_THREEPID_AUTH_FAILED")),
        "a session is spent once"
    );

    // Another account asking for the address gets a session and no mail.
    let bob = server.register("bob").await;
    request_token(&server, ADD_TOKEN, Some(&bob), "alice@example.org", 1).await;
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(mailer.sent().len(), 1, "a taken address is mailed nothing");

    let (status, body) = server
        .api(
            reqwest::Method::POST,
            "/_matrix/client/v3/account/3pid/delete",
            Some(&token),
            Some(json!({ "medium": "email", "address": "alice@example.org" })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["id_server_unbind_result"], "no-support");
    let (_, listed) = server
        .api(
            reqwest::Method::GET,
            "/_matrix/client/v3/account/3pid",
            Some(&token),
            None,
        )
        .await;
    assert_eq!(listed["threepids"], json!([]), "{listed}");
}

/// Element's "Forgot password?": no access token, a mailed link, then
/// `POST /account/password` with the `m.login.email.identity` stage.
#[tokio::test]
async fn a_forgotten_password_is_reset_through_the_client_api() {
    let (server, mailer) = Instance::with_mail("[ratelimit]\nenabled = false\n").await;
    let old_token = server.register("alice").await;
    let mut browser = Browser::default();
    browser.sign_in(&server, "alice", PASSWORD).await;
    add_and_confirm(&server, &mailer, &mut browser, "alice@example.org", 0).await;

    // Without a token or a stage, the challenge names the email stage.
    let (status, body) = server
        .api(
            reqwest::Method::POST,
            "/_matrix/client/v3/account/password",
            None,
            Some(json!({ "new_password": "a-new-passphrase" })),
        )
        .await;
    assert_eq!(status, 401, "{body}");
    assert_eq!(
        body["flows"][0]["stages"][0], "m.login.email.identity",
        "{body}"
    );

    // An unknown address answers the same, and nobody is mailed.
    request_token(&server, RESET_TOKEN, None, "nobody@example.org", 1).await;
    let sid = request_token(&server, RESET_TOKEN, None, "alice@example.org", 1).await;
    let sent = mail(&mailer, 2).await;
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(mailer.sent().len(), 2, "only alice's address was mailed");
    assert_eq!(sent[1].to, "alice@example.org");
    let link = token_in(&sent[1], VALIDATE);

    let reset = || {
        server.api(
            reqwest::Method::POST,
            "/_matrix/client/v3/account/password",
            None,
            Some(json!({
                "new_password": "a-new-passphrase",
                // Element sends both spellings and no UIA session.
                "auth": {
                    "type": "m.login.email.identity",
                    "threepid_creds": { "sid": sid, "client_secret": "cl1ent.s3cret" },
                    "threepidCreds": { "sid": sid, "client_secret": "cl1ent.s3cret" },
                },
            })),
        )
    };
    let (status, body) = reset().await;
    assert_eq!(
        (status, body["errcode"].as_str()),
        (401, Some("M_UNAUTHORIZED")),
        "not confirmed yet: {body}"
    );
    let page = browser.post(&server, VALIDATE, &[("token", &link)]).await;
    assert_eq!(page.status, 200, "{}", page.body);
    let (status, body) = reset().await;
    assert_eq!(status, 200, "{body}");

    let (status, _) = server.password_login("alice", PASSWORD, "D1").await;
    assert_eq!(status, 403, "the old password is gone");
    let (status, _) = server
        .password_login("alice", "a-new-passphrase", "D2")
        .await;
    assert_eq!(status, 200);
    let (status, _) = server
        .api(
            reqwest::Method::GET,
            "/_matrix/client/v3/account/whoami",
            Some(&old_token),
            None,
        )
        .await;
    assert_eq!(status, 401, "every device signed out");
    let (status, _) = reset().await;
    assert_eq!(status, 401, "the session is spent");
    assert_eq!(server.metrics.password_reset_counts(), (2, 1));
}

#[tokio::test]
async fn without_mail_the_client_api_email_flows_are_absent() {
    let server = Instance::builtin().await;
    let token = server.register("carol").await;
    for path in [ADD_TOKEN, RESET_TOKEN] {
        let (status, body) = server
            .api(
                reqwest::Method::POST,
                path,
                Some(&token),
                Some(json!({ "client_secret": "x", "email": "c@example.org", "send_attempt": 1 })),
            )
            .await;
        assert_eq!(
            (status, body["errcode"].as_str()),
            (404, Some("M_UNRECOGNIZED")),
            "{path}"
        );
    }
    // And a password change without a token is refused as it always was.
    let (status, body) = server
        .api(
            reqwest::Method::POST,
            "/_matrix/client/v3/account/password",
            None,
            Some(json!({ "new_password": "x" })),
        )
        .await;
    assert_eq!(
        (status, body["errcode"].as_str()),
        (401, Some("M_MISSING_TOKEN"))
    );
}

/// Element's sign-up form with an address: the email stage is offered
/// beside the dummy one, and completing it binds the address to the new
/// account. With a registration token required it is not offered at all.
#[tokio::test]
async fn registration_can_confirm_an_address() {
    let (server, mailer) = Instance::with_mail("[ratelimit]\nenabled = false\n").await;
    let register = |auth: Option<Value>| {
        let mut body = json!({ "username": "dora", "password": PASSWORD });
        if let Some(auth) = auth {
            body["auth"] = auth;
        }
        server.api(
            reqwest::Method::POST,
            "/_matrix/client/v3/register",
            None,
            Some(body),
        )
    };
    let (status, body) = register(None).await;
    assert_eq!(status, 401);
    assert_eq!(
        body["flows"],
        json!([{ "stages": ["m.login.dummy"] }, { "stages": ["m.login.email.identity"] }]),
        "{body}"
    );

    let sid = request_token(
        &server,
        "/_matrix/client/v3/register/email/requestToken",
        None,
        "dora@example.org",
        1,
    )
    .await;
    let sent = mail(&mailer, 1).await;
    let link = token_in(&sent[0], VALIDATE);
    let email_auth = json!({
        "type": "m.login.email.identity",
        "session": "register",
        "threepid_creds": { "sid": sid, "client_secret": "cl1ent.s3cret" },
    });
    let (status, body) = register(Some(email_auth.clone())).await;
    assert_eq!(
        (status, body["errcode"].as_str()),
        (401, Some("M_UNAUTHORIZED")),
        "not confirmed yet: {body}"
    );
    let mut browser = Browser::default();
    let page = browser.post(&server, VALIDATE, &[("token", &link)]).await;
    assert_eq!(page.status, 200, "{}", page.body);
    let (status, body) = register(Some(email_auth)).await;
    assert_eq!(status, 200, "{body}");
    let (_, listed) = server
        .api(
            reqwest::Method::GET,
            "/_matrix/client/v3/account/3pid",
            body["access_token"].as_str(),
            None,
        )
        .await;
    assert_eq!(
        listed["threepids"][0]["address"], "dora@example.org",
        "{listed}"
    );

    let (server, _mailer) =
        Instance::with_mail("[ratelimit]\nenabled = false\n[registration]\nrequire_token = true\n")
            .await;
    let (status, body) = server
        .api(
            reqwest::Method::POST,
            "/_matrix/client/v3/register/email/requestToken",
            None,
            Some(json!({ "client_secret": "x", "email": "e@example.org", "send_attempt": 1 })),
        )
        .await;
    assert_eq!(
        (status, body["errcode"].as_str()),
        (403, Some("M_THREEPID_DENIED")),
        "{body}"
    );
}

/// MSC3866: an account awaiting approval gets no browser session. The
/// account pages are a sign-in of their own, and a session there
/// changes the profile other people read.
#[tokio::test]
async fn a_pending_account_cannot_sign_in_to_the_account_pages() {
    let server = Instance::start(
        "[ratelimit]\nenabled = false\n[auth]\nbuiltin_oidc = true\n\
         [registration]\nrequire_approval = true\n",
    )
    .await;
    let (status, body) = server
        .api(
            reqwest::Method::POST,
            "/_matrix/client/v3/register",
            None,
            Some(json!({
                "username": "pat", "password": PASSWORD,
                "auth": { "type": "m.login.dummy", "session": "s" },
            })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert!(body.get("access_token").is_none(), "{body}");

    let mut browser = Browser::default();
    let page = browser.sign_in(&server, "pat", PASSWORD).await;
    assert_eq!(page.status, 403, "{}", page.body);
    assert!(
        page.body.contains("awaiting administrator approval"),
        "{}",
        page.body
    );
    assert!(
        !browser.jar.contains_key("spindle_session"),
        "a pending account was given a browser session"
    );
    let home = browser.get(&server, "/account/").await;
    assert_eq!(home.status, 303, "{}", home.body);
    assert!(home.location().starts_with("/account/login"));
    assert_eq!(
        server
            .metrics
            .login_count(LoginMethod::Account, LoginResult::AwaitingApproval),
        1
    );

    // Approved, the same sign-in works.
    spindle_server::accounts::Accounts::new(server.store.as_ref(), &server.name)
        .approve("pat")
        .unwrap();
    let page = browser.sign_in(&server, "pat", PASSWORD).await;
    assert_eq!(page.status, 303, "{}", page.body);
    assert!(browser.jar.contains_key("spindle_session"));
}

/// Every built-in page carries the shared shell (viewport, inline style,
/// server-name header) and strict security headers.
#[tokio::test]
async fn built_in_pages_carry_the_shell_and_security_headers() {
    let server = Instance::builtin().await;
    server.register("alice").await;
    let client_id = server.register_client().await;
    let mut browser = Browser::default();

    let login = browser.get(&server, "/account/login").await;
    assert_eq!(login.status, 200);
    assert_eq!(
        login.headers["content-security-policy"],
        "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; \
         frame-ancestors 'none'; base-uri 'none'"
    );
    assert_eq!(login.headers["cache-control"], "no-store");
    assert_eq!(login.headers["x-frame-options"], "DENY");
    assert_eq!(login.headers["x-content-type-options"], "nosniff");
    assert_eq!(login.headers["referrer-policy"], "no-referrer");
    assert!(login.body.contains("<meta name=\"viewport\""));
    assert!(login.body.contains("prefers-color-scheme: dark"));
    assert!(
        login
            .body
            .contains(&format!("<header class=\"brand\">{}</header>", server.name))
    );
    assert!(!login.body.contains("<script"));
    // Named by a label: a placeholder is gone once typing starts, and is
    // not a name to every screen reader.
    for label in ["<label>Username ", "<label>Password "] {
        assert!(login.body.contains(label), "{label}: {}", login.body);
    }

    let query = query_string(&authorize_query(
        &client_id,
        "SHELLDEV",
        &pkce("verifier-of-sufficient-length-00000"),
    ));
    let authorize = browser
        .get(&server, &format!("/oauth2/authorize?{query}"))
        .await;
    assert_eq!(authorize.status, 200);
    assert_eq!(
        authorize.headers["content-security-policy"],
        "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; \
         base-uri 'none'"
    );
    assert!(authorize.body.contains("<style>"));
    assert!(
        authorize
            .body
            .contains(&format!("<header class=\"brand\">{}</header>", server.name))
    );
}

/// Suspension takes away writes, and a profile change is written into
/// every room the account is in.
#[tokio::test]
async fn a_suspended_account_cannot_change_its_profile_here() {
    let server = Instance::builtin().await;
    server.register("alice").await;
    let mut browser = Browser::default();
    browser.sign_in(&server, "alice", PASSWORD).await;
    let page = browser
        .get(&server, "/account/?action=org.matrix.profile")
        .await;
    let csrf = page.field("csrf");
    assert!(
        spindle_server::accounts::Accounts::new(server.store.as_ref(), &server.name)
            .set_suspended("alice", true)
            .unwrap()
    );
    let page = browser
        .post(
            &server,
            "/account/profile",
            &[
                ("csrf", &csrf),
                ("displayname", "Changed"),
                ("avatar_url", ""),
            ],
        )
        .await;
    assert_eq!(page.status, 403, "{}", page.body);
}

/// The form's own limits are small, but what an app stored beside the two
/// fields counts against the same cap.
#[tokio::test]
async fn a_profile_form_that_would_pass_the_size_cap_is_refused() {
    let server = Instance::builtin().await;
    let token = server.register("alice").await;
    let user = server.user("alice");
    let filler = "x".repeat(64 * 1024 - 100);
    let (status, body) = server
        .api(
            reqwest::Method::PUT,
            &format!("/_matrix/client/v3/profile/{user}/org.example.big"),
            Some(&token),
            Some(json!({ "org.example.big": filler })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let mut browser = Browser::default();
    browser.sign_in(&server, "alice", PASSWORD).await;
    let csrf = browser
        .get(&server, "/account/?action=org.matrix.profile")
        .await
        .field("csrf");
    let page = browser
        .post(
            &server,
            "/account/profile",
            &[
                ("csrf", &csrf),
                ("displayname", &"A".repeat(200)),
                ("avatar_url", ""),
            ],
        )
        .await;
    assert_eq!(page.status, 400);
    assert!(page.body.contains("Your profile is full"), "{}", page.body);
    let (_, profile) = server
        .api(
            reqwest::Method::GET,
            &format!("/_matrix/client/v3/profile/{user}"),
            Some(&token),
            None,
        )
        .await;
    assert_eq!(profile, json!({ "org.example.big": filler }));
}

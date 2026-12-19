//! MSC4312: replacing cross-signing keys with the built-in OAuth provider.
//! A first upload is free; a replacement draws `m.oauth` and
//! `org.matrix.cross_signing_reset` stages (beside the password one) that
//! complete only after the user approves on the provider's account page, once.

use std::collections::HashMap;

use serde_json::{Value, json};
use spindle_store::FjallStore;
use tempfile::TempDir;

const PASSWORD: &str = "hunter2hunter2";
const UPLOAD: &str = "/_matrix/client/v3/keys/device_signing/upload";

struct Instance {
    _dir: TempDir,
    name: String,
    client: reqwest::Client,
}

impl Instance {
    async fn start() -> Instance {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let name = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
        let dir = TempDir::new().unwrap();
        let store = std::sync::Arc::new(FjallStore::open(dir.path()).unwrap());
        let config = spindle_server::Config::parse(&format!(
            "[server]\nname = \"{name}\"\npublic_base_url = \"http://{name}\"\n\
             [storage]\npath = \"{}\"\n[ratelimit]\nenabled = false\n[auth]\nbuiltin_oidc = true\n",
            dir.path().join("media").display()
        ))
        .unwrap();
        let app = spindle_server::app(config, store).expect("the app builds");
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Instance {
            _dir: dir,
            name,
            client: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap(),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.name)
    }

    async fn register(&self, username: &str) -> String {
        let response = self
            .client
            .post(self.url("/_matrix/client/v3/register"))
            .header("content-type", "application/json")
            .body(
                json!({
                    "username": username, "password": PASSWORD,
                    "auth": { "type": "m.login.dummy", "session": "s" },
                })
                .to_string(),
            )
            .send()
            .await
            .unwrap();
        let body: Value = serde_json::from_slice(&response.bytes().await.unwrap()).unwrap();
        body["access_token"].as_str().expect("a token").to_owned()
    }

    async fn upload(&self, token: &str, master: &str, auth: Option<Value>) -> (u16, Value) {
        let mut body = json!({ "master_key": {
            "user_id": format!("@alice:{}", self.name),
            "usage": ["master"],
            "keys": { "ed25519:master": master },
        } });
        if let Some(auth) = auth {
            body["auth"] = auth;
        }
        let response = self
            .client
            .post(self.url(UPLOAD))
            .bearer_auth(token)
            .header("content-type", "application/json")
            .body(body.to_string())
            .send()
            .await
            .unwrap();
        let status = response.status().as_u16();
        let bytes = response.bytes().await.unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    /// POST a form to the account pages with the given cookies.
    async fn post_form(
        &self,
        cookies: &HashMap<String, String>,
        path: &str,
        form: &[(&str, &str)],
    ) -> (u16, reqwest::header::HeaderMap, String) {
        let response = self
            .client
            .post(self.url(path))
            .header("cookie", cookie_header(cookies))
            .form(form)
            .send()
            .await
            .unwrap();
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        (status, headers, response.text().await.unwrap())
    }

    /// Sign in on the account pages; returns the cookies.
    async fn browser_session(&self, username: &str) -> HashMap<String, String> {
        let mut jar = HashMap::new();
        let page = self
            .client
            .get(self.url("/account/login"))
            .send()
            .await
            .unwrap();
        absorb(&mut jar, page.headers());
        let csrf = hidden_field(&page.text().await.unwrap(), "csrf");
        let (status, headers, body) = self
            .post_form(
                &jar,
                "/account/login",
                &[
                    ("username", username),
                    ("password", PASSWORD),
                    ("csrf", &csrf),
                    ("next", "/account/"),
                ],
            )
            .await;
        assert_eq!(status, 303, "{body}");
        absorb(&mut jar, &headers);
        jar
    }

    /// The approval form's CSRF token, as the page renders it.
    async fn approval_csrf(&self, jar: &HashMap<String, String>) -> String {
        let page = self
            .client
            .get(self.url("/account/?action=org.matrix.cross_signing_reset"))
            .header("cookie", cookie_header(jar))
            .send()
            .await
            .unwrap();
        assert_eq!(page.status().as_u16(), 200);
        let body = page.text().await.unwrap();
        assert!(body.contains("/account/cross-signing-reset"), "{body}");
        hidden_field(&body, "csrf")
    }
}

fn cookie_header(jar: &HashMap<String, String>) -> String {
    jar.iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect::<Vec<_>>()
        .join("; ")
}

fn absorb(jar: &mut HashMap<String, String>, headers: &reqwest::header::HeaderMap) {
    for value in headers.get_all("set-cookie") {
        let pair = value.to_str().unwrap().split(';').next().unwrap();
        let (name, value) = pair.split_once('=').unwrap();
        if value.is_empty() {
            jar.remove(name);
        } else {
            jar.insert(name.to_owned(), value.to_owned());
        }
    }
}

fn hidden_field(body: &str, name: &str) -> String {
    let marker = format!("name=\"{name}\" value=\"");
    let start = body.find(&marker).expect("a hidden field") + marker.len();
    let end = body[start..].find('"').unwrap() + start;
    body[start..end].to_owned()
}

fn oauth_auth(session: &str) -> Value {
    json!({ "type": "m.oauth", "session": session })
}

#[tokio::test]
async fn replacing_keys_needs_the_account_page_approval_once() {
    let server = Instance::start().await;
    let token = server.register("alice").await;

    // (a) Nothing to replace: no UIA.
    let (status, body) = server.upload(&token, "first", None).await;
    assert_eq!(status, 200, "{body}");

    // (b) A replacement offers the OAuth stages, with the account URL.
    let (status, challenge) = server.upload(&token, "second", None).await;
    assert_eq!(status, 401, "{challenge}");
    let flows = challenge["flows"].as_array().unwrap();
    for stage in [
        "m.login.password",
        "m.oauth",
        "org.matrix.cross_signing_reset",
    ] {
        assert!(
            flows.iter().any(|flow| flow["stages"] == json!([stage])),
            "{stage} in {challenge}"
        );
    }
    let url = format!("http://{}/account/", server.name);
    assert_eq!(challenge["params"]["m.oauth"]["url"], url, "{challenge}");
    assert_eq!(
        challenge["params"]["org.matrix.cross_signing_reset"]["url"], url,
        "{challenge}"
    );
    let session = challenge["session"].as_str().unwrap().to_owned();

    // (c) Retrying before anyone approved keeps failing.
    for stage in ["m.oauth", "org.matrix.cross_signing_reset"] {
        let auth = json!({ "type": stage, "session": session });
        let (status, body) = server.upload(&token, "second", Some(auth)).await;
        assert_eq!(status, 401, "{body}");
    }

    // (d) A POST with no session, or with a wrong CSRF token, opens nothing.
    let (status, headers, _) = server
        .post_form(&HashMap::new(), "/account/cross-signing-reset", &[])
        .await;
    assert!(status == 303 || status == 403 || status == 422, "{status}");
    let _ = headers;
    let jar = server.browser_session("alice").await;
    let (status, _, _) = server
        .post_form(&jar, "/account/cross-signing-reset", &[("csrf", "forged")])
        .await;
    assert_eq!(status, 403);
    let (status, body) = server
        .upload(&token, "second", Some(oauth_auth(&session)))
        .await;
    assert_eq!(status, 401, "refused approvals open no window: {body}");

    // (e) A valid approval lets the session-only retry through, once.
    let csrf = server.approval_csrf(&jar).await;
    let (status, _, page) = server
        .post_form(&jar, "/account/cross-signing-reset", &[("csrf", &csrf)])
        .await;
    assert_eq!(status, 200, "{page}");
    assert!(page.contains("back to your app"), "{page}");
    let (status, body) = server
        .upload(&token, "second", Some(oauth_auth(&session)))
        .await;
    assert_eq!(status, 200, "{body}");
    let (status, body) = server.upload(&token, "third", None).await;
    assert_eq!(status, 401, "the window is single-use: {body}");
    let (status, body) = server
        .upload(&token, "third", Some(oauth_auth(&session)))
        .await;
    assert_eq!(status, 401, "{body}");

    // (f) The password stage still completes a replacement.
    let auth = json!({ "type": "m.login.password", "session": session, "password": PASSWORD });
    let (status, body) = server.upload(&token, "third", Some(auth)).await;
    assert_eq!(status, 200, "{body}");
}

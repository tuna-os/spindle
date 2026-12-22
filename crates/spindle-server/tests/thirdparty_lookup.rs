//! `/thirdparty`: a client finds bridged networks, rooms and users through
//! the application services. Two mock bridges over TCP serve one protocol.

use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::{RawQuery, State};
use axum::http::{HeaderMap, Request, StatusCode, Uri};
use serde_json::{Value, json};
use spindle_store::FjallStore;
use tempfile::TempDir;
use tower::ServiceExt;

/// What a bridge was asked: the path, the query and the credential.
type Asked = Arc<Mutex<Vec<(String, String, String)>>>;

#[derive(Clone)]
struct Bridge {
    name: &'static str,
    asked: Asked,
}

async fn answer(
    State(bridge): State<Bridge>,
    uri: Uri,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> (StatusCode, axum::Json<Value>) {
    let name = bridge.name;
    let path = uri
        .path()
        .trim_start_matches("/_matrix/app/v1/thirdparty/")
        .to_owned();
    bridge.asked.lock().unwrap().push((
        path.clone(),
        query.unwrap_or_default(),
        headers["authorization"].to_str().unwrap().to_owned(),
    ));
    let body = match path.as_str() {
        "protocol/irc" => json!({
            "user_fields": ["nick"],
            "location_fields": ["channel"],
            "icon": "mxc://example.org/icon",
            "field_types": {},
            "instances": [{ "network_id": "net", "desc": name, "fields": {} }],
        }),
        "location/irc" | "location" => json!([
            { "alias": format!("#{name}_chan:example.org"), "protocol": "irc", "fields": { "channel": "#chan" } },
            { "alias": 7, "protocol": "irc", "fields": {} },
        ]),
        "user/irc" | "user" => json!([
            { "userid": format!("@{name}_jo:example.org"), "protocol": "irc", "fields": { "nick": "jo" } },
        ]),
        _ => return (StatusCode::NOT_FOUND, axum::Json(json!({}))),
    };
    (StatusCode::OK, axum::Json(body))
}

struct Harness {
    _dir: TempDir,
    app: axum::Router,
    token: String,
    asked: Vec<Asked>,
}

impl Harness {
    async fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let mut files = Vec::new();
        let mut asked = Vec::new();
        for name in ["one", "two"] {
            let bridge = Bridge {
                name,
                asked: Asked::default(),
            };
            asked.push(Arc::clone(&bridge.asked));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let service = axum::Router::new().fallback(answer).with_state(bridge);
            tokio::spawn(async move { axum::serve(listener, service).await.unwrap() });
            files.push(registration(
                &dir,
                name,
                &format!("\"http://127.0.0.1:{port}\""),
                "[irc]",
            ));
        }
        // A bridge that is down, and one that declares nothing.
        files.push(registration(
            &dir,
            "dead",
            "\"http://127.0.0.1:1\"",
            "[irc, gone]",
        ));
        files.push(registration(&dir, "mute", "null", "null"));
        let config = spindle_server::Config::parse(&format!(
            "[server]\nname = \"example.org\"\n[ratelimit]\nenabled = false\n\
             [storage]\npath = \"{}\"\n[appservices]\nregistrations = {files:?}\n",
            dir.path().join("data").display()
        ))
        .unwrap();
        let store = Arc::new(FjallStore::open(dir.path().join("store")).unwrap());
        let app = spindle_server::app(config, store).expect("the app builds");
        let mut harness = Self {
            _dir: dir,
            app,
            token: String::new(),
            asked,
        };
        let (status, body) = harness
            .call(
                Request::post("/_matrix/client/v3/register")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "username": "alice", "password": "hunter2",
                            "auth": { "type": "m.login.dummy", "session": "register" },
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["access_token"]
            .as_str()
            .unwrap()
            .clone_into(&mut harness.token);
        harness
    }

    async fn call(&self, request: Request<Body>) -> (StatusCode, Value) {
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn get(&self, tail: &str) -> (StatusCode, Value) {
        self.call(
            Request::get(format!("/_matrix/client/v3/thirdparty/{tail}"))
                .header("authorization", format!("Bearer {}", self.token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
    }

    fn asked(&self, bridge: usize) -> Vec<(String, String, String)> {
        self.asked[bridge].lock().unwrap().clone()
    }
}

fn registration(dir: &TempDir, name: &str, url: &str, protocols: &str) -> String {
    let path = dir.path().join(format!("{name}.yaml"));
    std::fs::write(
        &path,
        format!(
            "id: {name}\nurl: {url}\nas_token: as_{name}\nhs_token: hs_{name}\n\
             sender_localpart: {name}bot\nprotocols: {protocols}\n\
             namespaces:\n  users:\n    - exclusive: true\n      regex: \"@{name}_.*\"\n\
             \x20 aliases:\n    - exclusive: true\n      regex: \"#{name}_.*\"\n"
        ),
    )
    .unwrap();
    path.display().to_string()
}

#[tokio::test]
async fn protocols_lists_the_instances_of_every_bridge() {
    let harness = Harness::new().await;
    let (status, body) = harness.get("protocols").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // `gone` is declared by a bridge that is down, so it has no metadata.
    assert_eq!(body.as_object().unwrap().len(), 1, "{body}");
    let ids: Vec<_> = body["irc"]["instances"]
        .as_array()
        .unwrap()
        .iter()
        .map(|instance| instance["instance_id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["one|net", "two|net"]);

    let (status, one) = harness.get("protocol/irc").await;
    assert_eq!(status, StatusCode::OK, "{one}");
    assert_eq!(one, body["irc"]);
    for unknown in ["gone", "gitter", "..%2F..%2Fping"] {
        let (status, body) = harness.get(&format!("protocol/{unknown}")).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{unknown}: {body}");
        assert_eq!(body["errcode"], "M_NOT_FOUND");
    }
    assert!(
        harness
            .asked(0)
            .iter()
            .all(|(path, _, token)| path == "protocol/irc" && token == "Bearer hs_one"),
        "{:?}",
        harness.asked(0)
    );
}

#[tokio::test]
async fn a_field_search_merges_the_answers_and_keeps_the_token_back() {
    let harness = Harness::new().await;
    let (status, body) = harness
        .get("location/irc?channel=%23chan&access_token=mine&net=a%26b")
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let aliases: Vec<_> = body
        .as_array()
        .unwrap()
        .iter()
        .map(|place| place["alias"].clone())
        .collect();
    // The entry with a number for an alias is gone.
    assert_eq!(aliases, ["#one_chan:example.org", "#two_chan:example.org"]);
    assert_eq!(harness.asked(0)[0].1, "channel=%23chan&net=a%26b");

    let (status, body) = harness.get("user/irc?nick=jo").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body.as_array().unwrap().len(), 2, "{body}");

    let (status, body) = harness.get("user/gitter?nick=jo").await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
}

#[tokio::test]
async fn a_reverse_lookup_asks_only_the_bridge_that_claims_the_name() {
    let harness = Harness::new().await;
    let (status, body) = harness.get("location?alias=%23one_chan:example.org").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body.as_array().unwrap().len(), 1, "{body}");
    assert_eq!(harness.asked(0)[0].1, "alias=%23one_chan%3Aexample.org");
    assert!(harness.asked(1).is_empty());

    let (status, body) = harness.get("user?userid=@two_jo:example.org").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body[0]["userid"], "@two_jo:example.org");
    assert_eq!(harness.asked(0).len(), 1);

    let (status, body) = harness.get("user?userid=@alice:example.org").await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    let (status, body) = harness.get("location").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["errcode"], "M_MISSING_PARAM");
}

#[tokio::test]
async fn a_lookup_needs_an_account() {
    let harness = Harness::new().await;
    let (status, body) = harness
        .call(
            Request::get("/_matrix/client/v3/thirdparty/protocols")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
}

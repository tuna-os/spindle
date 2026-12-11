//! MSC4423: the order of the room directory is undefined.
//!
//! The MSC drops the spec's rule that the directory lists rooms by joined
//! member count, largest first. Spindle never did that. It lists rooms in
//! room-ID order, which is a valid choice under the MSC. These tests pin
//! the property that matters to a client: the order is a stable total
//! order, so a walk with `since` / `next_batch` returns every published
//! room exactly once. All four endpoints share `directory_page`, so each
//! one is walked here.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use ruma::signatures::Ed25519KeyPair;
use serde_json::{Value, json};
use spindle_store::FjallStore;
use tempfile::TempDir;
use tower::ServiceExt;

/// A federating peer with its own key and a key server this server can
/// fetch, so its signed requests authenticate.
struct Peer {
    name: String,
    pair: Ed25519KeyPair,
}

impl Peer {
    async fn start() -> Peer {
        let document = Ed25519KeyPair::generate();
        let pair = Ed25519KeyPair::from_der(&document, "0".to_owned()).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address: SocketAddr = listener.local_addr().unwrap();
        let name = format!("127.0.0.1:{}", address.port());
        let mut key_document = json!({
            "server_name": name,
            "valid_until_ts": now_millis() + 60_000,
            "verify_keys": { "ed25519:0": { "key": unpadded(&pair.public_key()) } },
        });
        sign_value(&name, &pair, &mut key_document);
        let router = axum::Router::new().route(
            "/_matrix/key/v2/server",
            axum::routing::get(move || {
                let body = key_document.clone();
                async move { axum::Json(body) }
            }),
        );
        tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        Peer { name, pair }
    }

    fn authorization(&self, method: &str, uri: &str, content: Option<&Value>) -> String {
        let mut object = json!({
            "method": method,
            "uri": uri,
            "origin": self.name,
            "destination": "example.org",
        });
        if let Some(content) = content {
            object["content"] = content.clone();
        }
        sign_value(&self.name, &self.pair, &mut object);
        let signature = object["signatures"][&self.name]["ed25519:0"]
            .as_str()
            .unwrap()
            .to_owned();
        format!(
            "X-Matrix origin=\"{}\",destination=\"example.org\",key=\"ed25519:0\",sig=\"{signature}\"",
            self.name
        )
    }
}

fn sign_value(entity: &str, pair: &Ed25519KeyPair, value: &mut Value) {
    let ruma::CanonicalJsonValue::Object(mut object) =
        ruma::CanonicalJsonValue::try_from(value.clone()).unwrap()
    else {
        unreachable!()
    };
    ruma::signatures::sign_json(entity, pair, &mut object).unwrap();
    *value = serde_json::to_value(&object).unwrap();
}

fn unpadded(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let byte = |index: usize| -> u32 { chunk.get(index).copied().unwrap_or(0).into() };
        let triple = (byte(0) << 16) | (byte(1) << 8) | byte(2);
        for position in 0..=chunk.len() {
            out.push(ALPHABET[((triple >> (18 - 6 * position)) & 0x3f) as usize] as char);
        }
    }
    out
}

fn now_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
        .unwrap()
}

struct Harness {
    #[allow(dead_code, reason = "keeps the data directory alive for the store")]
    dir: TempDir,
    app: axum::Router,
}

impl Harness {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let store = Arc::new(FjallStore::open(dir.path()).unwrap());
        // The storage path too, not only the store: uploads land under
        // `<storage.path>/media`, and the default `./data` is the crate's
        // source tree.
        let config = spindle_server::Config::parse(&format!(
            "[server]\nname = \"example.org\"\n[storage]\npath = \"{}\"\n\
             [ratelimit]\nenabled = false\n\
             [federation]\ninsecure_http = true\nallow_internal = [\"127.0.0.0/8\"]\n",
            dir.path().display(),
        ))
        .unwrap();
        let app = spindle_server::app(config, store).expect("the app builds");
        Self { dir, app }
    }

    async fn raw(&self, request: Request<Body>) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = axum::body::to_bytes(response.into_body(), 8 * 1024 * 1024)
            .await
            .unwrap();
        (status, headers, bytes.to_vec())
    }

    async fn call(&self, request: Request<Body>) -> (StatusCode, Value) {
        let (status, _, bytes) = self.raw(request).await;
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn send(
        &self,
        method: &str,
        path: &str,
        token: Option<&str>,
        payload: Option<&Value>,
    ) -> (StatusCode, Value) {
        let mut builder = Request::builder().method(method).uri(path);
        if let Some(token) = token {
            builder = builder.header("authorization", format!("Bearer {token}"));
        }
        let body = match payload {
            Some(payload) => {
                builder = builder.header("content-type", "application/json");
                Body::from(payload.to_string())
            }
            None => Body::empty(),
        };
        self.call(builder.body(body).unwrap()).await
    }

    async fn register(&self, username: &str) -> String {
        let (status, body) = self
            .send(
                "POST",
                "/_matrix/client/v3/register",
                None,
                Some(&json!({
                    "username": username,
                    "password": "hunter2",
                    "auth": { "type": "m.login.dummy", "session": "register" },
                })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["access_token"].as_str().unwrap().to_owned()
    }

    async fn create_room(&self, token: &str, payload: &Value) -> String {
        let (status, body) = self
            .send(
                "POST",
                "/_matrix/client/v3/createRoom",
                Some(token),
                Some(payload),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["room_id"].as_str().unwrap().to_owned()
    }

    /// A peer's signed GET, as a homeserver would send it.
    async fn peer_get(
        &self,
        peer: &Peer,
        uri: &str,
    ) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
        self.raw(
            Request::builder()
                .uri(uri)
                .header("authorization", peer.authorization("GET", uri, None))
                .body(Body::empty())
                .unwrap(),
        )
        .await
    }

    async fn peer_json(&self, peer: &Peer, uri: &str) -> (StatusCode, Value) {
        let (status, _, bytes) = self.peer_get(peer, uri).await;
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }
}

const PAGE: usize = 2;

fn room_ids(body: &Value) -> Vec<String> {
    body["chunk"]
        .as_array()
        .expect("a chunk")
        .iter()
        .map(|entry| entry["room_id"].as_str().unwrap().to_owned())
        .collect()
}

/// Five published rooms whose joined-member counts run opposite to their
/// room-ID order: the smallest ID has the fewest members. Returns the IDs in
/// room-ID order.
async fn rooms_against_member_count(server: &Harness) -> Vec<String> {
    let alice = server.register("alice").await;
    let mut rooms = Vec::new();
    for index in 0..5 {
        rooms.push(
            server
                .create_room(
                    &alice,
                    &json!({
                        "preset": "public_chat",
                        "visibility": "public",
                        "name": format!("room {index}"),
                    }),
                )
                .await,
        );
    }
    rooms.sort();
    // Room k (in ID order) gets k extra joined members, so the member-count
    // order, largest first, is the reverse of the room-ID order.
    for extra in 1..5 {
        let user = server.register(&format!("member{extra}")).await;
        for room in &rooms[extra..] {
            let (status, body) = server
                .send(
                    "POST",
                    &format!("/_matrix/client/v3/join/{room}"),
                    Some(&user),
                    Some(&json!({})),
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{body}");
        }
    }
    rooms
}

/// Walk a directory page by page; each page is `fetch(since)`.
async fn walk<F, Fut>(fetch: F) -> Vec<String>
where
    F: Fn(Option<String>) -> Fut,
    Fut: std::future::Future<Output = Value>,
{
    let mut seen = Vec::new();
    let mut since: Option<String> = None;
    for _ in 0..20 {
        let page = fetch(since.clone()).await;
        let ids = room_ids(&page);
        assert!(ids.len() <= PAGE, "a page holds at most the limit: {page}");
        seen.extend(ids);
        match page["next_batch"].as_str() {
            Some(token) => since = Some(token.to_owned()),
            None => return seen,
        }
    }
    panic!("the walk did not end");
}

#[tokio::test]
async fn msc4423_client_get_walk_lists_every_room_once_in_stable_order() {
    let server = Harness::new();
    let by_id = rooms_against_member_count(&server).await;
    let server = &server;

    let first = walk(|since| async move {
        let uri = since.map_or_else(
            || format!("/_matrix/client/v3/publicRooms?limit={PAGE}"),
            |since| format!("/_matrix/client/v3/publicRooms?limit={PAGE}&since={since}"),
        );
        let (status, body) = server.send("GET", &uri, None, None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    })
    .await;
    assert_eq!(first, by_id, "room-ID order, each room once");

    let second = walk(|since| async move {
        let uri = since.map_or_else(
            || format!("/_matrix/client/v3/publicRooms?limit={PAGE}"),
            |since| format!("/_matrix/client/v3/publicRooms?limit={PAGE}&since={since}"),
        );
        server.send("GET", &uri, None, None).await.1
    })
    .await;
    assert_eq!(first, second, "the order is stable between walks");
}

#[tokio::test]
async fn msc4423_listing_order_is_not_member_count_order() {
    let server = Harness::new();
    let by_id = rooms_against_member_count(&server).await;
    let server = &server;
    let (status, body) = server
        .send("GET", "/_matrix/client/v3/publicRooms?limit=10", None, None)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let listed = room_ids(&body);
    let counts: Vec<u64> = body["chunk"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["num_joined_members"].as_u64().unwrap())
        .collect();
    assert_eq!(listed, by_id);
    assert!(
        counts.windows(2).all(|pair| pair[0] < pair[1]),
        "member counts rise along the listing, so it is not largest first: {counts:?}"
    );
}

#[tokio::test]
async fn msc4423_client_post_walk_lists_every_room_once() {
    let server = Harness::new();
    let by_id = rooms_against_member_count(&server).await;
    let server = &server;
    let reader = server.register("reader").await;

    let walked = walk(|since| {
        let reader = reader.clone();
        async move {
            let mut request = json!({ "limit": PAGE });
            if let Some(since) = since {
                request["since"] = json!(since);
            }
            let (status, body) = server
                .send(
                    "POST",
                    "/_matrix/client/v3/publicRooms",
                    Some(&reader),
                    Some(&request),
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{body}");
            body
        }
    })
    .await;
    assert_eq!(walked, by_id);
}

#[tokio::test]
async fn msc4423_federation_walks_list_every_room_once() {
    let server = Harness::new();
    let by_id = rooms_against_member_count(&server).await;
    let server = &server;
    let peer = &Peer::start().await;

    let get_walk = walk(|since| async move {
        let uri = since.map_or_else(
            || format!("/_matrix/federation/v1/publicRooms?limit={PAGE}"),
            |since| format!("/_matrix/federation/v1/publicRooms?limit={PAGE}&since={since}"),
        );
        let (status, body) = server.peer_json(peer, &uri).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    })
    .await;
    assert_eq!(get_walk, by_id);

    let post_walk = walk(|since| async move {
        let mut request = json!({ "limit": PAGE });
        if let Some(since) = since {
            request["since"] = json!(since);
        }
        let uri = "/_matrix/federation/v1/publicRooms";
        let (status, _, bytes) = server
            .raw(
                Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header("content-type", "application/json")
                    .header(
                        "authorization",
                        peer.authorization("POST", uri, Some(&request)),
                    )
                    .body(Body::from(request.to_string()))
                    .unwrap(),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        serde_json::from_slice(&bytes).unwrap()
    })
    .await;
    assert_eq!(post_walk, by_id);
}

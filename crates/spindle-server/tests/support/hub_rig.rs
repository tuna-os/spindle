//! Real Spindles on loopback for the MSC3995 hub-mode tests (#22), each
//! behind a TCP proxy that can cut it off from every other server.
//!
//! A node's server name is its proxy's address, so everything another
//! server sends it -- transactions, key fetches, hub submissions, probes --
//! crosses the proxy, and [`Node::partition`] severs all of it at once,
//! established connections included. It severs what the node sends, too:
//! a signed request names its origin, and every proxy refuses one from a
//! node that is cut off. Without that, a "gone" server's outbox would still
//! deliver. The test's own client requests go to the listener directly, so
//! a partitioned server can still be driven.
//!
//! [`Node::hold_sends`] is the narrower switch: it makes ordinary `/send`
//! transactions wait at the proxy and lets every other request through, hub
//! submissions included. The proxy also counts what crosses it
//! ([`Node::received`]). Both need to see each request, not each
//! connection, so the proxy lets a connection carry one request only.

#![allow(dead_code, reason = "shared by test binaries that each use a part")]

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use spindle_server::AppState;
use spindle_store::FjallStore;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;

/// Every node's switch, by server name, for the proxies to look up the
/// origin of a request.
static SWITCHES: LazyLock<Mutex<HashMap<String, watch::Sender<bool>>>> =
    LazyLock::new(Mutex::default);

/// The path of an ordinary transaction: what [`Node::hold_sends`] holds.
const SEND_PATH: &str = "/_matrix/federation/v1/send/";
/// The path of a hub submission.
const SUBMIT_PATH: &str = "/_matrix/federation/unstable/org.spindle.msc3995/submit/";

/// What crossed one or more proxies. A request is counted at the server it
/// goes to, so the sum over a room's servers is what they all sent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Traffic {
    /// Ordinary `/send` transactions.
    pub sends: u64,
    /// Hub submissions, those answered "stale head" included.
    pub submits: u64,
    /// Every other request: probes, checkpoints, recovery, key fetches.
    pub others: u64,
    /// Bytes of the requests, heads and bodies, as the sender wrote them.
    pub request_bytes: u64,
    /// Bytes of the answers, heads and bodies.
    pub answer_bytes: u64,
    /// Requests that have no complete answer yet, held ones included.
    pub open: u64,
}

impl Traffic {
    pub fn requests(&self) -> u64 {
        self.sends + self.submits + self.others
    }
}

/// One full homeserver, reached by peers through a proxy it can close.
pub struct Node {
    _dir: TempDir,
    /// The server name: the proxy's address.
    pub name: String,
    /// The listener itself, for the test's client requests.
    direct: String,
    pub state: AppState,
    pub store: Arc<FjallStore>,
    client: reqwest::Client,
    cut: watch::Sender<bool>,
    held: watch::Sender<bool>,
    received: Arc<Mutex<Traffic>>,
}

impl Node {
    /// A node with `[federation.hub] enabled` as given.
    pub async fn start(hub: bool) -> Node {
        Self::start_with(hub, 1500).await
    }

    /// [`Node::start`], with how long a participant waits for its hub.
    pub async fn start_with(hub: bool, submit_timeout_ms: u64) -> Node {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let direct = listener.local_addr().unwrap().to_string();
        let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let name = proxy.local_addr().unwrap().to_string();
        let dir = TempDir::new().unwrap();
        let store = Arc::new(FjallStore::open(dir.path()).unwrap());
        let hub_section = if hub {
            format!(
                "[federation.hub]\nenabled = true\nsubmit_timeout_ms = {submit_timeout_ms}\n\
                 submit_attempts = 10\nfailover_after_ms = 400\ncheckpoint_interval = 4\n"
            )
        } else {
            String::new()
        };
        let config = spindle_server::Config::parse(&format!(
            "[server]\nname = \"{name}\"\n[ratelimit]\nenabled = false\n\
             [federation]\ninsecure_http = true\nallow_internal = [\"127.0.0.0/8\"]\n\
             retry_base_ms = 50\n{hub_section}",
        ))
        .unwrap();
        let (app, state) = spindle_server::app_with_state(
            config,
            store.clone(),
            Arc::new(spindle_server::metrics::Metrics::new()),
        )
        .expect("the app builds");
        tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await
            .unwrap();
        });
        let (cut, _) = watch::channel(false);
        SWITCHES.lock().unwrap().insert(name.clone(), cut.clone());
        let (held, _) = watch::channel(false);
        let received = Arc::new(Mutex::new(Traffic::default()));
        tokio::spawn(forward(
            proxy,
            direct.clone(),
            cut.clone(),
            held.clone(),
            Arc::clone(&received),
        ));
        Node {
            _dir: dir,
            name,
            direct,
            state,
            store,
            client: reqwest::Client::new(),
            cut,
            held,
            received,
        }
    }

    /// Cut this node off from every other server, both ways, or reconnect
    /// it.
    pub fn partition(&self, cut: bool) {
        self.cut.send_replace(cut);
    }

    /// Hold the ordinary `/send` transactions that reach this node, or let
    /// the held ones go on. A held transaction waits; it is not refused, so
    /// its sender does not back off or send it again. Everything else goes
    /// through. Holding every node of a room holds all its transactions.
    /// Release within the sender's request timeout (a minute).
    pub fn hold_sends(&self, held: bool) {
        self.held.send_replace(held);
    }

    /// What other servers have sent this node so far.
    pub fn received(&self) -> Traffic {
        *self.received.lock().unwrap()
    }

    pub async fn request(
        &self,
        method: reqwest::Method,
        path: &str,
        token: Option<&str>,
        body: Option<&Value>,
    ) -> (u16, Value) {
        let mut request = self
            .client
            .request(method, format!("http://{}{path}", self.direct));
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

    /// A signed federation request from this node to `to`, sent straight to
    /// `to`'s listener: what a peer would send, without the proxy.
    pub async fn federation_put(&self, to: &Node, uri: &str, body: &Value) -> (u16, Value) {
        let header = self
            .state
            .federation
            .sign_request("PUT", uri, &to.name, Some(body))
            .unwrap();
        let response = self
            .client
            .put(format!("http://{}{uri}", to.direct))
            .header("authorization", header)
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

    pub async fn register(&self, username: &str) -> (String, String) {
        let (status, body) = self
            .request(
                reqwest::Method::POST,
                "/_matrix/client/v3/register",
                None,
                Some(&json!({
                    "username": username,
                    "password": "hunter2",
                    "auth": { "type": "m.login.dummy", "session": "register" },
                })),
            )
            .await;
        assert_eq!(status, 200, "{body}");
        (
            body["access_token"].as_str().unwrap().to_owned(),
            body["user_id"].as_str().unwrap().to_owned(),
        )
    }

    pub async fn create_room(&self, token: &str) -> String {
        let (status, body) = self
            .request(
                reqwest::Method::POST,
                "/_matrix/client/v3/createRoom",
                Some(token),
                // Anyone may set the topic, so a joined user's state event
                // can go through the hub like a message does; and anyone
                // may send `org.spindle.msc3995.hub`, so any server's user can hand the
                // hub over or claim it.
                Some(&json!({
                    "preset": "public_chat",
                    "power_level_content_override": {
                        "events": { "m.room.topic": 0, "org.spindle.msc3995.hub": 0 },
                    },
                })),
            )
            .await;
        assert_eq!(status, 200, "{body}");
        body["room_id"].as_str().unwrap().to_owned()
    }

    /// Name this node the room's hub: an `org.spindle.msc3995.hub` sent by `token`.
    pub async fn designate_hub(&self, token: &str, room: &str) -> String {
        self.designate_hub_with(token, room, &json!({})).await
    }

    /// An `org.spindle.msc3995.hub` with `content`, sent by `token`: the first one, a
    /// handoff to this node, or whatever the content makes it.
    pub async fn designate_hub_with(&self, token: &str, room: &str, content: &Value) -> String {
        let (status, body) = self
            .request(
                reqwest::Method::PUT,
                &format!("/_matrix/client/v3/rooms/{room}/state/org.spindle.msc3995.hub"),
                Some(token),
                Some(content),
            )
            .await;
        assert_eq!(status, 200, "{body}");
        body["event_id"].as_str().unwrap().to_owned()
    }

    pub async fn join(&self, token: &str, room: &str, via: &Node) {
        let (status, body) = self
            .request(
                reqwest::Method::POST,
                &format!("/_matrix/client/v3/join/{room}?server_name={}", via.name),
                Some(token),
                Some(&json!({})),
            )
            .await;
        assert_eq!(status, 200, "{body}");
    }

    pub async fn say(&self, token: &str, room: &str, text: &str) -> String {
        let (status, body) = self
            .request(
                reqwest::Method::PUT,
                &format!(
                    "/_matrix/client/v3/rooms/{room}/send/m.room.message/{}",
                    txn()
                ),
                Some(token),
                Some(&json!({ "msgtype": "m.text", "body": text })),
            )
            .await;
        assert_eq!(status, 200, "{body}");
        body["event_id"].as_str().unwrap().to_owned()
    }

    pub async fn set_topic(&self, token: &str, room: &str, topic: &str) -> String {
        let (status, body) = self
            .request(
                reqwest::Method::PUT,
                &format!("/_matrix/client/v3/rooms/{room}/state/m.room.topic"),
                Some(token),
                Some(&json!({ "topic": topic })),
            )
            .await;
        assert_eq!(status, 200, "{body}");
        body["event_id"].as_str().unwrap().to_owned()
    }

    /// The room's message events this node holds, oldest first.
    pub async fn messages(&self, token: &str, room: &str) -> Vec<String> {
        let (status, body) = self
            .request(
                reqwest::Method::GET,
                &format!("/_matrix/client/v3/rooms/{room}/messages?dir=b&limit=500"),
                Some(token),
                None,
            )
            .await;
        assert_eq!(status, 200, "{body}");
        let mut ids: Vec<String> = body["chunk"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|event| event["type"] == "m.room.message")
            .filter_map(|event| event["event_id"].as_str().map(str::to_owned))
            .collect();
        ids.reverse();
        ids
    }

    /// The room's current state as `(type, state_key) -> event_id`.
    pub async fn state_ids(&self, token: &str, room: &str) -> Vec<(String, String, String)> {
        let (status, body) = self
            .request(
                reqwest::Method::GET,
                &format!("/_matrix/client/v3/rooms/{room}/state"),
                Some(token),
                None,
            )
            .await;
        assert_eq!(status, 200, "{body}");
        let mut ids: Vec<(String, String, String)> = body
            .as_array()
            .into_iter()
            .flatten()
            .map(|event| {
                (
                    event["type"].as_str().unwrap_or_default().to_owned(),
                    event["state_key"].as_str().unwrap_or_default().to_owned(),
                    event["event_id"].as_str().unwrap_or_default().to_owned(),
                )
            })
            .collect();
        ids.sort();
        ids
    }

    /// The stored PDU for an event, as this node would serve it.
    pub fn pdu(&self, room: &str, event_id: &str) -> Value {
        self.state.rooms.pdu(room, event_id).unwrap()
    }

    pub fn holds(&self, room: &str, event_id: &str) -> bool {
        self.state.rooms.pdu(room, event_id).is_ok()
    }
}

/// Accept for a node's proxy, one request for each connection, until the
/// node is cut off. While it is, or while the request's origin is, a
/// connection is dropped.
async fn forward(
    proxy: tokio::net::TcpListener,
    direct: String,
    cut: watch::Sender<bool>,
    held: watch::Sender<bool>,
    received: Arc<Mutex<Traffic>>,
) {
    loop {
        let Ok((inbound, _)) = proxy.accept().await else {
            return;
        };
        if *cut.borrow() {
            drop(inbound);
            continue;
        }
        tokio::spawn(relay(
            inbound,
            direct.clone(),
            cut.subscribe(),
            held.subscribe(),
            Arc::clone(&received),
        ));
    }
}

/// Relay one request and its answer, and count them. Both ends of it must
/// stay connected, and a `/send` waits while the node holds them.
async fn relay(
    mut inbound: tokio::net::TcpStream,
    direct: String,
    mut to: watch::Receiver<bool>,
    mut held: watch::Receiver<bool>,
    received: Arc<Mutex<Traffic>>,
) {
    let Some(request) = request_head(&mut inbound).await else {
        return;
    };
    let mut from = request.origin.as_ref().and_then(|origin| {
        SWITCHES
            .lock()
            .unwrap()
            .get(origin)
            .map(watch::Sender::subscribe)
    });
    if *to.borrow() || from.as_ref().is_some_and(|from| *from.borrow()) {
        return;
    }
    {
        let mut received = received.lock().unwrap();
        if request.path.starts_with(SEND_PATH) {
            received.sends += 1;
        } else if request.path.starts_with(SUBMIT_PATH) {
            received.submits += 1;
        } else {
            received.others += 1;
        }
        received.request_bytes += request.received;
        received.open += 1;
    }
    let from_cut = async {
        match from.as_mut() {
            Some(from) => drop(from.wait_for(|cut| *cut).await),
            None => std::future::pending().await,
        }
    };
    let exchange = async {
        if request.path.starts_with(SEND_PATH) {
            held.wait_for(|held| !*held).await.ok()?;
        }
        let mut outbound = tokio::net::TcpStream::connect(&direct).await.ok()?;
        outbound.write_all(&request.head).await.ok()?;
        tokio::io::copy_bidirectional(&mut inbound, &mut outbound)
            .await
            .ok()
    };
    let copied = tokio::select! {
        copied = exchange => copied,
        _ = to.wait_for(|cut| *cut) => None,
        () = from_cut => None,
    };
    let mut received = received.lock().unwrap();
    received.open -= 1;
    if let Some((asked, answered)) = copied {
        received.request_bytes += asked;
        received.answer_bytes += answered;
    }
}

/// The start of a request, as the proxy read it.
struct RequestHead {
    /// What to pass on: the head with `connection: close` added, and
    /// whatever of the body came with it.
    head: Vec<u8>,
    /// How many bytes the sender wrote for that.
    received: u64,
    path: String,
    /// The server that signed the request, if it is signed.
    origin: Option<String>,
}

/// The head of the request on `inbound`. It gets `connection: close`, so
/// that it is the only request on its connection: a second one would pass
/// without a look at its path, its origin or the switches.
async fn request_head(inbound: &mut tokio::net::TcpStream) -> Option<RequestHead> {
    let mut head = Vec::new();
    let mut chunk = [0; 4096];
    let end = loop {
        let read = inbound
            .read(&mut chunk)
            .await
            .ok()
            .filter(|read| *read > 0)?;
        head.extend_from_slice(&chunk[..read]);
        if let Some(end) = head.windows(4).position(|window| window == b"\r\n\r\n") {
            break end;
        }
        if head.len() > 64 * 1024 {
            return None;
        }
    };
    let received = head.len() as u64;
    let text = String::from_utf8_lossy(&head[..end]).into_owned();
    let path = text.split(' ').nth(1).unwrap_or_default().to_owned();
    let origin = text.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        if !name.eq_ignore_ascii_case("authorization") {
            return None;
        }
        let (_, origin) = value.split_once("origin=")?;
        origin
            .trim_start_matches('"')
            .split(['"', ','])
            .next()
            .map(str::to_owned)
    });
    let body = head.split_off(end + 2);
    head.extend_from_slice(b"connection: close\r\n");
    head.extend_from_slice(&body);
    Some(RequestHead {
        head,
        received,
        path,
        origin,
    })
}

fn txn() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    format!("t{}", NEXT.fetch_add(1, Ordering::Relaxed))
}

/// Poll until `check` holds or `seconds` pass.
pub async fn eventually(seconds: u64, mut check: impl AsyncFnMut() -> bool) -> bool {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(seconds);
    loop {
        if check().await {
            return true;
        }
        if tokio::time::Instant::now() > deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

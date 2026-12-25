//! The device-list update chain across federation (#740): each
//! `m.device_list_update` names the update before it as `prev_id`, a
//! receiver applies an update that follows inline and refetches the whole
//! list through `GET /_matrix/federation/v1/user/devices/{userId}` once when
//! one went missing, and the `stream_id` that route serves is the one the
//! next update names.
//!
//! Two Spindles on loopback, each reached by its peers through a proxy that
//! writes down every request it forwards, so the tests can read the EDUs
//! that crossed and count the refetches.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::http::Request;
use serde_json::{Value, json};
use spindle_server::AppState;
use spindle_store::FjallStore;
use tempfile::TempDir;

/// One request a node's proxy forwarded: method, path, JSON body.
type Seen = Arc<Mutex<Vec<(String, String, Value)>>>;

struct Node {
    _dir: TempDir,
    /// The server name: the proxy's address.
    name: String,
    /// The listener itself, for requests nobody should count.
    direct: String,
    state: AppState,
    client: reqwest::Client,
    seen: Seen,
}

impl Node {
    async fn start() -> Node {
        Self::start_with("").await
    }

    /// A node whose configuration carries `extra` TOML after the shared
    /// sections: a `[limits]` table, say, for a cap a test wants small.
    async fn start_with(extra: &str) -> Node {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let direct = listener.local_addr().unwrap().to_string();
        let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let name = proxy.local_addr().unwrap().to_string();
        let dir = TempDir::new().unwrap();
        let store = Arc::new(FjallStore::open(dir.path()).unwrap());
        let config = spindle_server::Config::parse(&format!(
            "[server]\nname = \"{name}\"\n[ratelimit]\nenabled = false\n\
             [federation]\ninsecure_http = true\nallow_internal = [\"127.0.0.0/8\"]\n\
             retry_base_ms = 50\n{extra}",
        ))
        .unwrap();
        let (app, state) = spindle_server::app_with_state(
            config,
            store,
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
        let seen = Seen::default();
        tokio::spawn(record_and_forward(proxy, direct.clone(), Arc::clone(&seen)));
        Node {
            _dir: dir,
            name,
            direct,
            state,
            client: reqwest::Client::new(),
            seen,
        }
    }

    async fn request(
        &self,
        method: reqwest::Method,
        path: &str,
        token: Option<&str>,
        body: Option<&Value>,
    ) -> Value {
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
        let body = parse(&response.bytes().await.unwrap_or_default());
        assert_eq!(status, 200, "{path}: {body}");
        body
    }

    /// Register `username`, returning the token and the user ID.
    async fn register(&self, username: &str) -> (String, String) {
        let body = self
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
        (
            body["access_token"].as_str().unwrap().to_owned(),
            body["user_id"].as_str().unwrap().to_owned(),
        )
    }

    /// Log `username` in on a new device and give it identity keys: one
    /// device-list change. Returns the device ID.
    async fn new_device(&self, username: &str, user_id: &str) -> String {
        let body = self
            .request(
                reqwest::Method::POST,
                "/_matrix/client/v3/login",
                None,
                Some(&json!({
                    "type": "m.login.password",
                    "identifier": { "type": "m.id.user", "user": username },
                    "password": "hunter2",
                })),
            )
            .await;
        let token = body["access_token"].as_str().unwrap();
        let device_id = body["device_id"].as_str().unwrap().to_owned();
        self.request(
            reqwest::Method::POST,
            "/_matrix/client/v3/keys/upload",
            Some(token),
            Some(&json!({ "device_keys": device_keys(user_id, &device_id) })),
        )
        .await;
        device_id
    }

    /// Create a public room here and have `other`'s user join it, so the
    /// two servers have a user each in one room.
    async fn share_room_with(&self, other: &Node, token: &str, other_token: &str) {
        let room = self
            .request(
                reqwest::Method::POST,
                "/_matrix/client/v3/createRoom",
                Some(token),
                Some(&json!({ "preset": "public_chat" })),
            )
            .await["room_id"]
            .as_str()
            .unwrap()
            .to_owned();
        other
            .request(
                reqwest::Method::POST,
                &format!("/_matrix/client/v3/join/{room}?server_name={}", self.name),
                Some(other_token),
                Some(&json!({})),
            )
            .await;
    }

    /// A signed federation request from this node straight to `to`'s
    /// listener, past its proxy.
    async fn federation(&self, to: &Node, method: &str, uri: &str, body: Option<&Value>) -> Value {
        let header = self
            .state
            .federation
            .sign_request(method, uri, &to.name, body)
            .unwrap();
        let mut request = self
            .client
            .request(
                reqwest::Method::from_bytes(method.as_bytes()).unwrap(),
                format!("http://{}{uri}", to.direct),
            )
            .header("authorization", header);
        if let Some(body) = body {
            request = request
                .header("content-type", "application/json")
                .body(body.to_string());
        }
        let response = request.send().await.unwrap();
        let status = response.status().as_u16();
        let body = parse(&response.bytes().await.unwrap_or_default());
        assert_eq!(status, 200, "{uri}: {body}");
        body
    }

    /// Send `to` a signed transaction and hand back whatever came of it,
    /// for a test about what the receiver survives.
    async fn send_raw(
        &self,
        to: &Node,
        txn_id: &str,
        body: Value,
    ) -> reqwest::Result<reqwest::Response> {
        let uri = format!("/_matrix/federation/v1/send/{txn_id}");
        let header = self
            .state
            .federation
            .sign_request("PUT", &uri, &to.name, Some(&body))
            .unwrap();
        self.client
            .put(format!("http://{}{uri}", to.direct))
            .header("authorization", header)
            .header("content-type", "application/json")
            .body(body.to_string())
            .send()
            .await
    }

    /// Send `to` a transaction carrying `edus`.
    async fn send_edus(&self, to: &Node, txn_id: &str, edus: Vec<Value>) {
        let body = json!({
            "origin": self.name,
            "origin_server_ts": 0,
            "pdus": [],
            "edus": edus,
        });
        let uri = format!("/_matrix/federation/v1/send/{txn_id}");
        self.federation(to, "PUT", &uri, Some(&body)).await;
    }

    /// How many times another server fetched a user's device list here.
    fn refetches(&self) -> usize {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .filter(|(method, path, _)| {
                method == "GET" && path.starts_with("/_matrix/federation/v1/user/devices/")
            })
            .count()
    }

    /// Every `m.device_list_update` this node was sent, in arrival order.
    fn device_list_updates(&self) -> Vec<Value> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .filter(|(method, path, _)| {
                method == "PUT" && path.starts_with("/_matrix/federation/v1/send/")
            })
            .flat_map(|(_, _, body)| body["edus"].as_array().cloned().unwrap_or_default())
            .filter(|edu| edu["edu_type"] == "m.device_list_update")
            .map(|edu| edu["content"].clone())
            .collect()
    }
}

/// Rooms whose federation transactions the proxy forwards a beat late,
/// at a test's asking: the window in which the receiving server's view
/// of the room is still behind the sending one's.
static DELAYED_ROOMS: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Record each request, then forward it to `direct`. A device-list fetch is
/// answered a beat late, so updates that arrive behind a gap reach the
/// receiver while its refetch is still in flight -- the window in which an
/// uncoalesced receiver would ask twice.
async fn record_and_forward(proxy: tokio::net::TcpListener, direct: String, seen: Seen) {
    let client = reqwest::Client::new();
    let app = axum::Router::new().fallback(move |request: Request<Body>| {
        let (client, direct, seen) = (client.clone(), direct.clone(), Arc::clone(&seen));
        async move {
            let (parts, body) = request.into_parts();
            let bytes = axum::body::to_bytes(body, usize::MAX)
                .await
                .unwrap_or_default();
            let path = parts
                .uri
                .path_and_query()
                .map_or_else(|| parts.uri.path().to_owned(), ToString::to_string);
            seen.lock().unwrap().push((
                parts.method.to_string(),
                path.clone(),
                serde_json::from_slice(&bytes).unwrap_or(Value::Null),
            ));
            if path.contains("/user/devices/") {
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
            if path.contains("/_matrix/federation/v1/send/")
                && parse(&bytes)["pdus"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|pdu| {
                        pdu["room_id"].as_str().is_some_and(|room| {
                            DELAYED_ROOMS
                                .lock()
                                .unwrap()
                                .iter()
                                .any(|held| held == room)
                        })
                    })
            {
                tokio::time::sleep(Duration::from_millis(700)).await;
            }
            let mut forward = client.request(
                reqwest::Method::from_bytes(parts.method.as_str().as_bytes()).unwrap(),
                format!("http://{direct}{path}"),
            );
            for name in ["authorization", "content-type"] {
                if let Some(value) = parts.headers.get(name) {
                    forward = forward.header(name, value.as_bytes());
                }
            }
            let response = forward.body(bytes).send().await.unwrap();
            let status = axum::http::StatusCode::from_u16(response.status().as_u16()).unwrap();
            (status, response.bytes().await.unwrap_or_default().to_vec())
        }
    });
    axum::serve(proxy, app).await.unwrap();
}

fn parse(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap_or(Value::Null)
}

fn device_keys(user_id: &str, device_id: &str) -> Value {
    json!({
        "user_id": user_id,
        "device_id": device_id,
        "algorithms": ["m.olm.v1.curve25519-aes-sha2", "m.megolm.v1.aes-sha2"],
        "keys": {
            format!("curve25519:{device_id}"): "curvekey",
            format!("ed25519:{device_id}"): "edkey",
        },
        "signatures": {},
    })
}

async fn eventually(mut check: impl FnMut() -> bool) -> bool {
    for _ in 0..200 {
        if check() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

#[tokio::test]
async fn each_update_names_the_last_and_a_contiguous_chain_is_applied_inline() {
    let a = Node::start().await;
    let b = Node::start().await;
    let (alice_token, alice) = a.register("alice").await;
    let (bob_token, _) = b.register("bob").await;
    a.share_room_with(&b, &alice_token, &bob_token).await;

    let first = a.new_device("alice", &alice).await;
    let second = a.new_device("alice", &alice).await;
    assert!(
        eventually(|| b.device_list_updates().len() >= 2).await,
        "both updates reach the server sharing the room: {:?}",
        b.device_list_updates()
    );
    let updates = b.device_list_updates();
    assert_eq!(updates.len(), 2, "{updates:?}");
    assert_eq!(updates[0]["device_id"], first.as_str());
    assert_eq!(updates[1]["device_id"], second.as_str());
    let first_id = updates[0]["stream_id"].as_u64().unwrap();
    let second_id = updates[1]["stream_id"].as_u64().unwrap();
    assert!(second_id > first_id, "{updates:?}");
    // The first update of alice's chain has nothing before it; the second
    // names the first, not an empty list.
    assert_eq!(updates[0]["prev_id"], json!([]));
    assert_eq!(updates[1]["prev_id"], json!([first_id]));

    // Both followed what b held, so b applied them as they came and never
    // asked a for the whole list.
    assert!(
        eventually(|| {
            b.state
                .devices
                .remote_device_list_stream_id(&alice)
                .unwrap()
                == Some(second_id)
        })
        .await
    );
    let held = b.state.devices.all_device_keys(&alice).unwrap();
    assert!(
        held.contains_key(&first) && held.contains_key(&second),
        "{held:?}"
    );
    assert_eq!(a.refetches(), 0, "a contiguous chain needs no refetch");

    // The snapshot a serves is at the head of that same chain: a peer that
    // refetched now would recognise the next update as following it.
    let listing = b
        .federation(
            &a,
            "GET",
            &format!("/_matrix/federation/v1/user/devices/{alice}"),
            None,
        )
        .await;
    assert_eq!(listing["stream_id"], json!(second_id), "{listing}");
    assert_eq!(listing["devices"].as_array().unwrap().len(), 2, "{listing}");
    let third = a.new_device("alice", &alice).await;
    assert!(eventually(|| b.device_list_updates().len() >= 3).await);
    let update = &b.device_list_updates()[2];
    assert_eq!(update["device_id"], third.as_str());
    assert_eq!(update["prev_id"], json!([listing["stream_id"]]));
}

#[tokio::test]
async fn a_gap_in_the_chain_costs_exactly_one_refetch() {
    let a = Node::start().await;
    let b = Node::start().await;
    let (alice_token, alice) = a.register("alice").await;
    let (bob_token, _) = b.register("bob").await;
    // Four real changes on a, so the list a serves is the one the chain
    // describes. The room is shared only once the devices exist, so b takes
    // the updates but a pushes none of its own: the test carries them
    // itself, and loses one.
    let mut devices = Vec::new();
    let mut ids = Vec::new();
    for _ in 0..4 {
        devices.push(a.new_device("alice", &alice).await);
        ids.push(a.state.devices.device_list_stream_id(&alice).unwrap());
    }
    a.share_room_with(&b, &alice_token, &bob_token).await;
    let update = |index: usize, prev: &[u64]| {
        json!({
            "edu_type": "m.device_list_update",
            "content": {
                "user_id": alice,
                "device_id": devices[index],
                "stream_id": ids[index],
                "prev_id": prev,
                "deleted": false,
                "keys": device_keys(&alice, &devices[index]),
            },
        })
    };

    // The start of the chain applies inline.
    a.send_edus(&b, "start", vec![update(0, &[])]).await;
    assert!(
        eventually(|| b
            .state
            .devices
            .remote_device_list_stream_id(&alice)
            .unwrap()
            == Some(ids[0]))
        .await
    );
    assert_eq!(
        a.refetches(),
        0,
        "the start of a chain is applied as it stands"
    );

    // The second update is lost. The third names it, and the fourth, in
    // flight at the same time, names the third: both arrive behind the gap.
    tokio::join!(
        a.send_edus(&b, "third", vec![update(2, &[ids[1]])]),
        a.send_edus(&b, "fourth", vec![update(3, &[ids[2]])]),
    );
    assert!(
        eventually(|| b
            .state
            .devices
            .remote_device_list_stream_id(&alice)
            .unwrap()
            == Some(ids[3]))
        .await,
        "b accounts for the whole chain after the refetch"
    );
    assert_eq!(
        a.refetches(),
        1,
        "one gap, one refetch, however many updates wait on it"
    );
    // The lost update's device came back with the snapshot.
    let held = b.state.devices.all_device_keys(&alice).unwrap();
    for device in &devices {
        assert!(held.contains_key(device), "{device} missing from {held:?}");
    }

    // Past the refetch, the chain is continuous again.
    let fifth = a.new_device("alice", &alice).await;
    let fifth_id = a.state.devices.device_list_stream_id(&alice).unwrap();
    let next = json!({
        "edu_type": "m.device_list_update",
        "content": {
            "user_id": alice,
            "device_id": fifth,
            "stream_id": fifth_id,
            "prev_id": [ids[3]],
            "deleted": false,
            "keys": device_keys(&alice, &fifth),
        },
    });
    a.send_edus(&b, "fifth", vec![next]).await;
    assert!(
        eventually(|| b
            .state
            .devices
            .remote_device_list_stream_id(&alice)
            .unwrap()
            == Some(fifth_id))
        .await
    );
    assert_eq!(
        a.refetches(),
        1,
        "an update that follows the snapshot needs none"
    );
}

#[tokio::test]
async fn updates_about_users_who_share_no_room_here_are_dropped() {
    let a = Node::start().await;
    let b = Node::start().await;
    let (_, alice) = a.register("alice").await;
    let device = a.new_device("alice", &alice).await;
    // alice shares no room with anyone on b: b has no use for her keys.
    let edus = vec![
        json!({
            "edu_type": "m.device_list_update",
            "content": {
                "user_id": alice,
                "device_id": device,
                "stream_id": 1,
                "prev_id": [],
                "deleted": false,
                "keys": device_keys(&alice, &device),
            },
        }),
        json!({
            "edu_type": "m.signing_key_update",
            "content": {
                "user_id": alice,
                "master_key": { "user_id": alice, "usage": ["master"], "keys": {} },
            },
        }),
    ];
    a.send_edus(&b, "stranger", edus).await;
    assert_eq!(
        b.state
            .devices
            .remote_device_list_stream_id(&alice)
            .unwrap(),
        None
    );
    assert!(b.state.devices.all_device_keys(&alice).unwrap().is_empty());
    assert!(
        b.state
            .devices
            .cross_signing_key(&alice, "master")
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn to_device_messages_for_missing_devices_are_not_queued() {
    let a = Node::start().await;
    let b = Node::start().await;
    let (_, alice) = a.register("alice").await;
    let (bob_token, bob) = b.register("bob").await;
    let real = b.new_device("bob", &bob).await;
    let _ = bob_token;
    let edu = json!({
        "edu_type": "m.direct_to_device",
        "content": {
            "sender": alice,
            "type": "m.test",
            "message_id": "m1",
            "messages": { bob.clone(): {
                "NOSUCHDEVICE": { "n": 1 },
                real.clone(): { "n": 2 },
            } },
        },
    });
    a.send_edus(&b, "mail", vec![edu]).await;
    let queued = |device: &str| {
        b.state
            .devices
            .pending_to_device_in(0, u64::MAX)
            .unwrap()
            .into_iter()
            .filter(|row| row.device_id == device)
            .count()
    };
    assert_eq!(queued("NOSUCHDEVICE"), 0);
    assert_eq!(queued(&real), 1);
}

/// A burst of notices that each need a fetch: the transaction answers
/// without fetching, and the background fetch brings this server up to
/// date once for the whole burst, not once per notice.
#[tokio::test]
async fn a_burst_of_fetch_notices_costs_one_refetch_off_the_transaction() {
    let a = Node::start().await;
    let b = Node::start().await;
    let (alice_token, alice) = a.register("alice").await;
    let (bob_token, _) = b.register("bob").await;
    let device = a.new_device("alice", &alice).await;
    a.share_room_with(&b, &alice_token, &bob_token).await;
    let notice = json!({
        "edu_type": "m.device_list_update",
        "content": {
            "user_id": alice,
            "device_id": device,
            "deleted": false,
        },
    });
    a.send_edus(
        &b,
        "burst",
        vec![
            notice.clone(),
            notice.clone(),
            notice.clone(),
            notice.clone(),
            notice,
        ],
    )
    .await;
    assert!(
        a.refetches() < 5,
        "the transaction did the fetches itself: {}",
        a.refetches()
    );
    assert!(
        eventually(|| a.refetches() == 1).await,
        "the burst coalesced into {} refetches",
        a.refetches()
    );
    assert!(
        eventually(|| b
            .state
            .devices
            .all_device_keys(&alice)
            .unwrap()
            .contains_key(&device))
        .await,
        "the fetched list brought the device to this server"
    );
}

#[tokio::test]
async fn a_fetched_device_list_is_kept_to_the_configured_count() {
    let a = Node::start().await;
    let b = Node::start_with("[limits]\ndevices_per_remote_user = 2\n").await;
    let (alice_token, alice) = a.register("alice").await;
    let (bob_token, _) = b.register("bob").await;
    // Three devices with keys on a; b may keep two of them.
    let mut devices = Vec::new();
    for _ in 0..3 {
        devices.push(a.new_device("alice", &alice).await);
    }
    a.share_room_with(&b, &alice_token, &bob_token).await;
    // No stream_id: the notice cannot be placed, so b refetches the whole
    // list — and keeps only the configured count of what a serves.
    a.send_edus(
        &b,
        "notice",
        vec![json!({
            "edu_type": "m.device_list_update",
            "content": { "user_id": alice, "device_id": devices[0] },
        })],
    )
    .await;
    assert!(
        eventually(|| b.state.devices.all_device_keys(&alice).unwrap().len() == 2).await,
        "b keeps two of the three devices a serves: {:?}",
        b.state.devices.all_device_keys(&alice).unwrap().keys()
    );
}

/// The Complement sequence (`TestUnbanViaInvite`) in the state that
/// breaks it: the resident unbanned the guest and invited them again,
/// the invite reached this server out of band and stands as a record,
/// but the transactions carrying the unban and the invite are still in
/// flight, so this server's own copy of the room still shows the ban.
/// The join is the resident's to judge: it accepted the join event its
/// `send_join` was offered, and the join here is recorded from that
/// answer, not re-judged against the stale copy.
#[tokio::test]
async fn an_unbanned_user_with_only_a_pending_invite_joins_through_the_resident() {
    let hs2 = Node::start().await;
    let hs1 = Node::start().await;
    let (owner_token, _owner) = hs2.register("owner").await;
    let (guest_token, guest) = hs1.register("guest").await;
    let room = hs2
        .request(
            reqwest::Method::POST,
            "/_matrix/client/v3/createRoom",
            Some(&owner_token),
            Some(&json!({ "preset": "public_chat" })),
        )
        .await["room_id"]
        .as_str()
        .unwrap()
        .to_owned();
    DELAYED_ROOMS.lock().unwrap().push(room.clone());
    hs1.request(
        reqwest::Method::POST,
        &format!("/_matrix/client/v3/join/{room}?server_name={}", hs2.name),
        Some(&guest_token),
        Some(&json!({})),
    )
    .await;
    for verb in ["ban", "unban", "invite"] {
        hs2.request(
            reqwest::Method::POST,
            &format!("/_matrix/client/v3/rooms/{room}/{verb}"),
            Some(&owner_token),
            Some(&json!({ "user_id": guest })),
        )
        .await;
        if verb == "ban" {
            // The ban's transaction is forwarded a beat late like the
            // rest; give it time to land, so the state this test wants
            // on hs1 -- banned, with the unban still in flight -- is
            // the state it has.
            tokio::time::sleep(Duration::from_millis(1500)).await;
        }
    }
    let membership = hs1
        .state
        .rooms
        .state_event_full(&room, "m.room.member", &guest)
        .map(|event| event["content"]["membership"].as_str().map(str::to_owned))
        .unwrap_or_default();
    assert_eq!(membership.as_deref(), Some("ban"));
    assert!(
        hs1.state
            .rooms
            .pending_invite(&guest, &room)
            .unwrap()
            .is_some(),
        "the invite stands as a record"
    );
    let joined = hs1
        .request(
            reqwest::Method::POST,
            &format!("/_matrix/client/v3/join/{room}?server_name={}", hs2.name),
            Some(&guest_token),
            Some(&json!({})),
        )
        .await;
    assert_eq!(joined["room_id"], json!(room));
    assert!(
        eventually(|| hs1.state.rooms.is_joined(&guest, &room).unwrap_or(false)).await,
        "the join the resident accepted is recorded here"
    );
    DELAYED_ROOMS.lock().unwrap().retain(|held| held != &room);
}

/// Device identifiers a peer sends become store keys, and the engine
/// panics on a key over 65,535 bytes with its journal locked. A peer must
/// not be able to name a device that costs this server its writes.
#[tokio::test]
async fn an_over_long_device_id_from_a_peer_costs_nothing() {
    let a = Node::start().await;
    let b = Node::start().await;
    let (alice_token, alice) = a.register("alice").await;
    let (bob_token, _) = b.register("bob").await;
    a.share_room_with(&b, &alice_token, &bob_token).await;
    let long = "d".repeat(65_536);
    for (txn, change) in [
        ("keys", json!({ "keys": device_keys(&alice, "X") })),
        ("deleted", json!({ "deleted": true })),
    ] {
        let mut content =
            json!({ "user_id": alice, "device_id": long, "stream_id": 1, "prev_id": [] });
        content
            .as_object_mut()
            .unwrap()
            .extend(change.as_object().unwrap().clone());
        // The peer's request may die with the handler; what matters is
        // what this server can still do.
        let body = json!({
            "origin": a.name, "origin_server_ts": 0, "pdus": [],
            "edus": [{ "edu_type": "m.device_list_update", "content": content }],
        });
        let request = a.send_raw(&b, txn, body);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), request).await;
    }
    spindle_store::Store::put(b.state.store.as_ref(), b"probe", b"v")
        .expect("the store still takes writes");
    assert!(b.state.devices.all_device_keys(&alice).unwrap().is_empty());
}

/// The device cap holds for updates applied one at a time, not only for a
/// fetched list: an unbroken chain never prompts the refetch that trims.
#[tokio::test]
async fn inline_updates_are_kept_to_the_configured_count() {
    let a = Node::start().await;
    let b = Node::start_with("[limits]\ndevices_per_remote_user = 2\n").await;
    let (alice_token, alice) = a.register("alice").await;
    let (bob_token, _) = b.register("bob").await;
    a.share_room_with(&b, &alice_token, &bob_token).await;
    let start = 1_000_000_u64;
    for n in 0..4_u64 {
        let device = format!("D{n}");
        let prev: Vec<u64> = (n > 0).then(|| start + n - 1).into_iter().collect();
        a.send_edus(
            &b,
            &format!("u{n}"),
            vec![json!({
                "edu_type": "m.device_list_update",
                "content": {
                    "user_id": alice, "device_id": device,
                    "stream_id": start + n, "prev_id": prev,
                    "keys": device_keys(&alice, &device),
                },
            })],
        )
        .await;
    }
    let held = b.state.devices.all_device_keys(&alice).unwrap();
    assert!(held.len() <= 2, "{:?}", held.keys());
}

/// A fetch in flight holds the user's turn for as long as their server
/// takes to answer. Another update about them must not wait for it: it is
/// in a transaction, and a peer that stalls its answers would then hold a
/// slot every other server's transactions need.
#[tokio::test]
async fn an_update_does_not_wait_for_a_fetch_in_flight() {
    let a = Node::start().await;
    let b = Node::start().await;
    let (alice_token, alice) = a.register("alice").await;
    let (bob_token, _) = b.register("bob").await;
    let device = a.new_device("alice", &alice).await;
    a.share_room_with(&b, &alice_token, &bob_token).await;
    // The turn, held as a fetch that is never answered would hold it.
    let turn = b.state.devices.device_list_turn(&alice).await;
    let update = |stream_id: u64| {
        json!({
            "edu_type": "m.device_list_update",
            "content": {
                "user_id": alice, "device_id": device,
                "stream_id": stream_id, "prev_id": [stream_id - 1],
                "keys": device_keys(&alice, &device),
            },
        })
    };
    let sent = a.send_edus(
        &b,
        "behind",
        (0..20).map(|n| update(1_000_000 + n)).collect(),
    );
    tokio::time::timeout(Duration::from_secs(20), sent)
        .await
        .expect("the transaction waited for the fetch");
    drop(turn);
    // None of them is lost: one fetch answers for all twenty.
    assert!(
        eventually(|| b
            .state
            .devices
            .remote_device_list_stream_id(&alice)
            .unwrap()
            == Some(1_000_019))
        .await,
        "the updates were not accounted for"
    );
    assert_eq!(a.refetches(), 1);
}

/// The cap holds for what a peer says when a client asks for its users'
/// keys, as it does for what it sends unasked.
#[tokio::test]
async fn queried_devices_are_kept_to_the_configured_count() {
    let a = Node::start().await;
    let b = Node::start_with("[limits]\ndevices_per_remote_user = 2\n").await;
    let (_, alice) = a.register("alice").await;
    let (bob_token, _) = b.register("bob").await;
    for _ in 0..4 {
        a.new_device("alice", &alice).await;
    }
    let answer = b
        .request(
            reqwest::Method::POST,
            "/_matrix/client/v3/keys/query",
            Some(&bob_token),
            Some(&json!({ "device_keys": { &alice: [] } })),
        )
        .await;
    assert_eq!(answer["device_keys"][&alice].as_object().unwrap().len(), 4);
    let held = b.state.devices.all_device_keys(&alice).unwrap();
    assert_eq!(held.len(), 2, "{:?}", held.keys());
}

/// Cross-signing a device changes its keys, and a peer only has what it was
/// last sent: without an update it keeps the unsigned keys from login and
/// treats a verified device as unverified.
#[tokio::test]
async fn signing_a_device_announces_its_signed_keys() {
    let a = Node::start().await;
    let b = Node::start().await;
    let (alice_token, alice) = a.register("alice").await;
    let (bob_token, _) = b.register("bob").await;
    a.share_room_with(&b, &alice_token, &bob_token).await;
    let device = a
        .request(
            reqwest::Method::GET,
            "/_matrix/client/v3/account/whoami",
            Some(&alice_token),
            None,
        )
        .await["device_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut keys = device_keys(&alice, &device);
    a.request(
        reqwest::Method::POST,
        "/_matrix/client/v3/keys/upload",
        Some(&alice_token),
        Some(&json!({ "device_keys": keys })),
    )
    .await;
    assert!(eventually(|| !b.device_list_updates().is_empty()).await);

    keys["signatures"] = json!({ alice.clone(): { "ed25519:selfsigning": "signature" } });
    let upload = json!({ alice.clone(): { device.clone(): keys } });
    let sign = async || {
        let answer = a
            .request(
                reqwest::Method::POST,
                "/_matrix/client/v3/keys/signatures/upload",
                Some(&alice_token),
                Some(&upload),
            )
            .await;
        assert_eq!(answer["failures"], json!({}));
    };
    sign().await;
    assert!(
        eventually(|| b.device_list_updates().len() >= 2).await,
        "the signature was never announced: {:?}",
        b.device_list_updates()
    );
    let updates = b.device_list_updates();
    assert_eq!(updates[1]["device_id"], device.as_str());
    assert_eq!(updates[1]["keys"]["signatures"], keys["signatures"]);
    assert_eq!(updates[1]["prev_id"], json!([updates[0]["stream_id"]]));
    assert!(
        eventually(|| {
            b.state.devices.all_device_keys(&alice).unwrap()[&device]["signatures"]
                == keys["signatures"]
        })
        .await
    );

    // The same signature again changes nothing, so the next update on the
    // chain is the next real change.
    sign().await;
    let second = a.new_device("alice", &alice).await;
    assert!(eventually(|| b.device_list_updates().len() >= 3).await);
    let updates = b.device_list_updates();
    assert_eq!(updates.len(), 3, "{updates:?}");
    assert_eq!(updates[2]["device_id"], second.as_str());
    assert_eq!(a.refetches(), 0);
}

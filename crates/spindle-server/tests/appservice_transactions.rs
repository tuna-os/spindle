//! The appservice transaction push — a real Spindle instance over TCP,
//! delivering to a mock bridge.
//!
//! What the suite pins: events in a room the service is interested in
//! arrive at its push URL bearing the `hs_token`; a failed delivery is
//! retried under the *same* transaction ID with the same events, and an
//! acknowledged one is never re-sent; and traffic in rooms outside the
//! namespaces is not delivered at all — while still advancing the cursor,
//! so the interesting event that follows arrives alone.

use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::Request;
use serde_json::{Value, json};
use spindle_store::FjallStore;
use tempfile::TempDir;

/// One recorded delivery to the mock bridge. `ephemeral` is `None` when
/// the transaction body carried no such key at all — MSC2409 has
/// non-opted services never see the key, so its absence is an assertion.
#[derive(Clone, Debug)]
struct Delivery {
    txn_id: String,
    authorization: String,
    events: Vec<Value>,
    ephemeral: Option<Vec<Value>>,
    /// The whole body, for MSC3202 payloads keyed by unstable names.
    raw: Value,
}

/// The mock bridge: records every transaction, and can be told to fail
/// the next N requests with a 500 first.
#[derive(Clone, Default)]
struct Bridge {
    deliveries: Arc<Mutex<Vec<Delivery>>>,
    failures_left: Arc<Mutex<u32>>,
}

impl Bridge {
    async fn serve() -> (Self, String) {
        let bridge = Self::default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let state = bridge.clone();
        let app = axum::Router::new()
            .route(
                "/_matrix/app/v1/transactions/{txn_id}",
                axum::routing::put(
                    |axum::extract::State(state): axum::extract::State<Bridge>,
                     axum::extract::Path(txn_id): axum::extract::Path<String>,
                     request: Request<Body>| async move {
                        let authorization = request
                            .headers()
                            .get("authorization")
                            .and_then(|value| value.to_str().ok())
                            .unwrap_or_default()
                            .to_owned();
                        let bytes = axum::body::to_bytes(request.into_body(), 1024 * 1024)
                            .await
                            .unwrap_or_default();
                        let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
                        let delivery = Delivery {
                            txn_id,
                            authorization,
                            events: as_events(&body),
                            ephemeral: body["ephemeral"].as_array().cloned(),
                            raw: body.clone(),
                        };
                        {
                            let mut failures = state.failures_left.lock().unwrap();
                            if *failures > 0 {
                                *failures -= 1;
                                state.deliveries.lock().unwrap().push(delivery);
                                return axum::http::StatusCode::INTERNAL_SERVER_ERROR;
                            }
                        }
                        state.deliveries.lock().unwrap().push(delivery);
                        axum::http::StatusCode::OK
                    },
                ),
            )
            .with_state(bridge.clone());
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (state, url)
    }

    fn deliveries(&self) -> Vec<Delivery> {
        self.deliveries.lock().unwrap().clone()
    }

    fn fail_next(&self, count: u32) {
        *self.failures_left.lock().unwrap() = count;
    }
}

fn as_events(body: &Value) -> Vec<Value> {
    body["events"].as_array().cloned().unwrap_or_default()
}

const AS_TOKEN: &str = "as_secret_token_for_tests";
const HS_TOKEN: &str = "hs_secret_token_for_tests";

/// One homeserver on a real TCP listener, registered to push at `as_url`.
struct Instance {
    _dir: TempDir,
    _reg_dir: TempDir,
    name: String,
    client: reqwest::Client,
}

impl Instance {
    async fn start(as_url: &str) -> Instance {
        Self::start_with(as_url, false).await
    }

    async fn start_with(as_url: &str, receive_ephemeral: bool) -> Instance {
        // The MSC3202/MSC4190 flags under their unstable names, which is
        // what shipping bridge registrations actually contain — so the
        // aliases are what this suite exercises.
        Self::start_yaml(&format!(
            "id: testbridge\nurl: \"{as_url}\"\nas_token: {AS_TOKEN}\n\
             hs_token: {HS_TOKEN}\nsender_localpart: _bridge_bot\n\
             receive_ephemeral: {receive_ephemeral}\n\
             namespaces:\n  users:\n    - exclusive: true\n      regex: \"@_bridge_.*:.*\"\n"
        ))
        .await
    }

    async fn start_msc3202(as_url: &str) -> Instance {
        // The unstable flag spellings throughout — they are what shipping
        // bridge registrations contain, so the aliases are what this
        // exercises.
        Self::start_yaml(&format!(
            "id: testbridge\nurl: \"{as_url}\"\nas_token: {AS_TOKEN}\n\
             hs_token: {HS_TOKEN}\nsender_localpart: _bridge_bot\n\
             io.element.msc4190: true\n\
             org.matrix.msc3202: true\n\
             de.sorunome.msc2409.push_ephemeral: true\n\
             namespaces:\n  users:\n    - exclusive: true\n      regex: \"@_bridge_.*:.*\"\n"
        ))
        .await
    }

    async fn start_yaml(registration: &str) -> Instance {
        let reg_dir = TempDir::new().unwrap();
        let reg_path = reg_dir.path().join("bridge.yaml");
        std::fs::write(&reg_path, registration).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let name = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
        let dir = TempDir::new().unwrap();
        let store = Arc::new(FjallStore::open(dir.path()).unwrap());
        let config = spindle_server::Config::parse(&format!(
            "[server]\nname = \"{name}\"\n[ratelimit]\nenabled = false\n\
             [federation]\nretry_base_ms = 50\n\
             [appservices]\nregistrations = [\"{}\"]\n",
            reg_path.display()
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

    async fn request(
        &self,
        method: reqwest::Method,
        path: &str,
        token: Option<&str>,
        body: Option<&Value>,
    ) -> (u16, Value) {
        let mut request = self
            .client
            .request(method, format!("http://{}{path}", self.name));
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
        body["access_token"].as_str().unwrap().to_owned()
    }

    /// A room created and spoken into by the bridge's ghost user.
    async fn ghost_room_with_message(&self, ghost: &str, text: &str) -> String {
        let (status, body) = self
            .request(
                reqwest::Method::POST,
                &format!("/_matrix/client/v3/createRoom?user_id={ghost}"),
                Some(AS_TOKEN),
                Some(&json!({})),
            )
            .await;
        assert_eq!(status, 200, "{body}");
        let room = body["room_id"].as_str().unwrap().to_owned();
        let (status, body) = self
            .request(
                reqwest::Method::PUT,
                &format!(
                    "/_matrix/client/v3/rooms/{room}/send/m.room.message/t-{text}?user_id={ghost}"
                ),
                Some(AS_TOKEN),
                Some(&json!({ "msgtype": "m.text", "body": text })),
            )
            .await;
        assert_eq!(status, 200, "{body}");
        room
    }
}

/// Poll until `check` passes or twenty seconds elapse. The horizon has
/// to clear the push loop's *capped backoff*, not just its poll
/// interval: a test that refuses every delivery walks the backoff to
/// its 2⁶ ceiling (3.2 s at the test's 50 ms base), and a loaded CI
/// runner burning a couple of extra refused attempts pushed the next
/// one past the old five-second window — a real flake, once. Passing
/// checks still return on the spot, so the generous cap costs nothing.
async fn eventually(mut check: impl FnMut() -> bool) -> bool {
    for _ in 0..400 {
        if check() {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    false
}

fn bodies(deliveries: &[Delivery]) -> Vec<String> {
    deliveries
        .iter()
        .flat_map(|delivery| delivery.events.iter())
        .filter_map(|event| event["content"]["body"].as_str().map(str::to_owned))
        .collect()
}

#[tokio::test]
async fn interested_events_arrive_bearing_the_hs_token() {
    let (bridge, as_url) = Bridge::serve().await;
    let server = Instance::start(&as_url).await;
    let ghost = format!("@_bridge_alice:{}", server.name);

    server.ghost_room_with_message(&ghost, "bridged").await;

    assert!(
        eventually(|| bodies(&bridge.deliveries()).contains(&"bridged".to_owned())).await,
        "the message reaches the bridge: {:?}",
        bridge.deliveries()
    );
    let deliveries = bridge.deliveries();
    let carrying = deliveries
        .iter()
        .find(|delivery| bodies(std::slice::from_ref(delivery)).contains(&"bridged".to_owned()))
        .unwrap();
    assert_eq!(
        carrying.authorization,
        format!("Bearer {HS_TOKEN}"),
        "the homeserver identifies itself with the hs_token"
    );
    // The batch carries the room's whole birth: creation state, then the
    // message, in stream order — the message is last.
    let last = carrying.events.last().unwrap();
    assert_eq!(last["content"]["body"], "bridged");
    assert_eq!(last["sender"], Value::String(ghost));
}

#[tokio::test]
async fn an_invite_to_the_bot_reaches_the_service() {
    let (bridge, as_url) = Bridge::serve().await;
    let server = Instance::start(&as_url).await;

    // A human's room, nowhere near the namespaces, and an invite to the
    // service's own bot. The bot is not a *joined* member and the sender
    // is not the service's — the membership event is interesting purely
    // for whom it is about. A bridge that never hears its own invites
    // can never join anything; matrix-hookshot found this for real.
    let alice = server.register("alice").await;
    let bot = format!("@_bridge_bot:{}", server.name);
    let (status, body) = server
        .request(
            reqwest::Method::POST,
            "/_matrix/client/v3/createRoom",
            Some(&alice),
            Some(&json!({ "invite": [bot] })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let room = body["room_id"].as_str().unwrap().to_owned();

    assert!(
        eventually(|| {
            bridge.deliveries().iter().any(|delivery| {
                delivery.events.iter().any(|event| {
                    event["type"] == "m.room.member"
                        && event["state_key"] == bot.as_str()
                        && event["content"]["membership"] == "invite"
                        && event["room_id"] == room.as_str()
                })
            })
        })
        .await,
        "the invite membership event is pushed: {:?}",
        bridge.deliveries()
    );
}

#[tokio::test]
async fn a_failed_delivery_retries_under_the_same_transaction_id() {
    let (bridge, as_url) = Bridge::serve().await;
    bridge.fail_next(1);
    let server = Instance::start(&as_url).await;
    let ghost = format!("@_bridge_bob:{}", server.name);

    server.ghost_room_with_message(&ghost, "retried").await;

    assert!(
        eventually(|| bridge.deliveries().len() >= 2).await,
        "a failure and its retry both arrive"
    );
    let deliveries = bridge.deliveries();
    let (first, second) = (&deliveries[0], &deliveries[1]);
    assert_eq!(
        first.txn_id, second.txn_id,
        "the retry re-uses the transaction ID, so the bridge can deduplicate"
    );
    assert_eq!(
        bodies(std::slice::from_ref(first)),
        bodies(std::slice::from_ref(second)),
        "and carries the identical batch"
    );

    // Once acknowledged, the batch never comes back: whatever arrives
    // next (nothing, or a later batch) does not repeat this txn_id.
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let after = bridge.deliveries();
    assert_eq!(
        after
            .iter()
            .filter(|delivery| delivery.txn_id == first.txn_id)
            .count(),
        2,
        "an acknowledged transaction is done: {after:?}"
    );
}

#[tokio::test]
async fn uninterested_traffic_is_skipped_not_delivered() {
    let (bridge, as_url) = Bridge::serve().await;
    let server = Instance::start(&as_url).await;

    // A human's private room, well outside the namespaces.
    let alice = server.register("alice").await;
    let (status, body) = server
        .request(
            reqwest::Method::POST,
            "/_matrix/client/v3/createRoom",
            Some(&alice),
            Some(&json!({})),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let private = body["room_id"].as_str().unwrap().to_owned();
    let (status, body) = server
        .request(
            reqwest::Method::PUT,
            &format!("/_matrix/client/v3/rooms/{private}/send/m.room.message/t1"),
            Some(&alice),
            Some(&json!({ "msgtype": "m.text", "body": "private words" })),
        )
        .await;
    assert_eq!(status, 200, "{body}");

    // Then one interesting event. The push must skip past the private
    // room's whole history — cursor advanced without delivery — and hand
    // over only the ghost's room.
    let ghost = format!("@_bridge_carol:{}", server.name);
    server
        .ghost_room_with_message(&ghost, "public enough")
        .await;

    assert!(
        eventually(|| bodies(&bridge.deliveries()).contains(&"public enough".to_owned())).await,
        "the interesting event still arrives"
    );
    let all_bodies = bodies(&bridge.deliveries());
    assert!(
        !all_bodies.contains(&"private words".to_owned()),
        "nothing from outside the namespaces leaks: {all_bodies:?}"
    );
    assert!(
        bridge.deliveries().iter().all(|delivery| delivery
            .events
            .iter()
            .all(|event| event["room_id"] != Value::String(private.clone()))),
        "not even the private room's state events"
    );
}

/// The `m.typing` ephemeral entries for one room across all deliveries.
fn typing_for(deliveries: &[Delivery], room: &str) -> Vec<Value> {
    deliveries
        .iter()
        .flat_map(|delivery| delivery.ephemeral.iter().flatten())
        .filter(|entry| entry["type"] == "m.typing" && entry["room_id"] == room)
        .cloned()
        .collect()
}

#[tokio::test]
async fn typing_rides_the_transaction_as_ephemeral() {
    let (bridge, as_url) = Bridge::serve().await;
    let server = Instance::start_with(&as_url, true).await;
    let ghost = format!("@_bridge_typist:{}", server.name);
    let room = server.ghost_room_with_message(&ghost, "warmup").await;

    let (status, body) = server
        .request(
            reqwest::Method::PUT,
            &format!("/_matrix/client/v3/rooms/{room}/typing/{ghost}?user_id={ghost}"),
            Some(AS_TOKEN),
            Some(&json!({ "typing": true, "timeout": 30000 })),
        )
        .await;
    assert_eq!(status, 200, "{body}");

    assert!(
        eventually(|| {
            typing_for(&bridge.deliveries(), &room).iter().any(|entry| {
                entry["content"]["user_ids"]
                    .as_array()
                    .is_some_and(|users| users.iter().any(|user| user == ghost.as_str()))
            })
        })
        .await,
        "the typing start reaches the bridge: {:?}",
        bridge.deliveries()
    );

    // Stopping is announced exactly once, as an empty list — and then
    // silence, not a heartbeat of empty lists every poll.
    let (status, body) = server
        .request(
            reqwest::Method::PUT,
            &format!("/_matrix/client/v3/rooms/{room}/typing/{ghost}?user_id={ghost}"),
            Some(AS_TOKEN),
            Some(&json!({ "typing": false })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert!(
        eventually(|| {
            typing_for(&bridge.deliveries(), &room)
                .last()
                .is_some_and(|entry| entry["content"]["user_ids"] == json!([]))
        })
        .await,
        "the stop arrives: {:?}",
        bridge.deliveries()
    );
    let settled = typing_for(&bridge.deliveries(), &room).len();
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    assert_eq!(
        typing_for(&bridge.deliveries(), &room).len(),
        settled,
        "no repeated announcements once reality stopped changing"
    );
}

#[tokio::test]
async fn a_service_that_did_not_opt_in_never_sees_the_key() {
    let (bridge, as_url) = Bridge::serve().await;
    let server = Instance::start(&as_url).await;
    let ghost = format!("@_bridge_quiet:{}", server.name);
    let room = server.ghost_room_with_message(&ghost, "hello").await;

    let (status, body) = server
        .request(
            reqwest::Method::PUT,
            &format!("/_matrix/client/v3/rooms/{room}/typing/{ghost}?user_id={ghost}"),
            Some(AS_TOKEN),
            Some(&json!({ "typing": true, "timeout": 30000 })),
        )
        .await;
    assert_eq!(status, 200, "{body}");

    // The room's events still arrive...
    assert!(
        eventually(|| bodies(&bridge.deliveries()).contains(&"hello".to_owned())).await,
        "events flow regardless"
    );
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    // ...but no delivery ever carries the ephemeral key at all.
    assert!(
        bridge
            .deliveries()
            .iter()
            .all(|delivery| delivery.ephemeral.is_none()),
        "MSC2409 is opt-in; the key must be absent: {:?}",
        bridge.deliveries()
    );
}

#[tokio::test]
async fn device_lists_and_key_counts_ride_the_transaction_for_msc3202() {
    let (bridge, as_url) = Bridge::serve().await;
    let server = Instance::start_msc3202(&as_url).await;
    let ghost = format!("@_bridge_keyed:{}", server.name);
    let room = server.ghost_room_with_message(&ghost, "warmup").await;
    assert!(
        eventually(|| bodies(&bridge.deliveries()).contains(&"warmup".to_owned())).await,
        "the warmup batch lands first"
    );

    // The bridge mints the ghost's device (MSC4190) and uploads identity
    // keys plus one OTK through the ordinary endpoints, device-masqueraded
    // per MSC3202.
    let (status, body) = server
        .request(
            reqwest::Method::PUT,
            &format!("/_matrix/client/v3/devices/GHOSTDEV?user_id={ghost}"),
            Some(AS_TOKEN),
            Some(&json!({ "display_name": "ghost shell" })),
        )
        .await;
    assert_eq!(status, 201, "{body}");
    let (status, body) = server
        .request(
            reqwest::Method::POST,
            &format!(
                "/_matrix/client/v3/keys/upload?user_id={ghost}&org.matrix.msc3202.device_id=GHOSTDEV"
            ),
            Some(AS_TOKEN),
            Some(&json!({
                "device_keys": {
                    "user_id": ghost,
                    "device_id": "GHOSTDEV",
                    "algorithms": ["m.olm.v1.curve25519-aes-sha2"],
                    "keys": {},
                    "signatures": {},
                },
                "one_time_keys": { "signed_curve25519:AAAA": { "key": "k" } },
            })),
        )
        .await;
    assert_eq!(status, 200, "{body}");

    // Another message closes the window; the batch carrying it must also
    // carry the device-list change and the ghost device's key counts.
    server
        .request(
            reqwest::Method::PUT,
            &format!(
                "/_matrix/client/v3/rooms/{room}/send/m.room.message/t-trigger?user_id={ghost}"
            ),
            Some(AS_TOKEN),
            Some(&json!({ "msgtype": "m.text", "body": "trigger" })),
        )
        .await;

    assert!(
        eventually(|| {
            bridge.deliveries().iter().any(|delivery| {
                delivery.raw["org.matrix.msc3202.device_lists"]["changed"]
                    .as_array()
                    .is_some_and(|changed| changed.iter().any(|user| user == ghost.as_str()))
            })
        })
        .await,
        "the device-list change reaches the bridge: {:?}",
        bridge.deliveries()
    );
    assert!(
        eventually(|| {
            bridge.deliveries().iter().any(|delivery| {
                delivery.raw["org.matrix.msc3202.device_one_time_keys_count"][&ghost]["GHOSTDEV"]
                    ["signed_curve25519"]
                    == json!(1)
            })
        })
        .await,
        "the ghost device's OTK count says exactly one key: {:?}",
        bridge.deliveries()
    );
}

#[tokio::test]
async fn a_service_without_msc3202_never_sees_its_keys() {
    let (bridge, as_url) = Bridge::serve().await;
    let server = Instance::start(&as_url).await;
    let ghost = format!("@_bridge_plain:{}", server.name);

    // A human's key upload marks their device list changed inside the
    // window the next batch covers...
    let alice = server.register("alice").await;
    let (_, whoami) = server
        .request(
            reqwest::Method::GET,
            "/_matrix/client/v3/account/whoami",
            Some(&alice),
            None,
        )
        .await;
    let device = whoami["device_id"].as_str().unwrap().to_owned();
    let (status, body) = server
        .request(
            reqwest::Method::POST,
            "/_matrix/client/v3/keys/upload",
            Some(&alice),
            Some(&json!({
                "device_keys": {
                    "user_id": format!("@alice:{}", server.name),
                    "device_id": device,
                    "algorithms": [], "keys": {}, "signatures": {},
                },
            })),
        )
        .await;
    assert_eq!(status, 200, "{body}");

    // ...and the batch itself still arrives, without a single MSC3202 key.
    server.ghost_room_with_message(&ghost, "plain").await;
    assert!(
        eventually(|| bodies(&bridge.deliveries()).contains(&"plain".to_owned())).await,
        "events flow regardless"
    );
    assert!(
        bridge.deliveries().iter().all(|delivery| {
            delivery.raw.as_object().is_some_and(|body| {
                body.keys()
                    .all(|key| !key.starts_with("org.matrix.msc3202"))
            })
        }),
        "MSC3202 is opt-in; its keys must be absent: {:?}",
        bridge.deliveries()
    );
}

/// The `to_device` entries across all deliveries.
fn to_device_of(deliveries: &[Delivery]) -> Vec<Value> {
    deliveries
        .iter()
        .flat_map(|delivery| {
            delivery.raw["to_device"]
                .as_array()
                .cloned()
                .unwrap_or_default()
        })
        .collect()
}

#[tokio::test]
async fn to_device_ciphertext_reaches_the_service_exactly_once() {
    let (bridge, as_url) = Bridge::serve().await;
    let server = Instance::start_msc3202(&as_url).await;
    let ghost = format!("@_bridge_inbox:{}", server.name);

    // The ghost exists with an MSC4190-minted device; nobody ever syncs
    // as it, which is exactly why the push may take its mail.
    let (status, body) = server
        .request(
            reqwest::Method::POST,
            "/_matrix/client/v3/register",
            Some(AS_TOKEN),
            Some(&json!({
                "type": "m.login.application_service",
                "username": "_bridge_inbox",
            })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let (status, body) = server
        .request(
            reqwest::Method::PUT,
            &format!("/_matrix/client/v3/devices/GHOSTDEV?user_id={ghost}"),
            Some(AS_TOKEN),
            Some(&json!({})),
        )
        .await;
    assert_eq!(status, 201, "{body}");

    let alice = server.register("alice").await;
    let (status, body) = server
        .request(
            reqwest::Method::PUT,
            "/_matrix/client/v3/sendToDevice/m.room.encrypted/td-1",
            Some(&alice),
            Some(&json!({ "messages": { &ghost: { "GHOSTDEV": { "ciphertext": "olm..." } } } })),
        )
        .await;
    assert_eq!(status, 200, "{body}");

    assert!(
        eventually(|| {
            to_device_of(&bridge.deliveries()).iter().any(|entry| {
                entry["type"] == "m.room.encrypted"
                    && entry["to_user_id"] == ghost.as_str()
                    && entry["to_device_id"] == "GHOSTDEV"
                    && entry["content"]["ciphertext"] == "olm..."
            })
        })
        .await,
        "the ciphertext reaches the bridge: {:?}",
        bridge.deliveries()
    );
    // Acknowledged means consumed: no re-delivery on later passes.
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    assert_eq!(
        to_device_of(&bridge.deliveries())
            .iter()
            .filter(|entry| entry["to_user_id"] == ghost.as_str())
            .count(),
        1,
        "exactly once after acknowledgement: {:?}",
        bridge.deliveries()
    );
}

#[tokio::test]
async fn a_syncing_humans_mail_is_never_taken() {
    let (bridge, as_url) = Bridge::serve().await;
    let server = Instance::start_msc3202(&as_url).await;
    let ghost = format!("@_bridge_carrier:{}", server.name);

    let alice = server.register("alice").await;
    let bob = server.register("bob").await;
    let bob_id = format!("@bob:{}", server.name);
    let (_, whoami) = server
        .request(
            reqwest::Method::GET,
            "/_matrix/client/v3/account/whoami",
            Some(&bob),
            None,
        )
        .await;
    let bob_device = whoami["device_id"].as_str().unwrap().to_owned();

    // Mail for a human, then an interesting event so a batch definitely
    // covers the window the mail landed in.
    let (status, body) = server
        .request(
            reqwest::Method::PUT,
            "/_matrix/client/v3/sendToDevice/m.room.encrypted/td-2",
            Some(&alice),
            Some(&json!({ "messages": { &bob_id: { &bob_device: { "for": "bob" } } } })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    server.ghost_room_with_message(&ghost, "carrier").await;
    assert!(
        eventually(|| bodies(&bridge.deliveries()).contains(&"carrier".to_owned())).await,
        "the batch covering the window arrived"
    );

    assert!(
        to_device_of(&bridge.deliveries()).is_empty(),
        "a human's inbox is not the bridge's: {:?}",
        bridge.deliveries()
    );
    // And bob still receives it the ordinary way.
    let (status, body) = server
        .request(
            reqwest::Method::GET,
            "/_matrix/client/v3/sync?timeout=0",
            Some(&bob),
            None,
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert!(
        body["to_device"]["events"]
            .as_array()
            .is_some_and(|events| events.iter().any(|evt| evt["content"]["for"] == "bob")),
        "bob's sync still carries his mail: {body}"
    );
}

/// Write the config + registration for a subprocess spindle on `name`,
/// returning the config path.
fn subprocess_config(work: &TempDir, as_url: &str, name: &str) -> std::path::PathBuf {
    let reg_path = work.path().join("bridge.yaml");
    std::fs::write(
        &reg_path,
        format!(
            "id: testbridge\nurl: \"{as_url}\"\nas_token: {AS_TOKEN}\n\
             hs_token: {HS_TOKEN}\nsender_localpart: _bridge_bot\n\
             namespaces:\n  users:\n    - exclusive: true\n      regex: \"@_bridge_.*:.*\"\n"
        ),
    )
    .unwrap();
    let config_path = work.path().join("spindle.toml");
    // The disk-pressure guard is off, like the rate limit: a CI runner
    // with under 2 GiB free refused the signing-key write and the
    // child exited before coming up (2026-12-11, three branches).
    // The guard has its own tests; this test is about redelivery.
    std::fs::write(
        &config_path,
        format!(
            "[server]\nname = \"{name}\"\nbind = \"{name}\"\n\
             [storage]\npath = \"{}\"\ndisk_warn_free_bytes = 0\n\
             disk_refuse_free_bytes = 0\n[ratelimit]\nenabled = false\n\
             [federation]\nretry_base_ms = 50\n\
             [appservices]\nregistrations = [\"{}\"]\n",
            work.path().join("data").display(),
            reg_path.display()
        ),
    )
    .unwrap();
    config_path
}

fn spawn_spindle(
    config_path: &std::path::Path,
    stderr_path: &std::path::Path,
) -> std::process::Child {
    // The child's output goes to a file, not the void. When a spawn
    // exits before coming up — as loaded CI runners produced on
    // 2026-12-11, on three unrelated branches — the panic must carry
    // the server's own reason, or the failure is undiagnosable. Both
    // streams: the tracing layer writes to stdout, and only the
    // pre-logging config error goes to stderr.
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(stderr_path)
        .unwrap();
    let log_stdout = log.try_clone().unwrap();
    // Nextest sets NEXTEST_BIN_EXE_spindle to the extracted binary when running
    // from an archive, where the compile-time CARGO_BIN_EXE_spindle is absent.
    let bin = std::env::var_os("NEXTEST_BIN_EXE_spindle")
        .unwrap_or_else(|| std::ffi::OsString::from(env!("CARGO_BIN_EXE_spindle")));
    std::process::Command::new(bin)
        .arg(config_path)
        .stdout(log_stdout)
        .stderr(log)
        .spawn()
        .unwrap()
}

fn stderr_tail(stderr_path: &std::path::Path) -> String {
    let text = std::fs::read_to_string(stderr_path).unwrap_or_default();
    let tail: Vec<&str> = text.lines().rev().take(20).collect();
    tail.into_iter().rev().collect::<Vec<_>>().join("\n")
}

async fn wait_up(
    client: &reqwest::Client,
    name: &str,
    child: &mut std::process::Child,
    stderr_path: &std::path::Path,
) -> Result<(), String> {
    // Poll the versions endpoint — the readiness the test goes on to
    // use — against a wall-clock deadline, the shape the subprocess
    // waits in metrics_listener.rs and shutdown.rs already use. The
    // old wait counted attempts (100 tries, 100 ms apart), which prices
    // startup at about 10 s of wall clock however slow the machine is.
    // Under the coverage workflow the spawned binary is instrumented
    // and starts far slower, while the whole instrumented suite runs
    // beside it; the 2026-12-07 coverage run spent the whole count on
    // a server that came up after the panic. A deadline measures the
    // time that matters, and the budget grows under instrumentation
    // (cargo-llvm-cov sets LLVM_PROFILE_FILE for the processes it
    // runs) because that is the run whose startups are slow. A child
    // that has exited is a dead server, not a slow one, so it fails at
    // once instead of waiting the deadline out. The deadline still
    // fails the test when the server truly never comes up.
    let budget = if std::env::var_os("LLVM_PROFILE_FILE").is_some() {
        std::time::Duration::from_secs(180)
    } else {
        std::time::Duration::from_secs(30)
    };
    let deadline = std::time::Instant::now() + budget;
    loop {
        if client
            .get(format!("http://{name}/_matrix/client/versions"))
            .send()
            .await
            .is_ok()
        {
            return Ok(());
        }
        if let Ok(Some(status)) = child.try_wait() {
            return Err(format!(
                "spindle exited ({status}) before coming up on {name}:\n{}",
                stderr_tail(stderr_path)
            ));
        }
        if std::time::Instant::now() > deadline {
            let _ = child.kill();
            return Err(format!(
                "spindle never came up on {name} within {budget:?}:\n{}",
                stderr_tail(stderr_path)
            ));
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

/// Spawn the subprocess and wait for it to come up, retrying a spawn
/// that exits early. The port is probed, dropped, and then bound by
/// the child, so a parallel test can take it in between and the child
/// exits on the bind. That race is the harness's, not the server's:
/// the first spawn retries on a fresh port. A child that keeps
/// exiting still fails the test, with its stderr in the panic.
async fn spawn_first(
    work: &TempDir,
    as_url: &str,
    client: &reqwest::Client,
    stderr_path: &std::path::Path,
) -> (String, std::path::PathBuf, std::process::Child) {
    let mut attempt = 0;
    loop {
        attempt += 1;
        let port = {
            let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            probe.local_addr().unwrap().port()
        };
        let name = format!("127.0.0.1:{port}");
        let config_path = subprocess_config(work, as_url, &name);
        let mut child = spawn_spindle(&config_path, stderr_path);
        match wait_up(client, &name, &mut child, stderr_path).await {
            Ok(()) => return (name, config_path, child),
            Err(error) if attempt < 3 => {
                eprintln!("spawn attempt {attempt} failed, retrying: {error}");
            }
            Err(error) => panic!("{error}"),
        }
    }
}

/// Respawn over the same config after a kill. The name and port are
/// baked into the room and ghost IDs by then, so a retry reuses the
/// same config. The bind can still race the killed child's sockets
/// draining.
async fn respawn(
    config_path: &std::path::Path,
    name: &str,
    client: &reqwest::Client,
    stderr_path: &std::path::Path,
) -> std::process::Child {
    let mut attempt = 0;
    loop {
        attempt += 1;
        let mut child = spawn_spindle(config_path, stderr_path);
        match wait_up(client, name, &mut child, stderr_path).await {
            Ok(()) => return child,
            Err(error) if attempt < 3 => {
                eprintln!("respawn attempt {attempt} failed, retrying: {error}");
            }
            Err(error) => panic!("{error}"),
        }
    }
}

#[tokio::test]
async fn a_restart_mid_push_redelivers_under_the_same_transaction_id() {
    // The bridge starts out WORKING. Refusing from the start races the
    // push loop's first collection against the test's own HTTP calls:
    // if the loop pins a batch in the gap between room creation and the
    // message send, that pre-message range is what retries forever, the
    // wait below can never mature, and the test fails on any horizon —
    // exactly what a loaded CI runner produced twice. Accepting until
    // the room's birth is delivered moves the cursor past it, so the
    // batch pinned after the refusals begin necessarily starts at (and
    // carries) the message.
    let (bridge, as_url) = Bridge::serve().await;

    // A real spindle process over a durable store, so the restart is a
    // process death, not a polite shutdown.
    let work = TempDir::new().unwrap();
    let stderr_path = work.path().join("spindle-stderr.log");
    let client = reqwest::Client::new();
    let (name, config_path, mut child) = spawn_first(&work, &as_url, &client, &stderr_path).await;

    // One ghost message; every delivery attempt fails, so the cursor
    // never advances.
    let ghost = format!("@_bridge_phoenix:{name}");
    let send = |method: reqwest::Method, path: String, body: Value| {
        let client = client.clone();
        let name = name.clone();
        async move {
            let response = client
                .request(method, format!("http://{name}{path}"))
                .header("authorization", format!("Bearer {AS_TOKEN}"))
                .header("content-type", "application/json")
                .body(body.to_string())
                .send()
                .await
                .unwrap();
            let status = response.status().as_u16();
            let body: Value = serde_json::from_slice(&response.bytes().await.unwrap_or_default())
                .unwrap_or(Value::Null);
            (status, body)
        }
    };
    let (status, body) = send(
        reqwest::Method::POST,
        format!("/_matrix/client/v3/createRoom?user_id={ghost}"),
        json!({}),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let room = body["room_id"].as_str().unwrap().to_owned();
    // A sentinel, delivered while the bridge still accepts: once it has
    // arrived, the cursor provably covers everything before it — there
    // is no straggling creation batch left to be pinned pre-message.
    let (status, body) = send(
        reqwest::Method::PUT,
        format!("/_matrix/client/v3/rooms/{room}/send/m.room.message/t-0?user_id={ghost}"),
        json!({ "msgtype": "m.text", "body": "sentinel" }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(
        eventually(|| bodies(&bridge.deliveries()).contains(&"sentinel".to_owned())).await,
        "the sentinel was delivered while the bridge accepted"
    );
    bridge.fail_next(u32::MAX);
    let (status, body) = send(
        reqwest::Method::PUT,
        format!("/_matrix/client/v3/rooms/{room}/send/m.room.message/t-1?user_id={ghost}"),
        json!({ "msgtype": "m.text", "body": "survives the crash" }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    // Wait for a refused attempt that carries the message itself: only
    // then does the pinned range cover it, and only a matching range
    // makes the post-restart recomputation produce the same ID.
    assert!(
        eventually(|| {
            bridge.deliveries().last().is_some_and(|delivery| {
                bodies(std::slice::from_ref(delivery)).contains(&"survives the crash".to_owned())
            })
        })
        .await,
        "a refused push attempt carrying the message happened"
    );
    let attempted = bridge.deliveries();
    let first_txn = attempted.last().unwrap().txn_id.clone();

    // Kill mid-push — SIGKILL, no drain — and bring a fresh process up
    // over the same store, with the bridge now willing.
    child.kill().unwrap();
    child.wait().unwrap();
    bridge.fail_next(0);
    let mut child = respawn(&config_path, &name, &client, &stderr_path).await;

    assert!(
        eventually(|| {
            bodies(&bridge.deliveries()).contains(&"survives the crash".to_owned())
                && bridge.deliveries().last().is_some_and(|delivery| {
                    delivery.txn_id == first_txn
                        && bodies(std::slice::from_ref(delivery))
                            .contains(&"survives the crash".to_owned())
                })
        })
        .await,
        "the fresh process recomputed the batch from the durable cursor and \
         redelivered under the same deterministic transaction ID: {:?}",
        bridge.deliveries()
    );
    child.kill().unwrap();
    child.wait().unwrap();
}

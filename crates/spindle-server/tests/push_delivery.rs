//! Push delivery — a real Spindle instance over TCP, delivering to a mock
//! push gateway.
//!
//! What the suite pins: an event a reader's rules say to notify about
//! arrives at the gateway their pusher named, as the spec's notification
//! body, and never at the sender's own; the rules decide, and a device
//! that asked for `event_id_only` gets exactly that; a failed delivery is
//! retried under the same event and a `rejected` pushkey is forgotten; a
//! notification still pending when the server stops is delivered after
//! it restarts; a `MatrixRTC` ring (MSC4075) reaches the members it
//! mentions at high priority and a decline (MSC4310) reaches nobody; and
//! a gateway inside this server's network is refused at registration.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::Request;
use serde_json::{Value, json};
use spindle_store::FjallStore;
use tempfile::TempDir;

/// The mock gateway: records every notification it is sent, can be told
/// to fail the next N requests with a 500 first, and can be told which
/// pushkeys to report `rejected`.
#[derive(Clone, Default)]
struct Gateway {
    deliveries: Arc<Mutex<Vec<Value>>>,
    failures_left: Arc<Mutex<u32>>,
    rejecting: Arc<Mutex<Vec<String>>>,
}

impl Gateway {
    async fn serve() -> (Self, String) {
        let gateway = Self::default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "http://127.0.0.1:{}/_matrix/push/v1/notify",
            listener.local_addr().unwrap().port()
        );
        let state = gateway.clone();
        let app = axum::Router::new()
            .route(
                "/_matrix/push/v1/notify",
                axum::routing::post(
                    |axum::extract::State(state): axum::extract::State<Gateway>,
                     request: Request<Body>| async move {
                        let bytes = axum::body::to_bytes(request.into_body(), 1024 * 1024)
                            .await
                            .unwrap_or_default();
                        let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
                        {
                            let mut failures = state.failures_left.lock().unwrap();
                            if *failures > 0 {
                                *failures -= 1;
                                state.deliveries.lock().unwrap().push(body);
                                return (
                                    axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                                    axum::Json(json!({})),
                                );
                            }
                        }
                        state.deliveries.lock().unwrap().push(body);
                        let rejected = state.rejecting.lock().unwrap().clone();
                        (
                            axum::http::StatusCode::OK,
                            axum::Json(json!({ "rejected": rejected })),
                        )
                    },
                ),
            )
            .with_state(gateway.clone());
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (state, url)
    }

    fn deliveries(&self) -> Vec<Value> {
        self.deliveries.lock().unwrap().clone()
    }

    fn fail_next(&self, count: u32) {
        *self.failures_left.lock().unwrap() = count;
    }

    fn reject(&self, pushkeys: &[&str]) {
        *self.rejecting.lock().unwrap() = pushkeys.iter().map(|k| (*k).to_owned()).collect();
    }

    /// Wait until at least `count` deliveries have been recorded.
    async fn wait_for(&self, count: usize) -> Vec<Value> {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let deliveries = self.deliveries();
            if deliveries.len() >= count {
                return deliveries;
            }
            assert!(
                Instant::now() < deadline,
                "only {} of {count} deliveries arrived: {deliveries:?}",
                deliveries.len()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Give the loop long enough to have delivered anything it was going
    /// to, then assert nothing more arrived.
    async fn settle(&self, expected: usize) {
        tokio::time::sleep(Duration::from_millis(400)).await;
        let deliveries = self.deliveries();
        assert_eq!(deliveries.len(), expected, "{deliveries:?}");
    }
}

/// One homeserver on a real TCP listener.
struct Instance {
    _dir: TempDir,
    name: String,
    client: reqwest::Client,
    store: Arc<FjallStore>,
    metrics: Arc<spindle_server::metrics::Metrics>,
    server: tokio::task::JoinHandle<()>,
    #[cfg(feature = "synapse-import")]
    import_proof: Option<spindle_server::import::synapse::notifications::Proof>,
}

impl Instance {
    async fn start() -> Instance {
        Self::start_with(true).await
    }

    async fn start_with(allow_loopback: bool) -> Instance {
        Self::start_with_config(allow_loopback, "enabled = false\n").await
    }

    /// `ratelimit` is the `[ratelimit]` section's body.
    async fn start_with_config(allow_loopback: bool, ratelimit: &str) -> Instance {
        Self::start_with_push(allow_loopback, ratelimit, true).await
    }

    async fn start_with_push(
        allow_loopback: bool,
        ratelimit: &str,
        push_enabled: bool,
    ) -> Instance {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let name = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
        let dir = TempDir::new().unwrap();
        let store = Arc::new(FjallStore::open(dir.path()).unwrap());
        #[cfg(feature = "synapse-import")]
        let import_proof = if push_enabled {
            None
        } else {
            spindle_server::import::synapse::notifications::begin(
                &store,
                "push-delivery-fixture",
                None,
                false,
                false,
            )
            .unwrap()
        };
        let allow = if allow_loopback {
            "allow_internal = [\"127.0.0.0/8\"]\n"
        } else {
            ""
        };
        let config = spindle_server::Config::parse(&format!(
            "[server]\nname = \"{name}\"\n[ratelimit]\n{ratelimit}\
             [federation]\nretry_base_ms = 25\n[push]\nenabled = {push_enabled}\n{allow}"
        ))
        .unwrap();
        let metrics = Arc::new(spindle_server::metrics::Metrics::new());
        let app =
            spindle_server::app_with_metrics(config, Arc::clone(&store), Arc::clone(&metrics))
                .expect("the app builds");
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Instance {
            _dir: dir,
            name,
            client: reqwest::Client::new(),
            store,
            metrics,
            server,
            #[cfg(feature = "synapse-import")]
            import_proof,
        }
    }

    /// Stop this server and start another over the same store and address:
    /// a crash, for everything the first one held only in memory.
    async fn restart(&mut self) {
        self.server.abort();
        let _ = (&mut self.server).await;
        // Every connection the client kept alive holds a clone of the old
        // router, and with it the old server's state: a new client closes
        // them, and the old delivery loops end on their next tick.
        self.client = reqwest::Client::new();
        tokio::time::sleep(Duration::from_millis(300)).await;
        let listener = tokio::net::TcpListener::bind(&self.name).await.unwrap();
        let config = spindle_server::Config::parse(&format!(
            "[server]\nname = {:?}\n[ratelimit]\nenabled = false\n\
             [federation]\nretry_base_ms = 25\n[push]\nallow_internal = [\"127.0.0.0/8\"]\n",
            self.name,
        ))
        .unwrap();
        let app = spindle_server::app(config, Arc::clone(&self.store)).unwrap();
        self.server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
    }

    #[cfg(feature = "synapse-import")]
    async fn finish_import_and_enable_push(&mut self) -> u64 {
        self.server.abort();
        let _ = (&mut self.server).await;
        let rooms = spindle_server::rooms::Rooms::new(Arc::clone(&self.store), &self.name);
        let boundary = rooms.stream_position();
        let done = spindle_server::import::synapse::notifications::complete(
            &self.store,
            self.import_proof.as_ref().unwrap(),
            boundary,
        )
        .unwrap();
        spindle_server::import::synapse::notifications::validate(&self.store, &done).unwrap();
        self.import_proof = Some(done);
        drop(rooms);
        let listener = tokio::net::TcpListener::bind(&self.name).await.unwrap();
        let config = spindle_server::Config::parse(&format!(
            "[server]\nname = {:?}\n[ratelimit]\nenabled = false\n[push]\nallow_internal = [\"127.0.0.0/8\"]\n", self.name,
        )).unwrap();
        let app = spindle_server::app(config, Arc::clone(&self.store)).unwrap();
        self.server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        boundary
    }

    async fn request(
        &self,
        method: reqwest::Method,
        path: &str,
        token: &str,
        body: Option<&Value>,
    ) -> (u16, Value) {
        let mut request = self
            .client
            .request(method, format!("http://{}{path}", self.name))
            .header("authorization", format!("Bearer {token}"));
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

    async fn register(&self, username: &str) -> (String, String) {
        let (status, body) = self
            .request(
                reqwest::Method::POST,
                "/_matrix/client/v3/register",
                "",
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

    async fn set_pusher(&self, token: &str, pushkey: &str, data: Value) -> (u16, Value) {
        self.request(
            reqwest::Method::POST,
            "/_matrix/client/v3/pushers/set",
            token,
            Some(&json!({
                "kind": "http",
                "app_id": "org.example.app",
                "pushkey": pushkey,
                "app_display_name": "App",
                "device_display_name": "Phone",
                "lang": "en",
                "data": data,
            })),
        )
        .await
    }

    async fn pushers(&self, token: &str) -> Vec<Value> {
        let (status, body) = self
            .request(
                reqwest::Method::GET,
                "/_matrix/client/v3/pushers",
                token,
                None,
            )
            .await;
        assert_eq!(status, 200, "{body}");
        body["pushers"].as_array().cloned().unwrap_or_default()
    }

    async fn create_room(&self, token: &str, invite: &[&str]) -> String {
        let (status, body) = self
            .request(
                reqwest::Method::POST,
                "/_matrix/client/v3/createRoom",
                token,
                Some(&json!({ "invite": invite, "name": "The room" })),
            )
            .await;
        assert_eq!(status, 200, "{body}");
        body["room_id"].as_str().unwrap().to_owned()
    }

    async fn join(&self, token: &str, room_id: &str) {
        let (status, body) = self
            .request(
                reqwest::Method::POST,
                &format!("/_matrix/client/v3/rooms/{room_id}/join"),
                token,
                Some(&json!({})),
            )
            .await;
        assert_eq!(status, 200, "{body}");
    }

    async fn send(&self, token: &str, room_id: &str, event_type: &str, content: &Value) -> String {
        let txn = format!("txn{}", rand_suffix());
        let (status, body) = self
            .request(
                reqwest::Method::PUT,
                &format!("/_matrix/client/v3/rooms/{room_id}/send/{event_type}/{txn}"),
                token,
                Some(content),
            )
            .await;
        assert_eq!(status, 200, "{body}");
        body["event_id"].as_str().unwrap().to_owned()
    }

    async fn say(&self, token: &str, room_id: &str, text: &str) -> String {
        self.send(
            token,
            room_id,
            "m.room.message",
            &json!({ "msgtype": "m.text", "body": text }),
        )
        .await
    }
}

fn rand_suffix() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos()
}

/// A room alice created with bob joined, both registered, bob with a
/// pusher -- and the invite that summoned bob already delivered, so the
/// caller's count starts after it.
async fn alice_and_bob(
    hs: &Instance,
    gateway: &Gateway,
    gateway_url: &str,
) -> (String, String, String, String) {
    let (alice, _) = hs.register("alice").await;
    let (bob, bob_id) = hs.register("bob").await;
    let (status, body) = hs
        .set_pusher(&bob, "bobkey", json!({ "url": gateway_url }))
        .await;
    assert_eq!(status, 200, "{body}");
    let room = hs.create_room(&alice, &[&bob_id]).await;
    hs.join(&bob, &room).await;
    gateway.wait_for(1).await;
    (alice, bob, bob_id, room)
}

#[tokio::test]
async fn a_message_reaches_the_other_members_gateway_as_the_specs_body() {
    let (gateway, url) = Gateway::serve().await;
    let hs = Instance::start().await;
    let (alice, bob, _, room) = alice_and_bob(&hs, &gateway, &url).await;
    // Alice has a pusher too, on the same gateway, so that "never to the
    // sender" is tested by pushkey rather than by the absence of a pusher.
    let (status, body) = hs
        .set_pusher(&alice, "alicekey", json!({ "url": url }))
        .await;
    assert_eq!(status, 200, "{body}");

    let event_id = hs.say(&alice, &room, "hello there").await;
    let deliveries = gateway.wait_for(2).await;
    let notification = &deliveries[1]["notification"];
    assert_eq!(notification["event_id"], event_id);
    assert_eq!(notification["room_id"], room);
    assert_eq!(notification["type"], "m.room.message");
    assert!(
        notification["sender"]
            .as_str()
            .unwrap()
            .starts_with("@alice:")
    );
    assert_eq!(notification["content"]["body"], "hello there");
    assert_eq!(notification["room_name"], "The room");
    // Two members: `.m.rule.room_one_to_one` claims it, with a sound, and
    // a sound is what makes a notification worth waking the device for.
    assert_eq!(notification["prio"], "high");
    // Bob has one unread event: this one.
    assert_eq!(notification["counts"]["unread"], 1);
    let devices = notification["devices"].as_array().unwrap();
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0]["app_id"], "org.example.app");
    assert_eq!(devices[0]["pushkey"], "bobkey");
    // The spec: `data` is the pusher's data minus the url.
    assert!(devices[0]["data"].get("url").is_none());
    assert_eq!(devices[0]["tweaks"], json!({ "sound": "default" }));

    // Bob's own message goes to alice's device and never to bob's.
    hs.say(&bob, &room, "hi again").await;
    let deliveries = gateway.wait_for(3).await;
    let devices = deliveries[2]["notification"]["devices"].as_array().unwrap();
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0]["pushkey"], "alicekey");
    gateway.settle(3).await;
}

#[tokio::test]
async fn the_rules_decide_and_event_id_only_strips_the_body() {
    let (gateway, url) = Gateway::serve().await;
    let hs = Instance::start().await;
    let (alice, bob, _, room) = alice_and_bob(&hs, &gateway, &url).await;
    let (carol, carol_id) = hs.register("carol").await;
    let (status, body) = hs
        .set_pusher(
            &carol,
            "carolkey",
            json!({ "url": url, "format": "event_id_only" }),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let (status, body) = hs
        .request(
            reqwest::Method::POST,
            &format!("/_matrix/client/v3/rooms/{room}/invite"),
            &alice,
            Some(&json!({ "user_id": carol_id })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    hs.join(&carol, &room).await;
    // Carol's invite and join have produced traffic; let it drain.
    gateway.wait_for(1).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let before = gateway.deliveries().len();

    // Bob silences the catch-all rule: an ordinary message no longer
    // notifies him.
    let (status, body) = hs
        .request(
            reqwest::Method::PUT,
            "/_matrix/client/v3/pushrules/global/underride/.m.rule.message/enabled",
            &bob,
            Some(&json!({ "enabled": false })),
        )
        .await;
    assert_eq!(status, 200, "{body}");

    let event_id = hs.say(&alice, &room, "only carol hears this").await;
    let deliveries = gateway.wait_for(before + 1).await;
    let notification = &deliveries[before]["notification"];
    let devices = notification["devices"].as_array().unwrap();
    assert_eq!(devices.len(), 1, "{notification}");
    assert_eq!(devices[0]["pushkey"], "carolkey");
    // event_id_only: what its name says, and nothing that would tell the
    // gateway what was said.
    assert_eq!(notification["event_id"], event_id);
    assert_eq!(notification["room_id"], room);
    assert!(notification["counts"]["unread"].is_number());
    assert!(notification.get("content").is_none(), "{notification}");
    assert!(notification.get("sender").is_none());
    assert!(notification.get("type").is_none());
    gateway.settle(before + 1).await;
}

#[tokio::test]
async fn a_failed_delivery_is_retried_and_a_rejected_pushkey_is_removed() {
    let (gateway, url) = Gateway::serve().await;
    let hs = Instance::start().await;
    let (alice, bob, _, room) = alice_and_bob(&hs, &gateway, &url).await;

    gateway.fail_next(2);
    let event_id = hs.say(&alice, &room, "are you there").await;
    let deliveries = gateway.wait_for(4).await;
    // Two failures and a success, all the same event: retried, not
    // re-judged into something else, and not given up on.
    for delivery in &deliveries[1..] {
        assert_eq!(delivery["notification"]["event_id"], event_id);
    }
    gateway.settle(4).await;

    // The gateway reports bob's device gone: the registration goes with it.
    gateway.reject(&["bobkey"]);
    hs.say(&alice, &room, "still there?").await;
    gateway.wait_for(5).await;
    let deadline = Instant::now() + Duration::from_secs(5);
    while !hs.pushers(&bob).await.is_empty() {
        assert!(Instant::now() < deadline, "the rejected pusher was kept");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // And nothing further is sent for a device that no longer exists.
    hs.say(&alice, &room, "hello?").await;
    gateway.settle(5).await;
}

/// #739: a notification judged, tried and refused before a crash is still
/// owed after it. The cursor had already moved past its event, so before
/// the pending queue was stored the restarted server never sent it.
#[tokio::test]
async fn a_notification_pending_at_a_crash_is_delivered_after_the_restart() {
    let (gateway, url) = Gateway::serve().await;
    let mut hs = Instance::start().await;
    let (alice, _, _, room) = alice_and_bob(&hs, &gateway, &url).await;

    gateway.fail_next(u32::MAX);
    let attempted = gateway.deliveries().len();
    let event_id = hs.say(&alice, &room, "while you were down").await;
    let tried = gateway.wait_for(attempted + 1).await;
    assert_eq!(tried[attempted]["notification"]["event_id"], event_id);

    hs.restart().await;
    gateway.fail_next(0);
    let restarted = gateway.deliveries().len();
    let delivered = gateway.wait_for(restarted + 1).await;
    assert_eq!(
        delivered[restarted]["notification"]["event_id"], event_id,
        "{delivered:?}"
    );
    // Answered, so its row is gone: nothing more arrives.
    gateway.settle(restarted + 1).await;
}

#[tokio::test]
async fn a_ring_reaches_who_it_mentions_at_high_priority_and_a_decline_reaches_nobody() {
    let (gateway, url) = Gateway::serve().await;
    let hs = Instance::start().await;
    let (alice, bob, bob_id, room) = alice_and_bob(&hs, &gateway, &url).await;
    let (carol, carol_id) = hs.register("carol").await;
    let (status, body) = hs
        .set_pusher(&carol, "carolkey", json!({ "url": url }))
        .await;
    assert_eq!(status, 200, "{body}");
    let (status, body) = hs
        .request(
            reqwest::Method::POST,
            &format!("/_matrix/client/v3/rooms/{room}/invite"),
            &alice,
            Some(&json!({ "user_id": carol_id })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    hs.join(&carol, &room).await;
    gateway.wait_for(1).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let before = gateway.deliveries().len();

    // MSC4075: a ring is routed by `m.mentions`, through the ring rules
    // that sit ahead of the mention rules -- with the ring sound, which is
    // what makes the gateway wake the device and the phone ring.
    let ring = json!({
        "application": {
            "type": "m.call",
            "notification_type": "ring",
            "sender_ts": 1_752_583_130_365_u64,
            "lifetime": 30_000,
        },
        "m.text": [{ "body": "Call started by alice" }],
        "m.mentions": { "user_ids": [bob_id] },
        "m.relates_to": { "rel_type": "m.reference", "event_id": "$member:example" },
    });
    let ring_id = hs
        .send(&alice, &room, "org.matrix.msc4075.rtc.notification", &ring)
        .await;
    let deliveries = gateway.wait_for(before + 1).await;
    let notification = &deliveries[before]["notification"];
    assert_eq!(notification["event_id"], ring_id);
    assert_eq!(notification["type"], "org.matrix.msc4075.rtc.notification");
    assert_eq!(notification["prio"], "high", "{notification}");
    let devices = notification["devices"].as_array().unwrap();
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0]["pushkey"], "bobkey");
    assert_eq!(devices[0]["tweaks"]["sound"], "ring", "{notification}");
    // Carol was not mentioned: her phone stays quiet.
    gateway.settle(before + 1).await;

    // MSC4310: a decline carries no mention and must not push by default.
    hs.send(
        &bob,
        &room,
        "org.matrix.msc4310.rtc.decline",
        &json!({ "m.relates_to": { "rel_type": "m.reference", "event_id": ring_id } }),
    )
    .await;
    gateway.settle(before + 1).await;

    // An @room ring from someone allowed to ring the room reaches everyone
    // but the caller.
    let mut room_ring = ring.clone();
    room_ring["m.mentions"] = json!({ "room": true });
    hs.send(&alice, &room, "m.rtc.notification", &room_ring)
        .await;
    let deliveries = gateway.wait_for(before + 3).await;
    let mut notified: Vec<String> = deliveries[before + 1..]
        .iter()
        .map(|d| {
            d["notification"]["devices"][0]["pushkey"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect();
    notified.sort();
    assert_eq!(notified, ["bobkey", "carolkey"]);
    for delivery in &deliveries[before + 1..] {
        assert_eq!(delivery["notification"]["prio"], "high");
    }
    gateway.settle(before + 3).await;
}

/// #1314: the time from an event's commit to the gateway's answer is a
/// series, with rings apart from everything else.
#[tokio::test]
async fn a_delivered_ring_is_timed_from_commit_to_the_gateways_answer() {
    let (gateway, url) = Gateway::serve().await;
    let hs = Instance::start().await;
    let (alice, _, bob_id, room) = alice_and_bob(&hs, &gateway, &url).await;

    hs.send(
        &alice,
        &room,
        "m.rtc.notification",
        &json!({ "m.mentions": { "user_ids": [bob_id] } }),
    )
    .await;
    gateway.wait_for(2).await;

    // The observation follows the answer, so it may trail the delivery.
    let ring = "spindle_push_dispatch_duration_seconds_count{kind=\"ring\"} 1\n";
    let deadline = Instant::now() + Duration::from_secs(5);
    while !hs.metrics.render().contains(ring) {
        assert!(Instant::now() < deadline, "{}", hs.metrics.render());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // The invite that summoned bob is the other kind's one.
    assert!(
        hs.metrics
            .render()
            .contains("spindle_push_dispatch_duration_seconds_count{kind=\"other\"} 1\n")
    );
}

#[tokio::test]
async fn an_invite_reaches_the_invitee_before_they_are_a_member() {
    let (gateway, url) = Gateway::serve().await;
    let hs = Instance::start().await;
    let (alice, _) = hs.register("alice").await;
    let (bob, bob_id) = hs.register("bob").await;
    let (status, body) = hs.set_pusher(&bob, "bobkey", json!({ "url": url })).await;
    assert_eq!(status, 200, "{body}");

    let room = hs.create_room(&alice, &[&bob_id]).await;
    let deliveries = gateway.wait_for(1).await;
    let notification = &deliveries[0]["notification"];
    assert_eq!(notification["room_id"], room);
    assert_eq!(notification["type"], "m.room.member");
    assert_eq!(notification["content"]["membership"], "invite");
    assert_eq!(notification["user_is_target"], true);
    // `.m.rule.invite_for_me` carries a sound, which is high priority.
    assert_eq!(notification["prio"], "high");
    assert_eq!(notification["devices"][0]["tweaks"]["sound"], "default");
    gateway.settle(1).await;
}

#[tokio::test]
async fn a_gateway_inside_the_network_is_refused_at_registration() {
    let hs = Instance::start_with(false).await;
    let (bob, _) = hs.register("bob").await;
    // A loopback literal, with nothing opening the range: the server
    // would never deliver there, so it says so now.
    let (status, body) = hs
        .set_pusher(
            &bob,
            "bobkey",
            json!({ "url": "http://127.0.0.1:1/_matrix/push/v1/notify" }),
        )
        .await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["errcode"], "M_INVALID_PARAM");
    // The cloud metadata service, the canonical target.
    let (status, _) = hs
        .set_pusher(
            &bob,
            "bobkey",
            json!({ "url": "http://169.254.169.254/_matrix/push/v1/notify" }),
        )
        .await;
    assert_eq!(status, 400);
    // A URL that is not a push gateway at all.
    let (status, body) = hs
        .set_pusher(
            &bob,
            "bobkey",
            json!({ "url": "https://push.example.org/hook" }),
        )
        .await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["errcode"], "M_INVALID_PARAM");
    assert!(hs.pushers(&bob).await.is_empty());
    // A public hostname on the spec's path is what a real client sends.
    let (status, body) = hs
        .set_pusher(
            &bob,
            "bobkey",
            json!({ "url": "https://push.example.org/_matrix/push/v1/notify" }),
        )
        .await;
    assert_eq!(status, 200, "{body}");
}

/// A ring has a budget of its own (#39): with `rings_per_minute = 2`, the
/// third ring in a minute is refused with 429 and a `retry_after_ms`, an
/// ordinary message between them is not, and the refusal is per sender.
#[tokio::test]
async fn the_ring_budget_refuses_the_ring_over_it_and_nothing_else() {
    let (gateway, url) = Gateway::serve().await;
    let hs = Instance::start_with_config(true, "enabled = true\nrings_per_minute = 2\n").await;
    let (alice, bob, _, room) = alice_and_bob(&hs, &gateway, &url).await;
    let ring = json!({
        "m.mentions": { "room": true },
        "notification_type": "ring",
        "lifetime": 30_000,
    });
    for _ in 0..2 {
        hs.send(&alice, &room, "m.rtc.notification", &ring).await;
    }
    hs.say(&alice, &room, "still allowed to talk").await;
    let txn = format!("txn{}", rand_suffix());
    let (status, body) = hs
        .request(
            reqwest::Method::PUT,
            &format!("/_matrix/client/v3/rooms/{room}/send/m.rtc.notification/{txn}"),
            &alice,
            Some(&ring),
        )
        .await;
    assert_eq!(status, 429, "{body}");
    assert_eq!(body["errcode"], "M_LIMIT_EXCEEDED");
    assert!(body["retry_after_ms"].as_u64().unwrap_or(0) > 0, "{body}");
    // Bob's budget is his own.
    hs.send(&bob, &room, "org.matrix.msc4075.rtc.notification", &ring)
        .await;
    // What got through was delivered: the invite, two rings and the
    // message to bob, and bob's ring to alice's phone -- which she does
    // not have. So four.
    gateway.wait_for(4).await;
}

/// MSC3881: a pusher switched off stays registered and receives nothing.
#[tokio::test]
async fn a_disabled_pusher_receives_nothing() {
    let (gateway, url) = Gateway::serve().await;
    let hs = Instance::start().await;
    let (alice, bob, _, room) = alice_and_bob(&hs, &gateway, &url).await;
    let (status, body) = hs
        .request(
            reqwest::Method::POST,
            "/_matrix/client/v3/pushers/set",
            &bob,
            Some(&json!({
                "kind": "http",
                "app_id": "org.example.app",
                "pushkey": "bobkey",
                "app_display_name": "App",
                "device_display_name": "Phone",
                "lang": "en",
                "data": { "url": url },
                "org.matrix.msc3881.enabled": false,
            })),
        )
        .await;
    assert_eq!(status, 200, "{body}");

    hs.say(&alice, &room, "nobody is listening").await;
    gateway.settle(1).await;

    // Switched back on, the next message arrives.
    let (status, body) = hs.set_pusher(&bob, "bobkey", json!({ "url": url })).await;
    assert_eq!(status, 200, "{body}");
    hs.say(&alice, &room, "and now they are").await;
    let deliveries = gateway.wait_for(2).await;
    assert_eq!(
        deliveries[1]["notification"]["content"]["body"],
        "and now they are"
    );
    gateway.settle(2).await;
}

#[cfg(feature = "synapse-import")]
#[tokio::test]
async fn fresh_import_boundary_skips_historical_pushes_but_delivers_next_live_message() {
    let (gateway, url) = Gateway::serve().await;
    let mut hs = Instance::start_with_push(true, "enabled = false\n", false).await;
    let (alice, _) = hs.register("migration-alice").await;
    let (bob, bob_id) = hs.register("migration-bob").await;
    let (status, body) = hs.set_pusher(&bob, "bobkey", json!({"url": url})).await;
    assert_eq!(status, 200, "{body}");
    let room = hs.create_room(&alice, &[&bob_id]).await;
    hs.join(&bob, &room).await;
    let historical = hs.say(&alice, &room, "imported historical message").await;
    gateway.settle(0).await;
    let boundary = hs.finish_import_and_enable_push().await;
    assert!(boundary > 0);
    gateway.settle(0).await;
    let live = hs.say(&alice, &room, "new live message").await;
    let deliveries = gateway.wait_for(1).await;
    assert_eq!(deliveries[0]["notification"]["event_id"], live);
    assert_ne!(deliveries[0]["notification"]["event_id"], historical);
    gateway.settle(1).await;
    spindle_server::import::synapse::notifications::validate(
        &hs.store,
        hs.import_proof.as_ref().unwrap(),
    )
    .unwrap();
}

/// A gateway that answers its first requests and then holds every one
/// after them until told to answer. Counts what is waiting for an answer,
/// in all and for each device.
#[derive(Clone)]
struct HoldingGateway {
    /// Requests it still answers at once.
    free: Arc<Mutex<usize>>,
    open: tokio::sync::watch::Sender<bool>,
    /// `(pushkey, event_id)` in the order they arrived.
    arrived: Arc<Mutex<Vec<(String, String)>>>,
    waiting: Arc<Mutex<Vec<String>>>,
    /// The most requests that waited at once for one device.
    most_for_one: Arc<Mutex<usize>>,
}

impl HoldingGateway {
    async fn serve(free: usize) -> (Self, String) {
        let gateway = Self {
            free: Arc::new(Mutex::new(free)),
            open: tokio::sync::watch::Sender::new(false),
            arrived: Arc::default(),
            waiting: Arc::default(),
            most_for_one: Arc::default(),
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "http://127.0.0.1:{}/_matrix/push/v1/notify",
            listener.local_addr().unwrap().port()
        );
        let app = axum::Router::new()
            .route("/_matrix/push/v1/notify", axum::routing::post(Self::answer))
            .with_state(gateway.clone());
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (gateway, url)
    }

    async fn answer(
        axum::extract::State(gateway): axum::extract::State<HoldingGateway>,
        axum::Json(body): axum::Json<Value>,
    ) -> axum::Json<Value> {
        let text = |value: &Value| value.as_str().unwrap().to_owned();
        let notification = &body["notification"];
        let pushkey = text(&notification["devices"][0]["pushkey"]);
        gateway
            .arrived
            .lock()
            .unwrap()
            .push((pushkey.clone(), text(&notification["event_id"])));
        let answer_now = {
            let mut free = gateway.free.lock().unwrap();
            let answer_now = *free > 0;
            *free = free.saturating_sub(1);
            answer_now
        };
        if !answer_now {
            {
                let mut waiting = gateway.waiting.lock().unwrap();
                waiting.push(pushkey.clone());
                let same = waiting.iter().filter(|key| **key == pushkey).count();
                let mut most = gateway.most_for_one.lock().unwrap();
                *most = (*most).max(same);
            }
            let _ = gateway.open.subscribe().wait_for(|open| *open).await;
            let mut waiting = gateway.waiting.lock().unwrap();
            let at = waiting.iter().position(|key| *key == pushkey).unwrap();
            waiting.remove(at);
        }
        axum::Json(json!({ "rejected": [] }))
    }

    async fn wait_until(&self, what: &str, reached: impl Fn(&Self) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !reached(self) {
            assert!(
                Instant::now() < deadline,
                "{what}: arrived {:?}, waiting for an answer {:?}",
                self.arrived.lock().unwrap(),
                self.waiting.lock().unwrap()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

/// Alice's room with each of `names` joined, and a pusher for each at `url`.
/// Their invites are not pushed.
async fn room_with_phones(hs: &Instance, names: &[&str], url: &str) -> (String, String) {
    let (alice, _) = hs.register("alice").await;
    let mut phones = Vec::new();
    for name in names {
        phones.push((*name, hs.register(name).await));
    }
    let ids: Vec<&str> = phones.iter().map(|(_, (_, id))| id.as_str()).collect();
    let room = hs.create_room(&alice, &ids).await;
    for (_, (token, _)) in &phones {
        hs.join(token, &room).await;
    }
    // Past the tick that judges the invites, before anyone has a pusher.
    tokio::time::sleep(Duration::from_millis(500)).await;
    for (name, (token, _)) in &phones {
        let (status, body) = hs.set_pusher(token, name, json!({ "url": url })).await;
        assert_eq!(status, 200, "{body}");
    }
    (alice, room)
}

/// The phones behind one gateway do not wait for each other's answers, and
/// one phone does wait for its own: its notifications arrive one at a time
/// and in order, which is what makes its last badge the right one.
#[tokio::test]
async fn phones_behind_one_gateway_are_told_together_and_each_one_in_order() {
    let (gateway, url) = HoldingGateway::serve(3).await;
    let hs = Instance::start().await;
    let names = ["bob", "carol", "dave", "erin"];
    let (alice, room) = room_with_phones(&hs, &names, &url).await;
    let mut said = Vec::new();
    for text in ["one", "two", "three"] {
        said.push(hs.say(&alice, &room, text).await);
    }

    // Three answers earn this gateway four at once: one for each phone.
    gateway
        .wait_until("four phones told at once", |gateway| {
            gateway.waiting.lock().unwrap().len() == names.len()
        })
        .await;
    gateway.open.send_replace(true);
    gateway
        .wait_until("every notification", |gateway| {
            gateway.arrived.lock().unwrap().len() == names.len() * said.len()
        })
        .await;
    assert_eq!(*gateway.most_for_one.lock().unwrap(), 1);
    let arrived = gateway.arrived.lock().unwrap().clone();
    for name in names {
        let order: Vec<&String> = arrived
            .iter()
            .filter(|(pushkey, _)| pushkey == name)
            .map(|(_, event_id)| event_id)
            .collect();
        assert_eq!(order, said.iter().collect::<Vec<_>>(), "{name}");
    }
}

/// A gateway that has not answered yet delays its own devices only.
#[tokio::test]
async fn a_gateway_that_does_not_answer_does_not_delay_another() {
    let (silent, silent_url) = HoldingGateway::serve(0).await;
    let (healthy, healthy_url) = Gateway::serve().await;
    let hs = Instance::start().await;
    let (alice, room) = room_with_phones(&hs, &["bob"], &silent_url).await;
    let (carol, carol_id) = hs.register("carol").await;
    let (status, body) = hs
        .set_pusher(&carol, "carol", json!({ "url": healthy_url }))
        .await;
    assert_eq!(status, 200, "{body}");
    let (status, body) = hs
        .request(
            reqwest::Method::POST,
            &format!("/_matrix/client/v3/rooms/{room}/invite"),
            &alice,
            Some(&json!({ "user_id": carol_id })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    hs.join(&carol, &room).await;
    healthy.wait_for(1).await;

    // The first message may reach either gateway first; by the second, the
    // silent one is holding a request.
    hs.say(&alice, &room, "one").await;
    silent
        .wait_until("a request the gateway does not answer", |gateway| {
            gateway.waiting.lock().unwrap().len() == 1
        })
        .await;
    let second = hs.say(&alice, &room, "two").await;
    let delivered = healthy.wait_for(3).await;
    assert_eq!(delivered[2]["notification"]["event_id"], second);
    assert_eq!(silent.waiting.lock().unwrap().len(), 1, "still unanswered");
}

/// #1314: judging a large room takes hundreds of milliseconds without an
/// `.await`. On an async worker that held up every other request, so the
/// pass runs on the blocking pool. It is counted here rather than timed.
#[tokio::test(flavor = "multi_thread")]
async fn push_judging_runs_off_the_async_workers() {
    let (gateway, url) = Gateway::serve().await;
    let hs = Instance::start().await;
    let (alice, _, _, room) = alice_and_bob(&hs, &gateway, &url).await;

    hs.say(&alice, &room, "hello there").await;
    gateway.wait_for(2).await;

    let rendered = hs.metrics.render();
    let passes = rendered
        .lines()
        .find_map(|line| line.strip_prefix("spindle_blocking_tasks_total{task=\"push_judge\"} "))
        .and_then(|count| count.parse::<u64>().ok());
    assert!(passes.is_some_and(|count| count > 0), "{rendered}");
}

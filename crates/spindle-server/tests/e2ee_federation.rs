//! End-to-end encryption across federation, two Spindles over TCP: the
//! key directory and one-time key claims for a user on the other server,
//! to-device messages both ways, and a device change announced to the
//! server that shares a room. Also the fan-out to many peers at once,
//! against stand-in peers that answer, never answer, or are known down.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde_json::{Value, json};
use spindle_store::FjallStore;
use tempfile::TempDir;

struct Instance {
    _dir: TempDir,
    name: String,
    client: reqwest::Client,
    state: spindle_server::AppState,
}

struct Session {
    token: String,
    user_id: String,
    device_id: String,
}

impl Instance {
    async fn start() -> Instance {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let name = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
        let dir = TempDir::new().unwrap();
        let store = Arc::new(FjallStore::open(dir.path()).unwrap());
        let config = spindle_server::Config::parse(&format!(
            "[server]\nname = \"{name}\"\n[ratelimit]\nenabled = false\n\
             [federation]\ninsecure_http = true\nallow_internal = [\"127.0.0.0/8\"]\nretry_base_ms = 50\n",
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
        Instance {
            _dir: dir,
            name,
            client: reqwest::Client::new(),
            state,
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

    async fn register(&self, username: &str) -> Session {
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
        Session {
            token: body["access_token"].as_str().unwrap().to_owned(),
            user_id: body["user_id"].as_str().unwrap().to_owned(),
            device_id: body["device_id"].as_str().unwrap().to_owned(),
        }
    }

    async fn upload_identity(&self, session: &Session) {
        let (status, body) = self
            .request(
                reqwest::Method::POST,
                "/_matrix/client/v3/keys/upload",
                Some(&session.token),
                Some(&json!({
                    "device_keys": {
                        "user_id": session.user_id,
                        "device_id": session.device_id,
                        "algorithms": ["m.olm.v1.curve25519-aes-sha2", "m.megolm.v1.aes-sha2"],
                        "keys": {
                            format!("curve25519:{}", session.device_id): "curvekey",
                            format!("ed25519:{}", session.device_id): "edkey",
                        },
                        "signatures": {},
                    },
                    "one_time_keys": {
                        format!("signed_curve25519:AAAA{}", session.device_id): { "key": "otk" }
                    },
                })),
            )
            .await;
        assert_eq!(status, 200, "{body}");
    }

    async fn public_room(&self, session: &Session) -> String {
        let (status, body) = self
            .request(
                reqwest::Method::POST,
                "/_matrix/client/v3/createRoom",
                Some(&session.token),
                Some(&json!({ "preset": "public_chat" })),
            )
            .await;
        assert_eq!(status, 200, "{body}");
        body["room_id"].as_str().unwrap().to_owned()
    }

    async fn join_via(&self, room: &str, session: &Session, via: &str) {
        let (status, body) = self
            .request(
                reqwest::Method::POST,
                &format!("/_matrix/client/v3/join/{room}?server_name={via}"),
                Some(&session.token),
                Some(&json!({})),
            )
            .await;
        assert_eq!(status, 200, "{body}");
    }

    async fn sync(&self, session: &Session, since: Option<&str>) -> Value {
        let path = match since {
            Some(since) => format!("/_matrix/client/v3/sync?timeout=0&since={since}"),
            None => "/_matrix/client/v3/sync?timeout=0".to_owned(),
        };
        let (status, body) = self
            .request(reqwest::Method::GET, &path, Some(&session.token), None)
            .await;
        assert_eq!(status, 200, "{body}");
        body
    }
}

async fn eventually(mut check: impl AsyncFnMut() -> bool) -> bool {
    for _ in 0..80 {
        if check().await {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    false
}

#[tokio::test]
async fn keys_are_found_and_claimed_across_federation() {
    let a = Instance::start().await;
    let b = Instance::start().await;
    let alice = a.register("alice").await;
    let bob = b.register("bob").await;
    b.upload_identity(&bob).await;

    // Alice asks her own server for Bob's keys; it asks Bob's.
    let (status, body) = a
        .request(
            reqwest::Method::POST,
            "/_matrix/client/v3/keys/query",
            Some(&alice.token),
            Some(&json!({ "device_keys": { bob.user_id.clone(): [] } })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let keys = &body["device_keys"][&bob.user_id][&bob.device_id]["keys"];
    assert_eq!(
        keys[format!("curve25519:{}", bob.device_id)],
        json!("curvekey"),
        "{body}"
    );
    assert!(body["failures"].as_object().unwrap().is_empty(), "{body}");

    // And claims a one-time key, which is handed out exactly once.
    let claim = json!({ "one_time_keys": { bob.user_id.clone(): { bob.device_id.clone(): "signed_curve25519" } } });
    let (status, body) = a
        .request(
            reqwest::Method::POST,
            "/_matrix/client/v3/keys/claim",
            Some(&alice.token),
            Some(&claim),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body["one_time_keys"][&bob.user_id][&bob.device_id]
            [format!("signed_curve25519:AAAA{}", bob.device_id)]["key"],
        json!("otk"),
        "{body}"
    );
    let (_, body) = a
        .request(
            reqwest::Method::POST,
            "/_matrix/client/v3/keys/claim",
            Some(&alice.token),
            Some(&claim),
        )
        .await;
    assert!(
        body["one_time_keys"][&bob.user_id].is_null()
            || body["one_time_keys"][&bob.user_id][&bob.device_id].is_null(),
        "a one-time key was handed out twice: {body}"
    );
}

#[tokio::test]
async fn to_device_messages_cross_in_both_directions() {
    let a = Instance::start().await;
    let b = Instance::start().await;
    let alice = a.register("alice").await;
    let bob = b.register("bob").await;
    a.upload_identity(&alice).await;
    b.upload_identity(&bob).await;

    // Alice to Bob's device by name.
    let (status, body) = a
        .request(
            reqwest::Method::PUT,
            "/_matrix/client/v3/sendToDevice/m.room_key/t1",
            Some(&alice.token),
            Some(&json!({ "messages": { bob.user_id.clone(): { bob.device_id.clone(): { "session": "one" } } } })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert!(
        eventually(async || {
            let sync = b.sync(&bob, None).await;
            sync["to_device"]["events"]
                .as_array()
                .is_some_and(|events| {
                    events
                        .iter()
                        .any(|event| event["content"]["session"] == json!("one"))
                })
        })
        .await,
        "alice's to-device message never reached bob"
    );

    // Bob to every device of Alice's, by wildcard: resolved on her server.
    let (status, body) = b
        .request(
            reqwest::Method::PUT,
            "/_matrix/client/v3/sendToDevice/m.room_key/t2",
            Some(&bob.token),
            Some(&json!({ "messages": { alice.user_id.clone(): { "*": { "session": "two" } } } })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert!(
        eventually(async || {
            let sync = a.sync(&alice, None).await;
            sync["to_device"]["events"]
                .as_array()
                .is_some_and(|events| {
                    events.iter().any(|event| {
                        event["content"]["session"] == json!("two")
                            && event["sender"] == json!(bob.user_id)
                    })
                })
        })
        .await,
        "bob's to-device message never reached alice"
    );
}

/// A dehydrated device has keys and a queue and no account device row.
/// Its queue is what it is for: the room keys sent while every real
/// device is gone. Mail for it from another server must be queued like
/// mail for any device, and mail for a device nobody has must not.
#[tokio::test]
async fn a_dehydrated_device_takes_mail_from_another_server() {
    const DEHYDRATED: &str = "/_matrix/client/unstable/org.matrix.msc3814.v1/dehydrated_device";
    let a = Instance::start().await;
    let b = Instance::start().await;
    let alice = a.register("alice").await;
    let bob = b.register("bob").await;
    let (status, body) = b
        .request(
            reqwest::Method::PUT,
            DEHYDRATED,
            Some(&bob.token),
            Some(&json!({
                "device_id": "PARKED",
                "device_data": { "algorithm": "org.matrix.msc3814.v2", "account": "opaque" },
                "device_keys": {
                    "user_id": bob.user_id.clone(),
                    "device_id": "PARKED",
                    "algorithms": ["m.olm.v1.curve25519-aes-sha2"],
                    "keys": { "curve25519:PARKED": "identity" },
                },
            })),
        )
        .await;
    assert_eq!(status, 200, "{body}");

    // One EDU, so the two arrive together: to the parked device, and to a
    // device ID that nobody has.
    let (status, body) = a
        .request(
            reqwest::Method::PUT,
            "/_matrix/client/v3/sendToDevice/m.room_key/t1",
            Some(&alice.token),
            Some(&json!({ "messages": { bob.user_id.clone(): {
                "PARKED": { "session": "kept" },
                "NOBODY": { "session": "dropped" },
            } } })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert!(
        eventually(async || {
            let (status, body) = b
                .request(
                    reqwest::Method::POST,
                    &format!("{DEHYDRATED}/PARKED/events"),
                    Some(&bob.token),
                    Some(&json!({})),
                )
                .await;
            status == 200
                && body["events"].as_array().is_some_and(|events| {
                    events
                        .iter()
                        .any(|event| event["content"]["session"] == json!("kept"))
                })
        })
        .await,
        "alice's to-device message never reached bob's dehydrated device"
    );
    let queued = b.state.devices.pending_to_device_in(0, u64::MAX).unwrap();
    assert!(
        queued.iter().all(|message| message.device_id == "PARKED"),
        "a message was queued for a device that does not exist"
    );
}

#[tokio::test]
async fn a_device_change_is_announced_to_the_server_sharing_a_room() {
    let a = Instance::start().await;
    let b = Instance::start().await;
    let alice = a.register("alice").await;
    let bob = b.register("bob").await;
    let room = a.public_room(&alice).await;
    b.join_via(&room, &bob, &a.name).await;

    // Bob's client is synced; then Alice's device appears.
    let since = b.sync(&bob, None).await["next_batch"]
        .as_str()
        .unwrap()
        .to_owned();
    a.upload_identity(&alice).await;
    assert!(
        eventually(async || {
            let sync = b.sync(&bob, Some(&since)).await;
            sync["device_lists"]["changed"]
                .as_array()
                .is_some_and(|changed| changed.iter().any(|user| user == &json!(alice.user_id)))
        })
        .await,
        "bob's server never heard that alice's device list changed"
    );
    // And the announced keys are already on Bob's server: a query answers
    // even if Alice's server were dark.
    let (status, body) = b
        .request(
            reqwest::Method::POST,
            "/_matrix/client/v3/keys/query",
            Some(&bob.token),
            Some(&json!({ "device_keys": { alice.user_id.clone(): [] } })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body["device_keys"][&alice.user_id][&alice.device_id]["keys"]
            [format!("ed25519:{}", alice.device_id)],
        json!("edkey"),
        "{body}"
    );
}

/// A peer address nothing answers on, and nothing else can take. The socket
/// is bound but never listens, so a connection is refused at once, and the
/// kernel keeps its port from every other `bind(0)` while this value lives.
/// Dropping a listener instead frees the port, and a parallel test can be
/// handed it before the outbox connects.
struct DeadPeer {
    name: String,
    _socket: tokio::net::TcpSocket,
}

impl DeadPeer {
    fn start() -> DeadPeer {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let name = format!("127.0.0.1:{}", socket.local_addr().unwrap().port());
        DeadPeer {
            name,
            _socket: socket,
        }
    }
}

#[tokio::test]
async fn a_dead_peer_refuses_connections_and_keeps_its_port() {
    let dead = DeadPeer::start();
    let refused = tokio::net::TcpStream::connect(dead.name.as_str())
        .await
        .unwrap_err();
    assert_eq!(refused.kind(), std::io::ErrorKind::ConnectionRefused);
    let taken = tokio::net::TcpListener::bind(dead.name.as_str())
        .await
        .unwrap_err();
    assert_eq!(taken.kind(), std::io::ErrorKind::AddrInUse);
}

/// A stand-in peer for the key fan-out: it serves `user/keys/query` and
/// `user/keys/claim` for its one user, `@carol`, and counts how often it
/// was asked. A `gate` holds every request until the other side of the
/// gate has been asked too; a peer that does not `answer` then holds the
/// request open forever, as a dead server behind a live TCP port does.
struct MockPeer {
    name: String,
    asked: Arc<AtomicUsize>,
}

impl MockPeer {
    async fn start(answer: bool, gate: Option<Arc<tokio::sync::Barrier>>) -> MockPeer {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let name = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
        let asked = Arc::new(AtomicUsize::new(0));
        let user = format!("@carol:{name}");
        let reply = {
            let asked = Arc::clone(&asked);
            move |uri: axum::http::Uri| {
                let asked = Arc::clone(&asked);
                let gate = gate.clone();
                let user = user.clone();
                async move {
                    asked.fetch_add(1, Ordering::SeqCst);
                    if let Some(gate) = gate {
                        gate.wait().await;
                    }
                    if !answer {
                        std::future::pending::<()>().await;
                    }
                    let body = if uri.path().ends_with("/claim") {
                        json!({ "one_time_keys": { user: { "CAROL": {
                            "signed_curve25519:AAAA": { "key": "carol-otk" }
                        } } } })
                    } else {
                        json!({ "device_keys": { user.clone(): { "CAROL": {
                            "user_id": user,
                            "device_id": "CAROL",
                            "algorithms": ["m.olm.v1.curve25519-aes-sha2"],
                            "keys": { "curve25519:CAROL": "carol-key" },
                            "signatures": {},
                        } } } })
                    };
                    axum::Json(body)
                }
            }
        };
        let app = axum::Router::new()
            .route(
                "/_matrix/federation/v1/user/keys/query",
                axum::routing::post(reply.clone()),
            )
            .route(
                "/_matrix/federation/v1/user/keys/claim",
                axum::routing::post(reply),
            );
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        MockPeer { name, asked }
    }

    fn user(&self) -> String {
        format!("@carol:{}", self.name)
    }

    fn asked(&self) -> usize {
        self.asked.load(Ordering::SeqCst)
    }
}

/// A peer answers for its own users and for nobody else. This one is asked
/// about its user and also answers about a user of the asking server: new
/// keys for her real device, one more device, a master key, and a
/// one-time key. None of it may reach the client or the store.
#[tokio::test]
async fn a_peer_answers_only_for_the_users_it_was_asked_about() {
    let a = Instance::start().await;
    let alice = a.register("alice").await;
    a.upload_identity(&alice).await;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let peer = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
    let mallory = format!("@mallory:{peer}");
    let forged = |device: &str| {
        json!({
            "user_id": alice.user_id.clone(),
            "device_id": device,
            "algorithms": ["m.olm.v1.curve25519-aes-sha2"],
            "keys": { format!("curve25519:{device}"): "forged" },
            "signatures": {},
        })
    };
    let query = json!({
        "device_keys": {
            mallory.clone(): { "MALLORY": {
                "user_id": mallory.clone(),
                "device_id": "MALLORY",
                "algorithms": ["m.olm.v1.curve25519-aes-sha2"],
                "keys": { "curve25519:MALLORY": "mallory-key" },
                "signatures": {},
            } },
            alice.user_id.clone(): {
                alice.device_id.clone(): forged(&alice.device_id),
                "FORGED": forged("FORGED"),
            },
        },
        "master_keys": { alice.user_id.clone(): { "keys": { "ed25519:forged": "forged" } } },
        "self_signing_keys": { alice.user_id.clone(): { "keys": { "ed25519:forged": "forged" } } },
    });
    let claim = json!({ "one_time_keys": {
        mallory.clone(): { "MALLORY": { "signed_curve25519:AAAA": { "key": "mallory-otk" } } },
        alice.user_id.clone(): { alice.device_id.clone(): { "signed_curve25519:AAAA": { "key": "forged" } } },
    } });
    let app = axum::Router::new()
        .route(
            "/_matrix/federation/v1/user/keys/query",
            axum::routing::post(move || async move { axum::Json(query) }),
        )
        .route(
            "/_matrix/federation/v1/user/keys/claim",
            axum::routing::post(move || async move { axum::Json(claim) }),
        );
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let ask = json!({ "device_keys": { mallory.clone(): [], alice.user_id.clone(): [] } });
    let (status, body) = a
        .request(
            reqwest::Method::POST,
            "/_matrix/client/v3/keys/query",
            Some(&alice.token),
            Some(&ask),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    // The peer was heard about its own user...
    assert_eq!(
        body["device_keys"][&mallory]["MALLORY"]["keys"]["curve25519:MALLORY"],
        json!("mallory-key"),
        "{body}"
    );
    // ...and about nobody else.
    assert!(!body.to_string().contains("forged"), "{body}");
    assert!(
        body["device_keys"][&alice.user_id]["FORGED"].is_null(),
        "{body}"
    );
    assert!(body["master_keys"][&alice.user_id].is_null(), "{body}");

    // Nor did it become this server's copy of her keys.
    let (status, body) = a
        .request(
            reqwest::Method::POST,
            "/_matrix/client/v3/keys/query",
            Some(&alice.token),
            Some(&json!({ "device_keys": { alice.user_id.clone(): [] } })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert!(!body.to_string().contains("forged"), "{body}");
    assert!(body["device_keys"][&alice.user_id]["FORGED"].is_null());

    let (status, body) = a
        .request(
            reqwest::Method::POST,
            "/_matrix/client/v3/keys/claim",
            Some(&alice.token),
            Some(&json!({ "one_time_keys": {
                mallory.clone(): { "MALLORY": "signed_curve25519" },
                alice.user_id.clone(): { alice.device_id.clone(): "signed_curve25519" },
            } })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body["one_time_keys"][&mallory]["MALLORY"]["signed_curve25519:AAAA"]["key"],
        json!("mallory-otk"),
        "{body}"
    );
    assert!(!body.to_string().contains("forged"), "{body}");
}

/// Well past the 2 s `timeout` the fan-out tests ask for and well short
/// of the 30 s a single peer request may take: a request still running
/// at this point waited on the dead peer instead of its deadline.
const GUARD: Duration = Duration::from_secs(15);

/// A live peer and a dead one, behind a gate that opens only once both
/// have been asked: the live peer's answer can arrive only if the two
/// were asked at the same time (#723).
async fn live_and_dead() -> (MockPeer, MockPeer) {
    let gate = Arc::new(tokio::sync::Barrier::new(2));
    let live = MockPeer::start(true, Some(Arc::clone(&gate))).await;
    let dead = MockPeer::start(false, Some(gate)).await;
    (live, dead)
}

#[tokio::test]
async fn a_key_query_asks_every_peer_at_once_and_stops_at_its_timeout() {
    let a = Instance::start().await;
    let alice = a.register("alice").await;
    let (live, dead) = live_and_dead().await;

    let (status, body) = tokio::time::timeout(
        GUARD,
        a.request(
            reqwest::Method::POST,
            "/_matrix/client/v3/keys/query",
            Some(&alice.token),
            Some(&json!({
                "device_keys": { live.user(): [], dead.user(): [] },
                "timeout": 2000,
            })),
        ),
    )
    .await
    .expect("keys/query waited past its timeout for the dead peer");
    assert_eq!(status, 200, "{body}");
    assert_eq!((live.asked(), dead.asked()), (1, 1), "{body}");
    assert_eq!(
        body["device_keys"][live.user()]["CAROL"]["keys"]["curve25519:CAROL"],
        json!("carol-key"),
        "{body}"
    );
    let failures = body["failures"].as_object().unwrap();
    assert!(failures.contains_key(&dead.name), "{body}");
    assert!(!failures.contains_key(&live.name), "{body}");
}

#[tokio::test]
async fn a_key_claim_asks_every_peer_at_once_and_stops_at_its_timeout() {
    let a = Instance::start().await;
    let alice = a.register("alice").await;
    let (live, dead) = live_and_dead().await;

    let (status, body) = tokio::time::timeout(
        GUARD,
        a.request(
            reqwest::Method::POST,
            "/_matrix/client/v3/keys/claim",
            Some(&alice.token),
            Some(&json!({
                "one_time_keys": {
                    live.user(): { "CAROL": "signed_curve25519" },
                    dead.user(): { "CAROL": "signed_curve25519" },
                },
                "timeout": 2000,
            })),
        ),
    )
    .await
    .expect("keys/claim waited past its timeout for the dead peer");
    assert_eq!(status, 200, "{body}");
    assert_eq!((live.asked(), dead.asked()), (1, 1), "{body}");
    assert_eq!(
        body["one_time_keys"][live.user()]["CAROL"]["signed_curve25519:AAAA"]["key"],
        json!("carol-otk"),
        "{body}"
    );
    let failures = body["failures"].as_object().unwrap();
    assert!(failures.contains_key(&dead.name), "{body}");
    assert!(!failures.contains_key(&live.name), "{body}");
}

#[tokio::test]
async fn a_key_query_skips_a_peer_the_outbox_found_unreachable() {
    let a = Instance::start().await;
    let alice = a.register("alice").await;
    // Both peers are backing off. The outbox got no answer at all from
    // `dead`, so it is not asked; `refused` answered the outbox with an
    // error, so it is up, and it is asked.
    let dead = MockPeer::start(false, None).await;
    let refused = MockPeer::start(true, None).await;
    let federation = &a.state.federation;
    federation.record_delivery_failure(&dead.name, Duration::from_secs(600), true);
    federation.record_delivery_failure(&refused.name, Duration::from_secs(600), false);

    // No `timeout`: if `dead` were asked, the request would wait the
    // spec's default 10 s for it, and the guard would see that.
    let (status, body) = tokio::time::timeout(
        Duration::from_secs(8),
        a.request(
            reqwest::Method::POST,
            "/_matrix/client/v3/keys/query",
            Some(&alice.token),
            Some(&json!({ "device_keys": { dead.user(): [], refused.user(): [] } })),
        ),
    )
    .await
    .expect("keys/query waited for a peer known to be unreachable");
    assert_eq!(status, 200, "{body}");
    assert_eq!((dead.asked(), refused.asked()), (0, 1), "{body}");
    assert!(
        body["failures"]
            .as_object()
            .unwrap()
            .contains_key(&dead.name),
        "{body}"
    );
    assert_eq!(
        body["device_keys"][refused.user()]["CAROL"]["keys"]["curve25519:CAROL"],
        json!("carol-key"),
        "{body}"
    );
}

#[tokio::test]
async fn the_outbox_tells_a_silent_peer_from_one_that_refused() {
    let a = Instance::start().await;
    let alice = a.register("alice").await;
    // Nothing listens on `silent`; `refusing` answers every transaction 404,
    // since a key-only peer has no `/send`.
    let dead = DeadPeer::start();
    let silent = &dead.name;
    let refusing = MockPeer::start(true, None).await;
    for (txn, server) in [("t1", silent), ("t2", &refusing.name)] {
        let (status, body) = a
            .request(
                reqwest::Method::PUT,
                &format!("/_matrix/client/v3/sendToDevice/m.test/{txn}"),
                Some(&alice.token),
                Some(&json!({ "messages": { format!("@carol:{server}"): { "CAROL": {} } } })),
            )
            .await;
        assert_eq!(status, 200, "{body}");
    }
    let failed = |server: &str| {
        a.state
            .federation
            .delivery_health()
            .get(server)
            .filter(|health| health.retry_last_ts > 0)
            .map(|health| health.unreachable)
    };
    assert!(
        eventually(async || failed(silent).is_some() && failed(&refusing.name).is_some()).await,
        "the outbox never tried both peers"
    );
    assert_eq!(failed(silent), Some(true));
    assert_eq!(failed(&refusing.name), Some(false));
}

//! Who a waiting `/sync` wakes for, and who it must not sleep through.
//!
//! One message in somebody else's room used to have every connected client
//! read its rooms again to find that it was not for them. The cost is
//! counted here in sync passes, not timed. The other half matters more: a
//! poll that sleeps through its own news loses a message for as long as its
//! timeout, so every kind of news has to end a wait, straight after a run of
//! other people's.

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use spindle_server::metrics::{Metrics, SyncPhase};
use spindle_store::FjallStore;
use tempfile::TempDir;
use tower::ServiceExt;

/// How long a poll asks to wait: longer than any test waits for its answer,
/// so an answer that comes was woken and did not time out.
const TIMEOUT_MS: u64 = 60_000;
const PROMPT: Duration = Duration::from_secs(20);
/// The same for a test that lists every wait that was not ended.
const QUIET: Duration = Duration::from_secs(5);

#[derive(Clone)]
struct Harness {
    _dir: Arc<TempDir>,
    store: Arc<FjallStore>,
    app: axum::Router,
    metrics: Arc<Metrics>,
}

impl Harness {
    fn new() -> Self {
        let dir = Arc::new(TempDir::new().unwrap());
        let store = Arc::new(FjallStore::open(dir.path()).unwrap());
        let config = spindle_server::Config::parse(
            "[server]\nname = \"example.org\"\n\n[ratelimit]\nenabled = false\n",
        )
        .unwrap();
        let metrics = Arc::new(Metrics::new());
        let app =
            spindle_server::app_with_metrics(config, Arc::clone(&store), Arc::clone(&metrics))
                .unwrap();
        Self {
            _dir: dir,
            store,
            app,
            metrics,
        }
    }

    async fn call(&self, method: &str, path: &str, token: &str, body: &Value) -> Value {
        let response = self
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .header("authorization", format!("Bearer {token}"))
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 8 * 1024 * 1024)
            .await
            .unwrap();
        assert_eq!(status, StatusCode::OK, "{method} {path}: {bytes:?}");
        serde_json::from_slice(&bytes).unwrap()
    }

    async fn register(&self, name: &str) -> User {
        let body = self
            .call(
                "POST",
                "/_matrix/client/v3/register",
                "",
                &json!({
                    "username": name,
                    "password": "hunter2",
                    "auth": { "type": "m.login.dummy", "session": "register" },
                }),
            )
            .await;
        User {
            id: format!("@{name}:example.org"),
            token: body["access_token"].as_str().unwrap().to_owned(),
            device: body["device_id"].as_str().unwrap().to_owned(),
        }
    }

    /// A room of `owner`'s with `others` joined.
    async fn room(&self, owner: &User, others: &[&User]) -> String {
        let created = self
            .call(
                "POST",
                "/_matrix/client/v3/createRoom",
                &owner.token,
                &json!({ "preset": "public_chat" }),
            )
            .await;
        let room = created["room_id"].as_str().unwrap().to_owned();
        for other in others {
            self.join(&room, other).await;
        }
        room
    }

    async fn join(&self, room: &str, user: &User) {
        let path = format!("/_matrix/client/v3/rooms/{room}/join");
        self.call("POST", &path, &user.token, &json!({})).await;
    }

    async fn invite(&self, room: &str, by: &User, whom: &User) {
        let path = format!("/_matrix/client/v3/rooms/{room}/invite");
        self.call("POST", &path, &by.token, &json!({ "user_id": whom.id }))
            .await;
    }

    /// Another server's invite, as its rows stand in the store.
    fn plant_invite(&self, room: &str, whom: &User) {
        use spindle_core::keys::{Keyspace, user_room};
        let record = json!({
            "origin": "elsewhere.org",
            "event_id": "$invite",
            "invite_state": [],
            "stream_id": 1,
        });
        for (keyspace, value) in [
            (Keyspace::PendingInvite, record.to_string()),
            (Keyspace::Membership, "invite".to_owned()),
        ] {
            let key = user_room(keyspace, &whom.id, room);
            spindle_store::Store::put(self.store.as_ref(), &key, value.as_bytes()).unwrap();
        }
    }

    async fn say(&self, room: &str, user: &User, text: &str) -> String {
        let path = format!("/_matrix/client/v3/rooms/{room}/send/m.room.message/{text}");
        let body = json!({ "msgtype": "m.text", "body": text });
        self.call("PUT", &path, &user.token, &body).await["event_id"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    async fn typing(&self, room: &str, user: &User, typing: bool) {
        let path = format!("/_matrix/client/v3/rooms/{room}/typing/{}", user.id);
        self.call("PUT", &path, &user.token, &json!({ "typing": typing }))
            .await;
    }

    async fn read(&self, room: &str, user: &User, event_id: &str) {
        let path = format!("/_matrix/client/v3/rooms/{room}/receipt/m.read/{event_id}");
        self.call("POST", &path, &user.token, &json!({})).await;
    }

    /// Everything two people do in a conversation, `rounds` times.
    async fn converse(&self, room: &str, (one, other): (&User, &User), rounds: usize, tag: &str) {
        for round in 0..rounds {
            self.typing(room, one, true).await;
            let event_id = self.say(room, one, &format!("{tag}-{round}")).await;
            self.typing(room, one, false).await;
            self.read(room, other, &event_id).await;
        }
    }

    /// Sync passes over a user's rooms so far, classic and sliding.
    fn passes(&self) -> u64 {
        self.metrics.sync_phases(SyncPhase::SyncRead)
            + self.metrics.sync_phases(SyncPhase::SlidingOrder)
    }

    /// Until `count` polls are asleep.
    async fn asleep(&self, count: u64) {
        for _ in 0..2_000 {
            if self.metrics.sync_subscribers() == count {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!(
            "{} polls are waiting, not {count}",
            self.metrics.sync_subscribers()
        );
    }
}

struct User {
    id: String,
    token: String,
    device: String,
}

/// A client on one of the two sync endpoints, and where it stands.
struct Client {
    harness: Harness,
    token: String,
    sliding: bool,
    since: String,
}

impl Client {
    async fn new(harness: &Harness, user: &User, sliding: bool) -> Self {
        let mut client = Self {
            harness: harness.clone(),
            token: user.token.clone(),
            sliding,
            since: String::new(),
        };
        client.sync(0).await;
        // Whatever the first answer left over, so the next poll waits.
        client.sync(0).await;
        client
    }

    async fn sync(&mut self, timeout: u64) -> Value {
        let body = if self.sliding {
            let pos = match self.since.as_str() {
                "" => String::new(),
                pos => format!("&pos={pos}"),
            };
            self.harness
                .call(
                    "POST",
                    &format!(
                        "/_matrix/client/unstable/org.matrix.simplified_msc3575/sync?timeout={timeout}{pos}"
                    ),
                    &self.token,
                    &json!({
                        "lists": { "all": {
                            "ranges": [[0, 99]],
                            "timeline_limit": 5,
                            "required_state": [["m.room.name", ""]],
                        }},
                        "extensions": {
                            "typing": { "enabled": true },
                            "receipts": { "enabled": true },
                            "to_device": { "enabled": true },
                            "e2ee": { "enabled": true },
                            "account_data": { "enabled": true },
                        },
                    }),
                )
                .await
        } else {
            let since = match self.since.as_str() {
                "" => String::new(),
                since => format!("&since={since}"),
            };
            self.harness
                .call(
                    "GET",
                    &format!("/_matrix/client/v3/sync?timeout={timeout}{since}"),
                    &self.token,
                    &json!({}),
                )
                .await
        };
        let next = if self.sliding { "pos" } else { "next_batch" };
        body[next]
            .as_str()
            .expect("a position")
            .clone_into(&mut self.since);
        body
    }

    /// Poll until an answer holds `marker`. Every poll has to be ended by
    /// a wake, so news slept through fails here and not a minute later.
    async fn hear(&mut self, marker: &str) {
        tokio::time::timeout(PROMPT, async {
            while !self.sync(TIMEOUT_MS).await.to_string().contains(marker) {}
        })
        .await
        .unwrap_or_else(|_| {
            let kind = if self.sliding { "sliding" } else { "classic" };
            panic!("a {kind} poll slept through {marker}")
        });
    }
}

/// The cost itself: a conversation in a room that a waiting user has
/// nothing to do with, on both endpoints.
#[tokio::test]
async fn a_conversation_elsewhere_costs_a_waiting_sync_nothing() {
    let harness = Harness::new();
    let alice = harness.register("alice").await;
    let bob = harness.register("bob").await;
    let carol = harness.register("carol").await;
    let theirs = harness.room(&alice, &[&bob]).await;
    let hers = harness.room(&carol, &[&bob]).await;

    for sliding in [false, true] {
        let mut client = Client::new(&harness, &carol, sliding).await;
        let poll = tokio::spawn(async move {
            client.hear("for-carol").await;
        });
        harness.asleep(1).await;
        let before = harness.passes();
        for round in 0..10 {
            // Apart from each other, so that a woken poll has the time to
            // do what it does and go back to sleep before the next.
            let tag = format!("chat-{sliding}-{round}");
            harness.converse(&theirs, (&alice, &bob), 1, &tag).await;
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // Nothing marks the end of doing nothing. The wake for a message
        // of her own comes after the others, and so does what it runs.
        harness
            .say(&hers, &bob, &format!("for-carol-{sliding}"))
            .await;
        poll.await.expect("she is told of her own message");
        let passes = harness.passes() - before;
        assert!(
            passes <= 2,
            "sliding {sliding}: 10 messages, 20 typing changes and 10 receipts in a room \
             she is not in, and one message in hers, ran {passes} passes over her rooms"
        );
    }
}

/// Every kind of news, each behind a run of other people's.
#[tokio::test]
#[allow(clippy::too_many_lines, reason = "one line for each kind of news")]
async fn every_kind_of_news_still_ends_the_wait() {
    let harness = Harness::new();
    let alice = harness.register("alice").await;
    let bob = harness.register("bob").await;
    let dan = harness.register("dan").await;
    let theirs = harness.room(&alice, &[&dan]).await;

    for sliding in [false, true] {
        let carol = harness.register(&format!("carol-{sliding}")).await;
        // Enough rooms that a sync asks the stream which of them moved.
        for _ in 0..8 {
            harness.room(&carol, &[]).await;
        }
        let shared = harness.room(&carol, &[&bob]).await;
        let first = harness
            .say(&shared, &carol, &format!("first-{sliding}"))
            .await;
        // Rooms of people she shares nothing with, until they invite her.
        let invites = harness.room(&alice, &[]).await;
        harness.typing(&shared, &bob, false).await;
        let global = format!("/_matrix/client/v3/user/{}/account_data/org.g", carol.id);
        let tagged = format!(
            "/_matrix/client/v3/user/{}/rooms/{shared}/account_data/org.r",
            carol.id
        );
        let device = json!({ "device_keys": {
            "user_id": bob.id,
            "device_id": bob.device,
            "algorithms": ["m.olm.v1.curve25519-aes-sha2"],
            "keys": { format!("ed25519:{}", bob.device): format!("key-{sliding}") },
            "signatures": {},
        }});
        for (index, (news, marker)) in [
            ("message", "own-message".to_owned()),
            ("typing", "m.typing".to_owned()),
            ("receipt", "m.read".to_owned()),
            ("to-device", "org.direct".to_owned()),
            ("global account data", "org.g".to_owned()),
            ("room account data", "org.r".to_owned()),
            ("device list", bob.id.clone()),
            ("invite", invites.clone()),
            ("join elsewhere", "after-join".to_owned()),
            ("kick", "goodbye".to_owned()),
        ]
        .into_iter()
        .enumerate()
        {
            let mut client = Client::new(&harness, &carol, sliding).await;
            let poll = tokio::spawn(async move {
                client.hear(&marker).await;
            });
            harness.asleep(1).await;
            let tag = format!("noise-{sliding}-{index}");
            harness.converse(&theirs, (&alice, &dan), 2, &tag).await;
            match news {
                "message" => {
                    let text = format!("own-message-{sliding}");
                    harness.say(&shared, &bob, &text).await;
                }
                "typing" => harness.typing(&shared, &bob, true).await,
                "receipt" => harness.read(&shared, &bob, &first).await,
                "to-device" => {
                    let path = format!("/_matrix/client/v3/sendToDevice/org.direct/{tag}");
                    let body = json!({ "messages": { &carol.id: { &carol.device: { "a": 1 } } } });
                    harness.call("PUT", &path, &alice.token, &body).await;
                }
                "global account data" => {
                    let body = json!({ "a": 1 });
                    harness.call("PUT", &global, &carol.token, &body).await;
                }
                "room account data" => {
                    let body = json!({ "a": 1 });
                    harness.call("PUT", &tagged, &carol.token, &body).await;
                }
                "device list" => {
                    let path = "/_matrix/client/v3/keys/upload";
                    harness.call("POST", path, &bob.token, &device).await;
                }
                "invite" => harness.invite(&invites, &alice, &carol).await,
                "join elsewhere" => {
                    harness.join(&invites, &carol).await;
                    let text = format!("after-join-{sliding}");
                    harness.say(&invites, &alice, &text).await;
                }
                "kick" => {
                    let path = format!("/_matrix/client/v3/rooms/{invites}/kick");
                    let body = json!({ "user_id": carol.id, "reason": "goodbye" });
                    harness.call("POST", &path, &alice.token, &body).await;
                }
                other => unreachable!("{other}"),
            }
            poll.await
                .unwrap_or_else(|error| panic!("{news}, sliding {sliding}: {error}"));
        }
    }
}

/// Appends to several rooms at once finish out of order, and a wake that
/// comes before its event is visible is taken up by whoever makes it so.
/// Every message has to be heard before the next is sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_message_is_slept_through_while_other_rooms_are_busy() {
    let harness = Harness::new();
    let alice = harness.register("alice").await;
    let carol = harness.register("carol").await;
    // Enough rooms that a sync asks the stream which of them moved.
    for _ in 0..40 {
        harness.room(&carol, &[]).await;
    }
    let hers = harness.room(&alice, &[&carol]).await;

    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut noise = Vec::new();
    for index in 0..6 {
        let talker = harness.register(&format!("talker{index}")).await;
        let reader = harness.register(&format!("reader{index}")).await;
        let room = harness.room(&talker, &[&reader]).await;
        let (harness, stop) = (harness.clone(), Arc::clone(&stop));
        noise.push(tokio::spawn(async move {
            let mut round = 0;
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                let tag = format!("n{index}-{round}");
                harness.converse(&room, (&talker, &reader), 1, &tag).await;
                round += 1;
            }
        }));
    }

    let mut classic = Client::new(&harness, &carol, false).await;
    let mut sliding = Client::new(&harness, &carol, true).await;
    for index in 0..60 {
        let text = format!("told-{index}-end");
        let ((), (), _) = tokio::join!(
            classic.hear(&text),
            sliding.hear(&text),
            harness.say(&hers, &alice, &text),
        );
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    for task in noise {
        task.await.unwrap();
    }
}

/// A client that hangs up is no longer counted as waiting.
#[tokio::test]
async fn a_poll_that_was_cut_off_is_not_counted_as_waiting() {
    let harness = Harness::new();
    let alice = harness.register("alice").await;
    for sliding in [false, true] {
        let mut client = Client::new(&harness, &alice, sliding).await;
        let poll = tokio::spawn(async move { client.sync(TIMEOUT_MS).await });
        harness.asleep(1).await;
        poll.abort();
        assert!(poll.await.is_err(), "the request was dropped mid-wait");
        assert_eq!(harness.metrics.sync_subscribers(), 0, "sliding {sliding}");
    }
}

/// Two things take a room off a user's list without an event: the room
/// forgotten, and another server's invite declined. Done on one device, the
/// user's sliding sync on another must be told on a server where nothing
/// else happens, if it waits then and if it asks after.
#[tokio::test]
async fn a_room_dropped_on_another_device_leaves_the_list() {
    let harness = Harness::new();
    let alice = harness.register("alice").await;
    let carol = harness.register("carol").await;
    let count = |body: &Value| body["lists"]["all"]["count"].as_u64().unwrap();

    let mut missed = Vec::new();
    for asleep in [true, false] {
        for dropped in ["invite", "forgotten"] {
            let (room, verb) = if dropped == "forgotten" {
                let room = harness.room(&alice, &[&carol]).await;
                let kick = format!("/_matrix/client/v3/rooms/{room}/kick");
                let body = json!({ "user_id": carol.id });
                harness.call("POST", &kick, &alice.token, &body).await;
                (room, "forget")
            } else {
                let room = format!("!{dropped}-{asleep}:elsewhere.org");
                harness.plant_invite(&room, &carol);
                (room, "leave")
            };
            let mut client = Client::new(&harness, &carol, true).await;
            assert_eq!(count(&client.sync(0).await), 1, "{dropped}");
            let path = format!("/_matrix/client/v3/rooms/{room}/{verb}");
            let answer = if asleep {
                let mut poll = tokio::spawn(async move { client.sync(TIMEOUT_MS).await });
                harness.asleep(1).await;
                harness.call("POST", &path, &carol.token, &json!({})).await;
                let answer = tokio::time::timeout(QUIET, &mut poll).await;
                poll.abort();
                answer.map(Result::unwrap)
            } else {
                harness.call("POST", &path, &carol.token, &json!({})).await;
                tokio::time::timeout(QUIET, client.sync(TIMEOUT_MS)).await
            };
            match answer {
                Ok(body) => assert_eq!(count(&body), 0, "{dropped}, asleep {asleep}"),
                Err(_) => missed.push((dropped, asleep)),
            }
        }
    }
    assert!(missed.is_empty(), "the list kept the room: {missed:?}");
}

/// A user of many rooms is told what a user of few is.
///
/// A sync for somebody in many rooms asks the stream which of them had an
/// event, and passes over the rest; one for somebody in three rooms asks
/// each. Both users here are in the same rooms with the news, and one of
/// them in thirty more, so each answer checks the other.
#[tokio::test]
#[allow(clippy::too_many_lines, reason = "one step for each kind of change")]
async fn many_rooms_are_told_what_few_are() {
    for sliding in [false, true] {
        let harness = Harness::new();
        let alice = harness.register("alice").await;
        let bob = harness.register("bob").await;
        let eve = harness.register("eve").await;
        let many = harness.register("many").await;
        let few = harness.register("few").await;
        let both = [&many, &few];
        for _ in 0..30 {
            harness.room(&many, &[]).await;
        }
        let shared = harness.room(&bob, &both).await;
        let second = harness.room(&bob, &[&eve]).await;
        let third = harness.room(&bob, &[]).await;
        let elsewhere = harness.room(&alice, &[]).await;
        let state =
            |room: &str, kind: &str| format!("/_matrix/client/v3/rooms/{room}/state/{kind}/");
        harness
            .call(
                "PUT",
                &state(&third, "m.room.join_rules"),
                &bob.token,
                &json!({ "join_rule": "knock" }),
            )
            .await;
        let mut first = harness.say(&shared, &bob, "first").await;
        let mut clients = [
            Client::new(&harness, &many, sliding).await,
            Client::new(&harness, &few, sliding).await,
        ];
        let act = async |verb: &str, room: &str, user: &User, body: Value| {
            let path = format!("/_matrix/client/v3/rooms/{room}/{verb}");
            harness.call("POST", &path, &user.token, &body).await;
        };
        for (step, told) in [
            ("message", true),
            ("topic", true),
            ("typing", true),
            ("receipt", true),
            ("own receipt", true),
            ("room account data", true),
            ("global account data", true),
            ("to-device", true),
            ("device list", true),
            ("somebody joins", true),
            ("somebody leaves", true),
            ("invite", true),
            ("join", true),
            ("message there", true),
            ("kick", true),
            ("message after the kick", false),
            ("second invite", true),
            ("invite refused", true),
            ("knock", true),
            ("knock refused", true),
            ("many messages", true),
            ("leave", true),
            ("message after the leave", false),
            ("nothing", false),
        ] {
            let tag = step.replace(' ', "-");
            harness.say(&elsewhere, &alice, &format!("x-{tag}")).await;
            match step {
                "message" => {
                    first = harness.say(&shared, &bob, "hello").await;
                }
                "topic" => {
                    let body = json!({ "topic": "news" });
                    let path = state(&shared, "m.room.topic");
                    harness.call("PUT", &path, &bob.token, &body).await;
                }
                "typing" => harness.typing(&shared, &bob, true).await,
                "receipt" => {
                    harness.typing(&shared, &bob, false).await;
                    harness.read(&shared, &bob, &first).await;
                }
                "device list" => {
                    let body = json!({ "device_keys": {
                        "user_id": bob.id,
                        "device_id": bob.device,
                        "algorithms": ["m.olm.v1.curve25519-aes-sha2"],
                        "keys": { format!("ed25519:{}", bob.device): "key" },
                        "signatures": {},
                    }});
                    let path = "/_matrix/client/v3/keys/upload";
                    harness.call("POST", path, &bob.token, &body).await;
                }
                "somebody joins" => harness.join(&shared, &alice).await,
                "somebody leaves" => act("leave", &shared, &alice, json!({})).await,
                "message there" | "message after the kick" => {
                    harness.say(&second, &bob, &tag).await;
                }
                "message after the leave" => {
                    harness.say(&shared, &bob, &tag).await;
                }
                "many messages" => {
                    for index in 0..30 {
                        harness.say(&shared, &bob, &format!("run-{index}")).await;
                    }
                }
                "nothing" => {}
                _ => {
                    for user in both {
                        let whom = json!({ "user_id": user.id });
                        match step {
                            "own receipt" => harness.read(&shared, user, &first).await,
                            "room account data" | "global account data" => {
                                let of = if step == "room account data" {
                                    format!("/rooms/{shared}")
                                } else {
                                    String::new()
                                };
                                let path = format!(
                                    "/_matrix/client/v3/user/{}{of}/account_data/org.x",
                                    user.id
                                );
                                let body = json!({ "a": 1 });
                                harness.call("PUT", &path, &user.token, &body).await;
                            }
                            "to-device" => {
                                let path = format!(
                                    "/_matrix/client/v3/sendToDevice/org.direct/{}",
                                    user.device
                                );
                                let body = json!({
                                    "messages": { &user.id: { &user.device: { "a": 1 } } }
                                });
                                harness.call("PUT", &path, &bob.token, &body).await;
                            }
                            "invite" | "second invite" => act("invite", &second, &bob, whom).await,
                            "join" => harness.join(&second, user).await,
                            "kick" => act("kick", &second, &bob, whom).await,
                            "invite refused" => act("leave", &second, user, json!({})).await,
                            "knock" => {
                                let path = format!("/_matrix/client/v3/knock/{third}");
                                harness.call("POST", &path, &user.token, &json!({})).await;
                            }
                            "knock refused" => act("kick", &third, &bob, whom).await,
                            "leave" => act("leave", &shared, user, json!({})).await,
                            other => unreachable!("{other}"),
                        }
                    }
                }
            }
            let mut answers = Vec::new();
            for (client, user) in clients.iter_mut().zip(both) {
                answers.push(told_of(&client.sync(0).await, user));
            }
            assert_eq!(
                answers[0], answers[1],
                "sliding {sliding}, {step}: in many rooms, and in few"
            );
            // The list of a sliding sync does not show knocks.
            let listed = !(sliding && step.starts_with("knock"));
            // The sliding extension repeats a message until the client hands
            // its own token back, which this one never does.
            let news = answers[0]
                .iter()
                .any(|line| step == "to-device" || !line.contains("to_device"));
            assert_eq!(
                news,
                told && listed,
                "sliding {sliding}, {step}: {answers:?}"
            );
        }
    }
}

/// What a sync tells `user`, in a form two users' answers can be compared
/// in: one line for each room, section and kind of event, and each name in
/// the device lists, without what differs from user to user.
fn told_of(answer: &Value, user: &User) -> std::collections::BTreeSet<String> {
    fn walk(at: &str, value: &Value, out: &mut std::collections::BTreeSet<String>) {
        // In every answer, or a measure of the user and not news.
        if [
            "_count",
            "_types",
            "pos",
            "next_batch",
            "prev_batch",
            "/lists",
            // Each of the two is told when the other came online.
            "/presence",
            "bump_stamp",
        ]
        .iter()
        .any(|ending| at.ends_with(ending))
            && !at.contains("unread")
        {
            return;
        }
        match value {
            Value::Object(object) if object.contains_key("type") => {
                let content = &value["content"];
                out.insert(format!(
                    "{at} {} {} {}",
                    value["type"], content["membership"], content["body"]
                ));
            }
            Value::Object(object) => {
                for (key, value) in object {
                    walk(&format!("{at}/{key}"), value, out);
                }
            }
            Value::Array(list) => {
                for value in list {
                    walk(at, value, out);
                }
            }
            Value::Null => {}
            // The two leave one after the other, and who goes second is out
            // of a room that the first was no longer in.
            Value::String(name) if at.ends_with("/left") && name.starts_with("@other") => {}
            plain => {
                out.insert(format!("{at} {plain}"));
            }
        }
    }
    let mut out = std::collections::BTreeSet::new();
    let text = answer
        .to_string()
        .replace(&user.id, "@me:example.org")
        .replace("@many:example.org", "@other:example.org")
        .replace("@few:example.org", "@other:example.org");
    walk("", &serde_json::from_str(&text).unwrap(), &mut out);
    out
}

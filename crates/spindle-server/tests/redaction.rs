//! Redaction under the room's own algorithm: the v1–v10 top-level target, and
//! room version 11's (MSC3820) MSC2174 `content.redacts` target.
//!
//! Two things this file is really about.
//!
//! **The algorithm is ruma's.** Which keys survive a redaction is spec-defined
//! and version-dependent, so a second implementation is a second thing to keep
//! in step with the spec — the same argument `docs/divergence.md` §3 makes for
//! the auth rules. What is ours is when it runs and what is stored after.
//!
//! **Rewriting the stored event does not break anything.** A v11 event ID is
//! the reference hash of the *redacted* form, and `ChainHash::extend` covers
//! the event ID — so redacting changes neither the ID nor the chain. That is
//! the property asserted at the bottom, and the same one that lets an admin
//! purge event bodies without destroying the integrity construction (#83).

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use spindle_store::FjallStore;
use tempfile::TempDir;
use tower::ServiceExt;

struct Harness {
    _dir: TempDir,
    app: axum::Router,
}

impl Harness {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let store = Arc::new(FjallStore::open(dir.path()).unwrap());
        let config = spindle_server::Config::parse(
            "[server]\nname = \"example.org\"\n\n[ratelimit]\nenabled = false\n",
        )
        .unwrap();
        let app = spindle_server::app(config, store).expect("a signing key is established");
        Self { _dir: dir, app }
    }

    async fn call(&self, request: Request<Body>) -> (StatusCode, Value) {
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn register(&self, username: &str) -> String {
        let (status, body) = self
            .call(
                Request::builder()
                    .method("POST")
                    .uri("/_matrix/client/v3/register")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "username": username,
                            "password": "hunter2",
                            "auth": { "type": "m.login.dummy", "session": "register" },
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["access_token"].as_str().unwrap().to_owned()
    }

    async fn post(&self, path: &str, token: &str, payload: &Value) -> (StatusCode, Value) {
        self.call(
            Request::builder()
                .method("POST")
                .uri(path)
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(payload.to_string()))
                .unwrap(),
        )
        .await
    }

    async fn put(&self, path: &str, token: &str, payload: &Value) -> (StatusCode, Value) {
        self.call(
            Request::builder()
                .method("PUT")
                .uri(path)
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(payload.to_string()))
                .unwrap(),
        )
        .await
    }

    async fn get(&self, path: &str, token: &str) -> (StatusCode, Value) {
        self.call(
            Request::builder()
                .uri(path)
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
    }

    async fn room(&self, token: &str) -> String {
        self.room_at_version(token, None).await
    }

    async fn room_at_version(&self, token: &str, version: Option<&str>) -> String {
        let mut request = json!({});
        if let Some(version) = version {
            request["room_version"] = json!(version);
        }
        let (_, created) = self
            .post("/_matrix/client/v3/createRoom", token, &request)
            .await;
        created["room_id"].as_str().unwrap().to_owned()
    }

    async fn say(&self, room: &str, token: &str, text: &str, txn: &str) -> String {
        let (status, body) = self
            .put(
                &format!("/_matrix/client/v3/rooms/{room}/send/m.room.message/{txn}"),
                token,
                &json!({ "msgtype": "m.text", "body": text }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["event_id"].as_str().unwrap().to_owned()
    }
}

#[tokio::test]
async fn redacting_strips_the_content_and_leaves_the_event() {
    let harness = Harness::new();
    let token = harness.register("alice").await;
    let room = harness.room(&token).await;
    let target = harness.say(&room, &token, "regrettable", "t1").await;

    let (status, body) = harness
        .put(
            &format!("/_matrix/client/v3/rooms/{room}/redact/{target}/r1"),
            &token,
            &json!({ "reason": "spam" }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let redaction = body["event_id"].as_str().unwrap().to_owned();

    let (status, event) = harness
        .get(
            &format!("/_matrix/client/v3/rooms/{room}/event/{target}"),
            &token,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{event}");

    // The content is gone.
    assert_eq!(event["content"], json!({}), "content survived: {event}");
    assert!(
        !serde_json::to_string(&event)
            .unwrap()
            .contains("regrettable"),
        "the redacted text is still in the stored event: {event}"
    );

    // The event is not: type, sender, room and the ID all remain, because a
    // client has to render a tombstone in the timeline rather than a hole.
    assert_eq!(event["type"], "m.room.message");
    assert_eq!(event["sender"], "@alice:example.org");
    assert_eq!(event["room_id"], room);
    assert_eq!(event["event_id"], target);

    // And why, which lives in `unsigned` -- not covered by the event ID, so
    // saying why cannot change what the event is.
    assert_eq!(event["unsigned"]["redacted_because"]["event_id"], redaction);
}

/// The property that makes rewriting the stored event safe: a v11 event ID is
/// the reference hash of the **redacted** form, so redacting does not change
/// it — and `ChainHash::extend` covers the ID, so the log chain is untouched.
#[tokio::test]
async fn a_redaction_changes_neither_the_event_id_nor_the_events_around_it() {
    let harness = Harness::new();
    let token = harness.register("alice").await;
    let room = harness.room(&token).await;

    let before = harness.say(&room, &token, "before", "t1").await;
    let target = harness.say(&room, &token, "doomed", "t2").await;
    let after = harness.say(&room, &token, "after", "t3").await;

    let ids = |body: &Value| -> Vec<String> {
        body["chunk"]
            .as_array()
            .unwrap()
            .iter()
            .map(|event| event["event_id"].as_str().unwrap().to_owned())
            .collect()
    };
    let (_, timeline_before) = harness
        .get(
            &format!("/_matrix/client/v3/rooms/{room}/messages?limit=100"),
            &token,
        )
        .await;
    let ids_before = ids(&timeline_before);

    harness
        .put(
            &format!("/_matrix/client/v3/rooms/{room}/redact/{target}/r1"),
            &token,
            &json!({}),
        )
        .await;

    let (_, timeline_after) = harness
        .get(
            &format!("/_matrix/client/v3/rooms/{room}/messages?limit=100"),
            &token,
        )
        .await;
    let ids_after = ids(&timeline_after);

    // Same events, same order, same IDs -- plus the redaction itself at the
    // head. The redacted event keeps its identity.
    assert_eq!(
        ids_after[1..],
        ids_before[..],
        "redaction disturbed the timeline"
    );
    assert!(ids_after.contains(&target), "the redacted event vanished");
    assert!(ids_after.contains(&before) && ids_after.contains(&after));

    // Neighbours are untouched.
    for (id, text) in [(&before, "before"), (&after, "after")] {
        let (_, event) = harness
            .get(
                &format!("/_matrix/client/v3/rooms/{room}/event/{id}"),
                &token,
            )
            .await;
        assert_eq!(event["content"]["body"], text, "{event}");
    }
}

#[tokio::test]
async fn a_stranger_cannot_redact_and_an_unknown_event_cannot_be_redacted() {
    let harness = Harness::new();
    let alice = harness.register("alice").await;
    let bob = harness.register("bob").await;
    let room = harness.room(&alice).await;
    let target = harness.say(&room, &alice, "mine", "t1").await;

    // Bob is not in the room. The refusal is ruma's rules, not a check written
    // for this endpoint.
    let (status, body) = harness
        .put(
            &format!("/_matrix/client/v3/rooms/{room}/redact/{target}/r1"),
            &bob,
            &json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    // And the event survived that attempt.
    let (_, event) = harness
        .get(
            &format!("/_matrix/client/v3/rooms/{room}/event/{target}"),
            &alice,
        )
        .await;
    assert_eq!(event["content"]["body"], "mine", "{event}");

    // Redacting something this room does not have would mint an event that
    // refers to nothing -- and federate that nothing to every peer.
    for absent in ["$nonsense", "$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"] {
        let (status, body) = harness
            .put(
                &format!("/_matrix/client/v3/rooms/{room}/redact/{absent}/r2"),
                &alice,
                &json!({}),
            )
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{absent}: {body}");
    }

    // The status code alone does not establish that. Without the check up
    // front, the redaction is appended and signed *first* and only then fails
    // on the missing body -- same 404, but the room is left holding a
    // redaction event pointing at nothing. So count the room, not the reply:
    // the six events `createRoom` emits (its default preset is
    // `private_chat`), plus alice's one message, and no redaction at all.
    let (_, timeline) = harness
        .get(
            &format!("/_matrix/client/v3/rooms/{room}/messages?limit=100"),
            &alice,
        )
        .await;
    let events = timeline["chunk"].as_array().unwrap();
    assert!(
        events
            .iter()
            .all(|event| event["type"] != "m.room.redaction"),
        "a refused redaction was appended anyway: {timeline}"
    );
    assert_eq!(events.len(), 7, "{timeline}");
}

/// Room v11 carries the target in `content.redacts` (MSC2174), not at the top
/// level as v1–v10 did. A peer reading the old location finds nothing.
#[tokio::test]
async fn the_redaction_names_its_target_where_room_v11_puts_it() {
    let harness = Harness::new();
    let token = harness.register("alice").await;
    let room = harness.room(&token).await;
    let target = harness.say(&room, &token, "doomed", "t1").await;

    let (_, body) = harness
        .put(
            &format!("/_matrix/client/v3/rooms/{room}/redact/{target}/r1"),
            &token,
            &json!({ "reason": "off topic" }),
        )
        .await;
    let redaction = body["event_id"].as_str().unwrap().to_owned();

    let (_, event) = harness
        .get(
            &format!("/_matrix/client/v3/rooms/{room}/event/{redaction}"),
            &token,
        )
        .await;
    assert_eq!(event["type"], "m.room.redaction");
    assert_eq!(event["content"]["redacts"], target, "{event}");
    assert_eq!(event["content"]["reason"], "off topic");
    assert!(
        event["redacts"].is_null(),
        "the v1-v10 top-level `redacts` is set on a v11 event: {event}"
    );
}

/// Version 10 predates MSC2174: putting the target in content would produce
/// a signed event that v10 peers cannot apply.
#[tokio::test]
async fn a_v10_redaction_names_its_target_at_the_top_level() {
    let harness = Harness::new();
    let token = harness.register("alice").await;
    let room = harness.room_at_version(&token, Some("10")).await;
    let target = harness.say(&room, &token, "doomed", "t1").await;

    let (status, body) = harness
        .put(
            &format!("/_matrix/client/v3/rooms/{room}/redact/{target}/r1"),
            &token,
            &json!({ "reason": "off topic" }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let redaction = body["event_id"].as_str().unwrap();
    let (status, event) = harness
        .get(
            &format!("/_matrix/client/v3/rooms/{room}/event/{redaction}"),
            &token,
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{event}");
    assert_eq!(event["redacts"], target, "{event}");
    assert_eq!(event["content"]["reason"], "off topic", "{event}");
    assert!(event["content"]["redacts"].is_null(), "{event}");
}

/// State survives redaction as state: the entry still points at the event, and
/// the room still has a topic slot even though its content is gone. A redacted
/// state event that vanished from state would silently un-set the room's name,
/// topic or join rules.
#[tokio::test]
async fn redacting_a_state_event_leaves_the_state_entry_in_place() {
    let harness = Harness::new();
    let token = harness.register("alice").await;
    let room = harness.room(&token).await;

    let (status, body) = harness
        .put(
            &format!("/_matrix/client/v3/rooms/{room}/state/m.room.topic"),
            &token,
            &json!({ "topic": "a topic" }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let topic_event = body["event_id"].as_str().unwrap().to_owned();

    harness
        .put(
            &format!("/_matrix/client/v3/rooms/{room}/redact/{topic_event}/r1"),
            &token,
            &json!({}),
        )
        .await;

    let (status, state) = harness
        .get(&format!("/_matrix/client/v3/rooms/{room}/state"), &token)
        .await;
    assert_eq!(status, StatusCode::OK, "{state}");
    let topic = state
        .as_array()
        .unwrap()
        .iter()
        .find(|event| event["type"] == "m.room.topic")
        .expect("the topic state entry disappeared");
    assert_eq!(topic["event_id"], topic_event);
    assert_eq!(topic["content"], json!({}), "{topic}");
}

impl Harness {
    /// A public room alice created and bob joined; both tokens.
    async fn shared_room(&self) -> (String, String, String, String) {
        let alice = self.register("alice").await;
        let bob = self.register("bob").await;
        let (_, created) = self
            .post(
                "/_matrix/client/v3/createRoom",
                &alice,
                &json!({ "preset": "public_chat" }),
            )
            .await;
        let room = created["room_id"].as_str().unwrap().to_owned();
        let (status, body) = self
            .post(&format!("/_matrix/client/v3/join/{room}"), &bob, &json!({}))
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let bob_id = "@bob:example.org".to_owned();
        (room, alice, bob, bob_id)
    }

    async fn event_body(&self, room: &str, token: &str, event: &str) -> Value {
        self.get(
            &format!("/_matrix/client/v3/rooms/{room}/event/{event}"),
            token,
        )
        .await
        .1
    }

    async fn redaction_count(&self, room: &str, token: &str) -> usize {
        let (_, timeline) = self
            .get(
                &format!("/_matrix/client/v3/rooms/{room}/messages?dir=b&limit=100"),
                token,
            )
            .await;
        timeline["chunk"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|event| event["type"] == "m.room.redaction")
            .count()
    }
}

/// Room v3 and later let any member *send* a redaction, so the rules alone do
/// not stop a member with no power from stripping someone else's event. The
/// refusal must come before anything is stored.
#[tokio::test]
async fn a_member_without_power_cannot_redact_another_members_event() {
    let harness = Harness::new();
    let (room, alice, bob, _) = harness.shared_room().await;
    let target = harness.say(&room, &alice, "alice's words", "t1").await;

    let (status, body) = harness
        .put(
            &format!("/_matrix/client/v3/rooms/{room}/redact/{target}/r1"),
            &bob,
            &json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["errcode"], "M_FORBIDDEN", "{body}");

    let event = harness.event_body(&room, &alice, &target).await;
    assert_eq!(event["content"]["body"], "alice's words", "{event}");
    assert_eq!(
        harness.redaction_count(&room, &alice).await,
        0,
        "a refused redaction was stored"
    );
}

/// Redacting a state event is the same rule: a member without power cannot
/// blank the room name.
#[tokio::test]
async fn a_member_without_power_cannot_redact_a_state_event() {
    let harness = Harness::new();
    let (room, alice, bob, _) = harness.shared_room().await;
    let (status, body) = harness
        .put(
            &format!("/_matrix/client/v3/rooms/{room}/state/m.room.name"),
            &alice,
            &json!({ "name": "the name" }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let name_event = body["event_id"].as_str().unwrap().to_owned();

    let (status, body) = harness
        .put(
            &format!("/_matrix/client/v3/rooms/{room}/redact/{name_event}/r1"),
            &bob,
            &json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    let event = harness.event_body(&room, &alice, &name_event).await;
    assert_eq!(event["content"]["name"], "the name", "{event}");
    assert_eq!(harness.redaction_count(&room, &alice).await, 0);
}

#[tokio::test]
async fn a_member_can_redact_their_own_event() {
    let harness = Harness::new();
    let (room, _alice, bob, _) = harness.shared_room().await;
    let target = harness.say(&room, &bob, "bob's words", "t1").await;

    let (status, body) = harness
        .put(
            &format!("/_matrix/client/v3/rooms/{room}/redact/{target}/r1"),
            &bob,
            &json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let event = harness.event_body(&room, &bob, &target).await;
    assert_eq!(event["content"], json!({}), "{event}");
}

/// A member whose power reaches the room's `redact` level may redact others'
/// events.
#[tokio::test]
async fn a_moderator_can_redact_another_members_event() {
    let harness = Harness::new();
    let (room, alice, bob, bob_id) = harness.shared_room().await;
    let target = harness.say(&room, &alice, "alice's words", "t1").await;

    let (_, mut levels) = harness
        .get(
            &format!("/_matrix/client/v3/rooms/{room}/state/m.room.power_levels"),
            &alice,
        )
        .await;
    let needed = levels["redact"].as_i64().unwrap_or(50);
    levels["users"][&bob_id] = json!(needed);
    let (status, body) = harness
        .put(
            &format!("/_matrix/client/v3/rooms/{room}/state/m.room.power_levels"),
            &alice,
            &levels,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (status, body) = harness
        .put(
            &format!("/_matrix/client/v3/rooms/{room}/redact/{target}/r1"),
            &bob,
            &json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let event = harness.event_body(&room, &alice, &target).await;
    assert_eq!(event["content"], json!({}), "{event}");
}

/// A room's version is read from its create event, and before room version
/// 11 a redaction keeps only `creator` of that event's content. A redaction
/// of the create event therefore leaves the stored event as it is: a server
/// started over the same store would otherwise read the room as version 1
/// and build its next event by the wrong rules.
#[tokio::test]
async fn redacting_the_create_event_of_a_v10_room_keeps_the_room_version() {
    let dir = TempDir::new().unwrap();
    let store = Arc::new(FjallStore::open(dir.path()).unwrap());
    let server = |store: Arc<FjallStore>| Harness {
        _dir: TempDir::new().unwrap(),
        app: spindle_server::app(
            spindle_server::Config::parse(
                "[server]\nname = \"example.org\"\n\n[ratelimit]\nenabled = false\n",
            )
            .unwrap(),
            store,
        )
        .expect("a signing key is established"),
    };
    let create_path = |room: &str| format!("/_matrix/client/v3/rooms/{room}/state/m.room.create");

    let (room, alice) = {
        let harness = server(Arc::clone(&store));
        let alice = harness.register("alice").await;
        let bob = harness.register("bob").await;
        let (status, created) = harness
            .post(
                "/_matrix/client/v3/createRoom",
                &alice,
                &json!({ "preset": "public_chat", "room_version": "10" }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{created}");
        let room = created["room_id"].as_str().unwrap().to_owned();
        let (status, body) = harness
            .post(&format!("/_matrix/client/v3/join/{room}"), &bob, &json!({}))
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");

        // Bob is a moderator: he holds the `redact` level and no more.
        let levels_path = format!("/_matrix/client/v3/rooms/{room}/state/m.room.power_levels");
        let (_, mut levels) = harness.get(&levels_path, &alice).await;
        levels["users"]["@bob:example.org"] = json!(levels["redact"].as_i64().unwrap_or(50));
        let (status, body) = harness.put(&levels_path, &alice, &levels).await;
        assert_eq!(status, StatusCode::OK, "{body}");

        let (_, state) = harness
            .get(&format!("/_matrix/client/v3/rooms/{room}/state"), &alice)
            .await;
        let create = state
            .as_array()
            .unwrap()
            .iter()
            .find(|event| event["type"] == "m.room.create")
            .expect("the room has a create event")["event_id"]
            .as_str()
            .unwrap()
            .to_owned();
        harness
            .put(
                &format!("/_matrix/client/v3/rooms/{room}/redact/{create}/r1"),
                &bob,
                &json!({}),
            )
            .await;
        let (status, content) = harness.get(&create_path(&room), &alice).await;
        assert_eq!(status, StatusCode::OK, "{content}");
        assert_eq!(content["room_version"], "10", "{content}");
        (room, alice)
    };

    let harness = server(store);
    let (status, content) = harness.get(&create_path(&room), &alice).await;
    assert_eq!(status, StatusCode::OK, "{content}");
    assert_eq!(content["room_version"], "10", "{content}");
    // A version 10 event ID is a hash; a version 1 ID names the server.
    let sent = harness.say(&room, &alice, "after the restart", "t2").await;
    assert!(!sent.contains(':'), "{sent}");
}

/// MSC4169: `/send/m.room.redaction` takes the target in `content.redacts`
/// for every room version, so one client code path works on v10 and v11.
#[tokio::test]
async fn msc4169_send_redaction_redacts_in_v10_and_v11_rooms() {
    let harness = Harness::new();
    let token = harness.register("alice").await;
    for (version, txn) in [("10", "a"), ("11", "b")] {
        let room = harness.room_at_version(&token, Some(version)).await;
        // A transaction id is scoped to the device, not the room, so each
        // room needs its own or the second `say` replays the first room's event.
        let say_txn = format!("say-{txn}");
        let target = harness.say(&room, &token, "doomed", &say_txn).await;
        let path = format!("/_matrix/client/v3/rooms/{room}/send/m.room.redaction/{txn}");
        let content = json!({ "redacts": target, "reason": "off topic" });

        let (status, body) = harness.put(&path, &token, &content).await;
        assert_eq!(status, StatusCode::OK, "v{version}: {body}");
        let redaction = body["event_id"].as_str().unwrap().to_owned();

        // A retried transaction answers with the same event.
        let (_, again) = harness.put(&path, &token, &content).await;
        assert_eq!(again["event_id"], redaction, "v{version}");

        let (_, event) = harness
            .get(
                &format!("/_matrix/client/v3/rooms/{room}/event/{target}"),
                &token,
            )
            .await;
        assert_eq!(event["content"], json!({}), "v{version}: {event}");

        let (_, stored) = harness
            .get(
                &format!("/_matrix/client/v3/rooms/{room}/event/{redaction}"),
                &token,
            )
            .await;
        if version == "10" {
            assert_eq!(stored["redacts"], target, "{stored}");
        } else {
            assert_eq!(stored["content"]["redacts"], target, "{stored}");
        }
    }
}

#[tokio::test]
async fn msc4169_send_redaction_without_a_target_is_refused() {
    let harness = Harness::new();
    let token = harness.register("alice").await;
    let room = harness.room(&token).await;
    let (status, body) = harness
        .put(
            &format!("/_matrix/client/v3/rooms/{room}/send/m.room.redaction/x"),
            &token,
            &json!({ "reason": "no target" }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
}

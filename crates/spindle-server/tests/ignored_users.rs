//! `m.ignored_user_list`: what an ignored user sends does not reach the
//! user who ignores them, except as room state.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use spindle_store::FjallStore;
use tempfile::TempDir;
use tower::ServiceExt;

const TROLL: &str = "@troll:example.org";

struct Harness {
    _dir: TempDir,
    app: axum::Router,
}

impl Harness {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let store = Arc::new(FjallStore::open(dir.path()).unwrap());
        let config = spindle_server::Config::parse(
            "[server]\nname = \"example.org\"\n[ratelimit]\nenabled = false\n",
        )
        .unwrap();
        let app = spindle_server::app(config, store).unwrap();
        Self { _dir: dir, app }
    }

    async fn ok(&self, method: &str, uri: &str, token: &str, body: &Value) -> Value {
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json");
        if !token.is_empty() {
            request = request.header("authorization", format!("Bearer {token}"));
        }
        let body = if method == "GET" {
            Body::empty()
        } else {
            Body::from(body.to_string())
        };
        let response = self
            .app
            .clone()
            .oneshot(request.body(body).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        assert_eq!(status, StatusCode::OK, "{method} {uri}: {body}");
        body
    }

    async fn get(&self, uri: &str, token: &str) -> Value {
        self.ok("GET", uri, token, &Value::Null).await
    }

    async fn register(&self, username: &str) -> String {
        self.ok(
            "POST",
            "/_matrix/client/v3/register",
            "",
            &json!({
                "username": username,
                "password": "hunter2",
                "auth": { "type": "m.login.dummy", "session": "register" },
            }),
        )
        .await["access_token"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    async fn say(&self, room: &str, token: &str, text: &str) -> String {
        self.send(
            room,
            token,
            text,
            &json!({ "msgtype": "m.text", "body": text }),
        )
        .await
    }

    async fn send(&self, room: &str, token: &str, txn: &str, content: &Value) -> String {
        self.ok(
            "PUT",
            &format!("/_matrix/client/v3/rooms/{room}/send/m.room.message/{txn}"),
            token,
            content,
        )
        .await["event_id"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    async fn ignore(&self, token: &str, users: &[&str]) {
        let list: serde_json::Map<String, Value> = users
            .iter()
            .map(|user| ((*user).to_owned(), json!({})))
            .collect();
        self.ok(
            "PUT",
            "/_matrix/client/v3/user/@alice:example.org/account_data/m.ignored_user_list",
            token,
            &json!({ "ignored_users": list }),
        )
        .await;
    }

    /// Alice, the troll and Bob, all in one room.
    async fn room_of_three(&self) -> (String, String, String, String) {
        let alice = self.register("alice").await;
        let troll = self.register("troll").await;
        let bob = self.register("bob").await;
        let room = self
            .ok(
                "POST",
                "/_matrix/client/v3/createRoom",
                &alice,
                &json!({
                    "preset": "public_chat",
                    "power_level_content_override": { "state_default": 0 },
                }),
            )
            .await["room_id"]
            .as_str()
            .unwrap()
            .to_owned();
        for token in [&troll, &bob] {
            let uri = format!("/_matrix/client/v3/rooms/{room}/join");
            self.ok("POST", &uri, token, &json!({})).await;
        }
        (alice, troll, bob, room)
    }
}

#[tokio::test]
async fn an_ignored_users_messages_are_not_served() {
    let h = Harness::new();
    let (alice, troll, bob, room) = h.room_of_three().await;
    h.ignore(&alice, &[TROLL]).await;
    let since = h.get("/_matrix/client/v3/sync", &alice).await["next_batch"]
        .as_str()
        .unwrap()
        .to_owned();
    h.say(&room, &troll, "trolling-one").await;
    let anchor = h.say(&room, &bob, "hello").await;
    h.say(&room, &troll, "trolling-two").await;
    let topic = format!("/_matrix/client/v3/rooms/{room}/state/m.room.topic");
    h.ok("PUT", &topic, &troll, &json!({ "topic": "set-by-troll" }))
        .await;

    let sliding = json!({ "lists": { "all": {
        "ranges": [[0, 9]], "timeline_limit": 10, "required_state": [],
    } } });
    let search = json!({ "search_categories": { "room_events": { "search_term": "trolling" } } });
    let room_uri = format!("/_matrix/client/v3/rooms/{room}");
    let answers = [
        h.get(&format!("/_matrix/client/v3/sync?since={since}"), &alice)
            .await,
        h.get("/_matrix/client/v3/sync", &alice).await,
        h.get(&format!("{room_uri}/messages?dir=b&limit=50"), &alice)
            .await,
        h.get(&format!("{room_uri}/context/{anchor}"), &alice).await,
        h.ok(
            "POST",
            "/_matrix/client/unstable/org.matrix.simplified_msc3575/sync",
            &alice,
            &sliding,
        )
        .await,
    ];
    for (n, answer) in answers.iter().enumerate() {
        let text = answer.to_string();
        assert!(!text.contains("trolling-"), "answer {n}: {text}");
        assert!(text.contains("hello"), "answer {n}: {text}");
        assert!(text.contains("set-by-troll"), "state stays, {n}: {text}");
    }
    let found = h
        .ok("POST", "/_matrix/client/v3/search", &alice, &search)
        .await;
    assert_eq!(found["search_categories"]["room_events"]["count"], 0);

    // Bob ignores nobody and the list is Alice's alone.
    let seen = h.get("/_matrix/client/v3/sync", &bob).await.to_string();
    assert!(seen.contains("trolling-two"), "{seen}");
    // Un-ignored, a fresh sync has them again.
    h.ignore(&alice, &[]).await;
    let seen = h.get("/_matrix/client/v3/sync", &alice).await.to_string();
    assert!(seen.contains("trolling-two"), "{seen}");
}

/// A message nobody is shown is no news and no badge: a long-poll that
/// answered for it would have nothing to say, and a count for it could not
/// be cleared by reading.
#[tokio::test]
async fn an_ignored_message_is_neither_news_nor_a_badge() {
    let h = Harness::new();
    let (alice, troll, bob, room) = h.room_of_three().await;
    let since = h.get("/_matrix/client/v3/sync", &alice).await["next_batch"]
        .as_str()
        .unwrap()
        .to_owned();
    h.say(&room, &troll, "trolling").await;
    h.say(&room, &bob, "hello").await;
    let count = |sync: Value| {
        sync["rooms"]["join"][&room]["unread_notifications"]["notification_count"].clone()
    };
    let uri = format!("/_matrix/client/v3/sync?since={since}");
    assert_eq!(count(h.get(&uri, &alice).await), 2);
    // The count is remembered between syncs, and the list changes it.
    h.ignore(&alice, &[TROLL]).await;
    let sync = h.get(&uri, &alice).await;
    let since = sync["next_batch"].as_str().unwrap().to_owned();
    assert_eq!(count(sync), 1);

    h.say(&room, &troll, "again").await;
    let sync = h
        .get(&format!("/_matrix/client/v3/sync?since={since}"), &alice)
        .await;
    assert!(sync["rooms"]["join"][&room].is_null(), "{sync}");
}

#[tokio::test]
async fn an_ignored_users_invite_and_sticky_event_are_withheld() {
    let h = Harness::new();
    let (alice, troll, _bob, room) = h.room_of_three().await;
    let sticky = format!(
        "/_matrix/client/v3/rooms/{room}/send/m.room.message/s?org.matrix.msc4354.sticky_duration_ms=600000"
    );
    h.ok(
        "PUT",
        &sticky,
        &troll,
        &json!({ "msgtype": "m.text", "body": "sticky-trolling" }),
    )
    .await;
    for n in 0..25 {
        h.say(&room, &alice, &format!("push-{n}")).await;
    }
    let invite = json!({ "invite": ["@alice:example.org"] });
    h.ok("POST", "/_matrix/client/v3/createRoom", &troll, &invite)
        .await;
    let sliding = json!({ "lists": { "all": {
        "ranges": [[0, 9]], "timeline_limit": 1, "required_state": [],
    } } });
    let uri = "/_matrix/client/unstable/org.matrix.simplified_msc3575/sync";

    let sync = h.get("/_matrix/client/v3/sync", &alice).await;
    assert_eq!(sync["rooms"]["invite"].as_object().unwrap().len(), 1);
    assert!(sync.to_string().contains("sticky-trolling"), "{sync}");
    let listed = h.ok("POST", uri, &alice, &sliding).await;
    assert_eq!(listed["lists"]["all"]["count"], 2, "{listed}");

    h.ignore(&alice, &[TROLL]).await;
    let sync = h.get("/_matrix/client/v3/sync", &alice).await;
    assert!(
        sync["rooms"]["invite"].as_object().unwrap().is_empty(),
        "{sync}"
    );
    assert!(!sync.to_string().contains("sticky-trolling"), "{sync}");
    let listed = h.ok("POST", uri, &alice, &sliding).await;
    assert_eq!(listed["lists"]["all"]["count"], 1, "{listed}");
}

/// "It does not include events sent by ignored users", of a thread's count,
/// and the latest event is the latest of the others.
#[tokio::test]
async fn an_ignored_user_is_left_out_of_a_thread_summary() {
    let h = Harness::new();
    let (alice, troll, bob, room) = h.room_of_three().await;
    let parent = h.say(&room, &alice, "root").await;
    for (token, body) in [(&bob, "useful"), (&troll, "trolling")] {
        let relation = json!({ "rel_type": "m.thread", "event_id": parent });
        h.send(
            &room,
            token,
            body,
            &json!({ "msgtype": "m.text", "body": body, "m.relates_to": relation }),
        )
        .await;
    }
    h.ignore(&alice, &[TROLL]).await;
    let uri = format!("/_matrix/client/v3/rooms/{room}/event/{parent}");
    let thread = &h.get(&uri, &alice).await["unsigned"]["m.relations"]["m.thread"];
    assert_eq!(thread["count"], 1, "{thread}");
    assert_eq!(thread["latest_event"]["content"]["body"], "useful");
    let relations = format!("/_matrix/client/v1/rooms/{room}/relations/{parent}");
    let relations = h.get(&relations, &alice).await;
    assert_eq!(relations["chunk"].as_array().unwrap().len(), 1);
}

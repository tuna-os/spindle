//! A read receipt that moves up takes events out of a reader's unread
//! tally; it does not make the server put the rest to their push rules
//! again. Counted in reads, not timed.
//!
//! What is kept must be what counting afresh would give. The second test
//! asks two servers over one store after every step: one that lives through
//! all of it, and one started for the question, which has no tally.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use spindle_store::FjallStore;
use tempfile::TempDir;
use tower::ServiceExt;

const V3: &str = "/_matrix/client/v3";

struct Harness {
    dir: TempDir,
    app: axum::Router,
    store: Arc<FjallStore>,
}

impl Harness {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let store = Arc::new(FjallStore::open(dir.path()).unwrap());
        let app = Self::serve(&dir, &store);
        Self { dir, app, store }
    }

    fn serve(dir: &TempDir, store: &Arc<FjallStore>) -> axum::Router {
        let config = spindle_server::Config::parse(&format!(
            "[server]\nname = \"example.org\"\n\n[ratelimit]\nenabled = false\n\n\
             [storage]\npath = \"{}\"\n",
            dir.path().display()
        ))
        .unwrap();
        spindle_server::app(config, Arc::clone(store)).unwrap()
    }

    async fn call(app: &axum::Router, method: &str, path: &str, token: &str, body: Value) -> Value {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("content-type", "application/json");
        if !token.is_empty() {
            request = request.header("authorization", format!("Bearer {token}"));
        }
        let response = app
            .clone()
            .oneshot(request.body(Body::from(body.to_string())).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 8 * 1024 * 1024)
            .await
            .unwrap();
        let answer: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        assert_eq!(status, StatusCode::OK, "{method} {path}: {answer}");
        answer
    }

    async fn post(&self, path: &str, token: &str, body: Value) -> Value {
        Self::call(&self.app, "POST", &format!("{V3}{path}"), token, body).await
    }

    async fn put(&self, path: &str, token: &str, body: Value) -> Value {
        Self::call(&self.app, "PUT", &format!("{V3}{path}"), token, body).await
    }

    async fn register(&self, username: &str) -> String {
        self.post(
            "/register",
            "",
            json!({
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

    async fn room(&self, owner: &str, others: &[&str]) -> String {
        let room = self
            .post("/createRoom", owner, json!({ "preset": "public_chat" }))
            .await["room_id"]
            .as_str()
            .unwrap()
            .to_owned();
        for other in others {
            self.post(&format!("/join/{room}"), other, json!({})).await;
        }
        room
    }

    async fn send(&self, room: &str, token: &str, txn: &str, content: Value) -> String {
        self.put(
            &format!("/rooms/{room}/send/m.room.message/{txn}"),
            token,
            content,
        )
        .await["event_id"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    async fn read(&self, room: &str, token: &str, event: &str, body: Value) {
        self.post(
            &format!("/rooms/{room}/receipt/m.read/{event}"),
            token,
            body,
        )
        .await;
    }

    /// Both forms of the reader's badge: whole, and split by thread.
    async fn badges(app: &axum::Router, token: &str, room: &str) -> Value {
        let mut out = Vec::new();
        for filter in [
            "",
            "?filter=%7B%22room%22:%7B%22timeline%22:%7B%22unread_thread_notifications%22:true%7D%7D%7D",
        ] {
            let sync =
                Self::call(app, "GET", &format!("{V3}/sync{filter}"), token, json!({})).await;
            let joined = &sync["rooms"]["join"][room];
            out.push(joined["unread_notifications"].clone());
            out.push(joined["unread_thread_notifications"].clone());
        }
        json!(out)
    }

    /// The badge as this server has it, checked against one that has just
    /// started and so counts from nothing.
    async fn checked(&self, token: &str, room: &str, step: &str) -> Value {
        let kept = Self::badges(&self.app, token, room).await;
        let fresh = Self::badges(&Self::serve(&self.dir, &self.store), token, room).await;
        assert_eq!(kept, fresh, "after {step}: kept, then counted afresh");
        kept
    }
}

fn text(body: &str) -> Value {
    json!({ "msgtype": "m.text", "body": body })
}

#[tokio::test]
async fn a_receipt_that_moves_up_does_not_score_the_backlog_again() {
    let mut measured = Vec::new();
    for backlog in [10usize, 200] {
        let harness = Harness::new();
        let alice = harness.register("alice").await;
        let bob = harness.register("bob").await;
        let room = harness.room(&alice, &[&bob]).await;
        let mut events = Vec::new();
        for n in 0..backlog {
            events.push(
                harness
                    .send(&room, &alice, &format!("m{n}"), text("hello"))
                    .await,
            );
        }
        let sync = |since: String| {
            let (app, bob) = (harness.app.clone(), bob.clone());
            async move {
                Harness::call(&app, "GET", &format!("{V3}/sync{since}"), &bob, json!({})).await
            }
        };
        let first = sync(String::new()).await;
        let since = first["next_batch"].as_str().unwrap().to_owned();
        harness.read(&room, &bob, &events[2], json!({})).await;
        harness.send(&room, &alice, "news", text("hello")).await;

        let before = harness.store.reads();
        let next = sync(format!("?since={since}")).await;
        measured.push(harness.store.reads() - before);
        assert_eq!(
            next["rooms"]["join"][&room]["unread_notifications"]["notification_count"],
            backlog - 3 + 1
        );
    }
    assert_eq!(
        measured[0], measured[1],
        "a sync after a receipt read {} rows behind 10 messages and {} behind 200",
        measured[0], measured[1]
    );
}

/// Every way a kept score can go wrong, one after another.
#[tokio::test]
#[allow(clippy::too_many_lines, reason = "one story, in order")]
async fn a_kept_tally_is_what_counting_afresh_gives() {
    let harness = Harness::new();
    let alice = harness.register("alice").await;
    let bob = harness.register("bob").await;
    let carol = harness.register("carol").await;
    let room = harness.room(&alice, &[&bob]).await;
    // A rule on the reader's display name, and one on the room's size.
    for (id, conditions) in [
        ("named", json!([{ "kind": "contains_display_name" }])),
        (
            "small",
            json!([
                { "kind": "room_member_count", "is": "2" },
                { "kind": "event_match", "key": "content.body", "pattern": "lunch" },
            ]),
        ),
    ] {
        harness
            .put(
                &format!("/pushrules/global/override/{id}"),
                &bob,
                json!({
                    "conditions": conditions,
                    "actions": ["notify", { "set_tweak": "highlight" }],
                }),
            )
            .await;
    }

    let thread = harness.send(&room, &alice, "root", text("a thread")).await;
    let mut events = Vec::new();
    for n in 0..40 {
        let mut content = text(["hello", "lunch", "hi Robert", "@room come"][n % 4]);
        if n % 5 == 0 {
            content["m.mentions"] = json!({ "user_ids": ["@bob:example.org"] });
        }
        if n % 4 == 3 {
            content["m.mentions"] = json!({ "room": true });
        }
        if n % 3 == 0 {
            content["m.relates_to"] = json!({ "rel_type": "m.thread", "event_id": thread });
        }
        let sender = if n % 7 == 6 { &bob } else { &alice };
        events.push(harness.send(&room, sender, &format!("m{n}"), content).await);
    }
    let check = |step: &'static str| harness.checked(&bob, &room, step);
    let mut seen = vec![check("the first count").await];

    harness.read(&room, &bob, &events[3], json!({})).await;
    seen.push(check("a receipt").await);
    harness.read(&room, &bob, &events[1], json!({})).await;
    seen.push(check("a receipt that moved back").await);
    harness.read(&room, &bob, &events[4], json!({})).await;
    seen.push(check("a receipt past it again").await);
    harness
        .read(&room, &bob, &events[12], json!({ "thread_id": thread }))
        .await;
    seen.push(check("a receipt in a thread").await);

    // Redacted: a mention in the thread, and a plain one twice.
    for (n, target) in [(0, 15), (1, 20), (2, 20)] {
        harness
            .put(
                &format!("/rooms/{room}/redact/{}/r{n}", events[target]),
                &alice,
                json!({}),
            )
            .await;
    }
    seen.push(check("redactions").await);
    harness.read(&room, &bob, &events[5], json!({})).await;
    seen.push(check("a receipt after redactions").await);

    // What the rules read of the room and of the reader.
    harness
        .post(&format!("/join/{room}"), &carol, json!({}))
        .await;
    harness.send(&room, &carol, "c", text("lunch")).await;
    let mut to_all = text("@room come");
    to_all["m.mentions"] = json!({ "room": true });
    harness.send(&room, &carol, "all", to_all).await;
    harness.read(&room, &bob, &events[7], json!({})).await;
    seen.push(check("a third member").await);
    harness
        .put(
            "/profile/@bob:example.org/displayname",
            &bob,
            json!({ "displayname": "Robert" }),
        )
        .await;
    harness.send(&room, &alice, "d", text("Robert")).await;
    harness.read(&room, &bob, &events[8], json!({})).await;
    seen.push(check("a new display name").await);
    harness
        .put(
            &format!("/rooms/{room}/state/m.room.power_levels"),
            &alice,
            json!({
                "users": { "@alice:example.org": 100 },
                "notifications": { "room": 0 },
            }),
        )
        .await;
    harness.read(&room, &bob, &events[9], json!({})).await;
    seen.push(check("a lower bar for @room").await);

    // Judged half by one thing and half by another, then moved.
    harness
        .post(&format!("/rooms/{room}/leave"), &carol, json!({}))
        .await;
    harness.send(&room, &alice, "e", text("lunch")).await;
    Harness::badges(&harness.app, &bob, &room).await;
    harness.read(&room, &bob, &events[10], json!({})).await;
    seen.push(check("a tally of two minds").await);

    harness
        .put(
            "/pushrules/global/override/named/enabled",
            &bob,
            json!({ "enabled": false }),
        )
        .await;
    harness.read(&room, &bob, &events[11], json!({})).await;
    seen.push(check("a rule switched off").await);
    harness
        .put(
            "/user/@bob:example.org/account_data/m.ignored_user_list",
            &bob,
            json!({ "ignored_users": { "@carol:example.org": {} } }),
        )
        .await;
    harness.read(&room, &bob, &events[13], json!({})).await;
    seen.push(check("someone ignored").await);

    // More redactions than are remembered: counted afresh, not wrongly.
    let mut many = Vec::new();
    for n in 0..300 {
        many.push(
            harness
                .send(
                    &room,
                    &alice,
                    &format!("x{n}"),
                    json!({
                        "msgtype": "m.text", "body": "x",
                        "m.mentions": { "user_ids": ["@bob:example.org"] },
                    }),
                )
                .await,
        );
    }
    seen.push(check("three hundred mentions").await);
    for (n, event) in many.iter().enumerate() {
        harness
            .put(
                &format!("/rooms/{room}/redact/{event}/y{n}"),
                &alice,
                json!({}),
            )
            .await;
    }
    harness.read(&room, &bob, &events[14], json!({})).await;
    seen.push(check("three hundred redactions").await);

    harness.read(&room, &bob, &many[299], json!({})).await;
    seen.push(check("all but the redactions read").await);

    seen.dedup();
    assert!(
        seen.len() > 12,
        "the steps hardly move the badge, so they prove little: {seen:#?}"
    );
}

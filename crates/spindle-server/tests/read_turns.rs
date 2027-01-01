//! The reads that can take long do their work off the async workers, and
//! only so many of them at once.
//!
//! A small server has two async workers, and a read that works on one of
//! them holds up every other request the worker had. So each such route
//! waits for a turn (`blocking::ReadTurns`) and reads the store in it.
//! Seen here by holding every turn: a route that works in its turn stops
//! there, having read little, and one that works on the worker answers.
//! Counted in store reads, not timed.

use std::sync::Arc;
use std::task::Poll;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use spindle_server::AppState;
use spindle_server::blocking::{READ_TURNS, READ_TURNS_EACH, READS_HELD_EACH};
use spindle_server::metrics::Metrics;
use spindle_store::FjallStore;
use tower::ServiceExt;

const MEMBERS: usize = 30;
const MESSAGES: usize = 40;

/// The rows a request may read before its turn: whose token it is, and
/// whether the caller may read the room.
const BEFORE_THE_TURN: u64 = 12;

fn request(method: &str, path: &str, token: &str, body: &Value) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(path)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

async fn answer(response: axum::response::Response) -> (StatusCode, Value) {
    let status = response.status();
    assert_eq!(response.headers()["content-type"], "application/json");
    let bytes = axum::body::to_bytes(response.into_body(), 16 * 1024 * 1024)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

struct Harness {
    _dir: tempfile::TempDir,
    app: axum::Router,
    state: AppState,
    store: Arc<FjallStore>,
}

impl Harness {
    fn new() -> Self {
        let dir = tempfile::TempDir::new().unwrap();
        let store = Arc::new(FjallStore::open(dir.path()).unwrap());
        let config = spindle_server::Config::parse(
            "[server]\nname = \"example.org\"\n\n[ratelimit]\nenabled = false\n",
        )
        .unwrap();
        let (app, state) =
            spindle_server::app_with_state(config, Arc::clone(&store), Arc::new(Metrics::new()))
                .unwrap();
        Self {
            _dir: dir,
            app,
            state,
            store,
        }
    }

    async fn ok(&self, method: &str, path: &str, token: &str, body: Value) -> Value {
        let request = request(method, path, token, &body);
        let (status, body) = answer(self.app.clone().oneshot(request).await.unwrap()).await;
        assert_eq!(status, StatusCode::OK, "{method} {path}: {body}");
        body
    }

    async fn register(&self, name: &str) -> String {
        let body = json!({
            "username": name,
            "password": "hunter2",
            "auth": { "type": "m.login.dummy" },
        });
        self.ok("POST", "/_matrix/client/v3/register", "", body)
            .await["access_token"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    fn rows(&self) -> u64 {
        self.store.reads() + self.store.scanned()
    }

    /// The answer to a request that has to wait while no turn is free.
    async fn in_a_turn(&self, method: &str, path: &str, token: &str, body: Value) -> Value {
        let held = self.state.reads.hold_all();
        // The count is the store's, and a loop behind the server can read
        // meanwhile. What the route reads, it reads in every try.
        let mut tries = 0;
        let (response, read) = loop {
            let before = self.rows();
            let request = request(method, path, token, &body);
            let mut response = Box::pin(self.app.clone().oneshot(request));
            for _ in 0..50 {
                let polled = std::future::poll_fn(|context| {
                    Poll::Ready(Future::poll(response.as_mut(), context).is_pending())
                });
                assert!(polled.await, "{method} {path} answered without a turn");
                tokio::task::yield_now().await;
            }
            let read = self.rows() - before;
            tries += 1;
            if read <= BEFORE_THE_TURN || tries == 5 {
                break (response, read);
            }
        };
        assert!(
            read <= BEFORE_THE_TURN,
            "{method} {path} read {read} rows before its turn"
        );
        drop(held);
        let (status, body) = answer(response.await.unwrap()).await;
        assert_eq!(status, StatusCode::OK, "{method} {path}: {body}");
        assert_eq!(
            self.state.reads.free(),
            READ_TURNS,
            "the turn is given back"
        );
        body
    }
}

fn count(answer: &Value, member: &str) -> usize {
    match &answer[member] {
        Value::Array(items) => items.len(),
        Value::Object(items) => items.len(),
        other => panic!("{member} is {other}"),
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines, reason = "one line of setup or check a route")]
async fn long_reads_work_in_a_turn() {
    const C: &str = "/_matrix/client/v3";
    const C1: &str = "/_matrix/client/v1";
    let server = Harness::new();
    let owner = server.register("owner").await;
    let created = json!({ "preset": "public_chat", "visibility": "public", "name": "A room" });
    let created = server
        .ok("POST", &format!("{C}/createRoom"), &owner, created)
        .await;
    let room = created["room_id"].as_str().unwrap();
    let mut other = String::new();
    for index in 1..MEMBERS {
        other = server.register(&format!("member{index}")).await;
        let path = format!("{C}/rooms/{room}/join");
        server.ok("POST", &path, &other, json!({})).await;
    }
    let mut thread = String::new();
    for index in 0..MESSAGES {
        let path = format!("{C}/rooms/{room}/send/m.room.message/m{index}");
        let mut message = json!({ "msgtype": "m.text", "body": "hello owner" });
        if index % 2 == 1 {
            message["m.relates_to"] = json!({ "rel_type": "m.thread", "event_id": thread });
        }
        let sent = server.ok("PUT", &path, &other, message).await;
        if index % 2 == 0 {
            sent["event_id"].as_str().unwrap().clone_into(&mut thread);
        }
    }
    let version = json!({
        "algorithm": "m.megolm_backup.v1.curve25519-aes-sha2",
        "auth_data": { "public_key": "abc" },
    });
    let version = server
        .ok("POST", &format!("{C}/room_keys/version"), &owner, version)
        .await;
    let version = version["version"].as_str().unwrap();
    let sessions: serde_json::Map<String, Value> = (0..30)
        .map(|index| {
            let session = json!({
                "first_message_index": 0, "forwarded_count": 0, "is_verified": true,
                "session_data": { "ciphertext": "x" },
            });
            (format!("s{index}"), session)
        })
        .collect();
    let keys = json!({ "rooms": { room: { "sessions": sessions } } });
    let backup = format!("{C}/room_keys/keys?version={version}");
    server.ok("PUT", &backup, &owner, keys).await;
    let space = json!({ "preset": "public_chat", "creation_content": { "type": "m.space" } });
    let space = server
        .ok("POST", &format!("{C}/createRoom"), &owner, space)
        .await;
    let space = space["room_id"].as_str().unwrap();
    let child = format!("{C}/rooms/{space}/state/m.space.child/{room}");
    server
        .ok("PUT", &child, &owner, json!({ "via": ["example.org"] }))
        .await;

    let get = async |path: String| server.in_a_turn("GET", &path, &owner, json!({})).await;
    let post = async |path: String, body| server.in_a_turn("POST", &path, &owner, body).await;

    let found = get(format!("{C}/notifications")).await;
    assert_eq!(count(&found, "notifications"), MESSAGES);
    let found = post(
        format!("{C}/search"),
        json!({ "search_categories": { "room_events": { "search_term": "hello" } } }),
    )
    .await;
    assert_eq!(
        count(&found["search_categories"]["room_events"], "results"),
        10
    );
    let found = post(
        format!("{C}/user_directory/search"),
        json!({ "search_term": "member", "limit": 50 }),
    )
    .await;
    assert_eq!(count(&found, "results"), MEMBERS - 1);
    let found = get(format!("{C}/publicRooms")).await;
    assert_eq!(count(&found, "chunk"), 1);
    let filter = json!({ "filter": { "generic_search_term": "room" } });
    let found = post(format!("{C}/publicRooms"), filter).await;
    assert_eq!(count(&found, "chunk"), 1);
    let found = get(format!("{C}/keys/changes?from=s0&to=s999999")).await;
    assert!(count(&found, "changed") > 0);
    let found = get(backup).await;
    assert_eq!(count(&found["rooms"][room], "sessions"), 30);
    let found = get(format!("{C}/room_keys/keys/{room}?version={version}")).await;
    assert_eq!(count(&found, "sessions"), 30);
    let found = get(format!("{C}/rooms/{room}/members")).await;
    assert_eq!(count(&found, "chunk"), MEMBERS);
    let found = get(format!("{C}/rooms/{room}/joined_members")).await;
    assert_eq!(count(&found, "joined"), MEMBERS);
    let found = get(format!("{C}/rooms/{room}/messages?dir=b&limit=30")).await;
    assert_eq!(count(&found, "chunk"), 30);
    let found = get(format!("{C}/rooms/{room}/initialSync")).await;
    assert!(count(&found, "state") >= MEMBERS);
    let found = get(format!("{C}/rooms/{room}/context/{thread}?limit=10")).await;
    assert_eq!(count(&found, "events_before"), 5);
    let found = get(format!("{C1}/rooms/{room}/threads")).await;
    assert_eq!(count(&found, "chunk"), 20);
    for relations in [
        thread.clone(),
        format!("{thread}/m.thread"),
        format!("{thread}/m.thread/m.room.message"),
    ] {
        let found = get(format!("{C1}/rooms/{room}/relations/{relations}")).await;
        assert_eq!(count(&found, "chunk"), 1);
    }
    let found = get(format!("{C1}/rooms/{space}/hierarchy")).await;
    assert_eq!(count(&found, "rooms"), 2);
    let Value::Array(found) = get(format!("{C}/rooms/{room}/state")).await else {
        panic!("a room's state is a list");
    };
    assert!(found.len() >= MEMBERS);
}

/// A refusal comes out of the turn as it did from the handler.
#[tokio::test]
async fn a_read_that_is_refused_says_so() {
    let server = Harness::new();
    let owner = server.register("owner").await;
    let stranger = server.register("stranger").await;
    let path = "/_matrix/client/v3/createRoom";
    let created = server.ok("POST", path, &owner, json!({})).await;
    let room = created["room_id"].as_str().unwrap();
    for (path, status) in [
        (
            format!("v3/rooms/{room}/messages?dir=b"),
            StatusCode::FORBIDDEN,
        ),
        (
            format!("v3/rooms/{room}/messages?dir=x"),
            StatusCode::FORBIDDEN,
        ),
        (format!("v3/rooms/{room}/state"), StatusCode::FORBIDDEN),
        (format!("v3/rooms/{room}/members"), StatusCode::FORBIDDEN),
        (format!("v1/rooms/{room}/hierarchy"), StatusCode::FORBIDDEN),
        (
            "v3/notifications?only=x".to_owned(),
            StatusCode::BAD_REQUEST,
        ),
        (
            "v3/room_keys/keys?version=9".to_owned(),
            StatusCode::NOT_FOUND,
        ),
    ] {
        let path = format!("/_matrix/client/{path}");
        let request = request("GET", &path, &stranger, &json!({}));
        let (got, body) = answer(server.app.clone().oneshot(request).await.unwrap()).await;
        assert_eq!(got, status, "{path}: {body}");
        assert!(body["errcode"].is_string(), "{path}: {body}");
        assert_eq!(server.state.reads.free(), READ_TURNS);
    }
}

/// Polls each of `asked` once and gives the statuses of those that end.
async fn settle(
    asked: &mut Vec<std::pin::Pin<Box<dyn Future<Output = StatusCode>>>>,
) -> Vec<StatusCode> {
    let mut done = Vec::new();
    std::future::poll_fn(|context| {
        asked.retain_mut(|request| match request.as_mut().poll(context) {
            Poll::Ready(status) => {
                done.push(status);
                false
            }
            Poll::Pending => true,
        });
        Poll::Ready(())
    })
    .await;
    tokio::task::yield_now().await;
    done
}

impl Harness {
    /// `/joined_members` of `room`, not begun yet.
    fn roster(
        &self,
        room: &str,
        token: &str,
    ) -> std::pin::Pin<Box<dyn Future<Output = StatusCode>>> {
        let path = format!("/_matrix/client/v3/rooms/{room}/joined_members");
        let request = request("GET", &path, token, &json!({}));
        let app = self.app.clone();
        Box::pin(async move { app.oneshot(request).await.unwrap().status() })
    }

    async fn room(&self, token: &str) -> String {
        let public = json!({ "preset": "public_chat" });
        let created = self
            .ok("POST", "/_matrix/client/v3/createRoom", token, public)
            .await;
        created["room_id"].as_str().unwrap().to_owned()
    }
}

/// One account asks for a lot, and then another asks for one thing.
#[tokio::test]
async fn one_account_does_not_hold_up_another() {
    let server = Harness::new();
    let (greedy, other) = (
        server.register("greedy").await,
        server.register("other").await,
    );
    let (theirs, own) = (server.room(&greedy).await, server.room(&other).await);

    let held = server.state.reads.hold_all();
    let mut line: Vec<_> = (0..3 * READ_TURNS)
        .map(|_| server.roster(&theirs, &greedy))
        .collect();
    for _ in 0..50 {
        assert!(settle(&mut line).await.is_empty());
    }
    let mut one = vec![server.roster(&own, &other)];
    for _ in 0..50 {
        assert!(settle(&mut one).await.is_empty());
    }
    drop(held);
    // Nobody polls the greedy account's requests past their turns: those of
    // them that were given one keep it, and the other account needs its own.
    let mut answered = Vec::new();
    for _ in 0..200 {
        answered.extend(settle(&mut one).await);
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
    assert_eq!(answered, [StatusCode::OK], "the line is one account's");
    assert_eq!(server.state.reads.free(), READ_TURNS - READ_TURNS_EACH);

    while !line.is_empty() {
        for status in settle(&mut line).await {
            assert_eq!(status, StatusCode::OK);
        }
    }
    assert_eq!(server.state.reads.free(), READ_TURNS);
}

/// The line has an end, for the account that fills it only.
#[tokio::test]
async fn an_account_that_fills_its_line_is_refused() {
    let server = Harness::new();
    let (greedy, other) = (
        server.register("greedy").await,
        server.register("other").await,
    );
    let (theirs, own) = (server.room(&greedy).await, server.room(&other).await);

    let held = server.state.reads.hold_all();
    let mut line: Vec<_> = (0..READS_HELD_EACH + 3)
        .map(|_| server.roster(&theirs, &greedy))
        .collect();
    line.push(server.roster(&own, &other));
    let mut refused = Vec::new();
    for _ in 0..50 {
        refused.extend(settle(&mut line).await);
    }
    assert_eq!(refused, [StatusCode::TOO_MANY_REQUESTS; 3]);

    // Clients that hang up leave the line, and the account can ask again.
    line.clear();
    let mut again = vec![server.roster(&theirs, &greedy)];
    for _ in 0..50 {
        assert!(settle(&mut again).await.is_empty());
    }
    drop(held);
    while !again.is_empty() {
        for status in settle(&mut again).await {
            assert_eq!(status, StatusCode::OK);
        }
    }
}

/// The wait for a turn can be long, so what the caller may read is settled
/// in the turn: someone removed while their read waits is answered as
/// someone who was removed, not as the member who asked.
#[tokio::test]
async fn a_read_that_waited_shows_nothing_from_after_a_removal() {
    const C: &str = "/_matrix/client/v3";
    let reads = [
        "messages?dir=b&limit=50",
        "messages?dir=f&limit=50",
        "context/{first}?limit=20",
        "initialSync",
        "members",
        "joined_members",
        "threads",
    ];
    for read in reads {
        let server = Harness::new();
        let owner = server.register("owner").await;
        let leaver = server.register("leaver").await;
        let late = server.register("latecomer").await;
        let room = server.room(&owner).await;
        let join = format!("{C}/rooms/{room}/join");
        server.ok("POST", &join, &leaver, json!({})).await;
        let send = format!("{C}/rooms/{room}/send/m.room.message");
        let text = |body: &str| json!({ "msgtype": "m.text", "body": body });
        let first = server
            .ok("PUT", &format!("{send}/m1"), &owner, text("before"))
            .await["event_id"]
            .as_str()
            .unwrap()
            .to_owned();

        let path = match read {
            "threads" => format!("/_matrix/client/v1/rooms/{room}/threads"),
            _ => format!("{C}/rooms/{room}/{}", read.replace("{first}", &first)),
        };
        let held = server.state.reads.hold_all();
        let request = request("GET", &path, &leaver, &json!({}));
        let mut response = Box::pin(server.app.clone().oneshot(request));
        for _ in 0..50 {
            let polled = std::future::poll_fn(|context| {
                Poll::Ready(Future::poll(response.as_mut(), context).is_pending())
            });
            assert!(polled.await, "{read} answered without a turn");
            tokio::task::yield_now().await;
        }

        let kick = format!("{C}/rooms/{room}/kick");
        let who = json!({ "user_id": "@leaver:example.org" });
        server.ok("POST", &kick, &owner, who).await;
        server.ok("POST", &join, &late, json!({})).await;
        let mut reply = text("after the removal");
        reply["m.relates_to"] = json!({ "rel_type": "m.thread", "event_id": first });
        server.ok("PUT", &format!("{send}/m2"), &owner, reply).await;

        drop(held);
        let (_, body) = answer(response.await.unwrap()).await;
        let body = body.to_string();
        assert!(!body.contains("after the removal"), "{read}: {body}");
        assert!(!body.contains("latecomer"), "{read}: {body}");
    }
}

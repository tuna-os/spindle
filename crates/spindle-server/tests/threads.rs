//! `/threads` (MSC3856): the room's thread roots, most recently active first.
//!
//! The endpoint's ordering is by *latest reply*, not by when the root was
//! sent, so a thread started first can be listed last and usually is. That
//! key is the tail of the relation index — one prefix scan over the room
//! hands back every relation in log order, and a target's last row is its
//! latest reply — so the list is read, not maintained.
//!
//! `include=participated` is the spec's definition and Synapse's: the viewer
//! replied in the thread, **or** sent the root. Both halves are tested,
//! because either one alone passes a test that only exercises the other.
//!
//! What the server remembers of a long thread must be what reading it again
//! would give, and must save reading it again.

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
    store: Arc<FjallStore>,
}

impl Harness {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let store = Arc::new(FjallStore::open(dir.path()).unwrap());
        let app = Self::serve(&store);
        Self {
            _dir: dir,
            app,
            store,
        }
    }

    /// A server over `store` that remembers nothing yet.
    fn serve(store: &Arc<FjallStore>) -> axum::Router {
        let config = spindle_server::Config::parse(
            "[server]\nname = \"example.org\"\n\n[ratelimit]\nenabled = false\n",
        )
        .unwrap();
        spindle_server::app(config, Arc::clone(store)).expect("a signing key is established")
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
        let (_, created) = self
            .post("/_matrix/client/v3/createRoom", token, &json!({}))
            .await;
        created["room_id"].as_str().unwrap().to_owned()
    }

    async fn send(
        &self,
        room: &str,
        token: &str,
        kind: &str,
        txn: &str,
        content: &Value,
    ) -> String {
        let (status, body) = self
            .put(
                &format!("/_matrix/client/v3/rooms/{room}/send/{kind}/{txn}"),
                token,
                content,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["event_id"].as_str().unwrap().to_owned()
    }

    async fn react(&self, room: &str, token: &str, target: &str, key: &str, txn: &str) -> String {
        self.send(
            room,
            token,
            "m.reaction",
            txn,
            &json!({
                "m.relates_to": {
                    "rel_type": "m.annotation",
                    "event_id": target,
                    "key": key,
                }
            }),
        )
        .await
    }
}

fn ids(body: &Value) -> Vec<String> {
    body["chunk"]
        .as_array()
        .expect("a chunk")
        .iter()
        .map(|event| event["event_id"].as_str().unwrap().to_owned())
        .collect()
}

impl Harness {
    async fn admit(&self, room: &str, host: &str, guest: &str, user_id: &str) {
        self.post(
            &format!("/_matrix/client/v3/rooms/{room}/invite"),
            host,
            &json!({ "user_id": user_id }),
        )
        .await;
        self.post(
            &format!("/_matrix/client/v3/rooms/{room}/join"),
            guest,
            &json!({}),
        )
        .await;
    }

    /// A message in `target`'s thread.
    async fn reply(&self, room: &str, token: &str, target: &str, txn: &str) -> String {
        self.send(
            room,
            token,
            "m.room.message",
            txn,
            &json!({
                "msgtype": "m.text",
                "body": txn,
                "m.relates_to": { "rel_type": "m.thread", "event_id": target },
            }),
        )
        .await
    }

    async fn threads(&self, token: &str, room: &str, query: &str) -> Value {
        let path = format!("/_matrix/client/v1/rooms/{room}/threads{query}");
        let (status, body) = self.get(&path, token).await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
        body
    }
}

#[tokio::test]
async fn threads_are_listed_by_latest_reply_not_by_root() {
    let harness = Harness::new();
    let token = harness.register("alice").await;
    let room = harness.room(&token).await;

    let first = harness
        .send(&room, &token, "m.room.message", "r1", &text("first root"))
        .await;
    let second = harness
        .send(&room, &token, "m.room.message", "r2", &text("second root"))
        .await;

    // Reply to the *older* root last. By root order the answer is
    // [second, first]; by latest reply it is [first, second] reversed --
    // which is the whole point of the endpoint's sort key.
    harness.reply(&room, &token, &second, "a").await;
    harness.reply(&room, &token, &first, "b").await;

    let body = harness.threads(&token, &room, "").await;
    assert_eq!(
        ids(&body),
        vec![first, second],
        "the thread replied to most recently comes first"
    );
}

#[tokio::test]
async fn a_thread_root_carries_its_aggregate() {
    let harness = Harness::new();
    let token = harness.register("alice").await;
    let room = harness.room(&token).await;

    let target = harness
        .send(&room, &token, "m.room.message", "r", &text("root"))
        .await;
    harness.reply(&room, &token, &target, "a").await;
    let latest = harness.reply(&room, &token, &target, "b").await;

    let body = harness.threads(&token, &room, "").await;
    let thread = &body["chunk"][0]["unsigned"]["m.relations"]["m.thread"];
    assert_eq!(thread["count"], 2, "{body}");
    assert_eq!(
        thread["latest_event"]["event_id"].as_str(),
        Some(latest.as_str()),
        "the bundle's latest_event is the reply the list sorted on: {body}"
    );
}

#[tokio::test]
async fn an_event_with_no_replies_is_not_a_thread() {
    let harness = Harness::new();
    let token = harness.register("alice").await;
    let room = harness.room(&token).await;

    let lonely = harness
        .send(
            &room,
            &token,
            "m.room.message",
            "r",
            &text("nobody replied"),
        )
        .await;
    // A reaction is a relation but not a thread, so an event carrying one
    // must still not appear: the filter is on rel_type, not on having
    // relations at all.
    harness.react(&room, &token, &lonely, "👍", "x").await;

    let body = harness.threads(&token, &room, "").await;
    assert!(ids(&body).is_empty(), "{body}");
}

#[tokio::test]
async fn participated_includes_a_thread_the_viewer_only_replied_in() {
    let harness = Harness::new();
    let alice = harness.register("alice").await;
    let bob = harness.register("bob").await;
    let room = harness.room(&alice).await;
    harness.admit(&room, &alice, &bob, "@bob:example.org").await;

    let hers = harness
        .send(&room, &alice, "m.room.message", "r1", &text("alice's root"))
        .await;
    let theirs = harness
        .send(&room, &alice, "m.room.message", "r2", &text("untouched"))
        .await;
    harness.reply(&room, &alice, &theirs, "a").await;
    // Bob replies in Alice's thread but starts none of his own.
    harness.reply(&room, &bob, &hers, "b").await;

    let all = harness.threads(&bob, &room, "").await;
    assert_eq!(all["chunk"].as_array().unwrap().len(), 2, "{all}");

    let mine = harness.threads(&bob, &room, "?include=participated").await;
    assert_eq!(ids(&mine), vec![hers], "{mine}");
}

#[tokio::test]
async fn participated_includes_a_thread_the_viewer_only_started() {
    let harness = Harness::new();
    let alice = harness.register("alice").await;
    let bob = harness.register("bob").await;
    let room = harness.room(&alice).await;
    harness.admit(&room, &alice, &bob, "@bob:example.org").await;

    // Bob's root, replied to only by Alice. Starting a thread is
    // participating in it -- the half of the rule that a reply-only test
    // cannot see.
    let bobs = harness
        .send(&room, &bob, "m.room.message", "r1", &text("bob's root"))
        .await;
    harness.reply(&room, &alice, &bobs, "a").await;

    let alices = harness
        .send(&room, &alice, "m.room.message", "r2", &text("alice's root"))
        .await;
    harness.reply(&room, &alice, &alices, "b").await;

    let mine = harness.threads(&bob, &room, "?include=participated").await;
    assert_eq!(ids(&mine), vec![bobs], "{mine}");
}

#[tokio::test]
async fn the_bundle_agrees_with_the_participated_filter() {
    let harness = Harness::new();
    let alice = harness.register("alice").await;
    let bob = harness.register("bob").await;
    let room = harness.room(&alice).await;
    harness.admit(&room, &alice, &bob, "@bob:example.org").await;

    let bobs = harness
        .send(&room, &bob, "m.room.message", "r", &text("bob's root"))
        .await;
    harness.reply(&room, &alice, &bobs, "a").await;

    // The filter let this through on the strength of Bob starting it, so
    // the aggregate it carries must say so too. A client that hides
    // threads whose bundle reads false would otherwise render an empty
    // list from a non-empty response.
    let mine = harness.threads(&bob, &room, "?include=participated").await;
    assert_eq!(
        mine["chunk"][0]["unsigned"]["m.relations"]["m.thread"]["current_user_participated"],
        json!(true),
        "{mine}"
    );
}

#[tokio::test]
async fn paging_walks_every_thread_exactly_once() {
    let harness = Harness::new();
    let token = harness.register("alice").await;
    let room = harness.room(&token).await;

    let mut targets = Vec::new();
    for index in 0..5 {
        let target = harness
            .send(
                &room,
                &token,
                "m.room.message",
                &format!("r{index}"),
                &text("root"),
            )
            .await;
        harness
            .reply(&room, &token, &target, &format!("a{index}"))
            .await;
        targets.push(target);
    }
    // Newest reply first, and the replies went out in root order.
    targets.reverse();

    let mut seen = Vec::new();
    let mut query = "?limit=2".to_owned();
    // Bounded rather than `loop`: a token that fails to advance is a real
    // defect, and the test has to *fail* on it rather than page forever.
    // Five threads at two a page is three requests; ten is slack enough to
    // distinguish "stuck" from "one more page than expected".
    let mut pages = 0;
    while pages < 10 {
        pages += 1;
        let page = harness.threads(&token, &room, &query).await;
        seen.extend(ids(&page));
        let Some(next) = page["next_batch"].as_str() else {
            break;
        };
        assert_ne!(
            query,
            format!("?limit=2&from={next}"),
            "next_batch repeated itself -- paging would never terminate"
        );
        query = format!("?limit=2&from={next}");
    }
    assert!(pages < 10, "paging did not terminate");
    assert_eq!(seen, targets, "every thread once, in order, across pages");
}

#[tokio::test]
async fn a_redacted_reply_stops_counting_toward_its_thread() {
    let harness = Harness::new();
    let token = harness.register("alice").await;
    let room = harness.room(&token).await;

    let older = harness
        .send(&room, &token, "m.room.message", "r1", &text("older"))
        .await;
    let newer = harness
        .send(&room, &token, "m.room.message", "r2", &text("newer"))
        .await;
    harness.reply(&room, &token, &newer, "a").await;
    // Sent last, so while it stands `older` sorts first.
    let doomed = harness.reply(&room, &token, &older, "b").await;

    assert_eq!(ids(&harness.threads(&token, &room, "").await)[0], older);

    let (status, body) = harness
        .put(
            &format!("/_matrix/client/v3/rooms/{room}/redact/{doomed}/t1"),
            &token,
            &json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // Redaction strips `m.relates_to`, so that reply is no longer in the
    // thread -- and `older`, having no replies left, is no longer a thread.
    assert_eq!(
        ids(&harness.threads(&token, &room, "").await),
        vec![newer],
        "a thread whose only reply was redacted stops being one"
    );
}

#[tokio::test]
async fn an_unknown_include_is_refused_rather_than_ignored() {
    let harness = Harness::new();
    let token = harness.register("alice").await;
    let room = harness.room(&token).await;

    let (status, body) = harness
        .get(
            &format!("/_matrix/client/v1/rooms/{room}/threads?include=mine"),
            &token,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
}

/// A room the caller cannot read is never a successful empty list.
///
/// It is refused rather than reported missing, because 404 against 403 would
/// let anyone enumerate the server's room IDs. The claim this test is really
/// making survives either code: an empty `chunk` means "no threads", and
/// never "no room".
#[tokio::test]
async fn an_unreadable_room_is_not_an_empty_thread_list() {
    let harness = Harness::new();
    let token = harness.register("alice").await;

    let (status, body) = harness
        .get("/_matrix/client/v1/rooms/!nope:example.org/threads", &token)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
}

impl Harness {
    /// What the store is asked for to answer `path`: point reads and rows.
    async fn cost(&self, token: &str, path: &str) -> (u64, u64) {
        let (reads, rows) = (self.store.reads(), self.store.scanned());
        let (status, body) = self.get(path, token).await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
        (self.store.reads() - reads, self.store.scanned() - rows)
    }

    /// Everything the server says about the room's threads to one reader,
    /// checked against a server that has just started and remembers nothing.
    async fn checked(&self, token: &str, room: &str, target: &str, step: &str) -> Vec<Value> {
        let fresh = Self {
            _dir: TempDir::new().unwrap(),
            app: Self::serve(&self.store),
            store: Arc::clone(&self.store),
        };
        let mut kept = Vec::new();
        for path in [
            format!("/_matrix/client/v1/rooms/{room}/threads"),
            format!("/_matrix/client/v1/rooms/{room}/threads?limit=1"),
            format!("/_matrix/client/v1/rooms/{room}/threads?include=participated"),
            format!("/_matrix/client/v3/rooms/{room}/event/{target}"),
        ] {
            let answer = self.get(&path, token).await;
            assert_eq!(
                answer,
                fresh.get(&path, token).await,
                "after {step}, {path}: as remembered, then read afresh"
            );
            kept.push(answer.1);
        }
        kept
    }
}

/// The `m.thread` aggregate of the event route's answer in
/// [`Harness::checked`].
fn summary(answers: &[Value]) -> &Value {
    &answers[3]["unsigned"]["m.relations"]["m.thread"]
}

/// Listing threads took a read of every reply in the room, whatever the page
/// asked for.
#[tokio::test]
async fn a_page_of_threads_does_not_read_the_replies_of_the_others() {
    let mut measured = Vec::new();
    for replies in [1, 6] {
        let harness = Harness::new();
        let alice = harness.register("alice").await;
        let room = harness.room(&alice).await;
        for thread in 0..12 {
            let target = harness
                .send(
                    &room,
                    &alice,
                    "m.room.message",
                    &format!("r{thread}"),
                    &text("root"),
                )
                .await;
            // The newest two, which are the page, are the same in both rooms.
            for reply in 0..if thread < 10 { replies } else { 1 } {
                harness
                    .reply(&room, &alice, &target, &format!("a{thread}-{reply}"))
                    .await;
            }
        }
        let path = format!("/_matrix/client/v1/rooms/{room}/threads?limit=2");
        harness.cost(&alice, &path).await;
        measured.push(harness.cost(&alice, &path).await.0);
    }
    assert_eq!(
        measured[0], measured[1],
        "a page of two threads took {} reads beside 10 replies and {} beside 60",
        measured[0], measured[1]
    );
}

/// A long thread's replies are read once, and then only the new ones, by the
/// list and by every other route that serves the root.
#[tokio::test]
async fn a_long_thread_is_not_read_again_for_each_answer() {
    for path in [
        "/_matrix/client/v1/rooms/{room}/threads",
        "/_matrix/client/v1/rooms/{room}/threads?include=participated",
        "/_matrix/client/v3/rooms/{room}/event/{root}",
    ] {
        let mut measured = Vec::new();
        for replies in [10, 60] {
            let harness = Harness::new();
            let alice = harness.register("alice").await;
            let room = harness.room(&alice).await;
            let target = harness
                .send(&room, &alice, "m.room.message", "r", &text("root"))
                .await;
            for reply in 0..replies {
                harness
                    .reply(&room, &alice, &target, &format!("a{reply}"))
                    .await;
            }
            let path = path.replace("{room}", &room).replace("{root}", &target);
            harness.cost(&alice, &path).await;
            let again = harness.cost(&alice, &path).await.0;
            harness.reply(&room, &alice, &target, "one-more").await;
            measured.push((again, harness.cost(&alice, &path).await.0));
        }
        assert_eq!(
            measured[0], measured[1],
            "{path}: reads for a repeat and after one more reply, at 10 replies and at 60"
        );
    }
}

/// Every way what is remembered of a thread can go wrong, one after another.
#[tokio::test]
#[allow(clippy::too_many_lines, reason = "one story, in order")]
async fn a_remembered_thread_is_what_reading_it_afresh_gives() {
    let harness = Harness::new();
    let alice = harness.register("alice").await;
    let bob = harness.register("bob").await;
    let carol = harness.register("carol").await;
    let room = harness.room(&alice).await;
    harness.admit(&room, &alice, &bob, "@bob:example.org").await;
    // A state event, so that the purge at the end leaves it.
    let topic = format!("/_matrix/client/v3/rooms/{room}/state/m.room.topic");
    let (_, body) = harness.put(&topic, &alice, &json!({ "topic": "t" })).await;
    let target = body["event_id"].as_str().unwrap().to_owned();
    let other = harness
        .send(&room, &alice, "m.room.message", "o", &text("other"))
        .await;
    let mut replies = Vec::new();
    for n in 0..12 {
        let sender = if n % 3 == 0 { &bob } else { &alice };
        replies.push(
            harness
                .reply(&room, sender, &target, &format!("a{n}"))
                .await,
        );
        if n == 9 {
            harness.reply(&room, &alice, &other, "b").await;
        }
    }
    let redact = async |target: &str, txn: &str| {
        let path = format!("/_matrix/client/v3/rooms/{room}/redact/{target}/{txn}");
        let (status, body) = harness.put(&path, &alice, &json!({})).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    };

    let first = harness.checked(&bob, &room, &target, "the first ask").await;
    assert_eq!(summary(&first)["count"], 12);
    assert_eq!(ids(&first[0]), [target.clone(), other.clone()]);

    replies.push(harness.reply(&room, &bob, &target, "a12").await);
    let added = harness.checked(&bob, &room, &target, "a reply").await;
    assert_eq!(summary(&added)["count"], 13);
    assert_eq!(summary(&added)["latest_event"]["event_id"], replies[12]);

    redact(&replies[4], "x4").await;
    let middle = harness.checked(&bob, &room, &target, "a redaction").await;
    assert_eq!(summary(&middle)["count"], 12);

    // The newest replies of the thread, down past the other thread's.
    for n in [12, 11, 10] {
        redact(&replies[n], &format!("x{n}")).await;
    }
    let newest = harness
        .checked(&bob, &room, &target, "newest redacted")
        .await;
    assert_eq!(summary(&newest)["count"], 9);
    assert_eq!(summary(&newest)["latest_event"]["event_id"], replies[9]);
    assert_eq!(ids(&newest[0]), [other.clone(), target.clone()]);

    // Ignoring is the reader's own: it changes nothing for the others.
    let ignored = "/_matrix/client/v3/user/@bob:example.org/account_data/m.ignored_user_list";
    let list = json!({ "ignored_users": { "@alice:example.org": {} } });
    harness.put(ignored, &bob, &list).await;
    let ignoring = harness.checked(&bob, &room, &target, "ignoring").await;
    assert_eq!(summary(&ignoring)["count"], 4, "bob's own replies");
    let alices = harness.checked(&alice, &room, &target, "ignoring").await;
    assert_eq!(summary(&alices)["count"], 9);
    harness
        .put(ignored, &bob, &json!({ "ignored_users": {} }))
        .await;

    // Erased, bob's replies are redacted for carol, who came later, and
    // stand for alice, who was there.
    harness
        .admit(&room, &alice, &carol, "@carol:example.org")
        .await;
    let before = harness
        .checked(&carol, &room, &target, "a third member")
        .await;
    assert_eq!(summary(&before)["count"], 9);
    let accounts = spindle_server::accounts::Accounts::new(harness.store.as_ref(), "example.org");
    accounts.set_erased("bob", true).unwrap();
    let carols = harness.checked(&carol, &room, &target, "an erasure").await;
    assert_eq!(summary(&carols)["count"], 5);
    assert_eq!(summary(&carols)["latest_event"]["event_id"], replies[8]);
    let alices = harness.checked(&alice, &room, &target, "an erasure").await;
    assert_eq!(summary(&alices)["count"], 9);
    accounts.set_erased("bob", false).unwrap();

    // A purge takes the bodies and leaves the index rows.
    accounts.set_admin("alice", true).unwrap();
    let admin = format!("/_spindle/admin/v1/rooms/{room}");
    let (_, timeline) = harness
        .get(&format!("{admin}/timeline?limit=100"), &alice)
        .await;
    let kept_from = timeline["chunk"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["event_id"] == replies[7])
        .unwrap()["li"]
        .clone();
    let (status, body) = harness
        .post(
            &format!("{admin}/purge_history"),
            &alice,
            &json!({ "before_li": kept_from }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let purged = harness.checked(&alice, &room, &target, "a purge").await;
    assert_eq!(summary(&purged)["count"], 3, "replies 7, 8 and 9");
    assert_eq!(ids(&purged[0]), [target], "the other root is gone");
}

fn text(body: &str) -> Value {
    json!({ "msgtype": "m.text", "body": body })
}

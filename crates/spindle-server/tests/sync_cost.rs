//! What does one incremental `/sync` actually read?
//!
//! Counted, not timed (#177): `store.reads()` and `store.scanned()` count
//! point reads and scanned rows, so the answer is the same on any machine
//! and the assertions below are real gates rather than wall clocks on a
//! shared runner. Where a test could be satisfied by moving work from a
//! point read into a scan, it sums the two.
//!
//! Three axes, varied independently -- which is the point, because the
//! benchmark driver varies none of them. `sync_delta` uses two rooms and a
//! token from moments earlier, on an otherwise idle server, so it holds all
//! three at their minimum and measured the one case where none costs
//! anything: how many rooms the user is in, how much of the room's own
//! history precedes the token, and how busy the rest of the server has been.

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
    rooms: Arc<spindle_server::rooms::Rooms>,
}

impl Harness {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let store = Arc::new(FjallStore::open(dir.path()).unwrap());
        let config = spindle_server::Config::parse(
            "[server]\nname = \"example.org\"\n\n[ratelimit]\nenabled = false\n",
        )
        .unwrap();
        let (app, state) = spindle_server::app_with_state(
            config,
            Arc::clone(&store),
            Arc::new(spindle_server::metrics::Metrics::new()),
        )
        .unwrap();
        Self {
            _dir: dir,
            app,
            store,
            rooms: state.rooms,
        }
    }

    async fn call(&self, request: Request<Body>) -> (StatusCode, Value) {
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 8 * 1024 * 1024)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn register(&self, username: &str) -> String {
        let (_, body) = self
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
        body["access_token"].as_str().unwrap().to_owned()
    }

    async fn room(&self, token: &str) -> String {
        let (_, created) = self
            .call(
                Request::builder()
                    .method("POST")
                    .uri("/_matrix/client/v3/createRoom")
                    .header("authorization", format!("Bearer {token}"))
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await;
        created["room_id"].as_str().unwrap().to_owned()
    }

    async fn send(&self, room: &str, token: &str, txn: &str) {
        let (status, body) = self
            .call(
                Request::builder()
                    .method("PUT")
                    .uri(format!(
                        "/_matrix/client/v3/rooms/{room}/send/m.room.message/{txn}"
                    ))
                    .header("authorization", format!("Bearer {token}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({ "msgtype": "m.text", "body": "x" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    async fn post(&self, path: &str, token: &str, payload: &Value) {
        let (status, body) = self
            .call(
                Request::builder()
                    .method("POST")
                    .uri(path)
                    .header("authorization", format!("Bearer {token}"))
                    .header("content-type", "application/json")
                    .body(Body::from(payload.to_string()))
                    .unwrap(),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    /// `bob` joins `room` on `alice`'s invite.
    async fn invite_and_join(&self, room: &str, alice: &str, bob: &str) {
        self.post(
            &format!("/_matrix/client/v3/rooms/{room}/invite"),
            alice,
            &json!({ "user_id": "@bob:example.org" }),
        )
        .await;
        self.post(
            &format!("/_matrix/client/v3/rooms/{room}/join"),
            bob,
            &json!({}),
        )
        .await;
    }

    async fn say(&self, room: &str, token: &str, text: &str, txn: &str) {
        let (status, body) = self
            .call(
                Request::builder()
                    .method("PUT")
                    .uri(format!(
                        "/_matrix/client/v3/rooms/{room}/send/m.room.message/{txn}"
                    ))
                    .header("authorization", format!("Bearer {token}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({ "msgtype": "m.text", "body": text }).to_string(),
                    ))
                    .unwrap(),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    /// A message that intentionally mentions alice. MSC4210 removed
    /// legacy mentions, so a name in the body alone is no highlight;
    /// the `m.mentions` entry is what makes one.
    async fn mention(&self, room: &str, token: &str, text: &str, txn: &str) {
        let (status, body) = self
            .call(
                Request::builder()
                    .method("PUT")
                    .uri(format!(
                        "/_matrix/client/v3/rooms/{room}/send/m.room.message/{txn}"
                    ))
                    .header("authorization", format!("Bearer {token}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "msgtype": "m.text",
                            "body": text,
                            "m.mentions": { "user_ids": ["@alice:example.org"] },
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    async fn sync(&self, token: &str, since: Option<&str>) -> Value {
        let uri = match since {
            Some(since) => format!("/_matrix/client/v3/sync?timeout=0&since={since}"),
            None => "/_matrix/client/v3/sync?timeout=0".to_owned(),
        };
        let (status, body) = self
            .call(
                Request::builder()
                    .uri(uri)
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }

    /// A sync of the classic endpoint, or of the sliding one with a list
    /// that shows `window` rooms.
    async fn either(&self, token: &str, window: Option<usize>, since: Option<&str>) -> Value {
        let Some(window) = window else {
            return self.sync(token, since).await;
        };
        let pos = since.map_or_else(String::new, |pos| format!("&pos={pos}"));
        let on = json!({ "enabled": true });
        let (status, body) = self
            .call(
                Request::builder()
                    .method("POST")
                    .uri(format!(
                        "/_matrix/client/unstable/org.matrix.simplified_msc3575/sync?timeout=0{pos}"
                    ))
                    .header("authorization", format!("Bearer {token}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "lists": { "all": {
                                "ranges": [[0, window - 1]],
                                "timeline_limit": 1,
                                "required_state": [],
                            }},
                            "extensions": {
                                "e2ee": on, "to_device": on, "account_data": on,
                                "receipts": on, "typing": on,
                            },
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }
}

/// Reads must not multiply by the number of rooms the user is in.
///
/// They did. The stream is the *server's* order, so "what happened since
/// this token" is one question with one answer, but it was asked once per
/// joined room and the non-matching rows thrown away. Measured before the
/// fix at exactly `rooms x elsewhere + 1`:
///
/// ```text
/// rooms   1     2     4      8
/// reads   201   401   801    1601
/// ```
///
/// and flat at 201 after it. Note what the second factor is: events in a
/// room the user is **not a member of**. Their sync got more expensive
/// because strangers were talking.
#[tokio::test]
async fn reads_do_not_multiply_by_joined_rooms() {
    let mut measured = Vec::new();
    for rooms in [1usize, 8] {
        let harness = Harness::new();
        let alice = harness.register("alice").await;
        let bob = harness.register("bob").await;
        let mut mine = Vec::new();
        for _ in 0..rooms {
            mine.push(harness.room(&alice).await);
        }
        let theirs = harness.room(&bob).await;
        for room in &mine {
            harness.send(room, &alice, "seed").await;
        }
        let batch = harness.sync(&alice, None).await["next_batch"]
            .as_str()
            .unwrap()
            .to_owned();
        for index in 0..50 {
            harness.send(&theirs, &bob, &format!("x{index}")).await;
        }

        let before = harness.store.reads();
        harness.sync(&alice, Some(&batch)).await;
        measured.push(harness.store.reads() - before);
    }
    assert_eq!(
        measured[0], measured[1],
        "one room read {} and eight read {} -- the stream range is being \
         walked per room again",
        measured[0], measured[1]
    );
}

/// A sync must not get more expensive because *other people* were talking.
///
/// Alice is in one room where nothing has happened since her token. What
/// varies is how many events Bob sent in a room she is not in. Answering
/// her from the server-wide stream meant reading every one of them and
/// throwing them away -- measured at exactly `elsewhere + 1`:
///
/// ```text
/// elsewhere   0    50    200   800
/// reads       1    51    201   801
/// ```
///
/// and flat at 1 after the reverse `(room, stream_id)` index. This is the
/// multi-tenant shape of the defect: on a server with a thousand users, a
/// client in one quiet room paid for the other nine hundred and ninety
/// nine, and its sync got slower every time the server got busier.
///
/// Scanned rows are counted alongside point reads, because the fix moves
/// the question from a point read per stream id to a range scan -- and a
/// scan that still walked the whole range would be the same defect wearing
/// a different counter.
#[tokio::test]
async fn a_sync_does_not_pay_for_other_rooms() {
    let mut measured = Vec::new();
    for elsewhere in [0usize, 800] {
        let harness = Harness::new();
        let alice = harness.register("alice").await;
        let bob = harness.register("bob").await;
        let mine = harness.room(&alice).await;
        let theirs = harness.room(&bob).await;

        harness.send(&mine, &alice, "seed").await;
        let batch = harness.sync(&alice, None).await["next_batch"]
            .as_str()
            .unwrap()
            .to_owned();
        for index in 0..elsewhere {
            harness.send(&theirs, &bob, &format!("x{index}")).await;
        }

        let before = harness.store.reads() + harness.store.scanned();
        harness.sync(&alice, Some(&batch)).await;
        measured.push(harness.store.reads() + harness.store.scanned() - before);
    }
    assert_eq!(
        measured[0], measured[1],
        "a quiet sync touched {} rows, and the same sync behind 800 events \
         in someone else's room touched {} -- the server-wide stream is \
         being walked again",
        measured[0], measured[1]
    );
}

/// Nor because the server knows many users.
///
/// Every sync asks whose device list changed since its token. The store
/// holds the answer as one row for each user whose list ever changed, a
/// remote user's included, and a quiet sync read them all to learn that
/// nobody's had:
///
/// ```text
/// users known   0     2000
/// rows          5     2005
/// ```
#[tokio::test]
async fn a_sync_does_not_pay_for_the_users_the_server_knows() {
    let mut measured = Vec::new();
    for known in [0_usize, 2_000] {
        let harness = Harness::new();
        let alice = harness.register("alice").await;
        let bob = harness.register("bob").await;
        let room = harness.room(&alice).await;
        harness.invite_and_join(&room, &alice, &bob).await;
        // As a store written before this process started holds them.
        let devices = spindle_server::devices::Devices::new(Arc::clone(&harness.store));
        for index in 0..known {
            devices
                .mark_device_list_changed(&format!("@user{index}:remote.example"), 1)
                .unwrap();
        }
        let next = |body: Value| body["next_batch"].as_str().unwrap().to_owned();
        let batch = next(harness.sync(&alice, None).await);
        // The first one after a start reads the rows, once for everybody.
        let batch = next(harness.sync(&alice, Some(&batch)).await);

        let before = harness.store.reads() + harness.store.scanned();
        let quiet = harness.sync(&alice, Some(&batch)).await;
        measured.push(harness.store.reads() + harness.store.scanned() - before);

        // And it still hears of the next change.
        assert_eq!(quiet["device_lists"]["changed"], json!([]), "{quiet}");
        harness
            .post(
                "/_matrix/client/v3/keys/device_signing/upload",
                &bob,
                &json!({ "master_key": {
                    "user_id": "@bob:example.org",
                    "usage": ["master"],
                    "keys": { "ed25519:bobsmasterkey": "bobsmasterkey" },
                }}),
            )
            .await;
        let changed = harness.sync(&alice, Some(&next(quiet))).await;
        assert_eq!(
            changed["device_lists"]["changed"],
            json!(["@bob:example.org"]),
            "{changed}"
        );
    }
    assert_eq!(
        measured[0], measured[1],
        "a quiet sync touched {} rows, and {} on a server that knows 2,000 more users",
        measured[0], measured[1]
    );
}

/// Nor for its own room's history before the token.
///
/// The reverse index is keyed `(room_id, stream_id)`, so a scan that
/// started at the room's first row instead of at the client's token would
/// pass the test above -- the cost would be the room's own past rather
/// than the server's present, which is the same defect at a smaller
/// radius. It is the room a client keeps for years that this protects.
#[tokio::test]
async fn a_sync_does_not_pay_for_its_own_history() {
    let mut measured = Vec::new();
    for before_token in [0usize, 800] {
        let harness = Harness::new();
        let alice = harness.register("alice").await;
        let mine = harness.room(&alice).await;
        for index in 0..before_token {
            harness.send(&mine, &alice, &format!("old{index}")).await;
        }
        let batch = harness.sync(&alice, None).await["next_batch"]
            .as_str()
            .unwrap()
            .to_owned();
        harness.send(&mine, &alice, "new").await;

        let before = harness.store.reads() + harness.store.scanned();
        harness.sync(&alice, Some(&batch)).await;
        measured.push(harness.store.reads() + harness.store.scanned() - before);
    }
    assert_eq!(
        measured[0], measured[1],
        "a sync one event behind touched {} rows in a new room and {} in a \
         room with 800 events already read -- the scan is starting at the \
         room's first row, not at the token",
        measured[0], measured[1]
    );
}

/// A sync that carries news pays no disk barrier.
///
/// A sync writes nothing a client sent, but it hands out a token, and a
/// restart must never allocate a position at or below one a client holds.
/// The checkpoint that promises it was a full fsync on every sync that
/// moved the stream -- that is, on every sync that carried anything --
/// measured before the fix at one barrier per sync: 8 for the 8 below.
/// That is the benchmark's `sync_delta` cell, which lost to Tuwunel on
/// three sittings in a row (#701). The checkpoint now reaches ahead of the
/// token, so one barrier covers many syncs.
///
/// Barriers rather than rows, because the push loop writes its cursor in
/// the background after each send, and only a barrier is the sync's own.
#[tokio::test]
async fn a_sync_carrying_news_pays_no_disk_barrier() {
    let harness = Harness::new();
    let alice = harness.register("alice").await;
    let bob = harness.register("bob").await;
    let room = harness.room(&alice).await;
    harness.invite_and_join(&room, &alice, &bob).await;
    let mut batch = harness.sync(&alice, None).await["next_batch"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut barriers = 0;
    for index in 0..8 {
        harness.send(&room, &bob, &format!("m{index}")).await;
        let before = harness.store.barriers();
        let body = harness.sync(&alice, Some(&batch)).await;
        barriers += harness.store.barriers() - before;
        let timeline = &body["rooms"]["join"][&room]["timeline"]["events"];
        assert_eq!(timeline.as_array().map(Vec::len), Some(1), "{body}");
        batch = body["next_batch"].as_str().unwrap().to_owned();
    }
    assert_eq!(
        barriers, 0,
        "8 syncs, each carrying one message, paid {barriers} fsyncs between \
         them -- the stream checkpoint is being written for every token again"
    );
}

/// The user's rooms are read once per sync, not once per section.
///
/// Every section -- joined, invited, knocked, left, banned -- scanned the
/// user's whole membership index for its own kind, and the joined rooms
/// were scanned again for the ephemeral sections: six rows per room the
/// user is in, on every sync, before any room was looked at. Measured
/// before the fix as the rows a quiet sync scans:
///
/// ```text
/// rooms     1    8
/// scanned   6    48
/// ```
///
/// One row per room is the floor: a sync has to know which rooms it is
/// answering for.
#[tokio::test]
async fn a_sync_reads_the_membership_index_once() {
    let mut measured = Vec::new();
    for rooms in [1usize, 8] {
        let harness = Harness::new();
        let alice = harness.register("alice").await;
        for index in 0..rooms {
            let room = harness.room(&alice).await;
            harness.send(&room, &alice, &format!("seed{index}")).await;
        }
        let batch = harness.sync(&alice, None).await["next_batch"]
            .as_str()
            .unwrap()
            .to_owned();

        let before = harness.store.scanned();
        harness.sync(&alice, Some(&batch)).await;
        measured.push(harness.store.scanned() - before);
    }
    assert!(
        measured[1] - measured[0] <= 7,
        "a quiet sync scanned {} rows for one room and {} for eight -- more \
         than one row for each room added, so the membership index is being \
         read once per section again",
        measured[0],
        measured[1]
    );
}

/// A sync asks the store about the rooms where something happened, and not
/// about each room its user is in.
///
/// Every joined room was asked for its part of the window, and again for
/// the members who moved in it, to hear "nothing" from all but one. A client
/// that waits asks this on every wake. Measured before the fix as the scans
/// of a sync that carries one message:
///
/// ```text
/// rooms               8    40
/// classic             28   92
/// sliding             23   55
/// sliding, all shown  35   131
/// ```
#[tokio::test]
async fn a_sync_asks_only_the_rooms_where_something_happened() {
    for (kind, window) in [
        ("classic", None),
        ("sliding", Some(2)),
        ("whole list", Some(100)),
    ] {
        let mut measured = Vec::new();
        for rooms in [8_usize, 40] {
            let harness = Harness::new();
            let alice = harness.register("alice").await;
            let bob = harness.register("bob").await;
            let mut room = String::new();
            for _ in 0..rooms {
                room = harness.room(&alice).await;
            }
            harness.invite_and_join(&room, &alice, &bob).await;
            harness.say(&room, &bob, "before", "before").await;
            let mut since = None;
            for _ in 0..2 {
                since = Some(next(
                    &harness.either(&alice, window, since.as_deref()).await,
                ));
            }
            harness.say(&room, &bob, "the news", "news").await;

            let before = harness.store.scans();
            let body = harness.either(&alice, window, since.as_deref()).await;
            measured.push(harness.store.scans() - before);
            assert!(body.to_string().contains("the news"), "{kind}: {body}");
        }
        // A few apart is the push loop, which reads the same message in the
        // background. One scan for each room added would be 32 more.
        assert!(
            measured[1] <= measured[0] + 8,
            "{kind}: a sync with one message made {} scans for a user in 8 rooms and {} for \
             one in 40 -- it is asking every room again",
            measured[0],
            measured[1]
        );
    }
}

/// Nor does it when one message took a thousand positions of the stream.
///
/// A message is queued for each other server in its room, and each takes a
/// position. The range a sync reads is then a thousand positions long with
/// one event in it, and its length alone made it look like a day's traffic:
/// every room was asked again, after each message a local user sent to a
/// large federated room.
#[tokio::test]
async fn a_message_to_many_servers_does_not_make_a_sync_ask_every_room() {
    let mut measured = Vec::new();
    for rooms in [8_usize, 40] {
        let harness = Harness::new();
        let alice = harness.register("alice").await;
        let bob = harness.register("bob").await;
        let mut room = String::new();
        for _ in 0..rooms {
            room = harness.room(&alice).await;
        }
        harness.invite_and_join(&room, &alice, &bob).await;
        harness.say(&room, &bob, "before", "before").await;
        let mut since = None;
        for _ in 0..2 {
            since = Some(next(&harness.either(&alice, None, since.as_deref()).await));
        }
        harness.say(&room, &bob, "the news", "news").await;
        for _server in 0..1_000 {
            drop(harness.rooms.reserve_stream_id());
        }

        let before = harness.store.scans();
        let body = harness.either(&alice, None, since.as_deref()).await;
        measured.push(harness.store.scans() - before);
        assert!(body.to_string().contains("the news"), "{body}");
    }
    assert!(
        measured[1] <= measured[0] + 8,
        "a sync with one message made {} scans for a user in 8 rooms and {} for one in 40",
        measured[0],
        measured[1]
    );
}

/// The token an answer of either endpoint carries.
fn next(body: &Value) -> String {
    body["next_batch"]
        .as_str()
        .or_else(|| body["pos"].as_str())
        .unwrap()
        .to_owned()
}

/// Nor for the rooms the user left long ago.
///
/// An incremental sync says nothing about a room nobody spoke in since
/// the token, but for every room the user had ever left it read the
/// forgotten flag and the departure's body to find that out: two point
/// reads per left room, on every sync, for as long as the account lives.
/// Measured before the fix as a quiet sync's reads:
///
/// ```text
/// left   1    8
/// reads  6    20
/// ```
#[tokio::test]
async fn rooms_left_long_ago_cost_a_sync_nothing() {
    let mut measured = Vec::new();
    for left in [1usize, 8] {
        let harness = Harness::new();
        let alice = harness.register("alice").await;
        let home = harness.room(&alice).await;
        harness.send(&home, &alice, "seed").await;
        for index in 0..left {
            let room = harness.room(&alice).await;
            harness.send(&room, &alice, &format!("bye{index}")).await;
            harness
                .post(
                    &format!("/_matrix/client/v3/rooms/{room}/leave"),
                    &alice,
                    &json!({}),
                )
                .await;
        }
        let batch = harness.sync(&alice, None).await["next_batch"]
            .as_str()
            .unwrap()
            .to_owned();

        let before = harness.store.reads();
        harness.sync(&alice, Some(&batch)).await;
        measured.push(harness.store.reads() - before);
    }
    assert_eq!(
        measured[0], measured[1],
        "a quiet sync read {} rows with one room left behind and {} with \
         eight -- every departed room is being read on every sync again",
        measured[0], measured[1]
    );
}

/// A highlight is a push-rule question answered against the body, so an
/// unread mention has to be read once. Once: the tally remembers how far it
/// scored, and a sync that finds nothing new after that position reads no
/// body it has already scored, however many unread mentions are waiting.
/// Measured as the reads of a sync that brings one new message on top of a
/// backlog of one unread mention against a backlog of eight.
#[tokio::test]
async fn unread_highlights_are_scored_once_and_not_on_every_sync() {
    let mut measured = Vec::new();
    for mentions in [1usize, 8] {
        let harness = Harness::new();
        let alice = harness.register("alice").await;
        let bob = harness.register("bob").await;
        let mine = harness.room(&alice).await;
        harness.invite_and_join(&mine, &alice, &bob).await;
        for index in 0..mentions {
            harness
                .mention(
                    &mine,
                    &bob,
                    &format!("alice, {index}"),
                    &format!("m{index}"),
                )
                .await;
        }
        let first = harness.sync(&alice, None).await;
        let counts = &first["rooms"]["join"][&mine]["unread_notifications"];
        assert_eq!(counts["highlight_count"], mentions, "{counts}");
        let batch = first["next_batch"].as_str().unwrap().to_owned();

        // One more message, so the room is in the next window and its badge
        // is served again: the new body is scored, the backlog is not.
        harness.say(&mine, &bob, "and one more", "extra").await;
        let before = harness.store.reads();
        let next = harness.sync(&alice, Some(&batch)).await;
        measured.push(harness.store.reads() - before);
        let counts = &next["rooms"]["join"][&mine]["unread_notifications"];
        assert_eq!(counts["highlight_count"], mentions, "{counts}");
    }
    assert_eq!(
        measured[0], measured[1],
        "a sync behind one unread mention read {} and behind eight read {} \
         -- the unread backlog is being scored again",
        measured[0], measured[1]
    );
}

/// What one incremental sync reads as the client falls further behind.
#[tokio::test]
#[ignore = "a measurement, not an assertion"]
async fn reads_versus_token_age() {
    println!("elsewhere  reads for one incremental sync");
    for elsewhere in [0usize, 50, 200, 800] {
        let harness = Harness::new();
        let alice = harness.register("alice").await;
        let bob = harness.register("bob").await;
        let mine = harness.room(&alice).await;
        let theirs = harness.room(&bob).await;

        harness.send(&mine, &alice, "seed").await;
        let batch = harness.sync(&alice, None).await["next_batch"]
            .as_str()
            .unwrap()
            .to_owned();
        for index in 0..elsewhere {
            harness.send(&theirs, &bob, &format!("x{index}")).await;
        }

        let before = harness.store.reads();
        harness.sync(&alice, Some(&batch)).await;
        println!("{elsewhere:>9}  {}", harness.store.reads() - before);
    }
}

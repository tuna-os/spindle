//! What a key backup request reads, counted in stored rows.
//!
//! A backup holds one row for each megolm session the user ever received, so
//! it only grows. A request about one session or one room must not read the
//! rest of it. Counts, not times: see `FjallStore::scanned`.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Map, Value, json};
use spindle_store::FjallStore;
use tempfile::TempDir;
use tower::ServiceExt;

const ROOMS: u64 = 20;
const SESSIONS_PER_ROOM: u64 = 10;
const SESSIONS: u64 = ROOMS * SESSIONS_PER_ROOM;
/// The rows that a request reads besides the backup: the version row, the
/// caller's token and the like.
const OVERHEAD: u64 = 8;

struct Harness {
    _dir: TempDir,
    app: axum::Router,
    store: Arc<FjallStore>,
    token: String,
}

impl Harness {
    /// A user whose backup holds [`SESSIONS`] sessions over [`ROOMS`] rooms.
    async fn with_backup() -> Self {
        let dir = TempDir::new().unwrap();
        let store = Arc::new(FjallStore::open(dir.path()).unwrap());
        let config = spindle_server::Config::parse(
            "[server]\nname = \"example.org\"\n[ratelimit]\nenabled = false\n",
        )
        .unwrap();
        let app = spindle_server::app(config, Arc::clone(&store)).unwrap();
        let mut harness = Self {
            _dir: dir,
            app,
            store,
            token: String::new(),
        };
        let registered = harness
            .ok(
                "POST",
                "/register",
                json!({
                    "username": "alice",
                    "password": "hunter2",
                    "auth": { "type": "m.login.dummy" },
                }),
            )
            .await;
        registered["access_token"]
            .as_str()
            .unwrap()
            .clone_into(&mut harness.token);
        let created = harness
            .ok(
                "POST",
                "/room_keys/version",
                json!({ "algorithm": "alg", "auth_data": {} }),
            )
            .await;
        assert_eq!(created["version"], "1");

        let mut rooms = Map::new();
        for room in 0..ROOMS {
            let sessions: Map<String, Value> = (0..SESSIONS_PER_ROOM)
                .map(|index| (format!("s{index}"), session(5)))
                .collect();
            rooms.insert(format!("!r{room}:x"), json!({ "sessions": sessions }));
        }
        let summary = harness
            .ok(
                "PUT",
                "/room_keys/keys?version=1",
                json!({ "rooms": rooms }),
            )
            .await;
        assert_eq!(summary["count"], SESSIONS);
        harness
    }

    async fn call(&self, method: &str, path: &str, body: Value) -> (StatusCode, Value) {
        let request = Request::builder()
            .method(method)
            .uri(format!("/_matrix/client/v3{path}"))
            .header("authorization", format!("Bearer {}", self.token))
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    async fn ok(&self, method: &str, path: &str, body: Value) -> Value {
        let (status, answer) = self.call(method, path, body).await;
        assert_eq!(status, StatusCode::OK, "{method} {path}: {answer}");
        answer
    }

    /// The answer, and the rows that scans returned to make it.
    async fn scanned(&self, method: &str, path: &str, body: Value) -> (Value, u64) {
        let before = self.store.scanned();
        let answer = self.ok(method, path, body).await;
        (answer, self.store.scanned() - before)
    }
}

fn session(first_message_index: u64) -> Value {
    json!({
        "first_message_index": first_message_index,
        "forwarded_count": 0,
        "is_verified": false,
        "session_data": { "ciphertext": "ct" },
    })
}

#[tokio::test]
async fn reading_one_session_does_not_read_the_backup() {
    let harness = Harness::with_backup().await;
    let (answer, scanned) = harness
        .scanned("GET", "/room_keys/keys/!r3:x/s4?version=1", json!({}))
        .await;
    assert_eq!(answer, session(5));
    assert!(
        scanned <= OVERHEAD,
        "one session of {SESSIONS} read {scanned} rows"
    );

    for absent in ["!r3:x/s99", "!none:x/s4"] {
        let path = format!("/room_keys/keys/{absent}?version=1");
        let (status, answer) = harness.call("GET", &path, json!({})).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{absent}: {answer}");
        assert_eq!(answer["errcode"], "M_NOT_FOUND");
    }
}

#[tokio::test]
async fn reading_one_room_reads_only_that_rooms_sessions() {
    let harness = Harness::with_backup().await;
    // `!r1:x` beside `!r10:x`..`!r19:x`: the framing keeps them apart.
    let (answer, scanned) = harness
        .scanned("GET", "/room_keys/keys/!r1:x?version=1", json!({}))
        .await;
    assert_eq!(
        answer["sessions"].as_object().unwrap().len() as u64,
        SESSIONS_PER_ROOM
    );
    assert!(
        scanned <= SESSIONS_PER_ROOM + OVERHEAD,
        "a room of {SESSIONS_PER_ROOM} sessions read {scanned} rows"
    );

    let absent = harness
        .ok("GET", "/room_keys/keys/!none:x?version=1", json!({}))
        .await;
    assert_eq!(absent, json!({ "sessions": {} }));
}

/// The answer to a write carries the backup's count, and `/version` is
/// asked at every client start. Neither may read the backup to know it.
#[tokio::test]
async fn the_count_does_not_read_the_backup_each_time() {
    let harness = Harness::with_backup().await;
    let calls = [
        ("PUT", "/room_keys/keys/!r3:x/new?version=1", SESSIONS + 1),
        ("GET", "/room_keys/version", SESSIONS + 1),
        ("GET", "/room_keys/version/1", SESSIONS + 1),
        ("DELETE", "/room_keys/keys/!r3:x/new?version=1", SESSIONS),
    ];
    for (method, path, count) in calls {
        let (answer, scanned) = harness.scanned(method, path, session(5)).await;
        assert_eq!(answer["count"], count, "{method} {path}");
        assert!(
            scanned <= OVERHEAD,
            "{method} {path} read {scanned} rows of {SESSIONS}"
        );
    }
}

//! Servers that are down, among the ones a join or a knock may ask.
//!
//! Nothing here measures time. A stub server either never answers, or
//! answers only once another server has been asked: what the client gets
//! back then says whether the silent one held up the rest.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use spindle_store::FjallStore;
use tempfile::TempDir;
use tokio::sync::Semaphore;
use tower::ServiceExt;

/// When a stub answers.
enum Answers {
    AtOnce,
    /// Once this has a permit: never, if nothing gives it one.
    After(Arc<Semaphore>),
}

/// A server that refuses every `make_join` and `make_knock` with its own
/// words, when it answers at all.
struct Stub {
    name: String,
    asked: Arc<AtomicUsize>,
    /// Requests it has not answered, whose asker has not hung up.
    holding: Arc<AtomicUsize>,
    /// Requests it answered: the asker was still there.
    answered: Arc<AtomicUsize>,
}

/// Counts a request as held until it is answered or the asker hangs up.
struct Held(Arc<AtomicUsize>);

impl Drop for Held {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Stub {
    async fn start(
        words: &'static str,
        answers: Answers,
        when_asked: impl Fn() + Clone + Send + Sync + 'static,
    ) -> Self {
        let asked = Arc::new(AtomicUsize::new(0));
        let holding = Arc::new(AtomicUsize::new(0));
        let answered = Arc::new(AtomicUsize::new(0));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let name = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
        let gate = match answers {
            Answers::AtOnce => None,
            Answers::After(gate) => Some(gate),
        };
        let (count, held) = (Arc::clone(&asked), Arc::clone(&holding));
        let done = Arc::clone(&answered);
        let router = axum::Router::new().fallback(move || {
            count.fetch_add(1, Ordering::SeqCst);
            held.fetch_add(1, Ordering::SeqCst);
            let held = Held(Arc::clone(&held));
            when_asked();
            let (gate, done) = (gate.clone(), Arc::clone(&done));
            async move {
                let _held = held;
                if let Some(gate) = gate {
                    gate.acquire().await.unwrap().forget();
                }
                done.fetch_add(1, Ordering::SeqCst);
                (
                    StatusCode::FORBIDDEN,
                    axum::Json(json!({ "errcode": "M_FORBIDDEN", "error": words })),
                )
            }
        });
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        Self {
            name,
            asked,
            holding,
            answered,
        }
    }

    fn asked(&self) -> usize {
        self.asked.load(Ordering::SeqCst)
    }
}

struct Server {
    _dir: TempDir,
    app: axum::Router,
    token: String,
}

impl Server {
    async fn start() -> Self {
        let dir = TempDir::new().unwrap();
        let store = Arc::new(FjallStore::open(dir.path()).unwrap());
        let config = spindle_server::Config::parse(
            "[server]\nname = \"example.org\"\n[ratelimit]\nenabled = false\n\
             [federation]\ninsecure_http = true\nallow_internal = [\"127.0.0.0/8\"]\n",
        )
        .unwrap();
        let app = spindle_server::app(config, store).expect("the app builds");
        let mut server = Self {
            _dir: dir,
            app,
            token: String::new(),
        };
        let (status, body) = server
            .post(
                "/_matrix/client/v3/register",
                &json!({
                    "username": "bob",
                    "password": "hunter2",
                    "auth": { "type": "m.login.dummy", "session": "register" },
                }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["access_token"]
            .as_str()
            .unwrap()
            .clone_into(&mut server.token);
        server
    }

    async fn post(&self, path: &str, body: &Value) -> (StatusCode, Value) {
        let mut request = Request::builder()
            .method("POST")
            .uri(path)
            .header("content-type", "application/json");
        if !self.token.is_empty() {
            request = request.header("authorization", format!("Bearer {}", self.token));
        }
        let request = request.body(Body::from(body.to_string())).unwrap();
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

    /// Join or knock on a room of `first`'s, which `second` may hold too.
    async fn enter(&self, how: &str, first: &Stub, second: &Stub) -> (StatusCode, Value) {
        self.post(
            &format!(
                "/_matrix/client/v3/{how}/!room:{0}?server_name={0}&server_name={1}",
                first.name, second.name
            ),
            &json!({}),
        )
        .await
    }
}

/// The second server is asked while the first still has its request, not
/// after the first one's timeout.
#[tokio::test]
async fn a_silent_server_does_not_hold_up_the_next_one() {
    for how in ["join", "knock"] {
        let silent = Stub::start(
            "unheard",
            Answers::After(Arc::new(Semaphore::new(0))),
            || {},
        )
        .await;
        let seen: Arc<Mutex<Vec<usize>>> = Arc::default();
        let (record, holding) = (Arc::clone(&seen), Arc::clone(&silent.holding));
        let live = Stub::start("the room said no", Answers::AtOnce, move || {
            record.lock().unwrap().push(holding.load(Ordering::SeqCst));
        })
        .await;
        let server = Server::start().await;
        // The live server's refusal ends the list only once the silent one
        // has had its time, so it is not awaited.
        tokio::select! {
            _ = server.enter(how, &silent, &live) => {}
            () = async {
                while live.asked() == 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
            } => {}
        }
        assert_eq!(
            *seen.lock().unwrap(),
            [1],
            "{how}: requests the silent server held when the live one was asked"
        );
        assert_eq!(silent.asked(), 1, "{how}");
    }
}

/// Asking the next server does not give up on the first: one that answers
/// late is still listened to.
#[tokio::test]
async fn a_slow_server_is_still_heard_after_the_next_was_asked() {
    let gate = Arc::new(Semaphore::new(0));
    let slow = Stub::start("late, and no", Answers::After(Arc::clone(&gate)), || {}).await;
    let other = Stub::start("also no", Answers::AtOnce, move || gate.add_permits(1)).await;
    let server = Server::start().await;
    let (status, body) = server.enter("join", &slow, &other).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!((slow.asked(), other.asked()), (1, 1), "asked once each");
    assert_eq!(
        slow.answered.load(Ordering::SeqCst),
        1,
        "the slow server was hung up on"
    );
}

/// A refusal moves on to the next server at once, and the first is relayed.
#[tokio::test]
async fn a_refusal_moves_on_and_the_first_one_is_relayed() {
    let first = Stub::start("first no", Answers::AtOnce, || {}).await;
    let second = Stub::start("second no", Answers::AtOnce, || {}).await;
    let server = Server::start().await;
    let (status, body) = server.enter("join", &first, &second).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(
        body["error"].as_str().unwrap().contains("first no"),
        "{body}"
    );
    assert_eq!((first.asked(), second.asked()), (1, 1));
}

//! MSC4508: the sliding-sync extensions' common format and the typing
//! extension under its `org.matrix.msc4508.typing` key.
//!
//! A request that uses the prefixed key gets the bare `{"user_ids": [...]}`
//! per room back under that key; the unprefixed `typing` key keeps the
//! wrapped `m.typing` shape. Scopes: a missing field is everything, an empty
//! array is nothing, and `"*"` is only a name.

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
        let config = spindle_server::Config::parse(
            "[server]\nname = \"example.org\"\n[ratelimit]\nenabled = false\n",
        )
        .unwrap();
        let app =
            spindle_server::app(config, Arc::clone(&store)).expect("a signing key is established");
        Self {
            _dir: dir,
            app,
            store,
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

    async fn request(
        &self,
        method: &str,
        path: &str,
        token: &str,
        body: &Value,
    ) -> (StatusCode, Value) {
        self.call(
            Request::builder()
                .method(method)
                .uri(path)
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
    }

    /// A named room, so window assertions read as room names.
    async fn named_room(&self, token: &str, name: &str) -> String {
        let (status, body) = self
            .request("POST", "/_matrix/client/v3/createRoom", token, &json!({}))
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let room = body["room_id"].as_str().unwrap().to_owned();
        self.request(
            "PUT",
            &format!("/_matrix/client/v3/rooms/{room}/state/m.room.name"),
            token,
            &json!({ "name": name }),
        )
        .await;
        room
    }

    async fn say(&self, room: &str, token: &str, text: &str, txn: &str) {
        let (status, body) = self
            .request(
                "PUT",
                &format!("/_matrix/client/v3/rooms/{room}/send/m.room.message/{txn}"),
                token,
                &json!({ "msgtype": "m.text", "body": text }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    async fn invite(&self, room: &str, token: &str, username: &str) {
        let (status, body) = self
            .request(
                "POST",
                &format!("/_matrix/client/v3/rooms/{room}/invite"),
                token,
                &json!({ "user_id": format!("@{username}:example.org") }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    async fn join(&self, room: &str, token: &str) {
        let (status, body) = self
            .request(
                "POST",
                &format!("/_matrix/client/v3/rooms/{room}/join"),
                token,
                &json!({}),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    async fn leave(&self, room: &str, token: &str) {
        let (status, body) = self
            .request(
                "POST",
                &format!("/_matrix/client/v3/rooms/{room}/leave"),
                token,
                &json!({}),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    async fn sliding(&self, token: &str, pos: Option<&str>, body: &Value) -> Value {
        let (status, response) = self.sliding_status(token, pos, body).await;
        assert_eq!(status, StatusCode::OK, "{response}");
        response
    }

    async fn sliding_status(
        &self,
        token: &str,
        pos: Option<&str>,
        body: &Value,
    ) -> (StatusCode, Value) {
        let path = match pos {
            Some(pos) => {
                format!("/_matrix/client/unstable/org.matrix.simplified_msc3575/sync?pos={pos}")
            }
            None => "/_matrix/client/unstable/org.matrix.simplified_msc3575/sync".to_owned(),
        };
        self.request("POST", &path, token, body).await
    }

    /// A second device of an existing account.
    async fn login(&self, username: &str) -> String {
        let (status, body) = self
            .call(
                Request::builder()
                    .method("POST")
                    .uri("/_matrix/client/v3/login")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "type": "m.login.password",
                            "identifier": { "type": "m.id.user", "user": username },
                            "password": "hunter2",
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["access_token"].as_str().unwrap().to_owned()
    }
}

/// Alice typing (or not) in `room`, with `timeout_ms` when she starts.
async fn set_typing(harness: &Harness, alice: &str, room: &str, typing: bool, timeout_ms: u64) {
    let (status, body) = harness
        .request(
            "PUT",
            &format!("/_matrix/client/v3/rooms/{room}/typing/@alice:example.org"),
            alice,
            &json!({ "typing": typing, "timeout": timeout_ms }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

fn pos(response: &Value) -> String {
    response["pos"].as_str().expect("a pos").to_owned()
}

fn request(extensions: &Value) -> Value {
    json!({
        "lists": { "main": { "ranges": [[0, 5]], "timeline_limit": 1 } },
        "extensions": extensions,
    })
}

const KEY: &str = "org.matrix.msc4508.typing";

/// Alice and bob in one room with alice typing.
async fn typing_room(harness: &Harness) -> (String, String, String) {
    let alice = harness.register("alice").await;
    let bob = harness.register("bob").await;
    let room = harness.named_room(&alice, "Typing").await;
    harness.invite(&room, &alice, "bob").await;
    harness.join(&room, &bob).await;
    set_typing(harness, &alice, &room, true, 30_000).await;
    (alice, bob, room)
}

#[tokio::test]
async fn msc4508_the_prefixed_key_answers_with_the_bare_shape() {
    let harness = Harness::new();
    let (_alice, bob, room) = typing_room(&harness).await;

    let prefixed = harness
        .sliding(&bob, None, &request(&json!({ KEY: { "enabled": true } })))
        .await;
    assert_eq!(
        prefixed["extensions"][KEY]["rooms"][&room],
        json!({ "user_ids": ["@alice:example.org"] }),
        "{prefixed}"
    );
    assert!(prefixed["extensions"].get("typing").is_none(), "{prefixed}");

    let plain = harness
        .sliding(
            &bob,
            None,
            &request(&json!({ "typing": { "enabled": true } })),
        )
        .await;
    assert_eq!(
        plain["extensions"]["typing"]["rooms"][&room],
        json!({ "type": "m.typing", "content": { "user_ids": ["@alice:example.org"] } }),
        "{plain}"
    );
    assert!(plain["extensions"].get(KEY).is_none(), "{plain}");
}

#[tokio::test]
async fn msc4508_unknown_extension_keys_are_ignored_and_toggling_works() {
    let harness = Harness::new();
    let (_alice, bob, room) = typing_room(&harness).await;

    let first = harness
        .sliding(
            &bob,
            None,
            &request(
                &json!({ "org.example.nonsense": { "enabled": true }, KEY: { "enabled": true } }),
            ),
        )
        .await;
    assert!(
        first["extensions"][KEY]["rooms"][&room].is_object(),
        "{first}"
    );

    // Off mid-connection: accepted, and the extension goes quiet.
    let off = harness
        .sliding(
            &bob,
            Some(&pos(&first)),
            &request(&json!({ KEY: { "enabled": false } })),
        )
        .await;
    assert_eq!(off["extensions"], json!({}), "{off}");

    // On again: accepted, and the extension answers under its own key.
    let on = harness
        .sliding(
            &bob,
            Some(&pos(&off)),
            &request(&json!({ KEY: { "enabled": true } })),
        )
        .await;
    assert!(on["extensions"][KEY]["rooms"].is_object(), "{on}");
}

#[tokio::test]
async fn msc4508_an_empty_lists_array_scopes_typing_to_subscriptions() {
    let harness = Harness::new();
    let (_alice, bob, room) = typing_room(&harness).await;

    let listed = harness
        .sliding(
            &bob,
            None,
            &request(&json!({ KEY: { "enabled": true, "lists": [] } })),
        )
        .await;
    assert!(
        listed["extensions"][KEY]["rooms"]
            .as_object()
            .unwrap()
            .is_empty(),
        "{listed}"
    );

    let mut body = request(&json!({ KEY: { "enabled": true, "lists": [] } }));
    body["room_subscriptions"] = json!({ &room: { "timeline_limit": 1 } });
    let subscribed = harness.sliding(&bob, None, &body).await;
    assert!(
        subscribed["extensions"][KEY]["rooms"][&room].is_object(),
        "{subscribed}"
    );
}

#[tokio::test]
async fn msc4508_a_star_names_nothing() {
    let harness = Harness::new();
    let (_alice, bob, _room) = typing_room(&harness).await;
    let response = harness
        .sliding(
            &bob,
            None,
            &request(&json!({ KEY: { "enabled": true, "lists": ["*"], "rooms": ["*"] } })),
        )
        .await;
    assert!(
        response["extensions"][KEY]["rooms"]
            .as_object()
            .unwrap()
            .is_empty(),
        "{response}"
    );
}

#[tokio::test]
async fn msc4508_a_room_the_user_left_leaks_nothing() {
    let harness = Harness::new();
    let (alice, bob, room) = typing_room(&harness).await;
    harness.leave(&room, &bob).await;
    set_typing(&harness, &alice, &room, true, 30_000).await;
    let mut body = request(&json!({ KEY: { "enabled": true } }));
    body["room_subscriptions"] = json!({ &room: { "timeline_limit": 1 } });
    let response = harness.sliding(&bob, None, &body).await;
    assert!(
        response["extensions"][KEY]["rooms"].get(&room).is_none(),
        "{response}"
    );
}

#[tokio::test]
async fn msc4508_a_typing_change_wakes_the_long_poll() {
    let harness = Arc::new(Harness::new());
    let (alice, bob, room) = typing_room(&harness).await;
    let first = harness
        .sliding(&bob, None, &request(&json!({ KEY: { "enabled": true } })))
        .await;
    let mut poll = request(&json!({ KEY: { "enabled": true } }));
    poll["timeout"] = json!(30_000);
    let since = pos(&first);
    let waiting = {
        let harness = Arc::clone(&harness);
        let bob = bob.clone();
        tokio::spawn(async move { harness.sliding(&bob, Some(&since), &poll).await })
    };
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    set_typing(&harness, &alice, &room, false, 0).await;
    let woken = tokio::time::timeout(std::time::Duration::from_secs(5), waiting)
        .await
        .expect("the long poll slept through a typing change")
        .unwrap();
    assert_eq!(
        woken["extensions"][KEY]["rooms"][&room],
        json!({ "user_ids": [] }),
        "{woken}"
    );
}

#[tokio::test]
async fn msc4508_is_advertised_unstable_only() {
    let harness = Harness::new();
    let (status, body) = harness
        .request("GET", "/_matrix/client/versions", "", &json!({}))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["unstable_features"]["org.matrix.msc4508"], json!(true));
    assert!(
        body["unstable_features"]
            .get("org.matrix.msc4508.stable")
            .is_none()
    );
}

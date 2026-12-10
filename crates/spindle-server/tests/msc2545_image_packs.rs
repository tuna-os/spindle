//! MSC2545 image packs (custom emoji and stickers).
//!
//! The proposal asks the homeserver for nothing of its own: a pack is
//! account data (`m.image_pack`, `m.image_pack.rooms`) or room state
//! (`m.image_pack` with the pack name as state key), and every part of the
//! pack is read by the client. These tests pin what a client relies on:
//! the server stores that content unchanged, under the exact keys the MSC
//! names, and delivers it in `/sync`.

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
        Self::with_config("")
    }

    /// The default harness plus `extra` TOML, for the tests about caps.
    fn with_config(extra: &str) -> Self {
        let dir = TempDir::new().unwrap();
        let store = Arc::new(FjallStore::open(dir.path()).unwrap());
        let config =
            spindle_server::Config::parse(&format!("[server]\nname = \"example.org\"\n{extra}"))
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

    async fn put(&self, path: &str, token: &str, body: &Value) -> (StatusCode, Value) {
        self.call(
            Request::builder()
                .method("PUT")
                .uri(path)
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
    }

    async fn post(&self, path: &str, token: &str, body: &Value) -> (StatusCode, Value) {
        self.call(
            Request::builder()
                .method("POST")
                .uri(path)
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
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

    async fn create_room(&self, token: &str) -> String {
        let (status, body) = self
            .post("/_matrix/client/v3/createRoom", token, &json!({}))
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["room_id"].as_str().unwrap().to_owned()
    }

    #[allow(dead_code)]
    async fn sync(&self, token: &str) -> Value {
        let (status, body) = self.get("/_matrix/client/v3/sync", token).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }
}

fn pack() -> Value {
    json!({
        "images": {
            "partyparrot": {
                "url": "mxc://example.org/parrot",
                "body": "Party parrot",
                "info": { "mimetype": "image/gif", "w": 128, "h": 128, "size": 4096 },
                "usage": ["emoticon", "sticker"],
            },
        },
        "pack": {
            "display_name": "Parrots",
            "avatar_url": "mxc://example.org/avatar",
            "usage": ["emoticon"],
            "attribution": "Someone, CC-BY",
        },
    })
}

/// The `content` stored under `event_type`, or `None` if the events block has
/// no such type.
fn from_events(events: &Value, event_type: &str) -> Option<Value> {
    events
        .as_array()?
        .iter()
        .find(|event| event["type"] == event_type)
        .map(|event| event["content"].clone())
}

#[tokio::test]
async fn msc2545_user_pack_and_room_list_round_trip_as_account_data() {
    let harness = Harness::new();
    let alice = harness.register("alice").await;
    let room = harness.create_room(&alice).await;
    let rooms = json!({ "rooms": { room.clone(): { "": {} } } });

    for (event_type, content) in [("m.image_pack", pack()), ("m.image_pack.rooms", rooms)] {
        let path = format!("/_matrix/client/v3/user/@alice:example.org/account_data/{event_type}");
        let (status, body) = harness.put(&path, &alice, &content).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, body) = harness.get(&path, &alice).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body, content, "{event_type} must come back unchanged");
    }

    let sync = harness.sync(&alice).await;
    let events = &sync["account_data"]["events"];
    assert_eq!(from_events(events, "m.image_pack"), Some(pack()));
    assert!(from_events(events, "m.image_pack.rooms").is_some());
}

#[tokio::test]
async fn msc2545_room_packs_are_state_keyed_by_pack_name() {
    let harness = Harness::new();
    let alice = harness.register("alice").await;
    let room = harness.create_room(&alice).await;
    let mut other = pack();
    other["pack"]["display_name"] = json!("Other");

    // The default pack has the empty state key; a named pack has its name.
    // The legacy unstable type is stored the same way.
    for (event_type, state_key, content) in [
        ("m.image_pack", "", pack()),
        ("m.image_pack", "other", other.clone()),
        ("im.ponies.room_emotes", "", pack()),
    ] {
        let path = format!("/_matrix/client/v3/rooms/{room}/state/{event_type}/{state_key}");
        let (status, body) = harness.put(&path, &alice, &content).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, body) = harness.get(&path, &alice).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body, content, "{event_type} {state_key:?}");
    }

    let (status, state) = harness
        .get(&format!("/_matrix/client/v3/rooms/{room}/state"), &alice)
        .await;
    assert_eq!(status, StatusCode::OK, "{state}");
    let packs: Vec<&Value> = state
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| event["type"] == "m.image_pack")
        .collect();
    assert_eq!(packs.len(), 2, "one event per pack name: {state}");

    let sync = harness.sync(&alice).await;
    // An initial sync may carry the pack in either list, and `state.events` is
    // present but empty when the pack landed in the timeline.
    let joined = &sync["rooms"]["join"][room.as_str()];
    assert!(joined.is_object(), "the room appears in sync: {sync}");
    let in_sync = ["state", "timeline"].iter().any(|section| {
        joined[section]["events"]
            .as_array()
            .is_some_and(|events| events.iter().any(|event| event["type"] == "m.image_pack"))
    });
    assert!(in_sync, "the pack reaches clients through sync");
}

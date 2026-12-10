//! A `send_join` answer is checked before it is recorded into a room this
//! server already holds. A local account names the server its join goes
//! through (`server_name`), so the answer is a stranger's word: unchecked,
//! it put events no member's server signed into a private room held here,
//! and the account that asked was joined and read the room's history.

use std::sync::Arc;

use axum::body::Body;
use axum::http::Request;
use ruma::{CanonicalJsonValue, RoomVersionId};
use serde_json::{Value, json};
use spindle_core::Pdu;
use spindle_server::{rooms::Rooms, signing::ServerKey};
use spindle_store::FjallStore;
use tempfile::TempDir;
use tower::ServiceExt;

const ALICE: &str = "@alice:example.org";
const MALLORY: &str = "@mallory:example.org";

fn canonical(value: &Value) -> ruma::CanonicalJsonObject {
    let CanonicalJsonValue::Object(object) = CanonicalJsonValue::try_from(value.clone()).unwrap()
    else {
        unreachable!()
    };
    object
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
        .try_into()
        .unwrap()
}

fn edge(event: &(String, Value)) -> Value {
    serde_json::to_value(
        spindle_core::version::edge(&event.0, &canonical(&event.1), &RoomVersionId::V10).unwrap(),
    )
    .unwrap()
}

#[allow(clippy::too_many_arguments, reason = "an event's fields")]
fn forge(
    room: &str,
    signer_name: &str,
    signer: &ServerKey,
    sender: &str,
    kind: &str,
    state_key: &str,
    content: &Value,
    depth: u64,
    ts: u64,
    prev: &[&(String, Value)],
    auth: &[&(String, Value)],
) -> (String, Value) {
    let body = json!({"room_id":room,"sender":sender,"type":kind,"state_key":state_key,
        "origin_server_ts":ts,"depth":depth,
        "prev_events":prev.iter().map(|event| edge(event)).collect::<Vec<_>>(),
        "auth_events":auth.iter().map(|event| edge(event)).collect::<Vec<_>>(),
        "content":content});
    let event = Pdu::sign(
        RoomVersionId::V10,
        canonical(&body),
        signer_name,
        signer.pair(),
    )
    .unwrap();
    (
        event.event_id().as_str().to_owned(),
        serde_json::to_value(event.canonical()).unwrap(),
    )
}

async fn call(
    app: &axum::Router,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (u16, Value) {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    let body = if let Some(body) = body {
        builder = builder.header("content-type", "application/json");
        Body::from(body.to_string())
    } else {
        Body::empty()
    };
    let response = app
        .clone()
        .oneshot(builder.body(body).unwrap())
        .await
        .unwrap();
    let status = response.status().as_u16();
    let bytes = axum::body::to_bytes(response.into_body(), 8 * 1024 * 1024)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn fed_config() -> spindle_server::Config {
    spindle_server::Config::parse(
        "[server]\nname = \"example.org\"\n[ratelimit]\nenabled = false\n\
         [federation]\ninsecure_http = true\nallow_internal = [\"127.0.0.0/8\"]\n",
    )
    .unwrap()
}

/// Alice made a private room, said something and left: the room is held
/// here with no local member. Mallory, never invited, asks to join it
/// through a server she names. That server answers `make_join` and
/// `send_join` with a membership and a public join rule it signed in
/// alice's name.
#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "one room, one hostile server, one join"
)]
async fn a_forged_join_answer_does_not_open_a_held_private_room() {
    let dir = TempDir::new().unwrap();
    let store = Arc::new(FjallStore::open(dir.path()).unwrap());
    let key = ServerKey::load_or_create(store.as_ref()).unwrap();
    let room;
    let create;
    {
        let rooms = Rooms::new(Arc::clone(&store), "example.org");
        room = rooms
            .create(
                ALICE,
                key.pair(),
                None,
                None,
                Some("private_chat"),
                &[],
                &[],
                Some("10"),
                None,
                None,
                &serde_json::Map::new(),
            )
            .unwrap();
        rooms
            .send(
                &room,
                ALICE,
                key.pair(),
                "m.room.message",
                &json!({"msgtype":"m.text","body":"the secret"}),
            )
            .unwrap();
        rooms
            .set_membership(&room, ALICE, ALICE, "leave", None, key.pair())
            .unwrap();
        let state = rooms.state(&room).unwrap();
        let create_id = state.iter().find(|e| e["type"] == "m.room.create").unwrap()["event_id"]
            .as_str()
            .unwrap()
            .to_owned();
        create = (create_id.clone(), rooms.pdu(&room, &create_id).unwrap());
    }

    // The hostile server.
    let evil_dir = TempDir::new().unwrap();
    let evil_key = ServerKey::load_or_create(&FjallStore::open(evil_dir.path()).unwrap()).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let evil = listener.local_addr().unwrap().to_string();
    let mut document = canonical(
        &json!({"server_name":evil,"valid_until_ts":now()+86_400_000,
        "verify_keys":{evil_key.key_id():{"key":evil_key.public_key_base64()}}}),
    );
    ruma::signatures::sign_json(&evil, evil_key.pair(), &mut document).unwrap();
    let document = serde_json::to_value(document).unwrap();
    let later = now() + 60_000;
    let forged_join = forge(
        &room,
        &evil,
        &evil_key,
        ALICE,
        "m.room.member",
        ALICE,
        &json!({"membership":"join"}),
        2,
        later,
        &[&create],
        &[&create],
    );
    let forged_rules = forge(
        &room,
        &evil,
        &evil_key,
        ALICE,
        "m.room.join_rules",
        "",
        &json!({"join_rule":"public"}),
        3,
        later + 1,
        &[&forged_join],
        &[&create, &forged_join],
    );
    let template = json!({"room_id":room,"sender":MALLORY,"type":"m.room.member","state_key":MALLORY,
        "content":{"membership":"join"},"depth":4,
        "prev_events":[edge(&forged_rules)],
        "auth_events":[edge(&create), edge(&forged_rules)]});
    let answer = json!({"state":[create.1, forged_join.1, forged_rules.1],
        "auth_chain":[create.1, forged_join.1]});
    let mock = axum::Router::new()
        .route(
            "/_matrix/key/v2/server",
            axum::routing::get(move || {
                let d = document.clone();
                async move { axum::Json(d) }
            }),
        )
        .route(
            "/_matrix/federation/v1/make_join/{room}/{user}",
            axum::routing::get(move || {
                let t = template.clone();
                async move { axum::Json(json!({"room_version":"10","event":t})) }
            }),
        )
        .route(
            "/_matrix/federation/v2/send_join/{room}/{event}",
            axum::routing::put(move || {
                let a = answer.clone();
                async move { axum::Json(a) }
            }),
        );
    let task = tokio::spawn(async move {
        axum::serve(listener, mock).await.unwrap();
    });

    let app = spindle_server::app(fed_config(), Arc::clone(&store)).unwrap();
    let (status, body) = call(&app, "POST", "/_matrix/client/v3/register", None,
        Some(json!({"username":"mallory","password":"hunter2hunter2","auth":{"type":"m.login.dummy"}}))).await;
    assert_eq!(status, 200, "{body}");
    let token = body["access_token"].as_str().unwrap().to_owned();
    let messages = format!("/_matrix/client/v3/rooms/{room}/messages?dir=b&limit=50");
    let (status, _) = call(&app, "GET", &messages, Some(&token), None).await;
    assert_eq!(status, 403, "a stranger does not read the room");

    let (status, body) = call(
        &app,
        "POST",
        &format!("/_matrix/client/v3/join/{room}?server_name={evil}"),
        Some(&token),
        Some(json!({})),
    )
    .await;
    assert_eq!(status, 403, "the forged answer was recorded: {body}");
    let (status, body) = call(&app, "GET", &messages, Some(&token), None).await;
    assert_eq!(status, 403, "the room's history was served: {body}");
    let rooms = Rooms::new(Arc::clone(&store), "example.org");
    assert!(rooms.joined_member_ids(&room).unwrap().is_empty());
    let rules = rooms
        .state(&room)
        .unwrap()
        .into_iter()
        .find(|event| event["type"] == "m.room.join_rules")
        .unwrap();
    assert_eq!(
        rules["content"]["join_rule"], "invite",
        "the join rule moved"
    );
    task.abort();
}

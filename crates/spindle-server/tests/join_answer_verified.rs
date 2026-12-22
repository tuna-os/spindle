//! A room joined over federation starts from the `send_join` answer, and
//! the client can name the server that gives it. Unchecked, the answer
//! could speak for any user of any server: put local users into rooms they
//! never joined, and stand a forged copy in the place of a real room.

use std::sync::Arc;

use axum::body::Body;
use axum::http::Request;
use ruma::{CanonicalJsonValue, RoomVersionId};
use serde_json::{Value, json};
use spindle_core::Pdu;
use spindle_server::signing::ServerKey;
use spindle_store::FjallStore;
use tempfile::TempDir;
use tower::ServiceExt;

const BOB: &str = "@bob:example.org";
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

/// A server that answers one join with what a test gives it.
struct Resident {
    name: String,
    key: ServerKey,
    listener: tokio::net::TcpListener,
    _dir: TempDir,
}

impl Resident {
    async fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let key = ServerKey::load_or_create(&FjallStore::open(dir.path()).unwrap()).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        Self {
            name: listener.local_addr().unwrap().to_string(),
            key,
            listener,
            _dir: dir,
        }
    }

    /// An event of `sender`, whoever that is, signed by this server.
    fn event(
        &self,
        room: &str,
        sender: &str,
        kind: &str,
        state_key: &str,
        content: &Value,
        cited: &[&(String, Value)],
    ) -> (String, Value) {
        let depth = 1 + u64::try_from(cited.len()).unwrap();
        let prev: Vec<_> = cited.last().copied().into_iter().collect();
        forge(
            room,
            &self.name,
            &self.key,
            sender,
            kind,
            state_key,
            content,
            depth,
            now(),
            &prev,
            cited,
        )
    }

    fn serve(self, template: &Value, answer: Value) -> tokio::task::JoinHandle<()> {
        let mut document = canonical(&json!({"server_name":self.name,
            "valid_until_ts":now()+86_400_000,
            "verify_keys":{self.key.key_id():{"key":self.key.public_key_base64()}}}));
        ruma::signatures::sign_json(&self.name, self.key.pair(), &mut document).unwrap();
        let document = serde_json::to_value(document).unwrap();
        let made = json!({"room_version":"10","event":template});
        let mock = axum::Router::new()
            .route(
                "/_matrix/key/v2/server",
                axum::routing::get(move || async move { axum::Json(document) }),
            )
            .route(
                "/_matrix/federation/v1/make_join/{room}/{user}",
                axum::routing::get(move || async move { axum::Json(made) }),
            )
            .route(
                "/_matrix/federation/v2/send_join/{room}/{event}",
                axum::routing::put(move || async move { axum::Json(answer) }),
            );
        let listener = self.listener;
        tokio::spawn(async move { axum::serve(listener, mock).await.unwrap() })
    }
}

/// The joiner's server, and a local account's token.
async fn joiner(dir: &TempDir) -> (axum::Router, String) {
    let store = Arc::new(FjallStore::open(dir.path()).unwrap());
    let app = spindle_server::app(fed_config(), store).unwrap();
    let (status, body) = call(
        &app,
        "POST",
        "/_matrix/client/v3/register",
        None,
        Some(json!({"username":"mallory","password":"hunter2hunter2",
            "auth":{"type":"m.login.dummy"}})),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    (app, body["access_token"].as_str().unwrap().to_owned())
}

fn join_template(room: &str, cited: &[&(String, Value)]) -> Value {
    json!({"room_id":room,"sender":MALLORY,"type":"m.room.member","state_key":MALLORY,
        "content":{"membership":"join"},"depth":9,
        "prev_events":[edge(cited.last().unwrap())],
        "auth_events":cited.iter().map(|event| edge(event)).collect::<Vec<_>>()})
}

/// The whole room is another server's, and that server signed none of it.
#[tokio::test]
async fn a_room_another_server_made_up_is_not_joined() {
    let evil = Resident::new().await;
    let via = evil.name.clone();
    let room = "!general:good.example";
    let admin = "@admin:good.example";
    let create = evil.event(
        room,
        admin,
        "m.room.create",
        "",
        &json!({"room_version":"10","creator":admin}),
        &[],
    );
    let seat = evil.event(
        room,
        admin,
        "m.room.member",
        admin,
        &json!({"membership":"join"}),
        &[&create],
    );
    let open = evil.event(
        room,
        admin,
        "m.room.join_rules",
        "",
        &json!({"join_rule":"public"}),
        &[&create, &seat],
    );
    let answer = json!({"state":[create.1, seat.1, open.1],"auth_chain":[create.1, seat.1]});
    let task = evil.serve(&join_template(room, &[&create, &open]), answer);

    let dir = TempDir::new().unwrap();
    let (app, token) = joiner(&dir).await;
    let (status, body) = call(
        &app,
        "POST",
        &format!("/_matrix/client/v3/join/{room}?server_name={via}"),
        Some(&token),
        Some(json!({})),
    )
    .await;
    assert_eq!(status, 502, "a made-up room was joined: {body}");
    let (_, body) = call(
        &app,
        "GET",
        "/_matrix/client/v3/joined_rooms",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(body["joined_rooms"], json!([]));
    task.abort();
}

/// The room is the resident's own and sound, and carries two events that
/// are not: a membership of this server's user that this server never
/// signed, and a topic whose sender lacks the power to set it.
#[tokio::test]
async fn a_join_leaves_out_what_no_one_signed_or_allowed() {
    let resident = Resident::new().await;
    let via = resident.name.clone();
    let room = format!("!open:{via}");
    let (owner, guest) = (format!("@owner:{via}"), format!("@guest:{via}"));
    let join = json!({"membership":"join"});
    let create = resident.event(
        &room,
        &owner,
        "m.room.create",
        "",
        &json!({"room_version":"10","creator":owner}),
        &[],
    );
    let seat = resident.event(&room, &owner, "m.room.member", &owner, &join, &[&create]);
    let levels = resident.event(
        &room,
        &owner,
        "m.room.power_levels",
        "",
        &json!({"users":{&owner:100},"state_default":50}),
        &[&create, &seat],
    );
    let open = resident.event(
        &room,
        &owner,
        "m.room.join_rules",
        "",
        &json!({"join_rule":"public"}),
        &[&create, &seat, &levels],
    );
    let cited = [&create, &levels, &open];
    let guest_seat = resident.event(&room, &guest, "m.room.member", &guest, &join, &cited);
    let forged = resident.event(&room, BOB, "m.room.member", BOB, &join, &cited);
    let not_allowed = resident.event(
        &room,
        &guest,
        "m.room.topic",
        "",
        &json!({"topic":"owned"}),
        &[&create, &levels, &guest_seat],
    );
    let base = [&create.1, &seat.1, &levels.1, &open.1, &guest_seat.1];
    let mut state: Vec<Value> = base.into_iter().cloned().collect();
    state.extend([forged.1, not_allowed.1]);
    let answer = json!({"state":state,"auth_chain":base});
    let task = resident.serve(&join_template(&room, &cited), answer);

    let dir = TempDir::new().unwrap();
    let (app, token) = joiner(&dir).await;
    let (status, body) = call(
        &app,
        "POST",
        &format!("/_matrix/client/v3/join/{room}?server_name={via}"),
        Some(&token),
        Some(json!({})),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let (_, body) = call(
        &app,
        "GET",
        &format!("/_matrix/client/v3/rooms/{room}/state"),
        Some(&token),
        None,
    )
    .await;
    let held: Vec<(&str, &str)> = body
        .as_array()
        .unwrap()
        .iter()
        .map(|event| {
            (
                event["type"].as_str().unwrap(),
                event["state_key"].as_str().unwrap(),
            )
        })
        .collect();
    for member in [owner.as_str(), guest.as_str(), MALLORY] {
        assert!(
            held.contains(&("m.room.member", member)),
            "{member}: {held:?}"
        );
    }
    assert!(!held.contains(&("m.room.member", BOB)), "{held:?}");
    assert!(!held.contains(&("m.room.topic", "")), "{held:?}");
    task.abort();
}

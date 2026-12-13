//! Inviting a user who lives on another server — two real Spindle
//! instances federating over TCP.
//!
//! The invite is the one event with two authors: built and signed by the
//! inviter's server, co-signed by the invitee's over `v2/invite`, and only
//! then part of the room. What the suite pins: the invited user sees the
//! invite on their own server with enough stripped state to render it,
//! accepting it works with no `via` hint because the inviting server is
//! remembered as the room's known address, and an invite the target's
//! server never co-signed never enters the room.

use std::sync::Arc;

use serde_json::{Value, json};
use spindle_store::FjallStore;
use tempfile::TempDir;

/// One full homeserver on a real TCP listener, named by its own address.
struct Instance {
    _dir: TempDir,
    name: String,
    client: reqwest::Client,
}

impl Instance {
    async fn start() -> Instance {
        Self::start_with("[ratelimit]\nenabled = false\n").await
    }

    async fn start_with(ratelimit: &str) -> Instance {
        static TRACING: std::sync::Once = std::sync::Once::new();
        TRACING.call_once(|| {
            let _ = tracing_subscriber::fmt()
                .with_env_filter("spindle_server=debug")
                .try_init();
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let name = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
        let dir = TempDir::new().unwrap();
        let store = Arc::new(FjallStore::open(dir.path()).unwrap());
        let config = spindle_server::Config::parse(&format!(
            "[server]\nname = \"{name}\"\n{ratelimit}\
             [federation]\ninsecure_http = true\nallow_internal = [\"127.0.0.0/8\"]\nretry_base_ms = 50\n",
        ))
        .unwrap();
        let app = spindle_server::app(config, store).expect("the app builds");
        tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await
            .unwrap();
        });
        Instance {
            _dir: dir,
            name,
            client: reqwest::Client::new(),
        }
    }

    async fn request(
        &self,
        method: reqwest::Method,
        path: &str,
        token: Option<&str>,
        body: Option<&Value>,
    ) -> (u16, Value) {
        let mut request = self
            .client
            .request(method, format!("http://{}{path}", self.name));
        if let Some(token) = token {
            request = request.header("authorization", format!("Bearer {token}"));
        }
        if let Some(body) = body {
            request = request
                .header("content-type", "application/json")
                .body(body.to_string());
        }
        let response = request.send().await.unwrap();
        let status = response.status().as_u16();
        let body = response
            .bytes()
            .await
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or(Value::Null);
        (status, body)
    }

    async fn register(&self, username: &str) -> String {
        let (status, body) = self
            .request(
                reqwest::Method::POST,
                "/_matrix/client/v3/register",
                None,
                Some(&json!({
                    "username": username,
                    "password": "hunter2",
                    "auth": { "type": "m.login.dummy", "session": "register" },
                })),
            )
            .await;
        assert_eq!(status, 200, "{body}");
        body["access_token"].as_str().unwrap().to_owned()
    }

    async fn named_room(&self, token: &str, name: &str) -> String {
        let (status, body) = self
            .request(
                reqwest::Method::POST,
                "/_matrix/client/v3/createRoom",
                Some(token),
                Some(&json!({ "name": name })),
            )
            .await;
        assert_eq!(status, 200, "{body}");
        body["room_id"].as_str().unwrap().to_owned()
    }

    async fn sync(&self, token: &str) -> Value {
        let (status, body) = self
            .request(
                reqwest::Method::GET,
                "/_matrix/client/v3/sync",
                Some(token),
                None,
            )
            .await;
        assert_eq!(status, 200, "{body}");
        body
    }
}

/// Poll until `check` returns true or two seconds pass — federation
/// delivery is asynchronous by design.
async fn eventually(mut check: impl AsyncFnMut() -> bool) -> bool {
    for _ in 0..40 {
        if check().await {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    false
}

#[tokio::test]
#[allow(clippy::too_many_lines, reason = "one story, told end to end")]
async fn an_invited_user_on_another_server_sees_the_invite_and_accepts_it() {
    let remote = Instance::start().await;
    let local = Instance::start().await;

    let alice = remote.register("alice").await;
    let bob = local.register("bob").await;
    let bob_id = format!("@bob:{}", local.name);

    // A private room: nothing but the invite admits bob.
    let room = remote.named_room(&alice, "the reading circle").await;

    let (status, body) = remote
        .request(
            reqwest::Method::POST,
            &format!("/_matrix/client/v3/rooms/{room}/invite"),
            Some(&alice),
            Some(&json!({ "user_id": bob_id })),
        )
        .await;
    assert_eq!(status, 200, "the handshake succeeded: {body}");

    // The invite entered the room on the inviter's side: bob's membership
    // is real state there, which only the co-signed event can be.
    let (status, body) = remote
        .request(
            reqwest::Method::GET,
            &format!("/_matrix/client/v3/rooms/{room}/state/m.room.member/{bob_id}"),
            Some(&alice),
            None,
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["membership"].as_str(), Some("invite"));

    // Bob's own server shows the invite, with enough stripped state to
    // render it: the room's name and who is asking.
    let sync = local.sync(&bob).await;
    let invite = &sync["rooms"]["invite"][&room];
    assert!(!invite.is_null(), "the invite is in bob's sync: {sync}");
    let events = invite["invite_state"]["events"].as_array().unwrap();
    let has_name = events.iter().any(|event| {
        event["type"] == "m.room.name" && event["content"]["name"] == "the reading circle"
    });
    let has_invite = events.iter().any(|event| {
        event["type"] == "m.room.member"
            && event["state_key"] == json!(bob_id)
            && event["content"]["membership"] == json!("invite")
    });
    assert!(has_name, "the room's name renders: {events:?}");
    assert!(has_invite, "the ask itself renders: {events:?}");

    // Accepting needs no `via`: the inviting server is the remembered
    // address of a room this server has never held.
    let (status, body) = local
        .request(
            reqwest::Method::POST,
            &format!("/_matrix/client/v3/join/{room}"),
            Some(&bob),
            Some(&json!({})),
        )
        .await;
    assert_eq!(status, 200, "the invite admits bob: {body}");

    // Both sides converge on the join.
    assert!(
        eventually(async || {
            let (_, members) = remote
                .request(
                    reqwest::Method::GET,
                    &format!("/_matrix/client/v3/rooms/{room}/joined_members"),
                    Some(&alice),
                    None,
                )
                .await;
            members["joined"][&bob_id].is_object()
        })
        .await,
        "the inviter's server sees bob joined"
    );
    let sync = local.sync(&bob).await;
    assert!(
        sync["rooms"]["join"][&room].is_object(),
        "the room moved from invite to join: {sync}"
    );
    assert!(
        sync["rooms"]["invite"][&room].is_null(),
        "and the invite is gone: {sync}"
    );
}

#[tokio::test]
async fn an_invite_nobody_cosigns_never_enters_the_room() {
    let remote = Instance::start().await;
    let alice = remote.register("alice").await;
    let room = remote.named_room(&alice, "unreachable guest").await;

    // Port 9 answers nothing; the invitee's server never co-signs.
    let (status, body) = remote
        .request(
            reqwest::Method::POST,
            &format!("/_matrix/client/v3/rooms/{room}/invite"),
            Some(&alice),
            Some(&json!({ "user_id": "@ghost:127.0.0.1:9" })),
        )
        .await;
    assert_eq!(status, 502, "the invite fails loudly: {body}");

    // And fails completely: no half-invite haunts the room's state.
    let (status, _) = remote
        .request(
            reqwest::Method::GET,
            &format!("/_matrix/client/v3/rooms/{room}/state/m.room.member/@ghost:127.0.0.1:9"),
            Some(&alice),
            None,
        )
        .await;
    assert_eq!(status, 404, "no membership was written");
}

#[tokio::test]
async fn an_invite_for_a_user_the_server_does_not_have_is_refused() {
    let remote = Instance::start().await;
    let local = Instance::start().await;
    let alice = remote.register("alice").await;
    let room = remote.named_room(&alice, "ghost hunt").await;

    // The domain is right, the user does not exist: the invitee's server
    // refuses to vouch, and the refusal reaches the inviting client.
    let (status, body) = remote
        .request(
            reqwest::Method::POST,
            &format!("/_matrix/client/v3/rooms/{room}/invite"),
            Some(&alice),
            Some(&json!({ "user_id": format!("@nobody:{}", local.name) })),
        )
        .await;
    assert_eq!(status, 502, "{body}");
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|error| error.contains("did not accept")),
        "the refusal names the peer: {body}"
    );
}

#[tokio::test]
async fn servers_already_in_the_room_hear_about_the_invite() {
    let origin = Instance::start().await;
    let bystander = Instance::start().await;
    let invited = Instance::start().await;

    let alice = origin.register("alice").await;
    let carol = bystander.register("carol").await;
    let bob = invited.register("bob").await;
    let bob_id = format!("@bob:{}", invited.name);

    // Carol's server is in the room before bob is invited...
    let room = origin.named_room(&alice, "the widening circle").await;
    let (status, body) = origin
        .request(
            reqwest::Method::PUT,
            &format!("/_matrix/client/v3/rooms/{room}/state/m.room.join_rules"),
            Some(&alice),
            Some(&json!({ "join_rule": "public" })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let (status, body) = bystander
        .request(
            reqwest::Method::POST,
            &format!("/_matrix/client/v3/join/{room}?server_name={}", origin.name),
            Some(&carol),
            Some(&json!({})),
        )
        .await;
    assert_eq!(status, 200, "{body}");

    let (status, body) = origin
        .request(
            reqwest::Method::POST,
            &format!("/_matrix/client/v3/rooms/{room}/invite"),
            Some(&alice),
            Some(&json!({ "user_id": bob_id })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    // Quiet on bob's server: he was invited, not joined.
    let sync = invited.sync(&bob).await;
    assert!(!sync["rooms"]["invite"][&room].is_null(), "{sync}");

    // ...so the co-signed invite reaches carol's copy of the room like any
    // other event: each server fans out what it originates.
    assert!(
        eventually(async || {
            let (status, body) = bystander
                .request(
                    reqwest::Method::GET,
                    &format!("/_matrix/client/v3/rooms/{room}/state/m.room.member/{bob_id}"),
                    Some(&carol),
                    None,
                )
                .await;
            status == 200 && body["membership"] == json!("invite")
        })
        .await,
        "carol's server heard about bob's invite"
    );
}

#[tokio::test]
async fn a_rejected_invite_leaves_both_sides_clean() {
    let remote = Instance::start().await;
    let local = Instance::start().await;

    let alice = remote.register("alice").await;
    let bob = local.register("bob").await;
    let bob_id = format!("@bob:{}", local.name);

    let room = remote.named_room(&alice, "declined with thanks").await;
    let (status, body) = remote
        .request(
            reqwest::Method::POST,
            &format!("/_matrix/client/v3/rooms/{room}/invite"),
            Some(&alice),
            Some(&json!({ "user_id": bob_id })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let sync = local.sync(&bob).await;
    assert!(!sync["rooms"]["invite"][&room].is_null(), "{sync}");

    // Bob rejects: /leave on a room his server holds no log for walks
    // make_leave/send_leave against the inviting server.
    let (status, body) = local
        .request(
            reqwest::Method::POST,
            &format!("/_matrix/client/v3/rooms/{room}/leave"),
            Some(&bob),
            Some(&json!({})),
        )
        .await;
    assert_eq!(status, 200, "the rejection succeeds: {body}");

    // Gone from bob's sync at once...
    let sync = local.sync(&bob).await;
    assert!(
        sync["rooms"]["invite"][&room].is_null(),
        "the invite stopped appearing: {sync}"
    );

    // ...and the room's real state on the inviting server records the
    // leave, which only the send_leave handshake can have delivered.
    assert!(
        eventually(async || {
            let (status, body) = remote
                .request(
                    reqwest::Method::GET,
                    &format!("/_matrix/client/v3/rooms/{room}/state/m.room.member/{bob_id}"),
                    Some(&alice),
                    None,
                )
                .await;
            status == 200 && body["membership"] == json!("leave")
        })
        .await,
        "the inviter's room state shows the rejection"
    );

    // Rejected is not forbidden forever: alice may ask again.
    let (status, body) = remote
        .request(
            reqwest::Method::POST,
            &format!("/_matrix/client/v3/rooms/{room}/invite"),
            Some(&alice),
            Some(&json!({ "user_id": bob_id })),
        )
        .await;
    assert_eq!(status, 200, "a re-invite after rejection works: {body}");
    // The invite reaches bob's server over federation, through the
    // inviter's outbox, after the inviter has already answered alice: one
    // sync taken at once can land before the PDU does, and did, on a busy
    // runner (two CI runs on unrelated branches). Poll, as the rejection's
    // own federation leg above is polled.
    assert!(
        eventually(async || {
            let sync = local.sync(&bob).await;
            !sync["rooms"]["invite"][&room].is_null()
        })
        .await,
        "the new invite renders"
    );
}

#[tokio::test]
async fn an_invite_revoked_by_the_room_stops_haunting_the_invitee() {
    let remote = Instance::start().await;
    let local = Instance::start().await;

    let alice = remote.register("alice").await;
    let bob = local.register("bob").await;
    let bob_id = format!("@bob:{}", local.name);

    let room = remote.named_room(&alice, "changed our minds").await;
    let (status, body) = remote
        .request(
            reqwest::Method::POST,
            &format!("/_matrix/client/v3/rooms/{room}/invite"),
            Some(&alice),
            Some(&json!({ "user_id": bob_id })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let sync = local.sync(&bob).await;
    assert!(!sync["rooms"]["invite"][&room].is_null(), "{sync}");

    // Alice withdraws the invite: a kick, from a room bob's server holds
    // no log for. The leave event fans out to bob's domain over /send.
    let (status, body) = remote
        .request(
            reqwest::Method::POST,
            &format!("/_matrix/client/v3/rooms/{room}/kick"),
            Some(&alice),
            Some(&json!({ "user_id": bob_id })),
        )
        .await;
    assert_eq!(status, 200, "{body}");

    assert!(
        eventually(async || {
            let sync = local.sync(&bob).await;
            sync["rooms"]["invite"][&room].is_null()
        })
        .await,
        "the revoked invite stops appearing in bob's sync"
    );
}

#[tokio::test]
async fn a_leave_template_for_a_stranger_is_refused() {
    // No membership, no template: the resident server refuses to hand a
    // departure kit for a user who was never invited or joined. This is
    // asserted through the public flow — a /leave for a room the server
    // never heard of and holds no invite for is a clean error, not a
    // fabricated federation departure.
    let local = Instance::start().await;
    let bob = local.register("bob").await;
    let (status, body) = local
        .request(
            reqwest::Method::POST,
            &format!("/_matrix/client/v3/rooms/!nowhere:{}/leave", local.name),
            Some(&bob),
            Some(&json!({})),
        )
        .await;
    assert_ne!(status, 200, "leaving nothing is refused: {body}");
}

/// An invite from another server spends the invitee's budget like a local
/// one (#741): past it, this server refuses to co-sign, so the invite never
/// reaches the user or the room, while someone else here can still be
/// invited.
#[tokio::test]
async fn invites_from_another_server_spend_the_invitees_budget() {
    let remote = Instance::start().await;
    let local = Instance::start_with(
        "[ratelimit]\ninvites_per_target = { per_second = 0.001, burst = 1 }\n",
    )
    .await;
    let alice = remote.register("alice").await;
    let bob = local.register("bob").await;
    local.register("carol").await;
    let first = remote.named_room(&alice, "first").await;
    let second = remote.named_room(&alice, "second").await;
    let invite = async |room: &str, user: &str| {
        remote
            .request(
                reqwest::Method::POST,
                &format!("/_matrix/client/v3/rooms/{room}/invite"),
                Some(&alice),
                Some(&json!({ "user_id": format!("@{user}:{}", local.name) })),
            )
            .await
    };

    let (status, body) = invite(&first, "bob").await;
    assert_eq!(status, 200, "{body}");
    let (status, body) = invite(&second, "bob").await;
    assert_eq!(status, 502, "the peer refused to co-sign: {body}");
    let (status, body) = invite(&second, "carol").await;
    assert_eq!(status, 200, "the budget is bob's alone: {body}");

    let sync = local.sync(&bob).await;
    assert!(!sync["rooms"]["invite"][&first].is_null(), "{sync}");
    assert!(sync["rooms"]["invite"][&second].is_null(), "{sync}");
}

/// An inviting server that is not a Spindle: it serves its key and signs
/// what it sends, and nothing else.
struct ForeignInviter {
    _dir: TempDir,
    name: String,
    key: spindle_server::signing::ServerKey,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for ForeignInviter {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn canonical(value: &Value) -> ruma::CanonicalJsonObject {
    let Ok(ruma::CanonicalJsonValue::Object(object)) =
        ruma::CanonicalJsonValue::try_from(value.clone())
    else {
        unreachable!("the tests build objects")
    };
    object
}

impl ForeignInviter {
    async fn start() -> Self {
        let dir = TempDir::new().unwrap();
        let store = FjallStore::open(dir.path()).unwrap();
        let key = spindle_server::signing::ServerKey::load_or_create(&store).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let name = listener.local_addr().unwrap().to_string();
        let mut document = canonical(&json!({
            "server_name": name,
            "valid_until_ts": 4_000_000_000_000_u64,
            "verify_keys": { key.key_id(): { "key": key.public_key_base64() } },
        }));
        ruma::signatures::sign_json(&name, key.pair(), &mut document).unwrap();
        let document = serde_json::to_value(document).unwrap();
        let app = axum::Router::new().route(
            "/_matrix/key/v2/server",
            axum::routing::get(move || {
                let document = document.clone();
                async move { axum::Json(document) }
            }),
        );
        let task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Self {
            _dir: dir,
            name,
            key,
            task,
        }
    }

    /// PUT `body` to `uri` on `destination`, signed as this server.
    async fn put(&self, destination: &str, uri: &str, body: &Value) -> (u16, Value) {
        let mut request = canonical(&json!({
            "method": "PUT",
            "uri": uri,
            "origin": self.name,
            "destination": destination,
            "content": body,
        }));
        ruma::signatures::sign_json(&self.name, self.key.pair(), &mut request).unwrap();
        let signature = request["signatures"].as_object().unwrap()[&self.name]
            .as_object()
            .unwrap()[&self.key.key_id()]
            .as_str()
            .unwrap()
            .to_owned();
        let response = reqwest::Client::new()
            .put(format!("http://{destination}{uri}"))
            .header(
                "authorization",
                format!(
                    "X-Matrix origin=\"{}\",destination=\"{destination}\",key=\"{}\",sig=\"{signature}\"",
                    self.name,
                    self.key.key_id()
                ),
            )
            .header("content-type", "application/json")
            .body(body.to_string())
            .send()
            .await
            .unwrap();
        let status = response.status().as_u16();
        let body = response
            .bytes()
            .await
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or(Value::Null);
        (status, body)
    }
}

/// Synapse's `invite_room_state` names the room and the inviter but not
/// the invite itself: Synapse adds the invitee's own membership when its
/// own `/sync` serves the invite. A Spindle that served the inviter's list
/// as it came gave its user an invite with no `invite` in it, which Element
/// Web does not list at all, so an invite from a Synapse user never showed
/// (#795, found by Element Call's rig with Synapse in the second seat).
#[tokio::test]
async fn an_invite_whose_stripped_state_leaves_out_the_invite_still_renders() {
    let inviter = ForeignInviter::start().await;
    let local = Instance::start().await;
    let bob = local.register("bob").await;
    let bob_id = format!("@bob:{}", local.name);
    let alice_id = format!("@alice:{}", inviter.name);
    let room = format!("!synapse-room:{}", inviter.name);

    let event = spindle_core::Pdu::sign(
        ruma::RoomVersionId::V10,
        canonical(&json!({
            "type": "m.room.member",
            "room_id": room,
            "sender": alice_id,
            "state_key": bob_id,
            "content": { "membership": "invite", "is_direct": true },
            "origin_server_ts": 1_700_000_000_000_u64,
            "depth": 4,
            "auth_events": [],
            "prev_events": [],
        })),
        &inviter.name,
        inviter.key.pair(),
    )
    .unwrap();
    let event_id = event.event_id().as_str().to_owned();
    let body = json!({
        "room_version": "10",
        "event": serde_json::to_value(event.canonical()).unwrap(),
        // What Synapse sends: the room and the inviter's own membership.
        "invite_room_state": [
            {
                "type": "m.room.create", "state_key": "", "sender": alice_id,
                "content": { "creator": alice_id, "room_version": "10" },
            },
            {
                "type": "m.room.join_rules", "state_key": "", "sender": alice_id,
                "content": { "join_rule": "invite" },
            },
            {
                "type": "m.room.member", "state_key": alice_id, "sender": alice_id,
                "content": { "membership": "join", "displayname": "alice" },
            },
        ],
    });
    let (status, answer) = inviter
        .put(
            &local.name,
            &format!("/_matrix/federation/v2/invite/{room}/{event_id}"),
            &body,
        )
        .await;
    assert_eq!(status, 200, "the invite is co-signed: {answer}");

    let sync = local.sync(&bob).await;
    let events = sync["rooms"]["invite"][&room]["invite_state"]["events"]
        .as_array()
        .unwrap_or_else(|| panic!("the invite is in bob's sync: {sync}"))
        .clone();
    let asks: Vec<&Value> = events
        .iter()
        .filter(|event| event["type"] == "m.room.member" && event["state_key"] == json!(bob_id))
        .collect();
    assert_eq!(asks.len(), 1, "one membership for bob: {events:?}");
    assert_eq!(asks[0]["content"]["membership"], json!("invite"));
    assert_eq!(asks[0]["content"]["is_direct"], json!(true));
    assert_eq!(asks[0]["sender"], json!(alice_id));
    assert!(
        events
            .iter()
            .any(|event| event["type"] == "m.room.member" && event["state_key"] == json!(alice_id)),
        "the inviter's own membership is kept: {events:?}"
    );
}

/// matrix-js-sdk learns that a room is a DM from the invite the user
/// accepted: its `is_direct` and sender, read off the join's
/// `unsigned.prev_content` and `prev_sender`. A join made over federation
/// was stored as it was signed, with no `unsigned`, so a DM from another
/// server was not a DM to the invitee's client and its ring showed as a
/// group call (#795, found by Element Call's rig with Synapse in the second
/// seat).
#[tokio::test]
async fn a_federated_join_carries_the_invite_it_accepts() {
    let remote = Instance::start().await;
    let local = Instance::start().await;
    let alice = remote.register("alice").await;
    let bob = local.register("bob").await;
    let alice_id = format!("@alice:{}", remote.name);
    let bob_id = format!("@bob:{}", local.name);

    let (status, body) = remote
        .request(
            reqwest::Method::POST,
            "/_matrix/client/v3/createRoom",
            Some(&alice),
            Some(&json!({
                "preset": "trusted_private_chat",
                "is_direct": true,
                "invite": [bob_id],
            })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let room = body["room_id"].as_str().unwrap().to_owned();
    let (status, body) = local
        .request(
            reqwest::Method::POST,
            &format!("/_matrix/client/v3/join/{room}"),
            Some(&bob),
            Some(&json!({})),
        )
        .await;
    assert_eq!(status, 200, "{body}");

    let sync = local.sync(&bob).await;
    let joined = &sync["rooms"]["join"][&room];
    let join = ["state", "timeline"]
        .iter()
        .filter_map(|section| joined[section]["events"].as_array())
        .flatten()
        .find(|event| {
            event["type"] == "m.room.member"
                && event["state_key"] == json!(bob_id)
                && event["content"]["membership"] == "join"
        })
        .unwrap_or_else(|| panic!("bob's join is in his sync: {joined}"));
    assert_eq!(
        join["unsigned"]["prev_content"]["membership"],
        json!("invite"),
        "{join}"
    );
    assert_eq!(
        join["unsigned"]["prev_content"]["is_direct"],
        json!(true),
        "{join}"
    );
    assert_eq!(join["unsigned"]["prev_sender"], json!(alice_id), "{join}");
}

/// An invite signed as `inviter`'s user, under `version`, as a server
/// that skips every check a well-behaved one makes before it sends.
fn hostile_invite(
    signer: &ForeignInviter,
    sender_server: &str,
    room: &str,
    target: &str,
    prev_events: &[String],
    auth_events: &[String],
) -> (String, Value) {
    let version = ruma::RoomVersionId::V11;
    let mut event = canonical(&json!({
        "type": "m.room.member",
        "room_id": room,
        "sender": format!("@mallory:{sender_server}"),
        "state_key": target,
        "content": { "membership": "invite" },
        "origin_server_ts": 1_700_000_000_000_u64,
        "depth": 4,
        "auth_events": auth_events,
        "prev_events": prev_events,
    }));
    spindle_core::version::hash_and_sign(sender_server, signer.key.pair(), &mut event, &version)
        .unwrap();
    let event_id = spindle_core::version::event_id(&event, &version).unwrap();
    (event_id, serde_json::to_value(&event).unwrap())
}

/// The IDs of a room's creation events, as a member reads them.
async fn creation_ids(local: &Instance, token: &str, room: &str) -> Value {
    let (status, history) = local
        .request(
            reqwest::Method::GET,
            &format!("/_matrix/client/v3/rooms/{room}/messages?dir=b&limit=50"),
            Some(token),
            None,
        )
        .await;
    assert_eq!(status, 200, "{history}");
    history
}

fn id_of(history: &Value, kind: &str, key: &str) -> String {
    history["chunk"]
        .as_array()
        .unwrap()
        .iter()
        .find(|event| event["type"] == json!(kind) && event["state_key"] == json!(key))
        .unwrap_or_else(|| panic!("no {kind} in {history}"))["event_id"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// An invite that cannot enter a room this server holds is not an
/// out-of-band invite, and it must never replace the invitee's `join`:
/// that row is what every membership check on this server reads.
#[tokio::test]
async fn an_invite_that_fails_ingest_does_not_unjoin_a_member_of_a_held_room() {
    let attacker = ForeignInviter::start().await;
    let local = Instance::start().await;
    let bob = local.register("bob").await;
    let bob_id = format!("@bob:{}", local.name);
    let room = local.named_room(&bob, "bob's room").await;

    // No parents and no auth events: `ingest` cannot place it, whoever sent it.
    let (event_id, event) = hostile_invite(&attacker, &attacker.name, &room, &bob_id, &[], &[]);
    let body = json!({ "room_version": "11", "event": event, "invite_room_state": [] });
    let (status, answer) = attacker
        .put(
            &local.name,
            &format!("/_matrix/federation/v2/invite/{room}/{event_id}"),
            &body,
        )
        .await;
    assert_eq!(
        status, 403,
        "an invite for a joined user is refused: {answer}"
    );

    let sync = local.sync(&bob).await;
    assert!(
        sync["rooms"]["join"][&room].is_object(),
        "bob is still joined to his own room: {sync}"
    );
    assert!(
        sync["rooms"]["invite"][&room].is_null(),
        "and no invite replaced the join: {sync}"
    );
    let (status, body) = local
        .request(
            reqwest::Method::GET,
            &format!("/_matrix/client/v3/rooms/{room}/messages?dir=b&limit=1"),
            Some(&bob),
            None,
        )
        .await;
    assert_eq!(status, 200, "bob can still read the room: {body}");
}

/// In a room this server holds and is in, the rules' refusal of an invite
/// is the answer. Recording it out of band anyway would show the invitee
/// an invite that the room's power levels never allowed.
#[tokio::test]
async fn an_invite_the_rules_refuse_in_a_held_room_is_not_recorded() {
    let attacker = ForeignInviter::start().await;
    let local = Instance::start().await;
    let bob = local.register("bob").await;
    let carol = local.register("carol").await;
    let carol_id = format!("@carol:{}", local.name);
    let room = local.named_room(&bob, "bob's room").await;

    // Real parents and auth events, so the event reaches the rules, and a
    // sender who is not in the room, so the rules refuse it.
    let history = creation_ids(&local, &bob, &room).await;
    let head = history["chunk"][0]["event_id"].as_str().unwrap().to_owned();
    let auth = [
        id_of(&history, "m.room.create", ""),
        id_of(&history, "m.room.power_levels", ""),
        id_of(&history, "m.room.join_rules", ""),
    ];
    let (event_id, event) =
        hostile_invite(&attacker, &attacker.name, &room, &carol_id, &[head], &auth);
    let body = json!({ "room_version": "11", "event": event, "invite_room_state": [] });
    let (status, answer) = attacker
        .put(
            &local.name,
            &format!("/_matrix/federation/v2/invite/{room}/{event_id}"),
            &body,
        )
        .await;
    assert_eq!(status, 403, "the rules' refusal stands: {answer}");

    let sync = local.sync(&carol).await;
    assert!(
        sync["rooms"]["invite"][&room].is_null(),
        "carol is shown no invite the room never made: {sync}"
    );
}

/// An invite is a PDU, held to a PDU's bounds: at most twenty parents,
/// like every event that arrives by any other door.
#[tokio::test]
async fn an_invite_naming_more_parents_than_a_pdu_may_is_refused() {
    let inviter = ForeignInviter::start().await;
    let local = Instance::start().await;
    let bob = local.register("bob").await;
    let bob_id = format!("@bob:{}", local.name);
    let room = format!("!elsewhere:{}", inviter.name);

    let parents: Vec<String> = (0..21).map(|n| format!("$parent{n}")).collect();
    let (event_id, event) = hostile_invite(&inviter, &inviter.name, &room, &bob_id, &parents, &[]);
    let body = json!({ "room_version": "11", "event": event, "invite_room_state": [] });
    let (status, answer) = inviter
        .put(
            &local.name,
            &format!("/_matrix/federation/v2/invite/{room}/{event_id}"),
            &body,
        )
        .await;
    assert_eq!(
        status, 400,
        "an oversized invite is not co-signed: {answer}"
    );

    let sync = local.sync(&bob).await;
    assert!(
        sync["rooms"]["invite"][&room].is_null(),
        "and it is not recorded: {sync}"
    );
}

/// For a room this server holds, the room's own create event states its
/// version; a body naming another is not describing this room.
#[tokio::test]
async fn an_invite_naming_another_version_than_a_held_room_is_refused() {
    let inviter = ForeignInviter::start().await;
    let local = Instance::start().await;
    let bob = local.register("bob").await;
    local.register("carol").await;
    let carol_id = format!("@carol:{}", local.name);
    let room = local.named_room(&bob, "bob's room").await;

    let (_, event) = hostile_invite(&inviter, &inviter.name, &room, &carol_id, &[], &[]);
    // Named as a v10 room would name it, so the path agrees with the body
    // and only the room's own version can tell the two apart.
    let event_id =
        spindle_core::version::event_id(&canonical(&event), &ruma::RoomVersionId::V10).unwrap();
    let body = json!({ "room_version": "10", "event": event, "invite_room_state": [] });
    let (status, answer) = inviter
        .put(
            &local.name,
            &format!("/_matrix/federation/v2/invite/{room}/{event_id}"),
            &body,
        )
        .await;
    assert_eq!(status, 400, "{answer}");
    assert_eq!(
        answer["errcode"],
        json!("M_INCOMPATIBLE_ROOM_VERSION"),
        "{answer}"
    );
}

/// The co-signature goes beside the inviter's, so the inviter's must hold:
/// an event signed with a key its server does not publish is not co-signed.
#[tokio::test]
async fn an_invite_its_senders_server_did_not_sign_is_refused() {
    let inviter = ForeignInviter::start().await;
    let impostor = ForeignInviter::start().await;
    let local = Instance::start().await;
    let bob = local.register("bob").await;
    let bob_id = format!("@bob:{}", local.name);
    let room = format!("!elsewhere:{}", inviter.name);

    // Named as the inviter's event, signed with somebody else's key.
    let (event_id, event) = hostile_invite(&impostor, &inviter.name, &room, &bob_id, &[], &[]);
    let body = json!({ "room_version": "11", "event": event, "invite_room_state": [] });
    let (status, answer) = inviter
        .put(
            &local.name,
            &format!("/_matrix/federation/v2/invite/{room}/{event_id}"),
            &body,
        )
        .await;
    assert_eq!(status, 403, "{answer}");

    let sync = local.sync(&bob).await;
    assert!(sync["rooms"]["invite"][&room].is_null(), "{sync}");
}

/// An invite that never entered a room this server holds is a stranger's
/// word: it must not show the invitee the room's own name, and the invitee
/// must be able to decline it.
#[tokio::test]
async fn an_invite_that_fails_ingest_shows_a_stranger_nothing_of_a_held_room() {
    let attacker = ForeignInviter::start().await;
    let local = Instance::start().await;
    let bob = local.register("bob").await;
    let carol = local.register("carol").await;
    let carol_id = format!("@carol:{}", local.name);
    let room = local.named_room(&bob, "bob's private plans").await;

    // No parents and no auth events: `ingest` cannot place it.
    let (event_id, event) = hostile_invite(&attacker, &attacker.name, &room, &carol_id, &[], &[]);
    let body = json!({ "room_version": "11", "event": event, "invite_room_state": [] });
    let _ = attacker
        .put(
            &local.name,
            &format!("/_matrix/federation/v2/invite/{room}/{event_id}"),
            &body,
        )
        .await;

    let sync = local.sync(&carol).await;
    let shown = sync["rooms"]["invite"][&room].to_string();
    assert!(
        !shown.contains("bob's private plans"),
        "carol, whom nobody in the room invited, is shown its name: {sync}"
    );
    if sync["rooms"]["invite"][&room].is_object() {
        let (status, body) = local
            .request(
                reqwest::Method::POST,
                &format!("/_matrix/client/v3/rooms/{room}/leave"),
                Some(&carol),
                Some(&json!({})),
            )
            .await;
        assert_eq!(status, 200, "carol can decline it: {body}");
        let sync = local.sync(&carol).await;
        assert!(
            sync["rooms"]["invite"][&room].is_null(),
            "and it is gone: {sync}"
        );
    }
}

/// A create event for `room_version` signed by `inviter`, with the room ID
/// it hashes to.
fn hashed_room(inviter: &ForeignInviter, room_version: &str) -> (String, Value) {
    let version = ruma::RoomVersionId::try_from(room_version).unwrap();
    let mut create_json = json!({
        "type": "m.room.create",
        "sender": format!("@alice:{}", inviter.name),
        "state_key": "",
        "content": { "room_version": room_version },
        "origin_server_ts": 1_700_000_000_000_u64,
        "depth": 1,
        "prev_events": [],
    });
    if spindle_core::version::is_state_dag(&version) {
        create_json["prev_state_events"] = json!([]);
    } else {
        create_json["auth_events"] = json!([]);
    }
    let mut create = canonical(&create_json);
    spindle_core::version::hash_and_sign(&inviter.name, inviter.key.pair(), &mut create, &version)
        .unwrap();
    let hash = spindle_core::version::reference_hash(&create, &version).unwrap();
    (format!("!{hash}"), serde_json::to_value(&create).unwrap())
}

/// Send `inviter`'s invite of `bob_id` to `room` under `room_version` with
/// `state` as `invite_room_state`, and return what `local` answered.
async fn invite_with_state(
    inviter: &ForeignInviter,
    local: &Instance,
    room: &str,
    room_version: &str,
    bob_id: &str,
    state: Value,
) -> (u16, Value) {
    let version = ruma::RoomVersionId::try_from(room_version).unwrap();
    let mut invite_json = json!({
        "type": "m.room.member",
        "room_id": room,
        "sender": format!("@alice:{}", inviter.name),
        "state_key": bob_id,
        "content": { "membership": "invite" },
        "origin_server_ts": 1_700_000_000_001_u64,
        "depth": 2,
        "prev_events": [],
    });
    if spindle_core::version::is_state_dag(&version) {
        invite_json["prev_state_events"] = json!([]);
    } else {
        invite_json["auth_events"] = json!([]);
    }
    let event = spindle_core::Pdu::sign(
        version,
        canonical(&invite_json),
        &inviter.name,
        inviter.key.pair(),
    )
    .unwrap();
    let event_id = event.event_id().as_str().to_owned();
    let body = json!({
        "room_version": room_version,
        "event": serde_json::to_value(event.canonical()).unwrap(),
        "invite_room_state": state,
    });
    inviter
        .put(
            &local.name,
            &format!("/_matrix/federation/v2/invite/{room}/{event_id}"),
            &body,
        )
        .await
}

/// A v12 create event signed by `inviter`, with the room ID it hashes to.
fn v12_room(inviter: &ForeignInviter) -> (String, Value) {
    hashed_room(inviter, "12")
}

/// Send `inviter`'s invite of `bob_id` to a v12 room with `state` as the
/// stripped state, and return what `local` answered.
async fn invite_v12(
    inviter: &ForeignInviter,
    local: &Instance,
    room: &str,
    bob_id: &str,
    state: Value,
) -> (u16, Value) {
    invite_with_state(inviter, local, room, "12", bob_id, state).await
}

/// MSC4311: in a v12 room the create event is the only thing that says
/// which room an invite is for, so an invite without it as a PDU that
/// hashes to the room ID is refused with `M_MISSING_PARAM`.
#[tokio::test]
async fn msc4311_a_v12_invite_needs_the_create_event_as_a_pdu_for_its_room() {
    let inviter = ForeignInviter::start().await;
    let local = Instance::start().await;
    let bob = local.register("bob").await;
    let bob_id = format!("@bob:{}", local.name);
    let (room, create) = v12_room(&inviter);

    let (status, answer) = invite_v12(&inviter, &local, &room, &bob_id, json!([])).await;
    assert_eq!(status, 400, "no create event: {answer}");
    assert_eq!(answer["errcode"], json!("M_MISSING_PARAM"), "{answer}");

    // The stripped form: content and sender, no hashes to check.
    let stripped = json!({
        "type": "m.room.create", "state_key": "",
        "sender": create["sender"], "content": create["content"],
    });
    let (status, answer) = invite_v12(&inviter, &local, &room, &bob_id, json!([stripped])).await;
    assert_eq!(status, 400, "stripped create event: {answer}");
    assert_eq!(answer["errcode"], json!("M_MISSING_PARAM"), "{answer}");

    // A real create event, but of another room.
    let other = ForeignInviter::start().await;
    let (_, foreign) = v12_room(&other);
    let (status, answer) = invite_v12(&inviter, &local, &room, &bob_id, json!([foreign])).await;
    assert_eq!(status, 400, "create event of another room: {answer}");
    assert_eq!(answer["errcode"], json!("M_MISSING_PARAM"), "{answer}");
    assert!(local.sync(&bob).await["rooms"]["invite"][&room].is_null());

    let (status, answer) = invite_v12(&inviter, &local, &room, &bob_id, json!([create])).await;
    assert_eq!(status, 200, "the full create event: {answer}");

    // The client API stays stripped: no hashes or signatures reach it.
    let sync = local.sync(&bob).await;
    let events = sync["rooms"]["invite"][&room]["invite_state"]["events"]
        .as_array()
        .unwrap_or_else(|| panic!("the invite is in bob's sync: {sync}"));
    let create = events
        .iter()
        .find(|event| event["type"] == "m.room.create")
        .unwrap_or_else(|| panic!("the create event is shown: {events:?}"));
    assert!(create.get("signatures").is_none(), "{create}");
    assert!(create.get("hashes").is_none(), "{create}");
}

/// A Spindle inviting into a v12 room sends the create event whole, so
/// another Spindle's check passes with no help from the test: the invite
/// is accepted, and its client view is still the stripped form.
#[tokio::test]
async fn msc4311_the_invite_spindle_sends_passes_the_check_it_applies() {
    let remote = Instance::start().await;
    let local = Instance::start().await;
    let alice = remote.register("alice").await;
    let bob = local.register("bob").await;
    let bob_id = format!("@bob:{}", local.name);
    let (status, body) = remote
        .request(
            reqwest::Method::POST,
            "/_matrix/client/v3/createRoom",
            Some(&alice),
            Some(&json!({ "room_version": "12" })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let room = body["room_id"].as_str().unwrap().to_owned();
    let (status, body) = remote
        .request(
            reqwest::Method::POST,
            &format!("/_matrix/client/v3/rooms/{room}/invite"),
            Some(&alice),
            Some(&json!({ "user_id": bob_id })),
        )
        .await;
    assert_eq!(status, 200, "the v12 invite is accepted: {body}");
    let sync = local.sync(&bob).await;
    let events = sync["rooms"]["invite"][&room]["invite_state"]["events"]
        .as_array()
        .unwrap_or_else(|| panic!("the invite is in bob's sync: {sync}"));
    let create = events
        .iter()
        .find(|event| event["type"] == "m.room.create")
        .unwrap_or_else(|| panic!("the create event is shown: {events:?}"));
    assert!(create.get("signatures").is_none(), "{create}");
}

/// Neutrino mesh nodes create rooms under `org.matrix.msc4242.12` and send
/// stripped `invite_room_state` rather than a full `m.room.create` PDU
/// (MSC4311). Those invites must still be accepted so Spindle can join the
/// mesh room, while a foreign full PDU is still refused.
#[tokio::test]
async fn msc4311_a_state_dag_invite_with_stripped_create_event_is_accepted() {
    let inviter = ForeignInviter::start().await;
    let local = Instance::start().await;
    let bob = local.register("bob").await;
    let bob_id = format!("@bob:{}", local.name);
    let version = spindle_core::version::STATE_DAG_V12;
    let (room, create) = hashed_room(&inviter, version);

    // A full create PDU for a different room is still refused.
    let other = ForeignInviter::start().await;
    let (_, foreign) = hashed_room(&other, version);
    let (status, answer) =
        invite_with_state(&inviter, &local, &room, version, &bob_id, json!([foreign])).await;
    assert_eq!(status, 400, "foreign full create PDU: {answer}");
    assert_eq!(answer["errcode"], json!("M_MISSING_PARAM"), "{answer}");

    // The stripped form Neutrino emits is accepted and surfaces in sync.
    let stripped = json!({
        "type": "m.room.create",
        "state_key": "",
        "sender": create["sender"],
        "content": create["content"],
    });
    let (status, answer) =
        invite_with_state(&inviter, &local, &room, version, &bob_id, json!([stripped])).await;
    assert_eq!(status, 200, "stripped state-DAG create event: {answer}");

    let sync = local.sync(&bob).await;
    assert!(
        sync["rooms"]["invite"][&room].is_object(),
        "bob should see the invite in sync: {sync}"
    );
}

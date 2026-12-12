//! MSC4267: forgetting a room when a local user leaves it.
//!
//! A server may forget a room on a user's behalf when they leave, are
//! kicked, or are banned, and it advertises that through the
//! `m.forget_forced_upon_leave` capability so a client's leave UX does not
//! offer a "leave and keep history" option the server will not honour.
//!
//! The marker is the one `/forget` writes, so these tests assert it through
//! the same observable surfaces: the leave section of `/sync` and
//! `/messages`. Re-inviting or rejoining un-forgets through the membership
//! index, the same path a manual forget already takes.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use spindle_store::FjallStore;
use tempfile::TempDir;
use tower::ServiceExt;

struct Harness {
    _dir: TempDir,
    store: Arc<FjallStore>,
    app: axum::Router,
}

impl Harness {
    fn new(rooms: &str) -> Self {
        let dir = TempDir::new().unwrap();
        let store = Arc::new(FjallStore::open(dir.path()).unwrap());
        let config = spindle_server::Config::parse(&format!(
            "[server]\nname = \"example.org\"\n[ratelimit]\nenabled = false\n[rooms]\n{rooms}"
        ))
        .unwrap();
        let app =
            spindle_server::app(config, Arc::clone(&store)).expect("a signing key is established");
        Self {
            _dir: dir,
            store,
            app,
        }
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

    async fn register(&self, username: &str) -> String {
        let (status, body) = self
            .request(
                "POST",
                "/_matrix/client/v3/register",
                "",
                &json!({
                    "username": username,
                    "password": "hunter2",
                    "auth": { "type": "m.login.dummy", "session": "register" },
                }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["access_token"].as_str().unwrap().to_owned()
    }

    async fn create_room(&self, token: &str) -> String {
        let (status, body) = self
            .request("POST", "/_matrix/client/v3/createRoom", token, &json!({}))
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["room_id"].as_str().unwrap().to_owned()
    }

    async fn create_public_room(&self, token: &str) -> String {
        let (status, body) = self
            .request(
                "POST",
                "/_matrix/client/v3/createRoom",
                token,
                &json!({ "preset": "public_chat" }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["room_id"].as_str().unwrap().to_owned()
    }

    /// The marker `index_membership` writes, read directly: `/sync` and
    /// `/messages` show its effect, but an invite is not in the leave
    /// section even when it did clear a marker.
    fn is_forgotten(&self, user_id: &str, room: &str) -> bool {
        spindle_store::ReadView::get(
            self.store.as_ref(),
            &spindle_core::keys::user_room(spindle_core::keys::Keyspace::Forgotten, user_id, room),
        )
        .unwrap()
        .is_some()
    }

    async fn invite(&self, room: &str, host: &str, user_id: &str) {
        let (status, body) = self
            .request(
                "POST",
                &format!("/_matrix/client/v3/rooms/{room}/invite"),
                host,
                &json!({ "user_id": user_id }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "invite: {body}");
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
        assert_eq!(status, StatusCode::OK, "join: {body}");
    }

    async fn admit(&self, room: &str, host: &str, guest: &str, user_id: &str) {
        self.invite(room, host, user_id).await;
        self.join(room, guest).await;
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
        assert_eq!(status, StatusCode::OK, "{text}: {body}");
    }

    async fn sync(&self, token: &str) -> Value {
        let (status, body) = self.get("/_matrix/client/v3/sync", token).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }

    async fn capabilities(&self, token: &str) -> Value {
        let (status, body) = self.get("/_matrix/client/v3/capabilities", token).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["capabilities"].clone()
    }

    async fn leave_rooms(&self, token: &str) -> Vec<String> {
        self.sync(token).await["rooms"]["leave"]
            .as_object()
            .map(|rooms| rooms.keys().cloned().collect())
            .unwrap_or_default()
    }

    /// `/messages` and its status: what a forgotten room refuses, and what a
    /// merely left room still serves.
    async fn messages(&self, room: &str, token: &str) -> (StatusCode, Value) {
        self.get(
            &format!("/_matrix/client/v3/rooms/{room}/messages?dir=b"),
            token,
        )
        .await
    }
}

#[tokio::test]
async fn msc4267_capability_is_off_by_default_and_follows_the_config() {
    let off = Harness::new("");
    let alice = off.register("alice").await;
    let caps = off.capabilities(&alice).await;
    assert_eq!(
        caps["m.forget_forced_upon_leave"],
        json!({ "enabled": false })
    );
    assert_eq!(
        caps["org.matrix.msc4267.forget_forced_upon_leave"],
        json!({ "enabled": false })
    );

    let on = Harness::new("forget_on_leave = true\n");
    let alice = on.register("alice").await;
    let caps = on.capabilities(&alice).await;
    assert_eq!(
        caps["m.forget_forced_upon_leave"],
        json!({ "enabled": true })
    );
    assert_eq!(
        caps["org.matrix.msc4267.forget_forced_upon_leave"],
        json!({ "enabled": true })
    );
}

#[tokio::test]
async fn msc4267_a_leave_is_forgotten_only_when_the_setting_is_on() {
    // With the setting off, the room is still in the leave section and its
    // history is still readable -- today's behaviour.
    let off = Harness::new("");
    let alice = off.register("alice").await;
    let bob = off.register("bob").await;
    let room = off.create_room(&alice).await;
    off.admit(&room, &alice, &bob, "@bob:example.org").await;
    off.say(&room, &alice, "while bob was here", "t1").await;
    let (status, body) = off
        .request(
            "POST",
            &format!("/_matrix/client/v3/rooms/{room}/leave"),
            &bob,
            &json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(off.leave_rooms(&bob).await, vec![room.clone()]);
    assert_eq!(
        off.messages(&room, &bob).await.0,
        StatusCode::OK,
        "a plain leave keeps history"
    );

    // With it on, the same leave writes the marker: the room disappears
    // from `/sync` and `/messages` refuses it.
    let on = Harness::new("forget_on_leave = true\n");
    let alice = on.register("alice").await;
    let bob = on.register("bob").await;
    let room = on.create_room(&alice).await;
    on.admit(&room, &alice, &bob, "@bob:example.org").await;
    on.say(&room, &alice, "while bob was here", "t1").await;
    let (status, body) = on
        .request(
            "POST",
            &format!("/_matrix/client/v3/rooms/{room}/leave"),
            &bob,
            &json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        on.leave_rooms(&bob).await.is_empty(),
        "an auto-forgotten room is out of the leave section"
    );
    assert_eq!(
        on.messages(&room, &bob).await.0,
        StatusCode::FORBIDDEN,
        "history is refused, as after /forget"
    );
}

#[tokio::test]
async fn msc4267_a_kick_and_a_ban_are_forgotten_too() {
    let harness = Harness::new("forget_on_leave = true\n");
    let alice = harness.register("alice").await;
    let bob = harness.register("bob").await;
    let carol = harness.register("carol").await;
    let room = harness.create_room(&alice).await;
    harness.admit(&room, &alice, &bob, "@bob:example.org").await;
    harness
        .admit(&room, &alice, &carol, "@carol:example.org")
        .await;

    let (status, body) = harness
        .request(
            "POST",
            &format!("/_matrix/client/v3/rooms/{room}/kick"),
            &alice,
            &json!({ "user_id": "@bob:example.org", "reason": "off topic" }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "kick: {body}");
    assert!(
        harness.leave_rooms(&bob).await.is_empty(),
        "a kicked local user has the room forgotten"
    );
    assert_eq!(harness.messages(&room, &bob).await.0, StatusCode::FORBIDDEN);

    let (status, body) = harness
        .request(
            "POST",
            &format!("/_matrix/client/v3/rooms/{room}/ban"),
            &alice,
            &json!({ "user_id": "@carol:example.org", "reason": "spam" }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "ban: {body}");
    assert!(
        harness.leave_rooms(&carol).await.is_empty(),
        "a banned local user has the room forgotten"
    );
    assert_eq!(
        harness.messages(&room, &carol).await.0,
        StatusCode::FORBIDDEN
    );

    // The room itself is untouched: the membership events are still there,
    // and so are the other members' views.
    assert_eq!(
        harness.leave_rooms(&alice).await,
        Vec::<String>::new(),
        "the room's own member still has it joined"
    );
}

#[tokio::test]
async fn msc4267_rejoining_or_being_reinvited_unforgets() {
    let harness = Harness::new("forget_on_leave = true\n");
    let alice = harness.register("alice").await;
    let bob = harness.register("bob").await;
    let room = harness.create_public_room(&alice).await;
    harness.join(&room, &bob).await;
    harness
        .request(
            "POST",
            &format!("/_matrix/client/v3/rooms/{room}/leave"),
            &bob,
            &json!({}),
        )
        .await;
    assert!(harness.is_forgotten("@bob:example.org", &room));

    // A re-invite clears the marker, exactly as it does for a manual
    // forget, so the room is offered again before bob accepts.
    harness.invite(&room, &alice, "@bob:example.org").await;
    assert!(
        !harness.is_forgotten("@bob:example.org", &room),
        "an invite undoes the auto-forget"
    );

    // Rejecting the invite is another leave, so the marker comes back...
    harness
        .request(
            "POST",
            &format!("/_matrix/client/v3/rooms/{room}/leave"),
            &bob,
            &json!({}),
        )
        .await;
    assert!(harness.is_forgotten("@bob:example.org", &room));

    // ...and a join with no invite before it clears it, as a manual
    // forget's rejoin does.
    harness.join(&room, &bob).await;
    assert!(
        !harness.is_forgotten("@bob:example.org", &room),
        "a rejoin undoes the auto-forget"
    );
}

//! MSC4437: `PUT /profile/{userId}` replaces the whole profile.
//!
//! Bridges and bots set a full extensible profile in one request. What the
//! body omits is deleted, a bad field refuses the whole request, and a
//! changed `displayname` or `avatar_url` reaches each joined room once.

use std::sync::Arc;

use serde_json::{Value, json};
use spindle_store::FjallStore;
use tempfile::TempDir;

struct Instance {
    _dir: TempDir,
    name: String,
    client: reqwest::Client,
}

impl Instance {
    async fn start() -> Instance {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let name = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
        let dir = TempDir::new().unwrap();
        let store = Arc::new(FjallStore::open(dir.path()).unwrap());
        let config = spindle_server::Config::parse(&format!(
            "[server]\nname = \"{name}\"\n[ratelimit]\nenabled = false\n\
             [federation]\ninsecure_http = true\nallow_internal = [\"127.0.0.0/8\"]\n",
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

    async fn put_profile(&self, token: &str, user: &str, body: &Value) -> (u16, Value) {
        self.request(
            reqwest::Method::PUT,
            &format!("/_matrix/client/v3/profile/{user}"),
            Some(token),
            Some(body),
        )
        .await
    }

    async fn profile(&self, user: &str) -> Value {
        let (status, body) = self
            .request(
                reqwest::Method::GET,
                &format!("/_matrix/client/v3/profile/{user}"),
                None,
                None,
            )
            .await;
        assert_eq!(status, 200, "{body}");
        body
    }

    /// How many `m.room.member` events for `user` the room's timeline holds.
    async fn member_events(&self, token: &str, room: &str, user: &str) -> Vec<Value> {
        let (status, body) = self
            .request(
                reqwest::Method::GET,
                &format!("/_matrix/client/v3/rooms/{room}/messages?dir=f&limit=100"),
                Some(token),
                None,
            )
            .await;
        assert_eq!(status, 200, "{body}");
        body["chunk"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|event| event["type"] == "m.room.member" && event["state_key"] == user)
            .cloned()
            .collect()
    }

    async fn create_room(&self, token: &str) -> String {
        let (status, body) = self
            .request(
                reqwest::Method::POST,
                "/_matrix/client/v3/createRoom",
                Some(token),
                Some(&json!({})),
            )
            .await;
        assert_eq!(status, 200, "{body}");
        body["room_id"].as_str().unwrap().to_owned()
    }
}

#[tokio::test]
async fn msc4437_replaces_the_profile_and_deletes_what_the_body_omits() {
    let server = Instance::start().await;
    let alice = server.register("alice").await;
    let id = format!("@alice:{}", server.name);

    let (status, body) = server
        .put_profile(
            &alice,
            &id,
            &json!({ "displayname": "Alice", "m.tz": "UTC", "org.example.pronouns": "she/her" }),
        )
        .await;
    assert_eq!((status, body), (200, json!({})));
    assert_eq!(
        server.profile(&id).await,
        json!({ "displayname": "Alice", "m.tz": "UTC", "org.example.pronouns": "she/her" })
    );

    // The second body names fewer fields: the rest are gone.
    let (status, body) = server
        .put_profile(&alice, &id, &json!({ "m.tz": "Europe/Paris" }))
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(server.profile(&id).await, json!({ "m.tz": "Europe/Paris" }));

    // An empty body empties the profile.
    let (status, _) = server.put_profile(&alice, &id, &json!({})).await;
    assert_eq!(status, 200);
    assert_eq!(server.profile(&id).await, json!({}));
}

#[tokio::test]
async fn msc4437_is_also_served_under_the_unstable_path_and_advertised() {
    let server = Instance::start().await;
    let alice = server.register("alice").await;
    let id = format!("@alice:{}", server.name);

    let (_, versions) = server
        .request(reqwest::Method::GET, "/_matrix/client/versions", None, None)
        .await;
    assert_eq!(versions["unstable_features"]["com.beeper.msc4437"], true);

    let (status, body) = server
        .request(
            reqwest::Method::PUT,
            &format!("/_matrix/client/unstable/com.beeper.msc4437/profile/{id}"),
            Some(&alice),
            Some(&json!({ "displayname": "Via unstable" })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        server.profile(&id).await,
        json!({ "displayname": "Via unstable" })
    );
}

#[tokio::test]
async fn msc4437_rejects_the_whole_request_for_one_bad_field() {
    let server = Instance::start().await;
    let alice = server.register("alice").await;
    let bob = server.register("bob").await;
    let id = format!("@alice:{}", server.name);
    let before = json!({ "displayname": "Alice", "m.tz": "UTC" });
    let (status, _) = server.put_profile(&alice, &id, &before).await;
    assert_eq!(status, 200);

    // displayname must be a string: the per-field PUT's error, nothing written.
    let (status, body) = server
        .put_profile(&alice, &id, &json!({ "m.tz": "Mars", "displayname": 7 }))
        .await;
    assert_eq!(
        (status, body["errcode"].as_str()),
        (400, Some("M_BAD_JSON"))
    );
    assert_eq!(server.profile(&id).await, before);

    // m.tz must hold a time zone name (MSC4175), as on the per-field PUT.
    let (status, body) = server
        .put_profile(&alice, &id, &json!({ "m.tz": "not a zone!" }))
        .await;
    assert_eq!(
        (status, body["errcode"].as_str()),
        (400, Some("M_INVALID_PARAM"))
    );
    assert_eq!(server.profile(&id).await, before);

    // A key over the cap.
    let long_key = "k".repeat(256);
    let (status, body) = server
        .put_profile(&alice, &id, &json!({ "displayname": "X", long_key: 1 }))
        .await;
    assert_eq!(
        (status, body["errcode"].as_str()),
        (400, Some("M_KEY_TOO_LARGE"))
    );
    assert_eq!(server.profile(&id).await, before);

    // A profile over the size cap.
    let big = "x".repeat(70 * 1024);
    let (status, body) = server
        .put_profile(&alice, &id, &json!({ "displayname": "X", "big": big }))
        .await;
    assert_eq!(
        (status, body["errcode"].as_str()),
        (400, Some("M_PROFILE_TOO_LARGE"))
    );
    assert_eq!(server.profile(&id).await, before);

    // Another user's profile is not theirs to replace.
    let (status, _) = server
        .put_profile(&bob, &id, &json!({ "displayname": "Mallory" }))
        .await;
    assert_eq!(status, 403);
    assert_eq!(server.profile(&id).await, before);
}

#[tokio::test]
async fn msc4437_sends_one_member_event_per_room_when_both_fields_change() {
    let server = Instance::start().await;
    let alice = server.register("alice").await;
    let id = format!("@alice:{}", server.name);
    let room_a = server.create_room(&alice).await;
    let room_b = server.create_room(&alice).await;
    let joins = |room: String| {
        let server = &server;
        let alice = alice.clone();
        let id = id.clone();
        async move { server.member_events(&alice, &room, &id).await.len() }
    };
    let (a0, b0) = (joins(room_a.clone()).await, joins(room_b.clone()).await);

    let (status, body) = server
        .put_profile(
            &alice,
            &id,
            &json!({ "displayname": "Renamed", "avatar_url": "mxc://example/new" }),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(joins(room_a.clone()).await, a0 + 1);
    assert_eq!(joins(room_b.clone()).await, b0 + 1);
    let events = server.member_events(&alice, &room_a, &id).await;
    let latest = &events.last().unwrap()["content"];
    assert_eq!(latest["displayname"], "Renamed");
    assert_eq!(latest["avatar_url"], "mxc://example/new");

    // A replacement that changes neither field sends nothing.
    let (status, _) = server
        .put_profile(
            &alice,
            &id,
            &json!({ "displayname": "Renamed", "avatar_url": "mxc://example/new", "m.tz": "UTC" }),
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(joins(room_a).await, a0 + 1);
}

/// Setting the name a user already has adds nothing to any room, and a room
/// that does not show it yet still gets it.
#[tokio::test]
async fn setting_the_same_name_again_adds_no_member_event() {
    let server = Instance::start().await;
    let alice = server.register("alice").await;
    let user = format!("@alice:{}", server.name);
    let rooms = [
        server.create_room(&alice).await,
        server.create_room(&alice).await,
    ];
    let set_name = async |name: &str| {
        let (status, body) = server
            .request(
                reqwest::Method::PUT,
                &format!("/_matrix/client/v3/profile/{user}/displayname"),
                Some(&alice),
                Some(&json!({ "displayname": name })),
            )
            .await;
        assert_eq!(status, 200, "{body}");
    };
    set_name("Bot").await;
    for room in &rooms {
        assert_eq!(server.member_events(&alice, room, &user).await.len(), 2);
    }

    for _ in 0..3 {
        set_name("Bot").await;
    }
    for room in &rooms {
        let events = server.member_events(&alice, room, &user).await;
        assert_eq!(events.len(), 2, "the join and one rename: {events:?}");
    }

    // One room says something else, as after a change that stopped halfway.
    let (status, body) = server
        .request(
            reqwest::Method::PUT,
            &format!(
                "/_matrix/client/v3/rooms/{}/state/m.room.member/{user}",
                rooms[0]
            ),
            Some(&alice),
            Some(&json!({ "membership": "join", "displayname": "Other" })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    set_name("Bot").await;
    let events = server.member_events(&alice, &rooms[0], &user).await;
    assert_eq!(events.len(), 4, "{events:?}");
    assert_eq!(events[3]["content"]["displayname"], "Bot", "{events:?}");
    let events = server.member_events(&alice, &rooms[1], &user).await;
    assert_eq!(events.len(), 2, "{events:?}");
}

/// A member event is stored before it is queued for other servers, so the
/// copy here does not show they were sent it. Where one is in the room,
/// setting the same name again sends it again.
#[tokio::test]
async fn setting_the_same_name_again_still_reaches_another_server() {
    let server = Instance::start().await;
    let other = Instance::start().await;
    let alice = server.register("alice").await;
    let bob = other.register("bob").await;
    let user = format!("@alice:{}", server.name);
    let local = server.create_room(&alice).await;
    let (status, body) = server
        .request(
            reqwest::Method::POST,
            "/_matrix/client/v3/createRoom",
            Some(&alice),
            Some(&json!({ "preset": "public_chat" })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let shared = body["room_id"].as_str().unwrap().to_owned();
    let (status, body) = other
        .request(
            reqwest::Method::POST,
            &format!(
                "/_matrix/client/v3/join/{shared}?server_name={}",
                server.name
            ),
            Some(&bob),
            Some(&json!({})),
        )
        .await;
    assert_eq!(status, 200, "{body}");

    for _ in 0..2 {
        let (status, body) = server
            .request(
                reqwest::Method::PUT,
                &format!("/_matrix/client/v3/profile/{user}/displayname"),
                Some(&alice),
                Some(&json!({ "displayname": "Bot" })),
            )
            .await;
        assert_eq!(status, 200, "{body}");
    }

    let events = server.member_events(&alice, &shared, &user).await;
    assert_eq!(events.len(), 3, "the join and both renames: {events:?}");
    let events = server.member_events(&alice, &local, &user).await;
    assert_eq!(events.len(), 2, "the join and one rename: {events:?}");
}

/// A literal PUT that takes the profile over the cap answers as the generic
/// field PUT does, stores nothing and sends no member event.
async fn literal_put_is_held_to_the_size_cap(key: &str) {
    let server = Instance::start().await;
    let alice = server.register("alice").await;
    let id = format!("@alice:{}", server.name);
    // The value alone is under the cap, and so is the member event it would
    // make: only the check on the whole profile can refuse it.
    let before = json!({ key: "mxc://example/old", "org.example.big": "x".repeat(40 * 1024) });
    let (status, body) = server.put_profile(&alice, &id, &before).await;
    assert_eq!(status, 200, "{body}");
    let room = server.create_room(&alice).await;
    let joins = server.member_events(&alice, &room, &id).await.len();
    let path = format!("/_matrix/client/v3/profile/{id}/{key}");

    let (status, body) = server
        .request(
            reqwest::Method::PUT,
            &path,
            Some(&alice),
            Some(&json!({ key: "y".repeat(30 * 1024) })),
        )
        .await;
    assert_eq!(
        (status, body["errcode"].as_str()),
        (400, Some("M_PROFILE_TOO_LARGE"))
    );
    assert_eq!(server.profile(&id).await, before);
    assert_eq!(server.member_events(&alice, &room, &id).await.len(), joins);

    // A value that fits is stored and reaches the room.
    let (status, body) = server
        .request(
            reqwest::Method::PUT,
            &path,
            Some(&alice),
            Some(&json!({ key: "mxc://example/new" })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(server.profile(&id).await[key], "mxc://example/new");
    assert_eq!(
        server.member_events(&alice, &room, &id).await.len(),
        joins + 1
    );
}

#[tokio::test]
async fn a_literal_displayname_put_over_the_size_cap_is_refused() {
    literal_put_is_held_to_the_size_cap("displayname").await;
}

#[tokio::test]
async fn a_literal_avatar_url_put_over_the_size_cap_is_refused() {
    literal_put_is_held_to_the_size_cap("avatar_url").await;
}

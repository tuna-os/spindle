//! The admin users group (#83) — a real Spindle over TCP.
//!
//! The two acceptance properties from the spec are asserted literally:
//! a non-admin token is refused on *every* admin route, enumerated so a
//! route added without the guard fails here; and every mutating
//! endpoint leaves an audit record naming the actor.

use std::sync::Arc;

use serde_json::{Value, json};
use spindle_core::keys;
use spindle_server::accounts::Accounts;
use spindle_store::{FjallStore, ReadView};
use tempfile::TempDir;

struct Instance {
    _dir: TempDir,
    name: String,
    store: Arc<FjallStore>,
    client: reqwest::Client,
}

impl Instance {
    async fn start() -> Instance {
        Instance::start_with("").await
    }

    /// As [`Instance::start`], with `extra` appended to the config. `{dir}`
    /// in it is the directory of the instance's store.
    async fn start_with(extra: &str) -> Instance {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let name = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
        let dir = TempDir::new().unwrap();
        let store = Arc::new(FjallStore::open(dir.path()).unwrap());
        let extra = extra.replace("{dir}", &dir.path().display().to_string());
        let config = spindle_server::Config::parse(&format!(
            "[server]\nname = \"{name}\"\n[ratelimit]\nenabled = false\n{extra}"
        ))
        .unwrap();
        let app = spindle_server::app(config, Arc::clone(&store)).expect("the app builds");
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Instance {
            _dir: dir,
            name,
            store,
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

    /// Register through the ordinary client API; returns the token.
    async fn register(&self, username: &str) -> String {
        let (status, body) = self
            .request(
                reqwest::Method::POST,
                "/_matrix/client/v3/register",
                None,
                Some(&json!({
                    "username": username, "password": "hunter2hunter2",
                    "auth": { "type": "m.login.dummy", "session": "s" },
                })),
            )
            .await;
        assert_eq!(status, 200, "{body}");
        body["access_token"].as_str().unwrap().to_owned()
    }

    /// Wait until the push loop has read past the newest audit record. The
    /// loop commits its cursor in a batch of its own up to a tick after any
    /// stream position is taken, so a test that counts batches must know
    /// that commit is behind it.
    async fn push_loop_passes_newest_audit(&self) {
        let (audit, _) = self
            .store
            .scan_prefix(&keys::keyspace_prefix(keys::Keyspace::AuditLog))
            .unwrap()
            .pop()
            .expect("something was audited");
        let audited = u64::from_be_bytes(*audit.last_chunk().unwrap());
        for _ in 0..1200 {
            let cursor = self.store.get(&keys::push_cursor()).unwrap();
            if cursor.is_some_and(|raw| u64::from_be_bytes(*raw.first_chunk().unwrap()) >= audited)
            {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        panic!("the push loop never read past position {audited}");
    }

    /// The offline promotion path, as the CLI subcommand does it.
    fn promote(&self, localpart: &str) {
        assert!(
            Accounts::new(self.store.as_ref(), &self.name)
                .set_admin(localpart, true)
                .unwrap(),
            "the account exists"
        );
    }

    fn user(&self, localpart: &str) -> String {
        format!("@{localpart}:{}", self.name)
    }
}

/// Every admin route, both prefixes, as (method, path-template) pairs.
/// New endpoints must be added here — the refusal test walks this list.
#[allow(clippy::too_many_lines, reason = "one row per route")]
fn all_admin_routes(user: &str) -> Vec<(reqwest::Method, String)> {
    let mut routes = Vec::new();
    // The paths Synapse spells differently, served for its tooling.
    routes.extend([
        (reqwest::Method::GET, "/_synapse/admin/v2/users".to_owned()),
        (
            reqwest::Method::GET,
            format!("/_synapse/admin/v2/users/{user}"),
        ),
        (
            reqwest::Method::PUT,
            format!("/_synapse/admin/v2/users/{user}"),
        ),
        (
            reqwest::Method::GET,
            format!("/_synapse/admin/v2/users/{user}/devices"),
        ),
        (
            reqwest::Method::POST,
            format!("/_synapse/admin/v2/users/{user}/delete_devices"),
        ),
        (
            reqwest::Method::POST,
            format!("/_synapse/admin/v1/deactivate/{user}"),
        ),
        (
            reqwest::Method::POST,
            format!("/_synapse/admin/v1/reset_password/{user}"),
        ),
        (
            reqwest::Method::POST,
            "/_synapse/admin/v1/purge_history/!r:x".to_owned(),
        ),
        (
            reqwest::Method::GET,
            format!("/_synapse/admin/v2/users/{user}/devices/DEV"),
        ),
        (
            reqwest::Method::PUT,
            format!("/_synapse/admin/v2/users/{user}/devices/DEV"),
        ),
        (
            reqwest::Method::DELETE,
            format!("/_synapse/admin/v2/users/{user}/devices/DEV"),
        ),
        (
            reqwest::Method::DELETE,
            "/_synapse/admin/v2/rooms/!r:x".to_owned(),
        ),
        (
            reqwest::Method::GET,
            "/_synapse/admin/v2/rooms/!r:x/delete_status".to_owned(),
        ),
        (
            reqwest::Method::GET,
            "/_synapse/admin/v2/rooms/delete_status/abc".to_owned(),
        ),
    ]);
    for prefix in ["/_spindle/admin/v1", "/_synapse/admin/v1"] {
        routes.extend([
            (reqwest::Method::GET, format!("{prefix}/server_version")),
            (reqwest::Method::GET, format!("{prefix}/users")),
            (reqwest::Method::GET, format!("{prefix}/users/{user}")),
            (reqwest::Method::PUT, format!("{prefix}/users/{user}")),
            (
                reqwest::Method::GET,
                format!("{prefix}/auth_providers/mock/users/someone"),
            ),
            (
                reqwest::Method::POST,
                format!("{prefix}/users/{user}/deactivate"),
            ),
            (
                reqwest::Method::POST,
                format!("{prefix}/users/{user}/reset_password"),
            ),
            (
                reqwest::Method::POST,
                format!("{prefix}/users/{user}/password_hash"),
            ),
            (
                reqwest::Method::POST,
                format!("{prefix}/users/{user}/reset_link"),
            ),
            (
                reqwest::Method::GET,
                format!("{prefix}/users/{user}/devices"),
            ),
            (
                reqwest::Method::DELETE,
                format!("{prefix}/users/{user}/devices/DEV"),
            ),
            (
                reqwest::Method::GET,
                format!("{prefix}/users/{user}/joined_rooms"),
            ),
            (reqwest::Method::GET, format!("{prefix}/whois/{user}")),
            (reqwest::Method::GET, format!("{prefix}/rooms")),
            (reqwest::Method::GET, format!("{prefix}/rooms/!r:x")),
            (reqwest::Method::GET, format!("{prefix}/rooms/!r:x/members")),
            (reqwest::Method::GET, format!("{prefix}/rooms/!r:x/state")),
            (
                reqwest::Method::GET,
                format!("{prefix}/rooms/!r:x/state_at"),
            ),
            (
                reqwest::Method::GET,
                format!("{prefix}/registration_tokens"),
            ),
            (
                reqwest::Method::POST,
                format!("{prefix}/registration_tokens/new"),
            ),
            (
                reqwest::Method::GET,
                format!("{prefix}/registration_tokens/tok"),
            ),
            (
                reqwest::Method::PUT,
                format!("{prefix}/registration_tokens/tok"),
            ),
            (
                reqwest::Method::DELETE,
                format!("{prefix}/registration_tokens/tok"),
            ),
            (
                reqwest::Method::POST,
                format!("{prefix}/send_server_notice"),
            ),
            (
                reqwest::Method::GET,
                format!("{prefix}/rooms/!r:x/timeline"),
            ),
            (
                reqwest::Method::POST,
                format!("{prefix}/rooms/!r:x/purge_history"),
            ),
            (
                reqwest::Method::POST,
                format!("{prefix}/rooms/!r:x/make_room_admin"),
            ),
            (reqwest::Method::DELETE, format!("{prefix}/rooms/!r:x")),
            (reqwest::Method::GET, format!("{prefix}/event_reports")),
            (reqwest::Method::GET, format!("{prefix}/event_reports/1")),
            (reqwest::Method::GET, format!("{prefix}/audit")),
            (reqwest::Method::POST, format!("{prefix}/backup")),
            (
                reqwest::Method::GET,
                format!("{prefix}/users/{user}/devices/DEV"),
            ),
            (
                reqwest::Method::PUT,
                format!("{prefix}/users/{user}/devices/DEV"),
            ),
            (reqwest::Method::GET, format!("{prefix}/users/{user}/admin")),
            (reqwest::Method::PUT, format!("{prefix}/users/{user}/admin")),
            (
                reqwest::Method::GET,
                format!("{prefix}/username_available?username=x"),
            ),
            (reqwest::Method::GET, format!("{prefix}/rooms/!r:x/block")),
            (reqwest::Method::PUT, format!("{prefix}/rooms/!r:x/block")),
            (reqwest::Method::DELETE, format!("{prefix}/event_reports/1")),
            (reqwest::Method::GET, format!("{prefix}/scheduled_tasks")),
            (reqwest::Method::GET, format!("{prefix}/federation/deny")),
            (reqwest::Method::PUT, format!("{prefix}/federation/deny")),
            (
                reqwest::Method::GET,
                format!("{prefix}/federation/destinations"),
            ),
            (
                reqwest::Method::GET,
                format!("{prefix}/federation/destinations/peer"),
            ),
            (
                reqwest::Method::GET,
                format!("{prefix}/federation/destinations/peer/rooms"),
            ),
            (
                reqwest::Method::POST,
                format!("{prefix}/federation/destinations/peer/reset_connection"),
            ),
            (reqwest::Method::GET, format!("{prefix}/users/{user}/media")),
            (
                reqwest::Method::DELETE,
                format!("{prefix}/users/{user}/media"),
            ),
            (reqwest::Method::GET, format!("{prefix}/media/x/y")),
            (reqwest::Method::DELETE, format!("{prefix}/media/x/y")),
            (
                reqwest::Method::POST,
                format!("{prefix}/media/quarantine/x/y"),
            ),
            (
                reqwest::Method::POST,
                format!("{prefix}/media/unquarantine/x/y"),
            ),
            (
                reqwest::Method::POST,
                format!("{prefix}/user/{user}/media/quarantine"),
            ),
            (
                reqwest::Method::POST,
                format!("{prefix}/room/!r:x/media/quarantine"),
            ),
            (reqwest::Method::POST, format!("{prefix}/media/protect/x")),
            (reqwest::Method::POST, format!("{prefix}/media/unprotect/x")),
            (reqwest::Method::POST, format!("{prefix}/media/protect/x/y")),
            (
                reqwest::Method::POST,
                format!("{prefix}/media/unprotect/x/y"),
            ),
            (
                reqwest::Method::POST,
                format!("{prefix}/purge_media_cache?before_ts=1"),
            ),
        ]);
    }
    routes
}

#[tokio::test]
async fn a_non_admin_is_refused_on_every_route() {
    let server = Instance::start().await;
    let token = server.register("mallory").await;
    let target = server.user("mallory");

    for (method, path) in all_admin_routes(&target) {
        let (status, body) = server
            .request(method.clone(), &path, Some(&token), Some(&json!({})))
            .await;
        assert_eq!(status, 403, "{method} {path} admitted a non-admin: {body}");
        assert_eq!(body["errcode"], "M_FORBIDDEN", "{method} {path}: {body}");
    }

    // No token at all is a 401, not a quieter 403.
    let (status, _) = server
        .request(reqwest::Method::GET, "/_spindle/admin/v1/users", None, None)
        .await;
    assert_eq!(status, 401);
}

#[tokio::test]
async fn listing_creation_and_versioning_work() {
    let server = Instance::start().await;
    let admin_token = server.register("root").await;
    server.promote("root");
    server.register("alice").await;
    let alice = server.user("alice");

    // server_version answers something versioned.
    let (status, body) = server
        .request(
            reqwest::Method::GET,
            "/_spindle/admin/v1/server_version",
            Some(&admin_token),
            None,
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert!(
        body["server_version"]
            .as_str()
            .is_some_and(|version| version.starts_with("spindle ")),
        "{body}"
    );

    // Listing sees both accounts; filtering narrows.
    let (status, body) = server
        .request(
            reqwest::Method::GET,
            "/_spindle/admin/v1/users",
            Some(&admin_token),
            None,
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["total"], 2, "{body}");
    let (_, body) = server
        .request(
            reqwest::Method::GET,
            "/_spindle/admin/v1/users?name=ali",
            Some(&admin_token),
            None,
        )
        .await;
    assert_eq!(body["total"], 1, "{body}");
    assert_eq!(body["users"][0]["name"], alice.as_str(), "{body}");
    assert_eq!(body["users"][0]["admin"], false, "{body}");

    // Pagination: page size one, walk both pages.
    let (_, page) = server
        .request(
            reqwest::Method::GET,
            "/_spindle/admin/v1/users?limit=1",
            Some(&admin_token),
            None,
        )
        .await;
    assert_eq!(page["users"].as_array().unwrap().len(), 1);
    assert_eq!(page["next_token"], "1", "{page}");

    // PUT creates a fresh account (201) and modifies an existing one.
    let bob = server.user("bob");
    let (status, body) = server
        .request(
            reqwest::Method::PUT,
            &format!("/_spindle/admin/v1/users/{bob}"),
            Some(&admin_token),
            Some(&json!({ "displayname": "Bob", "password": "made-by-admin-1" })),
        )
        .await;
    assert_eq!(status, 201, "{body}");
    assert_eq!(body["displayname"], "Bob", "{body}");
    let (status, body) = server
        .request(
            reqwest::Method::PUT,
            &format!("/_spindle/admin/v1/users/{alice}"),
            Some(&admin_token),
            Some(&json!({ "admin": true })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["admin"], true, "an admin can mint another: {body}");

    // The freshly created account can actually log in with the password
    // the admin set — creation is real, not a row without a door.
    let (status, body) = server
        .request(
            reqwest::Method::POST,
            "/_matrix/client/v3/login",
            None,
            Some(&json!({
                "type": "m.login.password",
                "identifier": { "type": "m.id.user", "user": "bob" },
                "password": "made-by-admin-1",
            })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
}

#[tokio::test]
async fn devices_rooms_and_whois_see_real_state() {
    let server = Instance::start().await;
    let admin_token = server.register("root").await;
    server.promote("root");
    let alice_token = server.register("alice").await;
    let alice = server.user("alice");

    // whois and devices see the sessions that exist.
    let (status, body) = server
        .request(
            reqwest::Method::GET,
            &format!("/_spindle/admin/v1/users/{alice}/devices"),
            Some(&admin_token),
            None,
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["total"], 1, "alice's login device: {body}");
    let device_id = body["devices"][0]["device_id"].as_str().unwrap().to_owned();
    let (status, body) = server
        .request(
            reqwest::Method::GET,
            &format!("/_spindle/admin/v1/whois/{alice}"),
            Some(&admin_token),
            None,
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert!(body["devices"][&device_id].is_object(), "{body}");

    // Deleting the device ends its session.
    let (status, body) = server
        .request(
            reqwest::Method::DELETE,
            &format!("/_spindle/admin/v1/users/{alice}/devices/{device_id}"),
            Some(&admin_token),
            None,
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let (status, _) = server
        .request(
            reqwest::Method::GET,
            "/_matrix/client/v3/account/whoami",
            Some(&alice_token),
            None,
        )
        .await;
    assert_eq!(status, 401, "the deleted device's token is dead");

    // joined_rooms reflects membership.
    let (status, body) = server
        .request(
            reqwest::Method::POST,
            "/_matrix/client/v3/createRoom",
            Some(&admin_token),
            Some(&json!({})),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let room = body["room_id"].as_str().unwrap().to_owned();
    let admin_user = server.user("root");
    let (status, body) = server
        .request(
            reqwest::Method::GET,
            &format!("/_spindle/admin/v1/users/{admin_user}/joined_rooms"),
            Some(&admin_token),
            None,
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["joined_rooms"][0], room.as_str(), "{body}");
}

#[tokio::test]
async fn every_mutation_lands_in_the_audit_log() {
    let server = Instance::start().await;
    let admin_token = server.register("root").await;
    server.promote("root");
    server.register("victim").await;
    let victim = server.user("victim");
    let root = server.user("root");

    // Four mutations, in order.
    for (method, path, body) in [
        (
            reqwest::Method::PUT,
            format!("/_spindle/admin/v1/users/{victim}"),
            json!({ "displayname": "Vic" }),
        ),
        (
            reqwest::Method::POST,
            format!("/_spindle/admin/v1/users/{victim}/reset_password"),
            json!({ "new_password": "rotated-by-admin-1" }),
        ),
        (
            reqwest::Method::POST,
            format!("/_spindle/admin/v1/users/{victim}/deactivate"),
            json!({ "erase": true }),
        ),
        (
            reqwest::Method::PUT,
            format!("/_spindle/admin/v1/users/{victim}"),
            json!({ "deactivated": false }),
        ),
    ] {
        let (status, response) = server
            .request(method, &path, Some(&admin_token), Some(&body))
            .await;
        assert!((200..300).contains(&status), "{path}: {response}");
    }

    let (status, body) = server
        .request(
            reqwest::Method::GET,
            "/_spindle/admin/v1/audit",
            Some(&admin_token),
            None,
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let entries = body["entries"].as_array().unwrap();
    let actions: Vec<&str> = entries
        .iter()
        .filter_map(|entry| entry["action"].as_str())
        .collect();
    assert_eq!(
        actions,
        ["put_user", "reset_password", "deactivate", "put_user"],
        "{body}"
    );
    for entry in entries {
        assert_eq!(entry["actor"], root.as_str(), "the log names who: {body}");
        assert_eq!(entry["target"], victim.as_str(), "{body}");
    }
    // The password itself never reaches the log — only that it changed.
    assert!(
        !body.to_string().contains("rotated-by-admin-1"),
        "a credential leaked into the audit log"
    );

    // Filtering by action narrows.
    let (_, body) = server
        .request(
            reqwest::Method::GET,
            "/_spindle/admin/v1/audit?action=deactivate",
            Some(&admin_token),
            None,
        )
        .await;
    assert_eq!(body["total"], 1, "{body}");
}

#[tokio::test]
async fn deactivation_takes_the_admin_bit_with_the_sessions() {
    let server = Instance::start().await;
    let root_token = server.register("root").await;
    server.promote("root");
    let second_token = server.register("second").await;
    server.promote("second");
    let second = server.user("second");

    // Deactivate the second admin; their token dies with their devices,
    // and even a fresh session could not act: the extractor refuses
    // deactivated accounts whatever their flag says.
    let (status, body) = server
        .request(
            reqwest::Method::POST,
            &format!("/_spindle/admin/v1/users/{second}/deactivate"),
            Some(&root_token),
            Some(&json!({})),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let (status, _) = server
        .request(
            reqwest::Method::GET,
            "/_spindle/admin/v1/users",
            Some(&second_token),
            None,
        )
        .await;
    assert_eq!(status, 401, "the deactivated admin's session is gone");

    // reset_password logs out everywhere by default…
    let victim_token = server.register("victim").await;
    let victim = server.user("victim");
    let (status, body) = server
        .request(
            reqwest::Method::POST,
            &format!("/_spindle/admin/v1/users/{victim}/reset_password"),
            Some(&root_token),
            Some(&json!({ "new_password": "rotated-by-admin-1" })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let (status, _) = server
        .request(
            reqwest::Method::GET,
            "/_matrix/client/v3/account/whoami",
            Some(&victim_token),
            None,
        )
        .await;
    assert_eq!(status, 401, "old sessions died with the password");
    // …and the new password opens the door.
    let (status, body) = server
        .request(
            reqwest::Method::POST,
            "/_matrix/client/v3/login",
            None,
            Some(&json!({
                "type": "m.login.password",
                "identifier": { "type": "m.id.user", "user": "victim" },
                "password": "rotated-by-admin-1",
            })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
}

/// Two rooms an admin would look at: a named public one with two members
/// and a little traffic, and an unnamed private one. Returns the admin
/// token and both room IDs, named one first.
async fn rooms_fixture(server: &Instance) -> (String, String, String) {
    let admin_token = server.register("root").await;
    server.promote("root");
    let alice_token = server.register("alice").await;

    let (status, body) = server
        .request(
            reqwest::Method::POST,
            "/_matrix/client/v3/createRoom",
            Some(&admin_token),
            Some(&json!({ "name": "Operations", "preset": "public_chat", "visibility": "public" })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let ops = body["room_id"].as_str().unwrap().to_owned();
    let (status, body) = server
        .request(
            reqwest::Method::POST,
            &format!("/_matrix/client/v3/join/{ops}"),
            Some(&alice_token),
            Some(&json!({})),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    for n in 0..3 {
        let (status, body) = server
            .request(
                reqwest::Method::PUT,
                &format!("/_matrix/client/v3/rooms/{ops}/send/m.room.message/t{n}"),
                Some(&admin_token),
                Some(&json!({ "msgtype": "m.text", "body": format!("message {n}") })),
            )
            .await;
        assert_eq!(status, 200, "{body}");
    }

    let (status, body) = server
        .request(
            reqwest::Method::POST,
            "/_matrix/client/v3/createRoom",
            Some(&alice_token),
            Some(&json!({})),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let unnamed = body["room_id"].as_str().unwrap().to_owned();
    (admin_token, ops, unnamed)
}

#[tokio::test]
async fn the_room_listing_orders_filters_and_paginates() {
    let server = Instance::start().await;
    let (admin_token, ops, unnamed) = rooms_fixture(&server).await;
    let list = |query: &'static str| {
        let server = &server;
        let token = admin_token.clone();
        async move {
            server
                .request(
                    reqwest::Method::GET,
                    &format!("/_spindle/admin/v1/rooms{query}"),
                    Some(&token),
                    None,
                )
                .await
        }
    };

    // Default ordering is by name; the unnamed room sorts after, not out.
    let (status, body) = list("").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["total_rooms"], 2, "{body}");
    assert_eq!(body["rooms"][0]["room_id"], ops.as_str(), "{body}");
    assert_eq!(body["rooms"][1]["room_id"], unnamed.as_str(), "{body}");
    assert_eq!(body["rooms"][0]["name"], "Operations", "{body}");
    assert_eq!(body["rooms"][0]["joined_members"], 2, "{body}");
    // `public` is Synapse's: in this server's room directory.
    assert_eq!(body["rooms"][0]["public"], true, "{body}");
    assert_eq!(body["rooms"][1]["public"], false, "{body}");
    assert!(body["rooms"][0]["version"].is_string(), "{body}");
    assert_eq!(
        body["rooms"][0]["creator"],
        server.user("root").as_str(),
        "{body}"
    );

    // Search matches names; the size orderings put the busy room first.
    let (status, body) = list("?search_term=Opera").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["total_rooms"], 1, "{body}");
    let (status, body) = list("?order_by=joined_members").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["rooms"][0]["room_id"], ops.as_str(), "{body}");
    let (status, body) = list("?order_by=shoe_size").await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["errcode"], "M_INVALID_PARAM", "{body}");

    // Pagination walks the same order without overlap.
    let (status, body) = list("?limit=1").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["rooms"].as_array().unwrap().len(), 1, "{body}");
    assert_eq!(body["next_batch"], 1, "{body}");
    let (status, body) = list("?limit=1&from=1").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["rooms"][0]["room_id"], unnamed.as_str(), "{body}");
    assert!(body.get("next_batch").is_none(), "{body}");
}

#[tokio::test]
async fn room_detail_members_state_and_timeline_read_the_log() {
    let server = Instance::start().await;
    let (admin_token, ops, _) = rooms_fixture(&server).await;
    let get = |path: String| {
        let server = &server;
        let token = admin_token.clone();
        async move {
            server
                .request(reqwest::Method::GET, &path, Some(&token), None)
                .await
        }
    };

    let (status, body) = get(format!("/_spindle/admin/v1/rooms/{ops}")).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["name"], "Operations", "{body}");
    assert_eq!(body["joined_members"], 2, "{body}");
    assert_eq!(body["joined_local_members"], 2, "{body}");
    assert_eq!(body["federatable"], true, "{body}");
    assert!(body["state_events"].as_u64().unwrap() >= 5, "{body}");
    let (status, body) = get("/_spindle/admin/v1/rooms/!missing:nowhere".to_owned()).await;
    assert_eq!(status, 404, "{body}");
    assert_eq!(body["errcode"], "M_NOT_FOUND", "{body}");

    let (status, body) = get(format!("/_spindle/admin/v1/rooms/{ops}/members")).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["total"], 2, "{body}");
    let members = body["members"].as_array().unwrap();
    assert!(
        members.iter().any(|m| m == server.user("alice").as_str()),
        "{body}"
    );

    let (status, body) = get(format!("/_spindle/admin/v1/rooms/{ops}/state")).await;
    assert_eq!(status, 200, "{body}");
    let state = body["state"].as_array().unwrap();
    assert!(
        state.iter().any(|event| event["type"] == "m.room.create"),
        "{body}"
    );

    // The timeline reads forward in storage order and starts at creation.
    let (status, body) = get(format!("/_spindle/admin/v1/rooms/{ops}/timeline")).await;
    assert_eq!(status, 200, "{body}");
    let chunk = body["chunk"].as_array().unwrap();
    assert_eq!(chunk[0]["event"]["type"], "m.room.create", "{body}");
    let all_ids: Vec<Value> = chunk
        .iter()
        .map(|entry| entry["event_id"].clone())
        .collect();
    let lis: Vec<i64> = chunk
        .iter()
        .map(|entry| entry["li"].as_i64().unwrap())
        .collect();
    assert!(lis.windows(2).all(|pair| pair[0] < pair[1]), "{lis:?}");

    // Paging forward re-walks exactly the same entries, no seam, no overlap.
    let mut paged = Vec::new();
    let mut from = String::new();
    loop {
        let (status, body) = get(format!(
            "/_spindle/admin/v1/rooms/{ops}/timeline?limit=2{from}"
        ))
        .await;
        assert_eq!(status, 200, "{body}");
        for entry in body["chunk"].as_array().unwrap() {
            paged.push(entry["event_id"].clone());
        }
        match body.get("next_token") {
            Some(next) => from = format!("&from={next}"),
            None => break,
        }
    }
    assert_eq!(paged, all_ids, "pagination must not tear the log");

    // Backward shows the newest first; a made-up direction is refused.
    let (status, body) = get(format!("/_spindle/admin/v1/rooms/{ops}/timeline?dir=b")).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body["chunk"][0]["event"]["content"]["body"], "message 2",
        "{body}"
    );
    let (status, body) = get(format!("/_spindle/admin/v1/rooms/{ops}/timeline?dir=x")).await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["errcode"], "M_INVALID_PARAM", "{body}");
}

/// #1313: a page of the admin timeline reads what it returns, not the
/// room's history on the near side of `from`. The count is rows the store
/// scanned, which is what a cold walk turns into memory.
/// The `(li, event_id)` of each entry in a timeline answer.
fn chunk_positions(body: &Value) -> Vec<(i64, String)> {
    body["chunk"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            (
                entry["li"].as_i64().unwrap(),
                entry["event_id"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

#[tokio::test]
async fn timeline_pages_do_not_read_the_history_before_from() {
    const MESSAGES: usize = 300;
    const BUDGET: u64 = 100;
    // The storage path is the store's own directory, so no media lands in
    // the source tree.
    let server = Instance::start_with("[storage]\npath = \"{dir}\"\nlog_tail_window = 16\n").await;
    let token = server.register("root").await;
    server.promote("root");
    let (status, body) = server
        .request(
            reqwest::Method::POST,
            "/_matrix/client/v3/createRoom",
            Some(&token),
            Some(&json!({ "preset": "public_chat" })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let room = body["room_id"].as_str().unwrap().to_owned();
    for n in 0..MESSAGES {
        let (status, body) = server
            .request(
                reqwest::Method::PUT,
                &format!("/_matrix/client/v3/rooms/{room}/send/m.room.message/t{n}"),
                Some(&token),
                Some(&json!({ "msgtype": "m.text", "body": format!("message {n}") })),
            )
            .await;
        assert_eq!(status, 200, "{body}");
    }
    let timeline = format!("/_spindle/admin/v1/rooms/{room}/timeline");

    // The whole room in one walk, for the pages to be compared against.
    let (status, body) = server
        .request(
            reqwest::Method::GET,
            &format!("{timeline}?limit=1000"),
            Some(&token),
            None,
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert!(body.get("next_token").is_none(), "{body}");
    let full: Vec<(i64, String)> = chunk_positions(&body);
    assert!(full.len() > MESSAGES, "{}", full.len());
    let last = full.len() - 1;

    // Forward from near the newest end: ten entries, and more behind them.
    let from = full[last - 12].0;
    let before = server.store.scanned();
    let (status, body) = server
        .request(
            reqwest::Method::GET,
            &format!("{timeline}?limit=10&from={from}"),
            Some(&token),
            None,
        )
        .await;
    let scanned = server.store.scanned() - before;
    assert_eq!(status, 200, "{body}");
    let got: Vec<(i64, String)> = chunk_positions(&body);
    assert_eq!(got, full[last - 11..=last - 2], "{body}");
    assert_eq!(body["next_token"], full[last - 1].0 - 1, "{body}");
    assert!(scanned <= BUDGET, "forward scanned {scanned} rows");

    // Backward from near the oldest end.
    let from = full[12].0;
    let before = server.store.scanned();
    let (status, body) = server
        .request(
            reqwest::Method::GET,
            &format!("{timeline}?limit=10&dir=b&from={from}"),
            Some(&token),
            None,
        )
        .await;
    let scanned = server.store.scanned() - before;
    assert_eq!(status, 200, "{body}");
    let got: Vec<(i64, String)> = chunk_positions(&body);
    let expected: Vec<(i64, String)> = full[2..=11].iter().rev().cloned().collect();
    assert_eq!(got, expected, "{body}");
    assert_eq!(body["next_token"], full[1].0 + 1, "{body}");
    assert!(scanned <= BUDGET, "backward scanned {scanned} rows");
}

/// Current state of a `state_at` response, folded down to the one field
/// the assertions care about.
fn name_in(body: &Value) -> Option<&str> {
    body["state"]
        .as_array()?
        .iter()
        .find(|event| event["type"] == "m.room.name")
        .and_then(|event| event["content"]["name"].as_str())
}

#[tokio::test]
async fn state_at_answers_for_any_point_in_the_log() {
    let server = Instance::start().await;
    let admin_token = server.register("root").await;
    server.promote("root");

    // A room whose name changes after a log deep enough that the early
    // entries have left the 512-entry resident window: create, name it
    // "One", drop a marker, bury both under filler, rename to "Two".
    let (status, body) = server
        .request(
            reqwest::Method::POST,
            "/_matrix/client/v3/createRoom",
            Some(&admin_token),
            Some(&json!({ "name": "One" })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let room = body["room_id"].as_str().unwrap().to_owned();
    let (status, body) = server
        .request(
            reqwest::Method::PUT,
            &format!("/_matrix/client/v3/rooms/{room}/send/m.room.message/marker"),
            Some(&admin_token),
            Some(&json!({ "msgtype": "m.text", "body": "the marker" })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let marker = body["event_id"].as_str().unwrap().to_owned();
    for n in 0..520 {
        let (status, body) = server
            .request(
                reqwest::Method::PUT,
                &format!("/_matrix/client/v3/rooms/{room}/send/m.room.message/f{n}"),
                Some(&admin_token),
                Some(&json!({ "msgtype": "m.text", "body": "filler" })),
            )
            .await;
        assert_eq!(status, 200, "{body}");
    }
    let (status, body) = server
        .request(
            reqwest::Method::PUT,
            &format!("/_matrix/client/v3/rooms/{room}/state/m.room.name/"),
            Some(&admin_token),
            Some(&json!({ "name": "Two" })),
        )
        .await;
    assert_eq!(status, 200, "{body}");

    let get = |query: String| {
        let server = &server;
        let token = admin_token.clone();
        let room = room.clone();
        async move {
            server
                .request(
                    reqwest::Method::GET,
                    &format!("/_spindle/admin/v1/rooms/{room}/state_at?{query}"),
                    Some(&token),
                    None,
                )
                .await
        }
    };

    // Anchored by event ID, deep in the log: the answer predates the
    // rename, and the window no longer holds it — rehydrated, honestly.
    let (status, body) = get(format!("event_id={marker}")).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(name_in(&body), Some("One"), "{body}");
    assert_eq!(body["event_id"], marker.as_str(), "{body}");
    assert_eq!(body["source"], "rehydrated", "{body}");
    let marker_li = body["li"].as_i64().unwrap();
    let marker_ts = body["origin_server_ts"].as_u64().unwrap();

    // The same point by li, and by any li in the buried filler.
    let (status, body) = get(format!("li={marker_li}")).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(name_in(&body), Some("One"), "{body}");

    // Near the head the window still holds the answer.
    let (status, body) = get("li=9999999".to_owned()).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(name_in(&body), Some("Two"), "{body}");
    assert_eq!(body["source"], "resident", "{body}");

    // By time: at the marker's stamp the room is still "One" (filler
    // sharing the millisecond changes nothing it asserts), and any
    // future time answers the present.
    let (status, body) = get(format!("ts={marker_ts}")).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(name_in(&body), Some("One"), "{body}");
    assert!(body["li"].as_i64().unwrap() >= marker_li, "{body}");
    let (status, body) = get("ts=99999999999999".to_owned()).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(name_in(&body), Some("Two"), "{body}");
}

#[tokio::test]
async fn state_at_refuses_what_it_cannot_answer() {
    let server = Instance::start().await;
    let (admin_token, ops, _) = rooms_fixture(&server).await;
    let get = |room: &str, query: &str| {
        let path = format!("/_spindle/admin/v1/rooms/{room}/state_at?{query}");
        let server = &server;
        let token = admin_token.clone();
        async move {
            server
                .request(reqwest::Method::GET, &path, Some(&token), None)
                .await
        }
    };

    // No anchor, or two, is ambiguous — refused, not guessed.
    let (status, body) = get(&ops, "").await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["errcode"], "M_INVALID_PARAM", "{body}");
    let (status, body) = get(&ops, "li=1&ts=5").await;
    assert_eq!(status, 400, "{body}");

    // Points the log cannot answer for are 404s that say so.
    let (status, body) = get(&ops, "li=-9999999").await;
    assert_eq!(status, 404, "{body}");
    assert_eq!(body["errcode"], "M_NOT_FOUND", "{body}");
    let (status, body) = get(&ops, "ts=1").await;
    assert_eq!(status, 404, "{body}");
    let (status, body) = get(&ops, "event_id=$nowhere:x").await;
    assert_eq!(status, 404, "{body}");
    let (status, body) = get("!missing:nowhere", "li=1").await;
    assert_eq!(status, 404, "{body}");
}

/// Recompute the log chain the way `ChainHash` defines it and demand the
/// stored values match — the §3 acceptance property, asserted literally.
fn assert_chain_verifies(chunk: &[Value]) {
    use std::fmt::Write as _;
    let mut running = spindle_core::ChainHash::seed();
    for entry in chunk {
        let event_id = entry["event_id"].as_str().unwrap();
        running = running.extend(&spindle_core::EventId::new(event_id));
        let expected =
            running
                .as_bytes()
                .iter()
                .fold(String::with_capacity(64), |mut out, byte| {
                    let _ = write!(out, "{byte:02x}");
                    out
                });
        assert_eq!(
            entry["chain"].as_str(),
            Some(expected.as_str()),
            "chain mismatch at {entry}"
        );
    }
}

#[tokio::test]
async fn purge_keeps_the_spine_and_the_chain_still_verifies() {
    let server = Instance::start().await;
    let (admin_token, ops, _) = rooms_fixture(&server).await;
    let timeline = || {
        let server = &server;
        let token = admin_token.clone();
        let ops = ops.clone();
        async move {
            let (status, body) = server
                .request(
                    reqwest::Method::GET,
                    &format!("/_spindle/admin/v1/rooms/{ops}/timeline"),
                    Some(&token),
                    None,
                )
                .await;
            assert_eq!(status, 200, "{body}");
            body["chunk"].as_array().unwrap().clone()
        }
    };

    let before = timeline().await;
    assert_chain_verifies(&before);
    let last_li = before.last().unwrap()["li"].as_i64().unwrap();

    // Purge everything before the newest message: the two older message
    // bodies die, every state event body survives.
    let (status, body) = server
        .request(
            reqwest::Method::POST,
            &format!("/_spindle/admin/v1/rooms/{ops}/purge_history"),
            Some(&admin_token),
            Some(&json!({ "before_li": last_li })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["events_purged"], 2, "{body}");

    // The spine is unchanged — same lis, same event IDs, same chain
    // values — and the chain still verifies over the purged range.
    let after = timeline().await;
    assert_chain_verifies(&after);
    for (was, is) in before.iter().zip(after.iter()) {
        assert_eq!(was["li"], is["li"]);
        assert_eq!(was["event_id"], is["event_id"]);
        assert_eq!(was["chain"], is["chain"]);
    }
    let purged: Vec<&Value> = after.iter().filter(|e| e["purged"] == true).collect();
    assert_eq!(purged.len(), 2, "{after:?}");
    assert!(purged.iter().all(|e| e["event"].is_null()));
    assert!(
        after
            .iter()
            .filter(|e| e["event"]["type"] == "m.room.create")
            .all(|e| e["purged"] == false),
        "state bodies survive a purge"
    );

    // A client sees markers, not holes: same entry count, the purged
    // slots typed unmistakably, the newest message intact.
    let (status, body) = server
        .request(
            reqwest::Method::GET,
            &format!("/_matrix/client/v3/rooms/{ops}/messages?dir=b&limit=100"),
            Some(&admin_token),
            None,
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let chunk = body["chunk"].as_array().unwrap();
    assert_eq!(chunk.len(), after.len(), "markers, not holes: {body}");
    assert_eq!(
        chunk
            .iter()
            .filter(|e| e["type"] == "org.spindle.purged")
            .count(),
        2,
        "{body}"
    );
    assert_eq!(chunk[0]["content"]["body"], "message 2", "{body}");

    // The room is not a museum: state still folds, and new events extend
    // the same chain the purge preserved.
    let (status, body) = server
        .request(
            reqwest::Method::GET,
            &format!("/_spindle/admin/v1/rooms/{ops}/state_at?li={last_li}"),
            Some(&admin_token),
            None,
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(name_in(&body), Some("Operations"), "{body}");
    let (status, body) = server
        .request(
            reqwest::Method::PUT,
            &format!("/_matrix/client/v3/rooms/{ops}/send/m.room.message/after-purge"),
            Some(&admin_token),
            Some(&json!({ "msgtype": "m.text", "body": "life goes on" })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert_chain_verifies(&timeline().await);
}

/// The opt-in `truncate` flag removes the log below the cutoff, where the
/// plain purge keeps it (#817). The default is covered by the test above.
#[tokio::test]
async fn purge_with_truncate_removes_the_log_and_the_room_still_works() {
    let server = Instance::start().await;
    let (admin_token, ops, _) = rooms_fixture(&server).await;
    let timeline = || {
        let server = &server;
        let token = admin_token.clone();
        let ops = ops.clone();
        async move {
            let (status, body) = server
                .request(
                    reqwest::Method::GET,
                    &format!("/_spindle/admin/v1/rooms/{ops}/timeline"),
                    Some(&token),
                    None,
                )
                .await;
            assert_eq!(status, 200, "{body}");
            body["chunk"].as_array().unwrap().len()
        }
    };
    let before = timeline().await;
    let (status, body) = server
        .request(
            reqwest::Method::POST,
            &format!("/_spindle/admin/v1/rooms/{ops}/purge_history"),
            Some(&admin_token),
            Some(&json!({ "before_li": i64::MAX, "truncate": true })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert!(body["truncated"]["refused"].is_null(), "{body}");
    assert!(
        body["truncated"]["entries_removed"].as_u64().unwrap() >= 1,
        "{body}"
    );
    assert!(timeline().await < before);

    let (status, body) = server
        .request(
            reqwest::Method::PUT,
            &format!("/_matrix/client/v3/rooms/{ops}/send/m.room.message/after-truncate"),
            Some(&admin_token),
            Some(&json!({ "msgtype": "m.text", "body": "life goes on" })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
}

#[tokio::test]
async fn purge_resolves_time_and_refuses_ambiguity() {
    let server = Instance::start().await;
    let (admin_token, ops, _) = rooms_fixture(&server).await;
    let purge = |room: &str, body: Value| {
        let path = format!("/_spindle/admin/v1/rooms/{room}/purge_history");
        let server = &server;
        let token = admin_token.clone();
        async move {
            server
                .request(reqwest::Method::POST, &path, Some(&token), Some(&body))
                .await
        }
    };

    // Anchored by time: everything at or before the newest message dies,
    // and the audit log names the purge.
    let (status, body) = server
        .request(
            reqwest::Method::GET,
            &format!("/_spindle/admin/v1/rooms/{ops}/timeline?dir=b&limit=1"),
            Some(&admin_token),
            None,
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let newest_ts = body["chunk"][0]["event"]["origin_server_ts"]
        .as_u64()
        .unwrap();
    // A purge of nothing is still audited, so once the push loop is past that
    // record the fixture's events cannot move the count below.
    let (status, body) = purge(&ops, json!({ "before_li": 0 })).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["events_purged"], 0, "{body}");
    server.push_loop_passes_newest_audit().await;
    let (batches, barriers) = (server.store.journalled(), server.store.barriers());
    let (status, body) = purge(&ops, json!({ "before_ts": newest_ts })).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["events_purged"], 3, "all three messages: {body}");
    // The three body deletes are one atomic batch, not three tombstones that
    // a crash can separate (#810). The watermark and the audit row are puts.
    // The audit row takes a stream position, and the push loop's cursor
    // passing it is the second batch.
    server.push_loop_passes_newest_audit().await;
    assert_eq!(
        server.store.journalled() - batches,
        2,
        "the body deletes are a single journalled batch, beside the push cursor's"
    );
    assert!(
        server.store.barriers() > barriers,
        "the purge is synced before it reports success"
    );
    let (status, body) = server
        .request(
            reqwest::Method::GET,
            "/_spindle/admin/v1/audit?action=purge_history",
            Some(&admin_token),
            None,
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["entries"][0]["target"], ops.as_str(), "{body}");
    assert_eq!(
        body["entries"][0]["actor"],
        server.user("root").as_str(),
        "{body}"
    );

    // Purging again is honest about there being nothing left to delete.
    let (status, body) = purge(&ops, json!({ "before_ts": newest_ts })).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["events_purged"], 0, "{body}");

    // Ambiguity and unknown rooms are refused.
    let (status, body) = purge(&ops, json!({})).await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["errcode"], "M_INVALID_PARAM", "{body}");
    let (status, _) = purge(&ops, json!({ "before_li": 1, "before_ts": 5 })).await;
    assert_eq!(status, 400);
    let (status, _) = purge("!missing:nowhere", json!({ "before_li": 1 })).await;
    assert_eq!(status, 404);
}

/// The replacement room a deletion offers must actually take the evicted
/// users in and say why they are there — otherwise it is a room ID in a
/// response body and nothing more.
async fn assert_replacement_room_took_them_in(
    server: &Instance,
    admin_token: &str,
    new_room: &str,
    evicted: &str,
) {
    let (status, body) = server
        .request(
            reqwest::Method::GET,
            &format!("/_spindle/admin/v1/rooms/{new_room}/state"),
            Some(admin_token),
            None,
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let invited = body["state"].as_array().unwrap().iter().any(|event| {
        event["type"] == "m.room.member"
            && event["state_key"] == evicted
            && event["content"]["membership"] == "invite"
    });
    assert!(invited, "{evicted} is invited to the replacement: {body}");

    let (status, body) = server
        .request(
            reqwest::Method::GET,
            &format!("/_spindle/admin/v1/rooms/{new_room}/timeline"),
            Some(admin_token),
            None,
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert!(
        body["chunk"].as_array().unwrap().iter().any(|entry| {
            entry["event"]["content"]["body"]
                .as_str()
                .is_some_and(|text| text.contains("closed by an administrator"))
        }),
        "the administrator's message opens the room: {body}"
    );
}

#[tokio::test]
async fn deleting_a_room_evicts_through_real_events_and_blocks_return() {
    let server = Instance::start().await;
    let (admin_token, ops, _) = rooms_fixture(&server).await;
    let alice = server.user("alice");
    let root = server.user("root");

    // The eviction: block it, move everyone to a replacement room, and
    // say why. Both locals leave; nobody fails.
    let (status, body) = server
        .request(
            reqwest::Method::DELETE,
            &format!("/_spindle/admin/v1/rooms/{ops}"),
            Some(&admin_token),
            Some(&json!({
                "block": true,
                "new_room_user_id": root,
                "message": "This room has been closed by an administrator.",
            })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let kicked = body["kicked_users"].as_array().unwrap();
    assert_eq!(kicked.len(), 2, "{body}");
    assert!(kicked.iter().any(|user| user == alice.as_str()), "{body}");
    assert!(
        body["failed_to_kick_users"].as_array().unwrap().is_empty(),
        "{body}"
    );
    let new_room = body["new_room_id"].as_str().unwrap().to_owned();

    // The room is empty and the departures are real leave events in the
    // log — not state surgery — so the timeline records the eviction.
    let (status, body) = server
        .request(
            reqwest::Method::GET,
            &format!("/_spindle/admin/v1/rooms/{ops}/members"),
            Some(&admin_token),
            None,
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["total"], 0, "{body}");
    let (status, body) = server
        .request(
            reqwest::Method::GET,
            &format!("/_spindle/admin/v1/rooms/{ops}/timeline?dir=b&limit=3"),
            Some(&admin_token),
            None,
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let leaves = body["chunk"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|entry| {
            entry["event"]["type"] == "m.room.member"
                && entry["event"]["content"]["membership"] == "leave"
        })
        .count();
    assert!(leaves >= 2, "the leaves are events in the log: {body}");

    // Blocked means blocked: rejoining is refused, for the evicted user
    // and for the administrator alike.
    let (status, body) = server
        .request(
            reqwest::Method::POST,
            &format!("/_matrix/client/v3/join/{ops}"),
            Some(&admin_token),
            Some(&json!({})),
        )
        .await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["errcode"], "M_FORBIDDEN", "{body}");

    assert_replacement_room_took_them_in(&server, &admin_token, &new_room, &alice).await;

    // And the deletion is audited.
    let (status, body) = server
        .request(
            reqwest::Method::GET,
            "/_spindle/admin/v1/audit?action=delete_room",
            Some(&admin_token),
            None,
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["entries"][0]["target"], ops.as_str(), "{body}");
    assert_eq!(body["entries"][0]["detail"]["block"], true, "{body}");
}

#[tokio::test]
async fn deleting_with_purge_keeps_the_verifiable_spine() {
    let server = Instance::start().await;
    let (admin_token, ops, _) = rooms_fixture(&server).await;

    let (status, body) = server
        .request(
            reqwest::Method::DELETE,
            &format!("/_spindle/admin/v1/rooms/{ops}"),
            Some(&admin_token),
            Some(&json!({ "purge": true })),
        )
        .await;
    assert_eq!(status, 200, "{body}");

    // Even a full purge leaves a chain that verifies — the property
    // #83 §3 asks for, here through the deletion path rather than
    // purge_history directly.
    let (status, body) = server
        .request(
            reqwest::Method::GET,
            &format!("/_spindle/admin/v1/rooms/{ops}/timeline"),
            Some(&admin_token),
            None,
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let chunk = body["chunk"].as_array().unwrap();
    assert_chain_verifies(chunk);
    assert!(
        chunk.iter().any(|entry| entry["purged"] == true),
        "message bodies are gone: {body}"
    );
}

/// #742: a history purge and a room deletion keep every log entry, so
/// neither leaves a state node unreachable. The collector run after them
/// sweeps only the stray nodes planted beside a live server's store, every
/// stored root of every room still reads back, and a rerun finds nothing.
#[tokio::test]
async fn state_gc_after_purge_and_deletion_keeps_every_room_readable() {
    use spindle_store::gc::collect_state_nodes;

    let server = Instance::start().await;
    let (admin_token, ops, unnamed) = rooms_fixture(&server).await;
    let (status, body) = server
        .request(
            reqwest::Method::POST,
            &format!("/_spindle/admin/v1/rooms/{ops}/purge_history"),
            Some(&admin_token),
            Some(&json!({ "before_li": 9 })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let (status, body) = server
        .request(
            reqwest::Method::DELETE,
            &format!("/_spindle/admin/v1/rooms/{unnamed}"),
            Some(&admin_token),
            Some(&json!({ "purge": true })),
        )
        .await;
    assert_eq!(status, 200, "{body}");

    let store = server.store.as_ref();
    let table = spindle_store::ReadView::key_table(store);
    let mut stray = spindle_core::StateSnapshot::new(Arc::clone(&table));
    for number in 0..20 {
        stray = stray.apply(
            &spindle_core::StateKey::new("org.example.stray", number.to_string()),
            format!("$stray-{number}"),
        );
    }
    let writes: Vec<_> = stray
        .delta_nodes(None)
        .into_iter()
        .map(|(address, bytes)| {
            (
                spindle_core::keys::content_addressed(
                    spindle_core::keys::Keyspace::StateNode,
                    address.as_bytes(),
                ),
                bytes,
            )
        })
        .collect();
    spindle_store::Store::commit_state_deferred(store, &writes, &table).unwrap();

    let dry = collect_state_nodes(store, true).unwrap();
    assert_eq!(dry.swept, writes.len() as u64, "only the strays: {dry:?}");
    let swept = collect_state_nodes(store, false).unwrap();
    assert_eq!(swept, dry);

    for room in [&ops, &unnamed] {
        let restored = spindle_store::RoomStore::new(store, room)
            .load_exhaustive()
            .unwrap()
            .expect("the room is still stored");
        assert!(restored.unverified.is_empty(), "{room}");
        assert!(restored.log.entries().count() > 3, "{room}");
    }
    for li in 1..=8 {
        let (status, body) = server
            .request(
                reqwest::Method::GET,
                &format!("/_spindle/admin/v1/rooms/{ops}/state_at?li={li}"),
                Some(&admin_token),
                None,
            )
            .await;
        assert_eq!(status, 200, "li {li}: {body}");
    }

    let again = collect_state_nodes(store, false).unwrap();
    assert_eq!(again.swept, 0, "a rerun is a no-op: {again:?}");
    assert_eq!(again.marked, swept.marked);
}

#[tokio::test]
async fn make_room_admin_authors_a_real_event() {
    let server = Instance::start().await;
    let (admin_token, ops, _) = rooms_fixture(&server).await;
    let alice = server.user("alice");

    // alice joined an existing room, so she is an ordinary member.
    let power_of = |user: String| {
        let server = &server;
        let token = admin_token.clone();
        let ops = ops.clone();
        async move {
            let (status, body) = server
                .request(
                    reqwest::Method::GET,
                    &format!("/_spindle/admin/v1/rooms/{ops}/state"),
                    Some(&token),
                    None,
                )
                .await;
            assert_eq!(status, 200, "{body}");
            body["state"]
                .as_array()
                .unwrap()
                .iter()
                .find(|event| event["type"] == "m.room.power_levels")
                .and_then(|event| event["content"]["users"][&user].as_i64())
        }
    };
    assert_eq!(power_of(alice.clone()).await, None, "alice starts ordinary");

    let (status, body) = server
        .request(
            reqwest::Method::POST,
            &format!("/_spindle/admin/v1/rooms/{ops}/make_room_admin"),
            Some(&admin_token),
            Some(&json!({ "user_id": alice })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["user_id"], alice.as_str(), "{body}");
    assert_eq!(body["power_level"], 100, "{body}");
    let event_id = body["event_id"].as_str().unwrap().to_owned();

    // The grant is a real m.room.power_levels event in the log, authored
    // by the local user who had the power — not a state write.
    assert_eq!(power_of(alice.clone()).await, Some(100), "alice is now op");
    let (status, body) = server
        .request(
            reqwest::Method::GET,
            &format!("/_spindle/admin/v1/rooms/{ops}/timeline?dir=b&limit=1"),
            Some(&admin_token),
            None,
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["chunk"][0]["event_id"], event_id.as_str(), "{body}");
    assert_eq!(
        body["chunk"][0]["event"]["type"], "m.room.power_levels",
        "{body}"
    );
    assert_eq!(
        body["chunk"][0]["event"]["sender"],
        server.user("root").as_str(),
        "authored by the user who could: {body}"
    );

    // Asking again is refused rather than writing a no-op event.
    let (status, body) = server
        .request(
            reqwest::Method::POST,
            &format!("/_spindle/admin/v1/rooms/{ops}/make_room_admin"),
            Some(&admin_token),
            Some(&json!({ "user_id": alice })),
        )
        .await;
    assert_eq!(status, 400, "{body}");

    // And the grant is audited.
    let (status, body) = server
        .request(
            reqwest::Method::GET,
            "/_spindle/admin/v1/audit?action=make_room_admin",
            Some(&admin_token),
            None,
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["entries"][0]["detail"]["user_id"], alice.as_str());
}

/// Room versions before 10 allow power levels written as strings, and the
/// rooms a migration brings over have them. Read as absent, every level fell
/// back to `users_default`, and no local user had the power to author.
#[tokio::test]
async fn make_room_admin_reads_string_power_levels_in_a_v6_room() {
    let server = Instance::start().await;
    let admin_token = server.register("root").await;
    server.promote("root");
    let alice_token = server.register("alice").await;
    let operator = server.user("root");
    let alice = server.user("alice");

    let (status, body) = server
        .request(
            reqwest::Method::POST,
            "/_matrix/client/v3/createRoom",
            Some(&admin_token),
            Some(&json!({ "preset": "public_chat", "room_version": "6" })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let room = body["room_id"].as_str().unwrap().to_owned();
    let (status, body) = server
        .request(
            reqwest::Method::POST,
            &format!("/_matrix/client/v3/join/{room}"),
            Some(&alice_token),
            Some(&json!({})),
        )
        .await;
    assert_eq!(status, 200, "{body}");

    // A v6 power levels event may state every level as a string; the auth
    // rules of the version accept it.
    let (status, body) = server
        .request(
            reqwest::Method::PUT,
            &format!("/_matrix/client/v3/rooms/{room}/state/m.room.power_levels"),
            Some(&admin_token),
            Some(&json!({
                "users": { operator.as_str(): "100" },
                "users_default": "0",
                "events": { "m.room.power_levels": "100" },
                "state_default": "50",
            })),
        )
        .await;
    assert_eq!(status, 200, "a v6 room refused string power levels: {body}");

    let (status, body) = server
        .request(
            reqwest::Method::POST,
            &format!("/_spindle/admin/v1/rooms/{room}/make_room_admin"),
            Some(&admin_token),
            Some(&json!({ "user_id": alice })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["power_level"], 100, "{body}");
}

#[tokio::test]
async fn make_room_admin_says_so_when_nobody_local_can_author() {
    let server = Instance::start().await;
    let (admin_token, ops, _) = rooms_fixture(&server).await;

    // Empty the room: with no local member left, there is nobody whose
    // power level could authorize an m.room.power_levels event. Saying
    // so is the honest answer; writing the state directly is not (#83 §2).
    let (status, body) = server
        .request(
            reqwest::Method::DELETE,
            &format!("/_spindle/admin/v1/rooms/{ops}"),
            Some(&admin_token),
            Some(&json!({})),
        )
        .await;
    assert_eq!(status, 200, "{body}");

    let (status, body) = server
        .request(
            reqwest::Method::POST,
            &format!("/_spindle/admin/v1/rooms/{ops}/make_room_admin"),
            Some(&admin_token),
            Some(&json!({ "user_id": server.user("alice") })),
        )
        .await;
    assert_eq!(status, 400, "{body}");
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|text| text.contains("no local user")),
        "{body}"
    );
}

/// Alice joins the admin's named room, says two things and reports both
/// through the client API; the admin reads them back through the
/// moderation queue. Returns the admin token, the room and the two
/// reported event IDs in the order they were reported.
async fn reports_fixture(server: &Instance) -> (String, String, String, String) {
    let admin_token = server.register("root").await;
    server.promote("root");
    let alice_token = server.register("alice").await;

    let (status, body) = server
        .request(
            reqwest::Method::POST,
            "/_matrix/client/v3/createRoom",
            Some(&admin_token),
            Some(&json!({ "name": "Operations", "preset": "public_chat" })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let room = body["room_id"].as_str().unwrap().to_owned();
    let (status, body) = server
        .request(
            reqwest::Method::POST,
            &format!("/_matrix/client/v3/join/{room}"),
            Some(&alice_token),
            Some(&json!({})),
        )
        .await;
    assert_eq!(status, 200, "{body}");

    let mut events = Vec::new();
    for (n, text) in ["spam", "worse spam"].iter().enumerate() {
        let (status, body) = server
            .request(
                reqwest::Method::PUT,
                &format!("/_matrix/client/v3/rooms/{room}/send/m.room.message/r{n}"),
                Some(&alice_token),
                Some(&json!({ "msgtype": "m.text", "body": text })),
            )
            .await;
        assert_eq!(status, 200, "{body}");
        let event_id = body["event_id"].as_str().unwrap().to_owned();
        let (status, body) = server
            .request(
                reqwest::Method::POST,
                &format!("/_matrix/client/v3/rooms/{room}/report/{event_id}"),
                Some(&alice_token),
                Some(&json!({ "reason": text, "score": -100 })),
            )
            .await;
        assert_eq!(status, 200, "{body}");
        events.push(event_id);
    }
    let second = events.pop().unwrap();
    let first = events.pop().unwrap();
    (admin_token, room, first, second)
}

#[tokio::test]
async fn event_reports_list_newest_first_and_paginate() {
    let server = Instance::start().await;
    let (admin_token, room, first, second) = reports_fixture(&server).await;
    let alice = server.user("alice");

    let (status, body) = server
        .request(
            reqwest::Method::GET,
            "/_spindle/admin/v1/event_reports",
            Some(&admin_token),
            None,
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["total"], 2, "{body}");
    let reports = body["event_reports"].as_array().unwrap();
    assert_eq!(
        reports[0]["event_id"],
        second.as_str(),
        "newest first: {body}"
    );
    assert_eq!(reports[1]["event_id"], first.as_str(), "{body}");
    for report in reports {
        assert!(
            report["id"].is_u64(),
            "an id an operator can quote: {report}"
        );
        assert_eq!(report["room_id"], room.as_str(), "{report}");
        assert_eq!(report["user_id"], alice.as_str(), "who reported: {report}");
        assert_eq!(report["sender"], alice.as_str(), "who sent it: {report}");
        assert!(
            report["score"].is_null(),
            "MSC4277: no score is kept: {report}"
        );
        assert_eq!(report["name"], "Operations", "the room's name: {report}");
        assert!(report["received_ts"].is_u64(), "{report}");
    }
    assert_eq!(reports[0]["reason"], "worse spam", "{body}");
    assert!(
        body.get("next_token").is_none(),
        "two reports fit in one page: {body}"
    );

    // One at a time pages through both, and the token walks forward.
    let (status, page) = server
        .request(
            reqwest::Method::GET,
            "/_spindle/admin/v1/event_reports?limit=1",
            Some(&admin_token),
            None,
        )
        .await;
    assert_eq!(status, 200, "{page}");
    assert_eq!(page["event_reports"].as_array().unwrap().len(), 1, "{page}");
    // An integer, as Synapse's event report paging is.
    assert_eq!(page["next_token"], 1, "{page}");
    let (_, page) = server
        .request(
            reqwest::Method::GET,
            "/_spindle/admin/v1/event_reports?limit=1&from=1",
            Some(&admin_token),
            None,
        )
        .await;
    assert_eq!(
        page["event_reports"][0]["event_id"],
        first.as_str(),
        "{page}"
    );
    assert!(page.get("next_token").is_none(), "{page}");

    // The alias answers the same.
    let (status, aliased) = server
        .request(
            reqwest::Method::GET,
            "/_synapse/admin/v1/event_reports",
            Some(&admin_token),
            None,
        )
        .await;
    assert_eq!(status, 200, "{aliased}");
    assert_eq!(aliased["total"], 2, "{aliased}");
}

#[tokio::test]
async fn one_event_report_carries_the_event_it_is_about() {
    let server = Instance::start().await;
    let (admin_token, room, first, _) = reports_fixture(&server).await;

    let (_, listing) = server
        .request(
            reqwest::Method::GET,
            "/_spindle/admin/v1/event_reports",
            Some(&admin_token),
            None,
        )
        .await;
    let id = listing["event_reports"][1]["id"].as_u64().unwrap();

    let (status, report) = server
        .request(
            reqwest::Method::GET,
            &format!("/_spindle/admin/v1/event_reports/{id}"),
            Some(&admin_token),
            None,
        )
        .await;
    assert_eq!(status, 200, "{report}");
    assert_eq!(report["id"], id, "{report}");
    assert_eq!(report["event_id"], first.as_str(), "{report}");
    assert_eq!(report["room_id"], room.as_str(), "{report}");
    assert_eq!(report["reason"], "spam", "{report}");
    assert_eq!(
        report["event_json"]["content"]["body"], "spam",
        "the reported event rides along: {report}"
    );
    assert_eq!(report["event_json"]["event_id"], first.as_str(), "{report}");

    // A report nobody filed, and an id that is not one, are the same 404.
    for path in [
        "/_spindle/admin/v1/event_reports/999999",
        "/_spindle/admin/v1/event_reports/not-a-number",
    ] {
        let (status, body) = server
            .request(reqwest::Method::GET, path, Some(&admin_token), None)
            .await;
        assert_eq!(status, 404, "{path}: {body}");
        assert_eq!(body["errcode"], "M_NOT_FOUND", "{path}: {body}");
    }
}

/// synadm and the admin panels speak Synapse's spellings: v2 for users,
/// the verb before the target for `deactivate` and `reset_password`, and a
/// list form of device deletion. Same handlers behind them.
#[tokio::test]
async fn synapse_spellings_reach_the_same_handlers() {
    let server = Instance::start().await;
    let admin = server.register("admin").await;
    server.promote("admin");
    server.register("alice").await;
    let alice = server.user("alice");

    let (status, v2) = server
        .request(
            reqwest::Method::GET,
            "/_synapse/admin/v2/users",
            Some(&admin),
            None,
        )
        .await;
    assert_eq!(status, 200, "{v2}");
    let (_, v1) = server
        .request(
            reqwest::Method::GET,
            "/_synapse/admin/v1/users",
            Some(&admin),
            None,
        )
        .await;
    assert_eq!(v2["users"], v1["users"], "v2 lists what v1 lists");

    let (status, devices) = server
        .request(
            reqwest::Method::GET,
            &format!("/_synapse/admin/v2/users/{alice}/devices"),
            Some(&admin),
            None,
        )
        .await;
    assert_eq!(status, 200, "{devices}");
    let device_id = devices["devices"][0]["device_id"]
        .as_str()
        .expect("alice's session is a device")
        .to_owned();
    let (status, body) = server
        .request(
            reqwest::Method::POST,
            &format!("/_synapse/admin/v2/users/{alice}/delete_devices"),
            Some(&admin),
            Some(&json!({ "devices": [device_id] })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let (_, after) = server
        .request(
            reqwest::Method::GET,
            &format!("/_synapse/admin/v1/users/{alice}/devices"),
            Some(&admin),
            None,
        )
        .await;
    assert_eq!(
        after["devices"],
        json!([]),
        "the listed device is gone: {after}"
    );

    let (status, body) = server
        .request(
            reqwest::Method::POST,
            &format!("/_synapse/admin/v1/reset_password/{alice}"),
            Some(&admin),
            Some(&json!({ "new_password": "another-horse", "logout_devices": false })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let (status, body) = server
        .request(
            reqwest::Method::POST,
            &format!("/_synapse/admin/v1/deactivate/{alice}"),
            Some(&admin),
            Some(&json!({ "erase": false })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let (_, user) = server
        .request(
            reqwest::Method::GET,
            &format!("/_synapse/admin/v2/users/{alice}"),
            Some(&admin),
            None,
        )
        .await;
    assert_eq!(user["deactivated"], true, "{user}");
}

/// #611: an Argon2 hash computed elsewhere (here, exactly as MAS writes
/// one) becomes the account's password; an unusable one is refused with
/// the account untouched; the audit log records the act, never the hash.
#[tokio::test]
async fn an_imported_password_hash_signs_the_user_in() {
    const MAS_HASH: &str = "$argon2id$v=19$m=19456,t=2,p=1$bWFzLW1pZ3JhdGlvbi0xNg$CEd7EMaeQK2QDHVNURFc/tH0y2Ja5MduCcmz5Gs8uIo";
    let server = Instance::start().await;
    let admin_token = server.register("root").await;
    server.promote("root");
    let victim_token = server.register("migrated").await;
    let victim = server.user("migrated");
    let path = format!("/_spindle/admin/v1/users/{victim}/password_hash");

    let (status, body) = server
        .request(
            reqwest::Method::POST,
            &path,
            Some(&admin_token),
            Some(&json!({ "password_hash": "$2b$12$notargon" })),
        )
        .await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["errcode"], "M_INVALID_PARAM", "{body}");

    let (status, body) = server
        .request(
            reqwest::Method::POST,
            &path,
            Some(&admin_token),
            Some(&json!({ "password_hash": MAS_HASH })),
        )
        .await;
    assert_eq!(status, 200, "{body}");

    let login = |password: &'static str| {
        json!({
            "type": "m.login.password",
            "identifier": { "type": "m.id.user", "user": "migrated" },
            "password": password,
        })
    };
    let (status, body) = server
        .request(
            reqwest::Method::POST,
            "/_matrix/client/v3/login",
            None,
            Some(&login("correct horse battery staple")),
        )
        .await;
    assert_eq!(status, 200, "the MAS password signs in: {body}");
    let (status, _) = server
        .request(
            reqwest::Method::POST,
            "/_matrix/client/v3/login",
            None,
            Some(&login("hunter2hunter2")),
        )
        .await;
    assert_eq!(status, 403, "the old password is gone");
    // Sessions survive by default: a migration is not a sign-out.
    let (status, _) = server
        .request(
            reqwest::Method::GET,
            "/_matrix/client/v3/account/whoami",
            Some(&victim_token),
            None,
        )
        .await;
    assert_eq!(status, 200);

    let (_, body) = server
        .request(
            reqwest::Method::GET,
            "/_spindle/admin/v1/audit?action=set_password_hash",
            Some(&admin_token),
            None,
        )
        .await;
    assert_eq!(body["total"], 1, "{body}");
    assert_eq!(
        body["entries"][0]["detail"]["algorithm"], "argon2id",
        "{body}"
    );
    assert!(
        !body.to_string().contains("CEd7EMae") && !body.to_string().contains("bWFzLW1p"),
        "the hash leaked into the audit log: {body}"
    );
}

/// Without the built-in provider there is no page for a reset link to
/// open, so none is issued.
#[tokio::test]
async fn reset_links_need_the_builtin_provider() {
    let server = Instance::start().await;
    let admin_token = server.register("root").await;
    server.promote("root");
    server.register("alice").await;
    let (status, body) = server
        .request(
            reqwest::Method::POST,
            &format!(
                "/_spindle/admin/v1/users/{}/reset_link",
                server.user("alice")
            ),
            Some(&admin_token),
            None,
        )
        .await;
    assert_eq!(status, 404, "{body}");
}

/// The users group in Synapse's shapes, as synadm and the admin panels
/// read them: every field of a user, a device, and the listing's filters,
/// orderings and paging.
#[tokio::test]
#[allow(clippy::too_many_lines, reason = "one walk through the group")]
async fn users_and_devices_answer_in_synapses_shapes() {
    let server = Instance::start().await;
    let admin_token = server.register("root").await;
    server.promote("root");
    let alice_token = server.register("alice").await;
    server.register("bob").await;
    let alice = server.user("alice");
    let get = |path: String| {
        let server = &server;
        let token = admin_token.clone();
        async move {
            let (status, body) = server
                .request(reqwest::Method::GET, &path, Some(&token), None)
                .await;
            assert_eq!(status, 200, "{path}: {body}");
            body
        }
    };

    let listed = get("/_synapse/admin/v2/users".to_owned()).await;
    for user in listed["users"].as_array().unwrap() {
        for field in [
            "name",
            "user_type",
            "is_guest",
            "admin",
            "deactivated",
            "erased",
            "shadow_banned",
            "displayname",
            "avatar_url",
            "creation_ts",
            "approved",
            "locked",
            "suspended",
            "last_seen_ts",
        ] {
            assert!(user.get(field).is_some(), "{field} missing from {user}");
        }
    }
    // Name ascending by default, descending with `dir=b`.
    let names = |body: &Value| -> Vec<String> {
        body["users"]
            .as_array()
            .unwrap()
            .iter()
            .map(|user| user["name"].as_str().unwrap().to_owned())
            .collect()
    };
    assert_eq!(
        names(&listed),
        [
            server.user("alice"),
            server.user("bob"),
            server.user("root")
        ]
    );
    let backwards = get("/_synapse/admin/v2/users?dir=b".to_owned()).await;
    assert_eq!(
        names(&backwards),
        [
            server.user("root"),
            server.user("bob"),
            server.user("alice")
        ]
    );
    let admins = get("/_synapse/admin/v2/users?admins=true".to_owned()).await;
    assert_eq!(names(&admins), [server.user("root")]);
    // `name` matches the display name too, case-insensitively.
    server
        .request(
            reqwest::Method::PUT,
            &format!("/_synapse/admin/v2/users/{alice}"),
            Some(&admin_token),
            Some(&json!({ "displayname": "Wonderland" })),
        )
        .await;
    let by_name = get("/_synapse/admin/v2/users?name=WONDER".to_owned()).await;
    assert_eq!(names(&by_name), std::slice::from_ref(&alice));
    let page = get("/_synapse/admin/v2/users?limit=2".to_owned()).await;
    assert_eq!(page["next_token"], "2", "{page}");
    assert_eq!(page["total"], 3, "{page}");
    let (status, _) = server
        .request(
            reqwest::Method::GET,
            "/_synapse/admin/v2/users?order_by=height",
            Some(&admin_token),
            None,
        )
        .await;
    assert_eq!(status, 400);

    // The detail adds third-party IDs and the rest.
    let detail = get(format!("/_synapse/admin/v2/users/{alice}")).await;
    for field in [
        "threepids",
        "external_ids",
        "appservice_id",
        "consent_version",
    ] {
        assert!(detail.get(field).is_some(), "{field} missing from {detail}");
    }

    // A device, listed, read, renamed.
    let devices = get(format!("/_synapse/admin/v2/users/{alice}/devices")).await;
    let device = &devices["devices"][0];
    for field in [
        "device_id",
        "display_name",
        "last_seen_ip",
        "last_seen_ts",
        "last_seen_user_agent",
        "user_id",
    ] {
        assert!(device.get(field).is_some(), "{field} missing from {device}");
    }
    let device_id = device["device_id"].as_str().unwrap().to_owned();
    let (status, body) = server
        .request(
            reqwest::Method::PUT,
            &format!("/_synapse/admin/v2/users/{alice}/devices/{device_id}"),
            Some(&admin_token),
            Some(&json!({ "display_name": "Alice's laptop" })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let one = get(format!(
        "/_synapse/admin/v2/users/{alice}/devices/{device_id}"
    ))
    .await;
    assert_eq!(one["display_name"], "Alice's laptop", "{one}");
    assert_eq!(one["user_id"], alice.as_str(), "{one}");
    let (status, body) = server
        .request(
            reqwest::Method::GET,
            &format!("/_synapse/admin/v2/users/{alice}/devices/NOPE"),
            Some(&admin_token),
            None,
        )
        .await;
    assert_eq!(status, 404, "{body}");

    // The admin flag, which an admin cannot take from themselves.
    let flag = get(format!("/_synapse/admin/v1/users/{alice}/admin")).await;
    assert_eq!(flag, json!({ "admin": false }));
    let root = server.user("root");
    let (status, _) = server
        .request(
            reqwest::Method::PUT,
            &format!("/_synapse/admin/v1/users/{root}/admin"),
            Some(&admin_token),
            Some(&json!({ "admin": false })),
        )
        .await;
    assert_eq!(status, 400, "self-demotion");

    // Username availability.
    let free = get("/_synapse/admin/v1/username_available?username=carol".to_owned()).await;
    assert_eq!(free, json!({ "available": true }));
    let (status, body) = server
        .request(
            reqwest::Method::GET,
            "/_synapse/admin/v1/username_available?username=alice",
            Some(&admin_token),
            None,
        )
        .await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["errcode"], "M_USER_IN_USE", "{body}");

    // A password set through PUT signs the user out, as Synapse does.
    let (status, _) = server
        .request(
            reqwest::Method::PUT,
            &format!("/_synapse/admin/v2/users/{alice}"),
            Some(&admin_token),
            Some(&json!({ "password": "a-new-password-1" })),
        )
        .await;
    assert_eq!(status, 200);
    let (status, _) = server
        .request(
            reqwest::Method::GET,
            "/_matrix/client/v3/account/whoami",
            Some(&alice_token),
            None,
        )
        .await;
    assert_eq!(status, 401, "signed out by the password change");

    // Locking through PUT, and the listing filter for it.
    server
        .request(
            reqwest::Method::PUT,
            &format!("/_synapse/admin/v2/users/{alice}"),
            Some(&admin_token),
            Some(&json!({ "locked": true })),
        )
        .await;
    let locked = get("/_synapse/admin/v2/users?locked=true".to_owned()).await;
    assert_eq!(names(&locked), [alice]);
}

/// Media: a user's uploads, one item, and deletion that takes the bytes.
#[tokio::test]
#[allow(clippy::too_many_lines, reason = "one walk through the group")]
async fn user_media_lists_and_deletes() {
    let server = Instance::start().await;
    let admin_token = server.register("root").await;
    server.promote("root");
    let alice_token = server.register("alice").await;
    let alice = server.user("alice");
    let mut uploaded = Vec::new();
    for name in ["one.txt", "two.txt"] {
        let response = server
            .client
            .post(format!(
                "http://{}/_matrix/media/v3/upload?filename={name}",
                server.name
            ))
            .header("authorization", format!("Bearer {alice_token}"))
            .header("content-type", "text/plain")
            .body(format!("contents of {name}"))
            .send()
            .await
            .unwrap();
        let body: Value = serde_json::from_slice(&response.bytes().await.unwrap()).unwrap();
        let mxc = body["content_uri"].as_str().unwrap().to_owned();
        uploaded.push(mxc.rsplit('/').next().unwrap().to_owned());
    }

    let (status, listing) = server
        .request(
            reqwest::Method::GET,
            &format!("/_synapse/admin/v1/users/{alice}/media"),
            Some(&admin_token),
            None,
        )
        .await;
    assert_eq!(status, 200, "{listing}");
    assert_eq!(listing["total"], 2, "{listing}");
    let item = &listing["media"][0];
    for field in [
        "media_id",
        "media_type",
        "media_length",
        "upload_name",
        "created_ts",
        "last_access_ts",
        "quarantined_by",
        "safe_from_quarantine",
    ] {
        assert!(item.get(field).is_some(), "{field} missing from {item}");
    }

    let server_name = server.name.clone();
    let (status, info) = server
        .request(
            reqwest::Method::GET,
            &format!("/_synapse/admin/v1/media/{server_name}/{}", uploaded[0]),
            Some(&admin_token),
            None,
        )
        .await;
    assert_eq!(status, 200, "{info}");
    assert_eq!(info["media_info"]["user_id"], alice.as_str(), "{info}");
    assert_eq!(info["media_info"]["upload_name"], "one.txt", "{info}");

    let (status, deleted) = server
        .request(
            reqwest::Method::DELETE,
            &format!("/_synapse/admin/v1/media/{server_name}/{}", uploaded[0]),
            Some(&admin_token),
            None,
        )
        .await;
    assert_eq!(status, 200, "{deleted}");
    assert_eq!(
        deleted,
        json!({ "deleted_media": [uploaded[0]], "total": 1 })
    );
    let response = server
        .client
        .get(format!(
            "http://{}/_matrix/client/v1/media/download/{server_name}/{}",
            server.name, uploaded[0]
        ))
        .header("authorization", format!("Bearer {alice_token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 404, "deleted media is gone");
    let (status, _) = server
        .request(
            reqwest::Method::DELETE,
            "/_synapse/admin/v1/media/elsewhere.example/abc",
            Some(&admin_token),
            None,
        )
        .await;
    assert_eq!(status, 400, "remote media is the other server's to delete");

    let (status, deleted) = server
        .request(
            reqwest::Method::DELETE,
            &format!("/_synapse/admin/v1/users/{alice}/media"),
            Some(&admin_token),
            None,
        )
        .await;
    assert_eq!(status, 200, "{deleted}");
    assert_eq!(deleted["total"], 1, "{deleted}");
}

/// Quarantine by user and by room, under both prefixes: what is held is
/// answered 404 on the client routes and listed as quarantined.
#[tokio::test]
#[allow(clippy::too_many_lines, reason = "one walk through the group")]
async fn quarantine_by_user_and_room_hides_media_and_lists_it() {
    let server = Instance::start().await;
    let admin_token = server.register("root").await;
    server.promote("root");
    let alice_token = server.register("alice").await;
    let bob_token = server.register("bob").await;
    let alice = server.user("alice");
    let upload = |token: String, name: &'static str| {
        let client = server.client.clone();
        let host = server.name.clone();
        async move {
            let response = client
                .post(format!(
                    "http://{host}/_matrix/media/v3/upload?filename={name}"
                ))
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "text/plain")
                .body(format!("contents of {name}"))
                .send()
                .await
                .unwrap();
            let body: Value = serde_json::from_slice(&response.bytes().await.unwrap()).unwrap();
            body["content_uri"].as_str().unwrap().to_owned()
        }
    };
    let alice_one = upload(alice_token.clone(), "a1.txt").await;
    let alice_two = upload(alice_token.clone(), "a2.txt").await;
    let bob_in_room = upload(bob_token.clone(), "b1.txt").await;
    let bob_elsewhere = upload(bob_token.clone(), "b2.txt").await;
    let id = |mxc: &str| mxc.rsplit('/').next().unwrap().to_owned();
    let status_of = |token: String, mxc: String| {
        let client = server.client.clone();
        let host = server.name.clone();
        async move {
            let (server_name, media_id) =
                mxc.strip_prefix("mxc://").unwrap().split_once('/').unwrap();
            let response = client
                .get(format!(
                    "http://{host}/_matrix/client/v1/media/download/{server_name}/{media_id}"
                ))
                .header("authorization", format!("Bearer {token}"))
                .send()
                .await
                .unwrap();
            response.status().as_u16()
        }
    };

    // Alice's uploads, by user, under the Spindle prefix.
    let (status, body) = server
        .request(
            reqwest::Method::POST,
            &format!("/_spindle/admin/v1/user/{alice}/media/quarantine"),
            Some(&admin_token),
            Some(&json!({})),
        )
        .await;
    assert_eq!((status, &body), (200, &json!({ "num_quarantined": 2 })));
    for mxc in [&alice_one, &alice_two] {
        assert_eq!(status_of(bob_token.clone(), mxc.clone()).await, 404);
    }
    assert_eq!(status_of(bob_token.clone(), bob_in_room.clone()).await, 200);
    let (_, listing) = server
        .request(
            reqwest::Method::GET,
            &format!("/_synapse/admin/v1/users/{alice}/media"),
            Some(&admin_token),
            None,
        )
        .await;
    assert_eq!(
        listing["media"][0]["quarantined_by"],
        server.user("root").as_str(),
        "{listing}"
    );

    // A room's media: the attachment, its thumbnail and a remote item.
    let (status, room) = server
        .request(
            reqwest::Method::POST,
            "/_matrix/client/v3/createRoom",
            Some(&admin_token),
            Some(&json!({})),
        )
        .await;
    assert_eq!(status, 200, "{room}");
    let room = room["room_id"].as_str().unwrap().to_owned();
    let (status, body) = server
        .request(
            reqwest::Method::PUT,
            &format!("/_matrix/client/v3/rooms/{room}/send/m.room.message/t1"),
            Some(&admin_token),
            Some(&json!({
                "msgtype": "m.image", "body": "x", "url": bob_in_room,
                "info": { "thumbnail_url": "mxc://elsewhere.example/remote1" },
            })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let (status, body) = server
        .request(
            reqwest::Method::POST,
            &format!("/_synapse/admin/v1/room/{room}/media/quarantine"),
            Some(&admin_token),
            Some(&json!({})),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body, json!({ "num_quarantined": 2 }), "{body}");
    assert_eq!(
        status_of(alice_token.clone(), bob_in_room.clone()).await,
        404
    );
    assert_eq!(
        status_of(alice_token.clone(), bob_elsewhere.clone()).await,
        200,
        "media the room never mentioned is left alone"
    );
    let (_, info) = server
        .request(
            reqwest::Method::GET,
            "/_synapse/admin/v1/media/elsewhere.example/remote1",
            Some(&admin_token),
            None,
        )
        .await;
    assert_eq!(
        info["media_info"]["quarantined_by"],
        server.user("root").as_str(),
        "{info}"
    );

    // Releasing one item serves it again.
    let (status, _) = server
        .request(
            reqwest::Method::POST,
            &format!(
                "/_synapse/admin/v1/media/unquarantine/{}/{}",
                server.name,
                id(&alice_one)
            ),
            Some(&admin_token),
            Some(&json!({})),
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(status_of(bob_token.clone(), alice_one).await, 200);
    let (status, _) = server
        .request(
            reqwest::Method::POST,
            &format!(
                "/_synapse/admin/v1/media/quarantine/{}/nosuchmedia",
                server.name
            ),
            Some(&admin_token),
            Some(&json!({})),
        )
        .await;
    assert_eq!(status, 404, "an unknown local item is not reported as held");
}

/// Protection is reported as `safe_from_quarantine`, spares an item from a
/// user's bulk quarantine, is audited, and releases on unprotect. Naming the
/// item still quarantines it, and quarantine wins over serving.
#[tokio::test]
#[allow(clippy::too_many_lines, reason = "one walk through the group")]
async fn protecting_media_spares_it_from_bulk_quarantine_and_is_reported() {
    let server = Instance::start().await;
    let admin_token = server.register("root").await;
    server.promote("root");
    let alice_token = server.register("alice").await;
    let alice = server.user("alice");
    let mut ids = Vec::new();
    for name in ["a1.txt", "a2.txt"] {
        let response = server
            .client
            .post(format!(
                "http://{}/_matrix/media/v3/upload?filename={name}",
                server.name
            ))
            .header("authorization", format!("Bearer {alice_token}"))
            .header("content-type", "text/plain")
            .body(name)
            .send()
            .await
            .unwrap();
        let body: Value = serde_json::from_slice(&response.bytes().await.unwrap()).unwrap();
        ids.push(
            body["content_uri"]
                .as_str()
                .unwrap()
                .rsplit('/')
                .next()
                .unwrap()
                .to_owned(),
        );
    }
    let post = |path: String| {
        let (server, token) = (&server, admin_token.clone());
        async move {
            server
                .request(reqwest::Method::POST, &path, Some(&token), Some(&json!({})))
                .await
        }
    };
    let status_of = |id: String| {
        let (server, token) = (&server, alice_token.clone());
        async move {
            server
                .client
                .get(format!(
                    "http://{}/_matrix/client/v1/media/download/{}/{id}",
                    server.name, server.name
                ))
                .header("authorization", format!("Bearer {token}"))
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        }
    };

    let (status, body) = post(format!("/_synapse/admin/v1/media/protect/{}", ids[0])).await;
    assert_eq!((status, &body), (200, &json!({})));
    let (status, _) = post("/_synapse/admin/v1/media/protect/nosuchmedia".to_owned()).await;
    assert_eq!(status, 404, "an unknown item is not reported as protected");
    let (_, listing) = server
        .request(
            reqwest::Method::GET,
            &format!("/_synapse/admin/v1/users/{alice}/media?order_by=media_id"),
            Some(&admin_token),
            None,
        )
        .await;
    let flags = |listing: &Value| -> std::collections::BTreeMap<String, bool> {
        listing["media"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| {
                (
                    m["media_id"].as_str().unwrap().to_owned(),
                    m["safe_from_quarantine"].as_bool().unwrap(),
                )
            })
            .collect()
    };
    assert!(flags(&listing)[&ids[0]], "{listing}");
    assert!(!flags(&listing)[&ids[1]], "{listing}");

    let (_, body) = post(format!("/_spindle/admin/v1/user/{alice}/media/quarantine")).await;
    assert_eq!(
        body,
        json!({ "num_quarantined": 1 }),
        "protected is skipped"
    );
    assert_eq!(status_of(ids[0].clone()).await, 200, "protected is served");
    assert_eq!(status_of(ids[1].clone()).await, 404);

    // Naming the protected item quarantines it: quarantine wins.
    let (status, _) = post(format!(
        "/_spindle/admin/v1/media/quarantine/{}/{}",
        server.name, ids[0]
    ))
    .await;
    assert_eq!(status, 200);
    assert_eq!(status_of(ids[0].clone()).await, 404);

    let (status, _) = post(format!(
        "/_spindle/admin/v1/media/unprotect/{}/{}",
        server.name, ids[0]
    ))
    .await;
    assert_eq!(status, 200);
    let (_, info) = server
        .request(
            reqwest::Method::GET,
            &format!("/_synapse/admin/v1/media/{}/{}", server.name, ids[0]),
            Some(&admin_token),
            None,
        )
        .await;
    assert_eq!(info["media_info"]["safe_from_quarantine"], false, "{info}");
    assert_eq!(
        info["media_info"]["quarantined_by"],
        server.user("root").as_str()
    );
}

/// Event reports filter, page by integer token, and can be dismissed;
/// rooms can be blocked and unblocked without being deleted.
#[tokio::test]
#[allow(clippy::too_many_lines, reason = "one walk through the group")]
async fn reports_dismiss_and_rooms_block_in_synapses_shapes() {
    let server = Instance::start().await;
    let (admin_token, room, _, _) = reports_fixture(&server).await;
    let (status, reports) = server
        .request(
            reqwest::Method::GET,
            "/_synapse/admin/v1/event_reports?dir=f",
            Some(&admin_token),
            None,
        )
        .await;
    assert_eq!(status, 200, "{reports}");
    let first = reports["event_reports"][0]["id"].as_u64().unwrap();
    let (_, newest) = server
        .request(
            reqwest::Method::GET,
            "/_synapse/admin/v1/event_reports",
            Some(&admin_token),
            None,
        )
        .await;
    assert!(
        newest["event_reports"][0]["id"].as_u64().unwrap() > first,
        "{newest}"
    );
    let (_, filtered) = server
        .request(
            reqwest::Method::GET,
            &format!(
                "/_synapse/admin/v1/event_reports?event_sender_user_id={}",
                server.user("nobody")
            ),
            Some(&admin_token),
            None,
        )
        .await;
    assert_eq!(filtered["total"], 0, "{filtered}");

    let (status, _) = server
        .request(
            reqwest::Method::DELETE,
            &format!("/_synapse/admin/v1/event_reports/{first}"),
            Some(&admin_token),
            None,
        )
        .await;
    assert_eq!(status, 200);
    let (status, _) = server
        .request(
            reqwest::Method::GET,
            &format!("/_synapse/admin/v1/event_reports/{first}"),
            Some(&admin_token),
            None,
        )
        .await;
    assert_eq!(status, 404, "a dismissed report is gone");

    let block_path = format!("/_synapse/admin/v1/rooms/{room}/block");
    let (_, block) = server
        .request(reqwest::Method::GET, &block_path, Some(&admin_token), None)
        .await;
    assert_eq!(block, json!({ "block": false }));
    let (status, block) = server
        .request(
            reqwest::Method::PUT,
            &block_path,
            Some(&admin_token),
            Some(&json!({ "block": true })),
        )
        .await;
    assert_eq!(status, 200, "{block}");
    assert_eq!(block, json!({ "block": true }));
    let (_, block) = server
        .request(reqwest::Method::GET, &block_path, Some(&admin_token), None)
        .await;
    assert_eq!(block["block"], true, "{block}");
    assert_eq!(block["user_id"], server.user("root"), "{block}");
    let (_, block) = server
        .request(
            reqwest::Method::PUT,
            &block_path,
            Some(&admin_token),
            Some(&json!({ "block": false })),
        )
        .await;
    assert_eq!(block, json!({ "block": false }));
}

/// Five rooms that differ in every column Synapse's room listing sorts on:
/// sizes 5, 3, 2, 1 and 0; two unnamed rooms (so `NULL` placement and the
/// room-ID tie-break both show); room versions whose byte order differs
/// from their numeric order; and different creators, join rules, history
/// visibility, guest access, encryption, federation and publication.
#[allow(clippy::too_many_lines, reason = "one room per block, five rooms")]
async fn ordering_fixture(server: &Instance) -> (String, Vec<(&'static str, String)>) {
    let root = server.register("root").await;
    server.promote("root");
    let mut tokens = std::collections::HashMap::new();
    for user in ["alice", "bob", "carol", "dave", "erin"] {
        tokens.insert(user, server.register(user).await);
    }
    let create = |creator: &'static str, body: Value| {
        let token = tokens[creator].clone();
        async move {
            let (status, created) = server
                .request(
                    reqwest::Method::POST,
                    "/_matrix/client/v3/createRoom",
                    Some(&token),
                    Some(&body),
                )
                .await;
            assert_eq!(status, 200, "{created}");
            created["room_id"].as_str().unwrap().to_owned()
        }
    };
    let join = |user: &'static str, room: String| {
        let token = tokens[user].clone();
        async move {
            let (status, body) = server
                .request(
                    reqwest::Method::POST,
                    &format!("/_matrix/client/v3/join/{room}"),
                    Some(&token),
                    Some(&json!({})),
                )
                .await;
            assert_eq!(status, 200, "{user} joins {room}: {body}");
        }
    };

    let zebra = create(
        "alice",
        json!({
            "name": "Zebra crossing", "room_version": "6", "preset": "public_chat",
            "visibility": "public", "room_alias_name": "zebra",
            "initial_state": [
                {"type": "m.room.history_visibility", "state_key": "", "content": {"history_visibility": "world_readable"}},
                {"type": "m.room.guest_access", "state_key": "", "content": {"guest_access": "can_join"}},
            ],
        }),
    )
    .await;
    for user in ["bob", "carol", "dave", "erin"] {
        join(user, zebra.clone()).await;
    }
    let apple = create(
        "bob",
        json!({
            "name": "apple", "room_version": "10", "preset": "public_chat",
            "initial_state": [{"type": "m.room.encryption", "state_key": "",
                               "content": {"algorithm": "m.megolm.v1.aes-sha2"}}],
        }),
    )
    .await;
    join("carol", apple.clone()).await;
    let lonely = create(
        "carol",
        json!({
            "room_version": "11", "room_alias_name": "middle",
            "creation_content": {"m.federate": false},
        }),
    )
    .await;
    let mango = create(
        "dave",
        json!({"name": "Mango", "room_version": "12", "topic": "fruit"}),
    )
    .await;
    let (status, body) = server
        .request(
            reqwest::Method::POST,
            &format!("/_matrix/client/v3/rooms/{mango}/leave"),
            Some(&tokens["dave"]),
            Some(&json!({})),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let crowd = create(
        "erin",
        json!({
            "room_version": "12", "preset": "public_chat",
            "initial_state": [{"type": "m.room.join_rules", "state_key": "",
                               "content": {"join_rule": "public"}},
                              {"type": "m.room.history_visibility", "state_key": "",
                               "content": {"history_visibility": "invited"}}],
        }),
    )
    .await;
    join("alice", crowd.clone()).await;
    join("bob", crowd.clone()).await;
    (
        root,
        vec![
            ("zebra", zebra),
            ("apple", apple),
            ("lonely", lonely),
            ("mango", mango),
            ("crowd", crowd),
        ],
    )
}

/// Synapse's ordering, written out independently of the server: the
/// column, whether it sorts ascending by default, `dir=b` flipping it,
/// `NULL` last ascending and first descending (`PostgreSQL`), byte order for
/// text (the `C` collation Synapse requires), and the room ID as the tie
/// break in the same direction.
#[derive(PartialEq, PartialOrd)]
enum SortKey {
    Number(u64),
    Text(String),
    Flag(bool),
}

fn synapse_order(rows: &[Value], order_by: &str, dir: &str) -> Vec<String> {
    let (column, ascending) = match order_by {
        "name" | "alphabetical" => ("name", true),
        "size" | "joined_members" => ("joined_members", false),
        "joined_local_members" => ("joined_local_members", false),
        "version" => ("version", false),
        "state_events" => ("state_events", false),
        other => (other, true),
    };
    let ascending = if dir == "b" { !ascending } else { ascending };
    let key = |row: &Value| -> Option<SortKey> {
        match &row[column] {
            Value::Number(n) => Some(SortKey::Number(n.as_u64().unwrap())),
            Value::String(s) => Some(SortKey::Text(s.clone())),
            Value::Bool(b) => Some(SortKey::Flag(*b)),
            _ => None,
        }
    };
    let mut sorted: Vec<&Value> = rows.iter().collect();
    sorted.sort_by(|a, b| {
        let by_column = match (key(a), key(b)) {
            (None, None) => std::cmp::Ordering::Equal,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (Some(_), None) => std::cmp::Ordering::Less,
            (Some(x), Some(y)) => x.partial_cmp(&y).unwrap(),
        };
        let order = by_column.then_with(|| {
            a["room_id"]
                .as_str()
                .unwrap()
                .cmp(b["room_id"].as_str().unwrap())
        });
        if ascending { order } else { order.reverse() }
    });
    sorted
        .iter()
        .map(|row| row["room_id"].as_str().unwrap().to_owned())
        .collect()
}

/// Every `order_by` Synapse accepts, in both directions, against rooms that
/// differ in every column: the exact order, and paging through it two at a
/// time with Synapse's `offset`, `next_batch` and `prev_batch`.
#[tokio::test]
#[allow(clippy::too_many_lines, reason = "one table of expectations")]
async fn room_listing_orders_exactly_as_synapse_for_every_column_and_direction() {
    let server = Instance::start().await;
    let (token, rooms) = ordering_fixture(&server).await;
    let id = |name: &str| {
        rooms
            .iter()
            .find(|(label, _)| *label == name)
            .unwrap()
            .1
            .clone()
    };
    let label = |room_id: &str| {
        rooms
            .iter()
            .find(|(_, id)| id == room_id)
            .map_or("?", |(label, _)| *label)
    };
    let list = |query: String| {
        let server = &server;
        let token = token.clone();
        async move {
            let (status, body) = server
                .request(
                    reqwest::Method::GET,
                    &format!("/_synapse/admin/v1/rooms{query}"),
                    Some(&token),
                    None,
                )
                .await;
            assert_eq!(status, 200, "{query}: {body}");
            body
        }
    };
    let all = list("?limit=100".to_owned()).await;
    let rows = all["rooms"].as_array().unwrap().clone();
    assert_eq!(rows.len(), 5, "{all}");
    let row = |name: &str| rows.iter().find(|r| r["room_id"] == id(name)).unwrap();
    // The fixture really does differ where the orderings look.
    let sizes: Vec<_> = ["zebra", "crowd", "apple", "lonely", "mango"]
        .iter()
        .map(|name| row(name)["joined_members"].as_u64().unwrap())
        .collect();
    assert_eq!(sizes, [5, 3, 2, 1, 0]);
    assert_eq!(row("lonely")["name"], Value::Null);
    assert_eq!(row("crowd")["name"], Value::Null);
    assert_eq!(row("lonely")["federatable"], false);
    assert_eq!(row("zebra")["public"], true);
    assert_eq!(row("apple")["encryption"], "m.megolm.v1.aes-sha2");

    // Spelled out, for the columns an operator sorts by most, so a mistake
    // shared by the server and the oracle above still fails.
    let named = |names: &[&str]| -> Vec<String> { names.iter().map(|n| id(n)).collect() };
    let (unnamed_first, unnamed_second) = {
        let (a, b) = (id("lonely"), id("crowd"));
        if a < b {
            ("lonely", "crowd")
        } else {
            ("crowd", "lonely")
        }
    };
    let spelled: Vec<(&str, &str, Vec<String>)> = vec![
        (
            "joined_members",
            "f",
            named(&["zebra", "crowd", "apple", "lonely", "mango"]),
        ),
        (
            "joined_members",
            "b",
            named(&["mango", "lonely", "apple", "crowd", "zebra"]),
        ),
        (
            "size",
            "f",
            named(&["zebra", "crowd", "apple", "lonely", "mango"]),
        ),
        (
            "joined_local_members",
            "f",
            named(&["zebra", "crowd", "apple", "lonely", "mango"]),
        ),
        (
            "joined_local_members",
            "b",
            named(&["mango", "lonely", "apple", "crowd", "zebra"]),
        ),
        // Byte order: uppercase before lowercase, unnamed last; reversed,
        // unnamed first with their room IDs descending.
        (
            "name",
            "f",
            named(&["mango", "zebra", "apple", unnamed_first, unnamed_second]),
        ),
        (
            "name",
            "b",
            named(&[unnamed_second, unnamed_first, "apple", "zebra", "mango"]),
        ),
        // Text, descending by default: "6" > "12" > "11" > "10".
        ("version", "f", {
            let (twelve_a, twelve_b) = if id("mango") > id("crowd") {
                ("mango", "crowd")
            } else {
                ("crowd", "mango")
            };
            named(&["zebra", twelve_a, twelve_b, "lonely", "apple"])
        }),
    ];
    for (order_by, dir, expected) in &spelled {
        let body = list(format!("?limit=100&order_by={order_by}&dir={dir}")).await;
        let got: Vec<String> = body["rooms"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["room_id"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(
            got.iter().map(|r| label(r)).collect::<Vec<_>>(),
            expected.iter().map(|r| label(r)).collect::<Vec<_>>(),
            "{order_by} dir={dir}"
        );
    }

    for order_by in [
        "alphabetical",
        "size",
        "name",
        "canonical_alias",
        "joined_members",
        "joined_local_members",
        "version",
        "creator",
        "encryption",
        "federatable",
        "public",
        "join_rules",
        "guest_access",
        "history_visibility",
        "state_events",
    ] {
        for dir in ["f", "b"] {
            let expected = synapse_order(&rows, order_by, dir);
            let body = list(format!("?limit=100&order_by={order_by}&dir={dir}")).await;
            let got: Vec<String> = body["rooms"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r["room_id"].as_str().unwrap().to_owned())
                .collect();
            assert_eq!(
                got.iter().map(|r| label(r)).collect::<Vec<_>>(),
                expected.iter().map(|r| label(r)).collect::<Vec<_>>(),
                "{order_by} dir={dir}"
            );

            // Two at a time: the same order, no overlap, Synapse's offsets.
            let mut walked = Vec::new();
            let mut from = 0_u64;
            loop {
                let page = list(format!(
                    "?limit=2&from={from}&order_by={order_by}&dir={dir}"
                ))
                .await;
                assert_eq!(page["offset"], from, "{order_by} {dir}: {page}");
                assert_eq!(page["total_rooms"], 5, "{order_by} {dir}: {page}");
                if from == 0 {
                    assert!(page.get("prev_batch").is_none(), "{page}");
                } else {
                    assert_eq!(page["prev_batch"], from.saturating_sub(2), "{page}");
                }
                walked.extend(
                    page["rooms"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|r| r["room_id"].as_str().unwrap().to_owned()),
                );
                match page.get("next_batch") {
                    Some(next) => {
                        assert_eq!(next, &json!(from + 2), "{page}");
                        from += 2;
                    }
                    None => break,
                }
            }
            assert_eq!(walked, expected, "{order_by} dir={dir} paged");
        }
    }

    // Synapse's search: name anywhere, alias only in its localpart, room ID
    // exactly.
    let search = |term: String| {
        let list = &list;
        async move {
            let body = list(format!("?search_term={term}")).await;
            body["rooms"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r["room_id"].as_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        }
    };
    assert_eq!(search("CROSS".to_owned()).await, [id("zebra")]);
    assert_eq!(search("middl".to_owned()).await, [id("lonely")]);
    // The alias is `#middle:127.0.0.1:<port>`; its last part is not in the
    // localpart, so it does not match, as on a server named `reilly.asia`.
    let port = server.name.rsplit(':').next().unwrap().to_owned();
    assert!(
        search(port).await.is_empty(),
        "the end of the server name is not in any alias's localpart"
    );
}

#[tokio::test]
async fn the_federation_deny_list_changes_without_a_restart_and_is_audited() {
    let server = Instance::start().await;
    let admin_token = server.register("root").await;
    server.promote("root");
    let path = "/_spindle/admin/v1/federation/deny";

    let (status, body) = server
        .request(
            reqwest::Method::PUT,
            path,
            Some(&admin_token),
            Some(&json!({ "deny": ["Bad.Example", "*.evil.example", "bad.example"] })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["deny"], json!(["bad.example", "*.evil.example"]));

    let (_, body) = server
        .request(reqwest::Method::GET, path, Some(&admin_token), None)
        .await;
    assert_eq!(body["deny"], json!(["bad.example", "*.evil.example"]));

    // A pattern that would cut the server off from itself is refused.
    let (status, _) = server
        .request(
            reqwest::Method::PUT,
            path,
            Some(&admin_token),
            Some(&json!({ "deny": ["127.0.0.1"] })),
        )
        .await;
    assert_eq!(status, 400);

    let (_, body) = server
        .request(
            reqwest::Method::PUT,
            path,
            Some(&admin_token),
            Some(&json!({ "deny": ["bad.example"] })),
        )
        .await;
    assert_eq!(body["deny"], json!(["bad.example"]));

    let (_, body) = server
        .request(
            reqwest::Method::GET,
            "/_spindle/admin/v1/audit?action=set_federation_deny",
            Some(&admin_token),
            None,
        )
        .await;
    let entries = body["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 2, "{body}");
    assert_eq!(entries[1]["detail"]["removed"], json!(["*.evil.example"]));
}

/// An administrator can put a verified address on an account without any
/// mail being sent: the address is bound as verified, is unique to the
/// account, and the change is audited. Synapse's `threepids` spelling.
#[tokio::test]
async fn admin_put_binds_threepids_as_verified_email_addresses() {
    let server = Instance::start().await;
    let admin_token = server.register("root").await;
    server.promote("root");
    server.register("alice").await;
    server.register("bob").await;
    let alice = server.user("alice");
    let bob = server.user("bob");

    // A malformed address is refused before anything is stored.
    let (status, body) = server
        .request(
            reqwest::Method::PUT,
            &format!("/_synapse/admin/v2/users/{alice}"),
            Some(&admin_token),
            Some(&json!({ "threepids": [
                { "medium": "email", "address": "not-an-email" }
            ] })),
        )
        .await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["errcode"], "M_INVALID_PARAM", "{body}");

    let (status, body) = server
        .request(
            reqwest::Method::PUT,
            &format!("/_synapse/admin/v2/users/{alice}"),
            Some(&admin_token),
            Some(&json!({ "threepids": [
                { "medium": "email", "address": "Alice@Example.org" }
            ] })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["threepids"][0]["medium"], "email", "{body}");
    assert_eq!(
        body["threepids"][0]["address"], "alice@example.org",
        "{body}"
    );
    assert_eq!(
        body["threepids"][0]["added_at"], body["threepids"][0]["validated_at"],
        "an administrator's binding is verified: {body}"
    );

    // The detail GET reports the address an administrator put there.
    let (status, detail) = server
        .request(
            reqwest::Method::GET,
            &format!("/_synapse/admin/v2/users/{alice}"),
            Some(&admin_token),
            None,
        )
        .await;
    assert_eq!(status, 200, "{detail}");
    assert_eq!(detail["threepids"], body["threepids"], "{detail}");

    // Another account cannot be given the same address.
    let (status, body) = server
        .request(
            reqwest::Method::PUT,
            &format!("/_synapse/admin/v2/users/{bob}"),
            Some(&admin_token),
            Some(&json!({ "threepids": [
                { "medium": "email", "address": "alice@example.org" }
            ] })),
        )
        .await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["errcode"], "M_THREEPID_IN_USE", "{body}");
    let (status, detail) = server
        .request(
            reqwest::Method::GET,
            &format!("/_synapse/admin/v2/users/{bob}"),
            Some(&admin_token),
            None,
        )
        .await;
    assert_eq!(status, 200, "{detail}");
    assert_eq!(detail["threepids"], json!([]), "{detail}");

    // The mutation names the address in the audit record.
    let (status, audit) = server
        .request(
            reqwest::Method::GET,
            "/_synapse/admin/v1/audit?action=put_user",
            Some(&admin_token),
            None,
        )
        .await;
    assert_eq!(status, 200, "{audit}");
    assert_eq!(audit["total"], 1, "{audit}");
    assert_eq!(audit["entries"][0]["target"], alice.as_str(), "{audit}");
    assert_eq!(
        audit["entries"][0]["detail"]["threepids"][0]["address"], "alice@example.org",
        "{audit}"
    );
}

/// Synapse replaces the list, so an address left out of it is removed.
#[tokio::test]
async fn admin_put_replaces_the_threepids_it_is_given() {
    let server = Instance::start().await;
    let admin_token = server.register("root").await;
    server.promote("root");
    server.register("alice").await;
    server.register("bob").await;
    let alice = server.user("alice");
    let bob = server.user("bob");
    let put = async |user: &str, body: Value| {
        server
            .request(
                reqwest::Method::PUT,
                &format!("/_synapse/admin/v2/users/{user}"),
                Some(&admin_token),
                Some(&body),
            )
            .await
    };
    let email = |address: &str| json!({ "medium": "email", "address": address });
    let addresses = |body: &Value| -> Vec<String> {
        body["threepids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|threepid| threepid["address"].as_str().unwrap().to_owned())
            .collect()
    };

    let (status, first) = put(
        &alice,
        json!({ "threepids": [email("kept@example.org"), email("old@example.org")] }),
    )
    .await;
    assert_eq!(status, 200, "{first}");
    assert_eq!(addresses(&first), ["kept@example.org", "old@example.org"]);

    // A call without the field leaves the addresses alone.
    let (status, body) = put(&alice, json!({ "displayname": "Alice" })).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["threepids"], first["threepids"], "{body}");

    // A refused list removes nothing.
    let (status, body) = put(
        &alice,
        json!({ "threepids": [email("new@example.org"), email("not-an-email")] }),
    )
    .await;
    assert_eq!(status, 400, "{body}");
    let (_, body) = put(&alice, json!({})).await;
    assert_eq!(body["threepids"], first["threepids"], "{body}");

    let (status, body) = put(
        &alice,
        json!({ "threepids": [email("kept@example.org"), email("new@example.org")] }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(addresses(&body), ["kept@example.org", "new@example.org"]);
    assert_eq!(
        body["threepids"][0], first["threepids"][0],
        "an address that stays keeps its dates: {body}"
    );

    // The removed address is free for another account.
    let (status, body) = put(&bob, json!({ "threepids": [email("old@example.org")] })).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(addresses(&body), ["old@example.org"]);

    let (status, body) = put(&alice, json!({ "threepids": [] })).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["threepids"], json!([]), "{body}");
}

/// A profile over the cap refuses the call before its first change: no new
/// account, and no other field of the request applied to an old one.
#[tokio::test]
async fn an_admin_put_over_the_profile_cap_changes_nothing() {
    let server = Instance::start().await;
    let admin = server.register("root").await;
    server.promote("root");
    server.register("alice").await;
    let big = "x".repeat(70 * 1024);

    for (localpart, field) in [("alice", "displayname"), ("fresh", "avatar_url")] {
        let path = format!("/_synapse/admin/v2/users/{}", server.user(localpart));
        let (status, body) = server
            .request(
                reqwest::Method::PUT,
                &path,
                Some(&admin),
                Some(&json!({ "admin": true, field: big })),
            )
            .await;
        assert_eq!(
            (status, body["errcode"].as_str()),
            (400, Some("M_PROFILE_TOO_LARGE")),
            "{field}"
        );
    }
    let accounts = Accounts::new(server.store.as_ref(), &server.name);
    assert!(!accounts.account("alice").unwrap().unwrap().admin);
    assert!(accounts.account("fresh").unwrap().is_none());
}

/// Purged messages that somebody has not read yet are no longer unread, and
/// a sync that counts them after the room has left memory still answers.
#[tokio::test]
async fn purging_unread_messages_leaves_the_readers_sync_working() {
    // One room in memory at a time, so another room's use drops this one.
    let server = Instance::start_with("[storage]\nmax_resident_rooms = 1\n").await;
    let (admin, other, _) = rooms_fixture(&server).await;
    let reader = server.register("reader").await;
    let post = |path: String, token: String, body: Value| {
        let server = &server;
        async move {
            let (status, answer) = server
                .request(reqwest::Method::POST, &path, Some(&token), Some(&body))
                .await;
            assert_eq!(status, 200, "{path}: {answer}");
            answer
        }
    };
    let public = json!({ "preset": "public_chat" });
    let created = post(
        "/_matrix/client/v3/createRoom".to_owned(),
        admin.clone(),
        public,
    )
    .await;
    let room = created["room_id"].as_str().unwrap().to_owned();
    let join = format!("/_matrix/client/v3/rooms/{room}/join");
    post(join, reader.clone(), json!({})).await;
    let say = |room: String, text: &'static str| {
        let (server, admin) = (&server, admin.clone());
        async move {
            let path = format!("/_matrix/client/v3/rooms/{room}/send/m.room.message/{text}");
            let body = json!({ "msgtype": "m.text", "body": text });
            let (status, answer) = server
                .request(reqwest::Method::PUT, &path, Some(&admin), Some(&body))
                .await;
            assert_eq!(status, 200, "{answer}");
        }
    };
    let unread = async || {
        let (status, body) = server
            .request(
                reqwest::Method::GET,
                "/_matrix/client/v3/sync",
                Some(&reader),
                None,
            )
            .await;
        assert_eq!(status, 200, "the reader's sync: {body}");
        body["rooms"]["join"][&room]["unread_notifications"]["notification_count"]
            .as_u64()
            .unwrap()
    };
    for text in ["one", "two", "three"] {
        say(room.clone(), text).await;
    }
    assert_eq!(unread().await, 3);

    let purge = format!("/_spindle/admin/v1/rooms/{room}/purge_history");
    let purged = post(purge, admin.clone(), json!({ "before_li": i64::MAX })).await;
    assert_eq!(purged["events_purged"], 3, "{purged}");
    say(room.clone(), "four").await;
    say(other, "elsewhere").await;
    assert_eq!(unread().await, 1, "the one that was not purged");
}

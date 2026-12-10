//! MSC4210: legacy mentions are removed. Only `m.mentions` notifies; a
//! message that merely contains a user's localpart or display name does not.
//! `.m.rule.contains_user_name`, `.m.rule.contains_display_name` and
//! `.m.rule.roomnotif` are gone from the defaults and from any stored ruleset.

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
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let store = Arc::new(FjallStore::open(dir.path()).unwrap());
        let config = spindle_server::Config::parse("[server]\nname = \"example.org\"\n").unwrap();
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

    async fn post(&self, path: &str, token: &str, payload: &Value) -> (StatusCode, Value) {
        self.call(
            Request::builder()
                .method("POST")
                .uri(path)
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(payload.to_string()))
                .unwrap(),
        )
        .await
    }

    async fn put(&self, path: &str, token: &str, payload: &Value) -> (StatusCode, Value) {
        self.call(
            Request::builder()
                .method("PUT")
                .uri(path)
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(payload.to_string()))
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

    /// A room alice and bob are both in.
    async fn shared_room(&self, alice: &str, bob: &str) -> String {
        let (_, created) = self
            .post("/_matrix/client/v3/createRoom", alice, &json!({}))
            .await;
        let room_id = created["room_id"].as_str().unwrap().to_owned();
        self.post(
            &format!("/_matrix/client/v3/rooms/{room_id}/invite"),
            alice,
            &json!({ "user_id": "@bob:example.org" }),
        )
        .await;
        self.post(
            &format!("/_matrix/client/v3/rooms/{room_id}/join"),
            bob,
            &json!({}),
        )
        .await;
        room_id
    }

    async fn say(&self, room_id: &str, token: &str, text: &str, txn: &str) -> String {
        let (status, body) = self
            .put(
                &format!("/_matrix/client/v3/rooms/{room_id}/send/m.room.message/{txn}"),
                token,
                &json!({ "msgtype": "m.text", "body": text }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["event_id"].as_str().unwrap().to_owned()
    }

    /// `(notification_count, highlight_count)` for one room, from `/sync`.
    async fn badge(&self, token: &str, room_id: &str) -> (u64, u64) {
        let (status, body) = self.get("/_matrix/client/v3/sync", token).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let counts = &body["rooms"]["join"][room_id]["unread_notifications"];
        (
            counts["notification_count"]
                .as_u64()
                .unwrap_or_else(|| panic!("no unread count for {room_id}: {body}")),
            counts["highlight_count"]
                .as_u64()
                .unwrap_or_else(|| panic!("no highlight count for {room_id}: {body}")),
        )
    }

    async fn unread(&self, token: &str, room_id: &str) -> u64 {
        let (status, body) = self.get("/_matrix/client/v3/sync", token).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["rooms"]["join"][room_id]["unread_notifications"]["notification_count"]
            .as_u64()
            .unwrap_or_else(|| panic!("no unread count for {room_id}: {body}"))
    }
}

const REMOVED: [(&str, &str); 3] = [
    ("content", ".m.rule.contains_user_name"),
    ("override", ".m.rule.contains_display_name"),
    ("override", ".m.rule.roomnotif"),
];

fn has_rule(ruleset: &Value, kind: &str, rule_id: &str) -> bool {
    ruleset[kind]
        .as_array()
        .is_some_and(|rules| rules.iter().any(|rule| rule["rule_id"] == rule_id))
}

impl Harness {
    async fn rules(&self, token: &str) -> Value {
        let (status, body) = self.get("/_matrix/client/v3/pushrules/", token).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["global"].clone()
    }

    async fn say_with(&self, room_id: &str, token: &str, content: &Value, txn: &str) {
        let (status, body) = self
            .put(
                &format!("/_matrix/client/v3/rooms/{room_id}/send/m.room.message/{txn}"),
                token,
                content,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
}

#[tokio::test]
async fn msc4210_a_fresh_ruleset_has_none_of_the_removed_rules() {
    let harness = Harness::new();
    let alice = harness.register("alice").await;
    let rules = harness.rules(&alice).await;
    for (kind, rule_id) in REMOVED {
        assert!(!has_rule(&rules, kind, rule_id), "{rule_id} in {rules}");
    }
    // The intentional-mention rules stay.
    assert!(has_rule(&rules, "override", ".m.rule.is_user_mention"));
    // No default rule uses the deprecated display-name condition.
    assert!(!rules.to_string().contains("contains_display_name"));
}

#[tokio::test]
async fn msc4210_a_stored_ruleset_is_served_and_evaluated_without_them() {
    let harness = Harness::new();
    let alice = harness.register("alice").await;
    let bob = harness.register("bob").await;
    let room_id = harness.shared_room(&alice, &bob).await;

    // A ruleset saved before the removal, as a Synapse import would leave it.
    let mut stored = spindle_server::push_rules::defaults("@bob:example.org");
    stored["content"] = json!([{
        "rule_id": ".m.rule.contains_user_name",
        "default": true,
        "enabled": true,
        "pattern": "bob",
        "actions": ["notify", { "set_tweak": "highlight" }],
    }]);
    stored["override"].as_array_mut().unwrap().splice(
        0..0,
        [
            json!({ "rule_id": ".m.rule.contains_display_name", "default": true,
                    "enabled": true, "actions": ["notify", { "set_tweak": "highlight" }],
                    "conditions": [{ "kind": "contains_display_name" }] }),
            json!({ "rule_id": ".m.rule.roomnotif", "default": true, "enabled": true,
                    "actions": ["notify", { "set_tweak": "highlight" }],
                    "conditions": [{ "kind": "event_match", "key": "content.body",
                        "pattern": "@room" }] }),
        ],
    );
    spindle_server::account_data::AccountData::new(Arc::clone(&harness.store))
        .put("@bob:example.org", "", "m.push_rules", &stored, 1 << 40)
        .unwrap();

    let rules = harness.rules(&bob).await;
    for (kind, rule_id) in REMOVED {
        assert!(!has_rule(&rules, kind, rule_id), "{rule_id} in {rules}");
    }

    harness
        .say(&room_id, &alice, "bob, look at this", "a1")
        .await;
    harness.say(&room_id, &alice, "@room hello", "a2").await;
    let (notified, highlighted) = harness.badge(&bob, &room_id).await;
    assert_eq!((notified, highlighted), (2, 0));
}

#[tokio::test]
async fn msc4210_a_plaintext_name_does_not_highlight_but_m_mentions_does() {
    let harness = Harness::new();
    let alice = harness.register("alice").await;
    let bob = harness.register("bob").await;
    let room_id = harness.shared_room(&alice, &bob).await;

    harness
        .say(&room_id, &alice, "bob, look at this", "a1")
        .await;
    assert_eq!(harness.badge(&bob, &room_id).await, (1, 0));

    harness
        .say_with(
            &room_id,
            &alice,
            &json!({
                "msgtype": "m.text",
                "body": "look at this",
                "m.mentions": { "user_ids": ["@bob:example.org"] },
            }),
            "a2",
        )
        .await;
    assert_eq!(harness.badge(&bob, &room_id).await, (2, 1));
}

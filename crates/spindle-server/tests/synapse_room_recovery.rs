//! `spindle recover-synapse-rooms` (#1306, #1310), driven through the binary.
//! A run that is cut short is driven through the library, which can stop at
//! any batch.
//!
//! `cargo test -p spindle-server --features synapse-import --test
//! synapse_room_recovery`
//!
//! Most tests need a `PostgreSQL` in `SPINDLE_SYNAPSE_TEST_POSTGRES`
//! (`just import-pg`) and skip without one. Each makes a schema of its own.
//! The schema has the tables a room is read from and **no others**: there is
//! no `users`, `devices`, `account_data` or key table, so a planner that
//! reached for one would fail here rather than quietly read nothing.

#![cfg(feature = "synapse-import")]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;

use postgres::{Client, NoTls};
use ruma::signatures::Ed25519KeyPair;
use serde_json::{Value, json};
use spindle_core::keys::{self, Keyspace};
use spindle_server::import::synapse::postgres::Reader;
use spindle_server::import::synapse::recover;
use spindle_server::import::synapse::recover::apply::{Apply, Report, Stage, parse_bundle};
use spindle_server::rooms::recovered::Row;
use spindle_store::{Fault, FjallStore, ReadView as _, Store as _};
use tempfile::TempDir;
use tower::ServiceExt as _;

const SERVER: &str = "fixture.example";
const ALICE: &str = "@alice:fixture.example";
const CAROL: &str = "@carol:fixture.example";
const BOB: &str = "@bob:remote.example";

const SCHEMA: &str = "
    CREATE TABLE rooms (room_id text, room_version text);
    CREATE TABLE events (event_id text, type text, room_id text, state_key text, depth bigint,
        stream_ordering bigint, outlier boolean, rejection_reason text);
    CREATE TABLE event_json (event_id text, room_id text, json text);
    CREATE TABLE event_edges (event_id text, prev_event_id text, is_state boolean);
    CREATE TABLE event_auth (event_id text, auth_id text, room_id text);
    CREATE TABLE event_forward_extremities (event_id text, room_id text);
    CREATE TABLE current_state_events (event_id text, room_id text, type text, state_key text);
    CREATE TABLE room_memberships (event_id text, user_id text, sender text, room_id text,
        membership text, forgotten integer);
    CREATE TABLE local_current_membership (room_id text, user_id text, event_id text,
        membership text);
    CREATE TABLE event_to_state_groups (event_id text, state_group bigint);
    CREATE TABLE state_groups_state (state_group bigint, room_id text, type text,
        state_key text, event_id text);
    CREATE TABLE state_group_edges (state_group bigint, prev_state_group bigint);
    CREATE TABLE redactions (event_id text, redacts text);
    CREATE TABLE rejections (event_id text, reason text);
    CREATE TABLE server_keys_json (server_name text, ts_valid_until_ms bigint, key_json bytea);";

/// A synthetic frozen source, and the files a plan is asked for with.
struct Source {
    client: Client,
    connection: String,
    schema: String,
    stream: i64,
    key: Ed25519KeyPair,
    work: TempDir,
}

/// How an event stands in Synapse.
#[derive(Clone, Copy, PartialEq)]
enum Standing {
    Accepted,
    Outlier,
    Rejected,
}

type State = Vec<(String, String, String)>;

/// One room being written, with the state after its newest event.
struct Room {
    id: String,
    state: State,
    last: Option<String>,
    count: usize,
}

impl Source {
    /// `None` without a fixture database.
    fn new() -> Option<Self> {
        let Ok(base) = std::env::var("SPINDLE_SYNAPSE_TEST_POSTGRES") else {
            eprintln!("skipped: set SPINDLE_SYNAPSE_TEST_POSTGRES");
            return None;
        };
        let schema = format!("recovery_{:032x}", rand::random::<u128>());
        let mut client = Client::connect(&base, NoTls).expect("the test database connects");
        client
            .batch_execute(&format!(
                "CREATE SCHEMA {schema}; SET search_path = {schema}; {SCHEMA}"
            ))
            .unwrap();
        let document = Ed25519KeyPair::generate();
        let key = Ed25519KeyPair::from_der(&document, "a_test".to_owned()).unwrap();
        let public =
            ruma::serde::Base64::<ruma::serde::base64::Standard, _>::new(key.public_key().to_vec())
                .encode();
        for server in [SERVER, "remote.example"] {
            let keys = json!({
                "server_name": server,
                "verify_keys": {"ed25519:a_test": {"key": public}},
            });
            client
                .execute(
                    "INSERT INTO server_keys_json VALUES ($1, $2, $3)",
                    &[
                        &server,
                        &4_000_000_000_000_i64,
                        &keys.to_string().as_bytes(),
                    ],
                )
                .unwrap();
        }
        Some(Self {
            connection: format!("{base} options='-c search_path={schema}'"),
            client,
            schema,
            stream: 0,
            key,
            work: TempDir::new().unwrap(),
        })
    }

    fn room(&mut self, id: &str) -> Room {
        let id = format!("!{id}:fixture.example");
        self.client
            .execute("INSERT INTO rooms VALUES ($1, '10')", &[&id])
            .unwrap();
        Room {
            id,
            state: Vec::new(),
            last: None,
            count: 0,
        }
    }

    /// Write one event the way Synapse stores it, signed, and return its ID.
    #[allow(clippy::too_many_lines, reason = "one insert for each Synapse table")]
    fn send(
        &mut self,
        room: &mut Room,
        standing: Standing,
        (event_type, state_key): (&str, Option<&str>),
        sender: &str,
        content: &Value,
    ) -> String {
        self.stream += 1;
        room.count += 1;
        let id = format!("$event{}_{}", self.stream, &room.id[1..5]);
        let prev: Vec<String> = room.last.iter().cloned().collect();
        let auth: Vec<String> = room
            .state
            .iter()
            .filter(|(kind, key, _)| {
                matches!(
                    kind.as_str(),
                    "m.room.create" | "m.room.power_levels" | "m.room.join_rules"
                ) || (kind == "m.room.member" && (key == sender || Some(key.as_str()) == state_key))
            })
            .map(|(_, _, id)| id.clone())
            .collect();
        let depth = i64::try_from(room.count).unwrap();
        let mut body = json!({
            "room_id": room.id, "type": event_type, "sender": sender, "content": content,
            "origin_server_ts": 1_700_000_000_000_i64 + self.stream,
            "prev_events": prev, "auth_events": auth, "depth": depth,
        });
        if let Some(state_key) = state_key {
            body["state_key"] = json!(state_key);
        }
        let mut object: ruma::CanonicalJsonObject = serde_json::from_value(body).unwrap();
        let rules = ruma::RoomVersionId::V10.rules().unwrap();
        let server = sender.split_once(':').unwrap().1;
        ruma::signatures::hash_and_sign_event(server, &self.key, &mut object, &rules.redaction)
            .unwrap();
        let text = serde_json::to_string(&object).unwrap();

        let outlier = standing == Standing::Outlier;
        let reason = (standing == Standing::Rejected).then_some("auth_error");
        self.client
            .execute(
                "INSERT INTO events VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
                &[
                    &id,
                    &event_type,
                    &room.id,
                    &state_key,
                    &depth,
                    &self.stream,
                    &outlier,
                    &reason,
                ],
            )
            .unwrap();
        self.client
            .execute(
                "INSERT INTO event_json VALUES ($1, $2, $3)",
                &[&id, &room.id, &text],
            )
            .unwrap();
        for parent in &prev {
            self.client
                .execute(
                    "INSERT INTO event_edges VALUES ($1, $2, FALSE)",
                    &[&id, parent],
                )
                .unwrap();
        }
        for parent in &auth {
            self.client
                .execute(
                    "INSERT INTO event_auth VALUES ($1, $2, $3)",
                    &[&id, parent, &room.id],
                )
                .unwrap();
        }
        if standing == Standing::Rejected {
            self.client
                .execute("INSERT INTO rejections VALUES ($1, 'auth_error')", &[&id])
                .unwrap();
        }
        if event_type == "m.room.member" {
            let user = state_key.unwrap();
            let membership = content["membership"].as_str().unwrap();
            self.client
                .execute(
                    "INSERT INTO room_memberships VALUES ($1, $2, $3, $4, $5, 0)",
                    &[&id, &user, &sender, &room.id, &membership],
                )
                .unwrap();
            if user.ends_with(":fixture.example") && standing != Standing::Rejected {
                self.client
                    .execute(
                        "DELETE FROM local_current_membership WHERE room_id = $1 AND user_id = $2",
                        &[&room.id, &user],
                    )
                    .unwrap();
                self.client
                    .execute(
                        "INSERT INTO local_current_membership VALUES ($1, $2, $3, $4)",
                        &[&room.id, &user, &id, &membership],
                    )
                    .unwrap();
            }
        }
        if standing == Standing::Accepted {
            if let Some(key) = state_key {
                room.state
                    .retain(|slot| (slot.0.as_str(), slot.1.as_str()) != (event_type, key));
                room.state
                    .push((event_type.to_owned(), key.to_owned(), id.clone()));
            }
            self.client
                .execute(
                    "INSERT INTO event_to_state_groups VALUES ($1, $2)",
                    &[&id, &self.stream],
                )
                .unwrap();
            for (kind, key, event) in &room.state {
                self.client
                    .execute(
                        "INSERT INTO state_groups_state VALUES ($1, $2, $3, $4, $5)",
                        &[&self.stream, &room.id, kind, key, event],
                    )
                    .unwrap();
            }
            room.last = Some(id.clone());
        }
        id
    }

    fn state(&mut self, room: &mut Room, kind: &str, sender: &str, content: &Value) -> String {
        self.send(room, Standing::Accepted, (kind, Some("")), sender, content)
    }

    fn member(&mut self, room: &mut Room, user: &str, membership: &str) -> String {
        self.send(
            room,
            Standing::Accepted,
            ("m.room.member", Some(user)),
            user,
            &json!({"membership": membership}),
        )
    }

    /// A membership that reached this server outside the room's timeline.
    fn outlier(&mut self, room: &mut Room, sender: &str, user: &str, membership: &str) -> String {
        self.send(
            room,
            Standing::Outlier,
            ("m.room.member", Some(user)),
            sender,
            &json!({"membership": membership}),
        )
    }

    /// The text Synapse stores for an event.
    fn stored(&mut self, event_id: &str) -> String {
        self.client
            .query_one(
                "SELECT json FROM event_json WHERE event_id = $1",
                &[&event_id],
            )
            .unwrap()
            .get(0)
    }

    fn message(&mut self, room: &mut Room, sender: &str) -> String {
        self.send(
            room,
            Standing::Accepted,
            ("m.room.message", None),
            sender,
            &json!({"msgtype": "m.text", "body": "a private sentence"}),
        )
    }

    /// A public room `ALICE` made and `BOB`, who is remote, joined.
    fn conversation(&mut self, name: &str) -> Room {
        let mut room = self.room(name);
        self.state(
            &mut room,
            "m.room.create",
            ALICE,
            &json!({"creator": ALICE, "room_version": "10"}),
        );
        self.member(&mut room, ALICE, "join");
        self.state(
            &mut room,
            "m.room.power_levels",
            ALICE,
            &json!({"users": {ALICE: 100, BOB: 100}}),
        );
        self.state(
            &mut room,
            "m.room.join_rules",
            ALICE,
            &json!({"join_rule": "public"}),
        );
        self.member(&mut room, BOB, "join");
        self.message(&mut room, ALICE);
        room
    }

    fn extremity(&mut self, room: &Room, event_id: &str) {
        self.client
            .execute(
                "INSERT INTO event_forward_extremities VALUES ($1, $2)",
                &[&event_id, &room.id],
            )
            .unwrap();
    }

    /// Leave the room as Synapse does when its last local user goes: a
    /// forward extremity, and no `current_state_events`.
    fn close(&mut self, room: &Room) {
        let last = room.last.clone().unwrap();
        self.extremity(room, &last);
    }

    fn write(&self, name: &str, text: &str) -> PathBuf {
        let path = self.work.path().join(name);
        std::fs::write(&path, text).unwrap();
        path
    }

    fn manifest(&mut self, max_stream_ordering: i64) -> PathBuf {
        let identifier: String = self
            .client
            .query_one(
                "SELECT system_identifier::text FROM pg_control_system()",
                &[],
            )
            .unwrap()
            .get(0);
        let manifest = json!({
            "format_version": 1,
            "server_name": SERVER,
            "postgres": self.connection,
            "system_identifier": identifier,
            "max_stream_ordering": max_stream_ordering,
        });
        self.write("manifest.json", &manifest.to_string())
    }

    /// Run `plan` for `rooms`. The output directory holds only the bundle.
    fn plan(&mut self, rooms: &[&str]) -> (Output, PathBuf) {
        let manifest = self.manifest(self.stream);
        let rooms = self.write("rooms", &format!("# selected\n{}\n", rooms.join("\n")));
        let directory = self
            .work
            .path()
            .join(format!("out{:x}", rand::random::<u64>()));
        std::fs::create_dir(&directory).unwrap();
        let bundle = directory.join("bundle.json");
        let output = run(&manifest, &rooms, &bundle);
        assert_private(&output);
        let left: Vec<_> = std::fs::read_dir(&directory)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| *path != bundle)
            .collect();
        assert!(left.is_empty(), "the plan left {left:?} behind");
        (output, bundle)
    }

    /// The bundle of a plan that must succeed for every room.
    fn planned(&mut self, rooms: &[&str]) -> Value {
        let (output, bundle) = self.plan(rooms);
        assert!(output.status.success(), "{output:?}");
        read(&bundle)
    }
}

impl Drop for Source {
    fn drop(&mut self) {
        let _ = self
            .client
            .batch_execute(&format!("DROP SCHEMA {} CASCADE", self.schema));
    }
}

fn run(manifest: &Path, rooms: &Path, output: &Path) -> Output {
    let bin = std::env::var_os("NEXTEST_BIN_EXE_spindle")
        .unwrap_or_else(|| std::ffi::OsString::from(env!("CARGO_BIN_EXE_spindle")));
    Command::new(bin)
        .args(["recover-synapse-rooms", "plan"])
        .arg(manifest)
        .arg("--rooms")
        .arg(rooms)
        .arg("--output")
        .arg(output)
        .env_remove("SPINDLE_SYNAPSE_PASSWORD")
        .env_remove("SPINDLE_SYNAPSE_SIGNING_KEY_FILE")
        .output()
        .expect("the spindle binary runs")
}

/// No line of output names a room, a user, an event or what was said.
fn assert_private(output: &Output) {
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    for secret in ["!", "$event", "@", SERVER, "remote.example", "sentence"] {
        assert!(!text.contains(secret), "{secret:?} in the output: {text}");
    }
}

fn read(bundle: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(bundle).unwrap()).unwrap()
}

/// The IDs of the events a room keeps word for word.
fn custody_ids(room: &Value) -> Vec<&str> {
    room["custody"]
        .as_array()
        .map_or(&[][..], Vec::as_slice)
        .iter()
        .map(|event| event["event_id"].as_str().unwrap())
        .collect()
}

/// The replay wrote rows, and none of them is account, device or key data.
fn assert_only_room_rows(room: &Value) {
    let rows = room["replay"]["store_rows"].as_object().unwrap();
    assert!(rows["Log"].as_u64().unwrap() > 0, "{rows:?}");
    for global in [
        "Account",
        "Device",
        "AccessToken",
        "RefreshToken",
        "ServerKey",
        "AccountData",
        "AccountDataStream",
        "Receipt",
        "Alias",
        "PublishedRoom",
        "Media",
        "DeviceKeys",
        "OneTimeKeys",
        "FallbackKeys",
        "ToDevice",
        "KeyBackup",
        "KeyBackupData",
        "CrossSigning",
        "Profile",
        "Pusher",
        "DeviceListChange",
        "FederationOutbox",
        "ImportNotificationFence",
    ] {
        assert!(!rows.contains_key(global), "{global} in {rows:?}");
    }
}

#[test]
fn an_archived_room_is_replayed_and_checked_against_the_state_groups() {
    let Some(mut source) = Source::new() else {
        return;
    };
    let mut room = source.conversation("archived");
    let create = room.state[0].2.clone();
    let refused = source.send(
        &mut room,
        Standing::Rejected,
        ("m.room.topic", Some("")),
        "@mallory:remote.example",
        &json!({"topic": "no"}),
    );
    let left = source.member(&mut room, ALICE, "leave");
    source.close(&room);

    let bundle = source.planned(&[&room.id]);
    assert_eq!(bundle["source"]["server_name"], SERVER);
    assert_eq!(bundle["source"]["max_stream_ordering"], source.stream);
    let planned = &bundle["rooms"][0];
    assert_eq!(planned["class"], "archived");
    assert_eq!(planned["room_version"], "10");
    assert_eq!(planned["create_event"], create);
    assert_eq!(planned["events"]["accepted"]["count"], 7);
    assert_eq!(planned["events"]["rejected"]["count"], 1);
    assert_eq!(planned["events"]["outliers"]["count"], 0);
    assert_eq!(
        planned["rejections"],
        json!([{"event_id": refused, "reason": "auth_error"}])
    );
    let replay = &planned["replay"];
    assert_eq!(replay["report"]["imported_events"], 7);
    assert_eq!(replay["report"]["preserved_rejections"], 1);
    assert_eq!(replay["report"]["signatures"], json!({"verified": 7}));
    // Synapse deleted the current state when alice left.
    assert_eq!(replay["head_source"], "forward_extremities");
    assert_eq!(replay["forward_extremities"], json!([left]));
    let member = &planned["local_members"][0];
    assert_eq!(member["user_id"], ALICE);
    assert_eq!(member["forgotten"], false);
    assert_eq!(member["archive_head"]["event_id"], left);
    assert_eq!(member["archive_head"]["state"], replay["head_state"]);
    assert_eq!(member["archive_head"]["merged_into_room_head"], false);
    // The remote user is not in the local ledger.
    assert_eq!(planned["local_members"].as_array().unwrap().len(), 1);
    assert_only_room_rows(planned);

    // The same source gives the same evidence.
    assert_eq!(bundle, source.planned(&[&room.id]));
}

#[test]
fn a_forgotten_room_keeps_its_forgotten_flags() {
    let Some(mut source) = Source::new() else {
        return;
    };
    let mut room = source.conversation("forgotten");
    source.member(&mut room, CAROL, "join");
    source.member(&mut room, CAROL, "leave");
    source.member(&mut room, ALICE, "leave");
    source.close(&room);
    source
        .client
        .execute(
            "UPDATE room_memberships SET forgotten = 1 WHERE user_id = $1",
            &[&ALICE],
        )
        .unwrap();

    let bundle = source.planned(&[&room.id]);
    let planned = &bundle["rooms"][0];
    assert_eq!(planned["class"], "archived");
    let (alice, carol) = (&planned["local_members"][0], &planned["local_members"][1]);
    assert_eq!(alice["forgotten"], true);
    assert_eq!(alice["history"][0]["membership"], "join");
    assert_eq!(alice["history"][1]["membership"], "leave");
    assert_eq!(alice["history"][1]["forgotten"], true);
    assert_eq!(carol["forgotten"], false);
    assert_only_room_rows(planned);
}

#[test]
fn each_local_departure_has_the_state_of_its_own_moment() {
    let Some(mut source) = Source::new() else {
        return;
    };
    let mut room = source.conversation("several");
    source.member(&mut room, CAROL, "join");
    let first = source.member(&mut room, ALICE, "leave");
    source.state(&mut room, "m.room.topic", BOB, &json!({"topic": "later"}));
    source.message(&mut room, CAROL);
    let second = source.member(&mut room, CAROL, "leave");
    source.close(&room);

    let bundle = source.planned(&[&room.id]);
    let planned = &bundle["rooms"][0];
    assert_eq!(planned["class"], "archived");
    let heads: Vec<&Value> = planned["local_members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|member| &member["archive_head"])
        .collect();
    assert_eq!(heads[0]["event_id"], first);
    assert_eq!(heads[1]["event_id"], second);
    assert!(heads[0]["position"].as_i64() < heads[1]["position"].as_i64());
    // Create, power levels, join rules and three members; then the topic
    // alice never saw.
    assert_eq!(heads[0]["state"]["slots"], 6);
    assert_eq!(heads[1]["state"]["slots"], 7);
    assert_eq!(heads[1]["state"], planned["replay"]["head_state"]);
    assert_only_room_rows(planned);
}

/// Two forward extremities: the reference state is their resolution, and the
/// departure still gets the state of its own branch.
#[test]
fn a_departure_beside_a_fork_is_resolved_like_the_room_version_says() {
    let Some(mut source) = Source::new() else {
        return;
    };
    let mut room = source.conversation("forked");
    let (fork, state) = (room.last.clone(), room.state.clone());
    let topic = source.state(&mut room, "m.room.topic", BOB, &json!({"topic": "beside"}));
    source.extremity(&room, &topic);
    (room.last, room.state) = (fork, state);
    let left = source.member(&mut room, ALICE, "leave");
    source.close(&room);

    let bundle = source.planned(&[&room.id]);
    let planned = &bundle["rooms"][0];
    assert_eq!(planned["class"], "archived", "{planned}");
    assert_eq!(planned["replay"]["head_source"], "forward_extremities");
    assert_eq!(planned["replay"]["head_state"]["slots"], 6);
    let head = &planned["local_members"][0]["archive_head"];
    assert_eq!(head["event_id"], left);
    assert_eq!(head["state"]["slots"], 5);
    assert_eq!(head["merged_into_room_head"], true);
}

#[test]
fn a_stale_invite_and_an_outlier_only_room_stay_custody_evidence() {
    let Some(mut source) = Source::new() else {
        return;
    };
    let mut invited = source.room("invited");
    let invite = source.outlier(&mut invited, BOB, ALICE, "invite");
    // An invite carol refused: her leave is an outlier too.
    let mut outliers = source.room("outliers");
    source.outlier(&mut outliers, BOB, CAROL, "invite");
    source.outlier(&mut outliers, CAROL, CAROL, "leave");
    let stored = source.stored(&invite);

    let bundle = source.planned(&[&invited.id, &outliers.id]);
    let rooms = bundle["rooms"].as_array().unwrap();
    assert_eq!(rooms[0]["class"], "pending_invite");
    assert_eq!(rooms[1]["class"], "custody_only");
    for (room, count) in rooms.iter().zip([1, 2]) {
        assert_eq!(room["events"]["accepted"]["count"], 0);
        assert_eq!(room["events"]["outliers"]["count"], count);
        assert_eq!(room["custody"].as_array().unwrap().len(), count);
        // No timeline and no leave position.
        assert!(room.get("replay").is_none());
        assert!(room["local_members"][0].get("archive_head").is_none());
    }
    // Word for word.
    assert_eq!(rooms[0]["custody"][0]["json"], stored);
    assert_eq!(
        rooms[0]["local_members"][0]["current"]["membership"],
        "invite"
    );
    assert_eq!(
        rooms[1]["local_members"][0]["current"]["membership"],
        "leave"
    );
}

/// Synapse forgets a room for a user only when every membership row is
/// flagged, so a row stored after the user forgot the room brings it back.
#[test]
fn a_room_with_one_unflagged_membership_row_is_not_forgotten() {
    let Some(mut source) = Source::new() else {
        return;
    };
    let mut room = source.conversation("mixed");
    let joined = source.member(&mut room, CAROL, "join");
    source.member(&mut room, CAROL, "leave");
    let left = source.member(&mut room, ALICE, "leave");
    source.close(&room);
    // Alice's current row is flagged and her join is not; carol's reverse.
    source
        .client
        .execute(
            "UPDATE room_memberships SET forgotten = 1 WHERE event_id IN ($1, $2)",
            &[&left, &joined],
        )
        .unwrap();

    let bundle = source.planned(&[&room.id]);
    let members = bundle["rooms"][0]["local_members"].as_array().unwrap();
    assert_eq!(members[0]["history"][0]["forgotten"], false);
    assert_eq!(members[0]["history"][1]["forgotten"], true);
    assert_eq!(members[0]["forgotten"], false);
    assert_eq!(members[1]["history"][0]["forgotten"], true);
    assert_eq!(members[1]["history"][1]["forgotten"], false);
    assert_eq!(members[1]["forgotten"], false);
}

/// An invite that came after the departure, and its refusal, are outliers:
/// this server was out of the room. The departure in the timeline stands.
#[test]
fn a_user_invited_again_after_leaving_keeps_the_departure() {
    let Some(mut source) = Source::new() else {
        return;
    };
    let mut open = source.conversation("open");
    let open_left = source.member(&mut open, ALICE, "leave");
    source.close(&open);
    let open_invite = source.outlier(&mut open, BOB, ALICE, "invite");

    let mut declined = source.conversation("refused");
    let declined_left = source.member(&mut declined, ALICE, "leave");
    source.close(&declined);
    let declined_invite = source.outlier(&mut declined, BOB, ALICE, "invite");
    let refusal = source.outlier(&mut declined, ALICE, ALICE, "leave");

    let bundle = source.planned(&[&open.id, &declined.id]);
    let rooms = bundle["rooms"].as_array().unwrap();
    for (room, left, custody, current) in [
        (&rooms[0], &open_left, vec![&open_invite], "invite"),
        (
            &rooms[1],
            &declined_left,
            vec![&declined_invite, &refusal],
            "leave",
        ),
    ] {
        assert_eq!(room["class"], "archived", "{room}");
        let member = &room["local_members"][0];
        assert_eq!(member["archive_head"]["event_id"], **left);
        assert_eq!(
            member["archive_head"]["state"],
            room["replay"]["head_state"]
        );
        assert_eq!(member["current"]["membership"], current);
        assert_eq!(custody_ids(room), custody);
        assert_only_room_rows(room);
    }
}

/// The new invite can be in the timeline too, while another local user is
/// still in the room. Neither kind takes the archive head away.
#[test]
fn a_user_invited_again_beside_another_departure_keeps_an_archive_head() {
    let Some(mut source) = Source::new() else {
        return;
    };
    for standing in [Standing::Outlier, Standing::Accepted] {
        let mut room = source.conversation(if standing == Standing::Outlier {
            "beside"
        } else {
            "inside"
        });
        source.member(&mut room, CAROL, "join");
        let alice_left = source.member(&mut room, ALICE, "leave");
        let invite = |source: &mut Source, room: &mut Room| {
            source.send(
                room,
                standing,
                ("m.room.member", Some(ALICE)),
                BOB,
                &json!({"membership": "invite"}),
            )
        };
        let (invited, carol_left);
        if standing == Standing::Outlier {
            carol_left = source.member(&mut room, CAROL, "leave");
            invited = invite(&mut source, &mut room);
        } else {
            invited = invite(&mut source, &mut room);
            carol_left = source.member(&mut room, CAROL, "leave");
        }
        source.close(&room);

        let bundle = source.planned(&[&room.id]);
        let planned = &bundle["rooms"][0];
        assert_eq!(planned["class"], "archived");
        let members = &planned["local_members"];
        assert_eq!(members[0]["current"]["event_id"], invited);
        assert_eq!(members[0]["archive_head"]["event_id"], alice_left);
        assert_eq!(members[1]["archive_head"]["event_id"], carol_left);
        assert_eq!(custody_ids(planned), [&invited]);
    }
}

#[test]
fn a_pending_invite_beside_a_timeline_is_custody_evidence() {
    let Some(mut source) = Source::new() else {
        return;
    };
    let mut archived = source.conversation("archived");
    source.member(&mut archived, ALICE, "leave");
    source.close(&archived);
    // Alice is still joined, so this one needs review.
    let mut review = source.conversation("joined");
    source.close(&review);
    let mut stored = Vec::new();
    for room in [&mut archived, &mut review] {
        // An outlier of a remote user is not a local membership.
        source.outlier(room, BOB, "@dave:remote.example", "invite");
        let invite = source.outlier(room, BOB, CAROL, "invite");
        let mut body: Value = serde_json::from_str(&source.stored(&invite)).unwrap();
        body["unsigned"] = json!({"invite_room_state": [
            {"type": "m.room.name", "state_key": "", "sender": BOB, "content": {"name": "x"}},
        ]});
        let body = body.to_string();
        source
            .client
            .execute(
                "UPDATE event_json SET json = $1 WHERE event_id = $2",
                &[&body, &invite],
            )
            .unwrap();
        stored.push((invite, body));
    }

    let (output, bundle) = source.plan(&[&archived.id, &review.id]);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let bundle = read(&bundle);
    for ((room, class), (invite, body)) in bundle["rooms"]
        .as_array()
        .unwrap()
        .iter()
        .zip(["archived", "needs_review"])
        .zip(&stored)
    {
        assert_eq!(room["class"], class);
        assert_eq!(custody_ids(room), [invite]);
        assert_eq!(room["custody"][0]["json"], *body);
        assert_eq!(room["custody"][0]["outlier"], true);
        // The invite is evidence and gives no departure.
        assert!(room["local_members"][1].get("archive_head").is_none());
    }
}

#[test]
fn a_room_that_cannot_be_planned_is_kept_for_review_beside_one_that_can() {
    let Some(mut source) = Source::new() else {
        return;
    };
    let joined = source.conversation("joined");
    source.close(&joined);
    let mut old = source.conversation("oldversion");
    source.member(&mut old, ALICE, "leave");
    source.close(&old);
    source
        .client
        .execute(
            "UPDATE rooms SET room_version = '99' WHERE room_id = $1",
            &[&old.id],
        )
        .unwrap();
    // The replay itself fails here, part way, with an error that names IDs.
    let mut bodiless = source.conversation("bodiless");
    let lost = source.message(&mut bodiless, ALICE);
    source.member(&mut bodiless, ALICE, "leave");
    source.close(&bodiless);
    source
        .client
        .execute("DELETE FROM event_json WHERE event_id = $1", &[&lost])
        .unwrap();
    let mut good = source.conversation("zgood");
    source.member(&mut good, ALICE, "leave");
    source.close(&good);

    let (output, bundle) = source.plan(&[&joined.id, &old.id, &bodiless.id, &good.id]);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let bundle = read(&bundle);
    for room in bundle["rooms"].as_array().unwrap() {
        if room["room_id"] == good.id {
            assert_eq!(room["class"], "archived");
            assert_only_room_rows(room);
        } else {
            assert_eq!(room["class"], "needs_review");
            assert!(room["review_reason"].is_string());
            assert!(room.get("replay").is_none());
        }
    }
}

#[test]
fn the_source_must_be_the_frozen_one_and_hold_every_selected_room() {
    let Some(mut source) = Source::new() else {
        return;
    };
    let mut room = source.conversation("source");
    source.member(&mut room, ALICE, "leave");
    source.close(&room);

    let (output, bundle) = source.plan(&[&room.id, "!absent:fixture.example"]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(!bundle.exists());

    // A source that moved on after the manifest was made.
    let manifest = source.manifest(source.stream - 1);
    let rooms = source.write("rooms", &room.id);
    let output = run(&manifest, &rooms, &bundle);
    assert_private(&output);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let error = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(error.contains("frozen source"), "{error}");
    assert!(!bundle.exists());
}

#[cfg(unix)]
#[test]
fn the_bundle_is_for_its_owner_and_is_never_replaced() {
    use std::os::unix::fs::PermissionsExt as _;
    let Some(mut source) = Source::new() else {
        return;
    };
    let mut room = source.conversation("private");
    source.member(&mut room, ALICE, "leave");
    source.close(&room);
    let (output, bundle) = source.plan(&[&room.id]);
    assert!(output.status.success(), "{output:?}");
    let mode = std::fs::metadata(&bundle).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);

    let before = std::fs::read(&bundle).unwrap();
    let manifest = source.manifest(source.stream);
    let rooms = source.write("rooms", &room.id);
    let again = run(&manifest, &rooms, &bundle);
    assert_private(&again);
    assert_eq!(again.status.code(), Some(1), "{again:?}");
    assert_eq!(std::fs::read(&bundle).unwrap(), before);
}

/// Needs no database: input that is wrong is refused by line, not by value.
#[test]
fn a_refused_input_is_not_repeated_in_the_error() {
    let work = TempDir::new().unwrap();
    let file = |name: &str, text: &str| {
        let path = work.path().join(name);
        std::fs::write(&path, text).unwrap();
        path
    };
    let output = work.path().join("bundle.json");
    let manifest = file(
        "manifest.json",
        r#"{"format_version": 1, "server_name": "fixture.example", "postgres": "host=127.0.0.1 port=1",
            "system_identifier": "1", "max_stream_ordering": 1}"#,
    );
    let rooms = file("rooms", "!room:fixture.example\n");
    for (manifest, rooms, expected) in [
        (
            file("bad.json", r#"{"!room:fixture.example": 1}"#),
            rooms.clone(),
            "source manifest is not valid at line 1",
        ),
        (
            manifest.clone(),
            file("two", "\n!room:fixture.example @alice:fixture.example\n"),
            "line 2 of the room selection",
        ),
        (
            manifest.clone(),
            file("none", "# nobody\n"),
            "names no room",
        ),
        // A room ID where the file belongs.
        (
            manifest.clone(),
            PathBuf::from("!room:fixture.example"),
            "cannot read the room selection",
        ),
        (manifest, rooms, "cannot connect to the source"),
    ] {
        let result = run(&manifest, &rooms, &output);
        assert_private(&result);
        assert_eq!(result.status.code(), Some(1), "{result:?}");
        let error = String::from_utf8_lossy(&result.stderr).into_owned();
        assert!(error.contains(expected), "{expected}: {error}");
        assert!(!output.exists());
    }
}

type Rows = BTreeMap<Vec<u8>, Vec<u8>>;

/// A Spindle deployment the rooms are recovered into.
struct Target {
    work: TempDir,
    config: PathBuf,
}

impl Target {
    fn new() -> Self {
        let work = TempDir::new().unwrap();
        let config = work.path().join("spindle.toml");
        std::fs::write(
            &config,
            format!(
                "[server]\nname = \"{SERVER}\"\n[storage]\npath = \"{}\"\n\
                 [ratelimit]\nenabled = false\n",
                work.path().join("store").display()
            ),
        )
        .unwrap();
        let target = Self { work, config };
        drop(target.store());
        target
    }

    fn store(&self) -> Arc<FjallStore> {
        Arc::new(FjallStore::open(self.work.path().join("store")).unwrap())
    }

    fn rows(&self) -> Rows {
        self.store().scan_prefix(&[]).unwrap().into_iter().collect()
    }

    fn put(&self, key: &[u8], value: &[u8]) {
        self.store().put(key, value).unwrap();
    }

    fn report_path(&self) -> PathBuf {
        self.work.path().join("report.json")
    }

    fn report(&self) -> Report {
        serde_json::from_slice(&std::fs::read(self.report_path()).unwrap()).unwrap()
    }

    /// The outcome of each room and its reason, by the report.
    fn outcome(&self, room_id: &str) -> (Value, String) {
        let room = &self.report().rooms[room_id];
        (json!(room.outcome), room.reason.clone().unwrap_or_default())
    }

    /// Run the server for `requests`, `(method, path, token, body)`, in order.
    fn serve(&self, requests: &[(&str, String, &str, Value)]) -> Vec<(u16, Value)> {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let config = spindle_server::Config::load(&self.config).unwrap();
        let store = self.store();
        runtime.block_on(async {
            let app = spindle_server::app(config, store).unwrap();
            let mut answers = Vec::new();
            for (method, path, token, body) in requests {
                let request = axum::http::Request::builder()
                    .method(*method)
                    .uri(format!("/_matrix/client/v3/{path}"))
                    .header("authorization", format!("Bearer {token}"))
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(body.to_string()))
                    .unwrap();
                let response = app.clone().oneshot(request).await.unwrap();
                let status = response.status().as_u16();
                let bytes = axum::body::to_bytes(response.into_body(), 1 << 22)
                    .await
                    .unwrap();
                answers.push((
                    status,
                    serde_json::from_slice(&bytes).unwrap_or(Value::Null),
                ));
            }
            answers
        })
    }

    fn get(&self, token: &str, path: &str) -> (u16, Value) {
        self.serve(&[("GET", path.to_owned(), token, json!({}))])
            .remove(0)
    }

    /// A registered user's access token.
    fn register(&self, localpart: &str) -> String {
        let body = json!({"username": localpart, "password": "hunter22",
            "auth": {"type": "m.login.dummy", "session": "register"}});
        let (status, body) = self
            .serve(&[("POST", "register".to_owned(), "", body)])
            .remove(0);
        assert_eq!(status, 200, "{body}");
        body["access_token"].as_str().unwrap().to_owned()
    }

    fn apply(&self, source: &mut Source, bundle: &Path) -> Output {
        let manifest = source.manifest(source.stream);
        self.apply_from(&manifest, bundle, &self.report_path())
    }

    fn apply_from(&self, manifest: &Path, bundle: &Path, report: &Path) -> Output {
        let bin = std::env::var_os("NEXTEST_BIN_EXE_spindle")
            .unwrap_or_else(|| std::ffi::OsString::from(env!("CARGO_BIN_EXE_spindle")));
        let output = Command::new(bin)
            .args(["recover-synapse-rooms", "apply"])
            .args([&self.config, bundle])
            .arg("--source")
            .arg(manifest)
            .arg("--checkpoint")
            .arg(report)
            .env_remove("SPINDLE_SYNAPSE_PASSWORD")
            .env_remove("SPINDLE_SYNAPSE_SIGNING_KEY_FILE")
            .output()
            .expect("the spindle binary runs");
        assert_private(&output);
        output
    }

    /// Apply two events at a time, until `stop` says that the process dies.
    fn cut_short(&self, source: &mut Source, bundle: &Path, stop: impl Fn(&Stage<'_>) -> bool) {
        let manifest = source.manifest(source.stream);
        let mut stopped = false;
        let result = self.run(&manifest, bundle, &self.store(), &mut |stage| {
            stopped = stop(&stage);
            if stopped {
                // Any error does: the run ends where it is.
                return Err(recover::parse_rooms("").unwrap_err());
            }
            Ok(())
        });
        assert!(stopped && result.is_err(), "the run was not cut short");
    }

    /// Apply through the library, two events at a time.
    fn run(
        &self,
        manifest: &Path,
        bundle: &Path,
        store: &Arc<FjallStore>,
        observe: &mut dyn FnMut(Stage<'_>) -> Result<(), recover::Error>,
    ) -> Result<Report, recover::Error> {
        let manifest =
            recover::parse_manifest(&std::fs::read_to_string(manifest).unwrap()).unwrap();
        let bundle = parse_bundle(&std::fs::read_to_string(bundle).unwrap()).unwrap();
        let mut reader = Reader::connect_no_tls(&manifest.postgres, None).unwrap();
        Apply {
            bundle: &bundle,
            manifest: &manifest,
            server_name: SERVER,
            signing_key: None,
            snapshot: &mut reader.snapshot().unwrap(),
            store,
            work_parent: self.work.path(),
            batch: Some(2),
        }
        .run(observe)
    }

    /// The rows, without those that hold positions of the global stream.
    fn settled(&self) -> Rows {
        let mut rows = self.rows();
        rows.retain(|key, _| {
            !matches!(
                Keyspace::from_tag(key[1]),
                Some(
                    Keyspace::Stream
                        | Keyspace::RoomStream
                        // How far the counter is leased depends on how often
                        // the store was opened, as positions do.
                        | Keyspace::StreamCheckpoint
                        | Keyspace::RecoveredRoom
                )
            )
        });
        rows
    }

    /// What a pusher or a bridge that starts from nothing would deliver.
    fn news(&self) -> Vec<(String, Value)> {
        let rooms = spindle_server::rooms::Rooms::new(self.store(), SERVER);
        let (news, _) = rooms
            .stream_events(0, rooms.stream_position(), 1_000)
            .unwrap();
        news
    }
}

/// The keyspaces an apply may add rows to, written out here on purpose.
fn may_grow(key: &[u8]) -> bool {
    let keyspace = Keyspace::from_tag(key[1]).unwrap();
    matches!(
        keyspace,
        Keyspace::Log
            | Keyspace::EventIndex
            | Keyspace::EventRoom
            | Keyspace::EventPosition
            | Keyspace::PositionMarker
            | Keyspace::StateNode
            | Keyspace::StateRoot
            | Keyspace::StateKeyIntern
            | Keyspace::RoomMeta
            | Keyspace::Stream
            | Keyspace::RoomStream
            | Keyspace::Membership
            | Keyspace::MemberHistory
            | Keyspace::Forgotten
            | Keyspace::HistoricalRejection
            | Keyspace::ImportedAuthOnly
            | Keyspace::ChainCheckpoint
            | Keyspace::SynapsePosition
            | Keyspace::SynapseTopologicalPosition
            | Keyspace::RecoveredRoom
    )
}

/// Alice leaves first; Carol sees one more topic and message, then leaves.
/// Returns the room, the last message Alice saw and the one she did not.
fn two_departures(source: &mut Source, name: &str) -> (Room, String, String) {
    let mut room = source.conversation(name);
    let seen = source.message(&mut room, BOB);
    source.member(&mut room, CAROL, "join");
    source.member(&mut room, ALICE, "leave");
    source.state(&mut room, "m.room.topic", BOB, &json!({"topic": "later"}));
    let unseen = source.message(&mut room, CAROL);
    source.member(&mut room, CAROL, "leave");
    source.close(&room);
    (room, seen, unseen)
}

fn event_ids(events: &Value) -> Vec<&str> {
    events
        .as_array()
        .unwrap()
        .iter()
        .map(|event| event["event_id"].as_str().unwrap())
        .collect()
}

/// None of a room's history is news to a pusher or a bridge, which walk the
/// global stream from a cursor. What else is in the store still is.
fn assert_old_news(target: &Target, room: &Room) {
    let news = target.news();
    assert!(!news.is_empty(), "the room made here is news");
    assert!(news.iter().all(|(id, _)| *id != room.id), "{news:?}");
}

/// Every row from before the apply is still there and unchanged, except the
/// floor and the lease of the stream counter. The apply takes positions from
/// it, so those may rise and never fall. They are big-endian and compare as
/// numbers.
fn assert_kept(before: &Rows, after: &Rows) {
    for (key, value) in before {
        if Keyspace::from_tag(key[1]) == Some(Keyspace::StreamCheckpoint) {
            assert!(after.get(key) >= Some(value), "the counter fell: {key:?}");
        } else {
            assert_eq!(after.get(key), Some(value), "a row changed: {key:?}");
        }
    }
}

#[test]
fn a_departed_user_reads_a_recovered_room_up_to_the_departure() {
    let Some(mut source) = Source::new() else {
        return;
    };
    let (room, seen, unseen) = two_departures(&mut source, "recovered");
    let (_, bundle) = source.plan(&[&room.id]);
    // The bundle was made from another restore of the same dump.
    let mut other = read(&bundle);
    other["source"]["system_identifier"] = json!("1");
    let bundle = source.write("other-restore.json", &other.to_string());

    let target = Target::new();
    let alice = target.register("alice");
    let account = target.serve(&[
        (
            "PUT",
            format!("user/{ALICE}/account_data/org.example.newer"),
            &alice,
            json!({"kept": true}),
        ),
        (
            "PUT",
            format!(
                "user/{ALICE}/rooms/{}/account_data/org.example.newer",
                room.id
            ),
            &alice,
            json!({"kept": true}),
        ),
        ("POST", "createRoom".to_owned(), &alice, json!({})),
        ("GET", "sync".to_owned(), &alice, json!({})),
    ]);
    assert!(
        account.iter().all(|(status, _)| *status == 200),
        "{account:?}"
    );
    let since = account[3].1["next_batch"].as_str().unwrap();
    // A device with keys and a pusher, both newer than the source.
    target.put(
        &keys::device_scoped(Keyspace::DeviceKeys, ALICE, "PHONE", b""),
        b"newer keys",
    );
    target.put(&keys::pusher(ALICE, "app", "key"), b"{}");
    let before = target.rows();

    let output = target.apply(&mut source, &bundle);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let after = target.rows();
    assert_kept(&before, &after);
    for key in after.keys().filter(|key| !before.contains_key(*key)) {
        assert!(may_grow(key), "{:?}", Keyspace::from_tag(key[1]));
    }
    let report = target.report();
    assert_eq!(json!(report.rooms[&room.id].outcome), "installed");
    assert_eq!(report.rooms[&room.id].missing_users, [CAROL]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(target.report_path())
            .unwrap()
            .permissions();
        assert_eq!(mode.mode() & 0o777, 0o600);
    }

    assert_old_news(&target, &room);

    let again = target.apply(&mut source, &bundle);
    assert_eq!(again.status.code(), Some(0), "{again:?}");
    assert_eq!(target.outcome(&room.id).0, "already_applied");
    assert_eq!(target.rows(), after, "a second apply is a no-op");

    let (status, page) = target.get(
        &alice,
        &format!("rooms/{}/messages?dir=b&limit=100", room.id),
    );
    assert_eq!(status, 200, "{page}");
    let read = event_ids(&page["chunk"]);
    // Create, join, power levels, join rules, bob, two messages, carol, leave.
    assert_eq!(read.len(), 9, "{page}");
    assert_eq!(page["chunk"][0]["content"]["membership"], "leave");
    assert!(read.contains(&seen.as_str()));
    let event = |id: &str| {
        target
            .get(&alice, &format!("rooms/{}/event/{id}", room.id))
            .0
    };
    assert_eq!(event(&seen), 200);
    assert_ne!(event(&unseen), 200);
    let (status, state) = target.get(&alice, &format!("rooms/{}/state", room.id));
    assert_eq!(status, 200, "{state}");
    assert!(
        state
            .as_array()
            .unwrap()
            .iter()
            .all(|event| event["type"] != "m.room.topic"),
        "{state}"
    );
    // A client that was up to date learns of the room by its departure, and
    // not by the whole history in one window.
    let (_, sync) = target.get(&alice, &format!("sync?since={since}"));
    let left = &sync["rooms"]["leave"][&room.id]["timeline"]["events"];
    assert_eq!(event_ids(left), [read[0]], "{sync}");
    assert!(
        sync["rooms"]["invite"]
            .as_object()
            .is_none_or(serde_json::Map::is_empty)
    );
}

#[test]
fn an_apply_that_was_cut_short_resumes() {
    let Some(mut source) = Source::new() else {
        return;
    };
    let (first, ..) = two_departures(&mut source, "aaaa");
    let (second, ..) = two_departures(&mut source, "bbbb");
    source
        .client
        .execute(
            "UPDATE room_memberships SET forgotten = 1 WHERE user_id = $1",
            &[&ALICE],
        )
        .unwrap();
    let (_, bundle) = source.plan(&[&first.id, &second.id]);
    let whole = Target::new();
    assert!(whole.apply(&mut source, &bundle).status.success());

    let target = Target::new();
    let batches = std::cell::Cell::new(0);
    target.cut_short(&mut source, &bundle, |stage| {
        batches.set(batches.get() + usize::from(matches!(stage, Stage::Batch)));
        batches.get() == 2
    });
    let log = |target: &Target, room: &Room| {
        target
            .store()
            .scan_prefix(&keys::room_prefix(Keyspace::Log, &room.id))
            .unwrap()
            .len()
    };
    assert_eq!(log(&target, &first), 4);
    assert_eq!(log(&target, &second), 0);

    // Dead again, right after the first room is complete.
    target.cut_short(&mut source, &bundle, |stage| {
        matches!(stage, Stage::Completed(_))
    });
    assert_eq!(log(&target, &first), log(&whole, &first));
    assert_eq!(log(&target, &second), 0);

    // The first room changes on the target; it is not touched again.
    let note = keys::purge_watermark(&first.id);
    target.put(&note, b"changed");
    let output = target.apply(&mut source, &bundle);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(target.outcome(&first.id).0, "already_applied");
    assert_eq!(target.outcome(&second.id).0, "installed");
    let mut rows = target.settled();
    assert_eq!(rows.remove(&note).as_deref(), Some(&b"changed"[..]));
    assert_eq!(rows, whole.settled());
    for room in [&first, &second] {
        let forgotten = keys::user_room(Keyspace::Forgotten, ALICE, &room.id);
        assert!(rows.contains_key(&forgotten));
    }
}

/// A room whose history only members may read, where Alice was twice. Returns
/// the room, what Bob said while she was out, and her first departure.
///
/// The state Synapse has from the last message on names two memberships that
/// are not in the timeline, so the import takes that state from the source.
fn two_stints(source: &mut Source, name: &str) -> (Room, String, String) {
    let mut room = source.conversation(name);
    source.state(
        &mut room,
        "m.room.history_visibility",
        ALICE,
        &json!({"history_visibility": "joined"}),
    );
    let left = source.member(&mut room, ALICE, "leave");
    let unseen = source.message(&mut room, BOB);
    source.member(&mut room, ALICE, "join");
    for user in ["@dave:remote.example", "@erin:remote.example"] {
        let hidden = source.outlier(&mut room, user, user, "join");
        room.state
            .push(("m.room.member".to_owned(), user.to_owned(), hidden));
    }
    source.message(&mut room, BOB);
    source.member(&mut room, ALICE, "leave");
    source.close(&room);
    (room, unseen, left)
}

/// The process can die between any two writes, and not only between batches.
#[test]
fn a_run_killed_at_any_write_resumes_to_the_same_room() {
    let Some(mut source) = Source::new() else {
        return;
    };
    let (room, ..) = two_stints(&mut source, "killed");
    source
        .client
        .execute(
            "UPDATE room_memberships SET forgotten = 1 WHERE user_id = $1",
            &[&ALICE],
        )
        .unwrap();
    let (_, bundle) = source.plan(&[&room.id]);
    let manifest = source.manifest(source.stream);
    let whole = Target::new();
    assert!(whole.apply(&mut source, &bundle).status.success());
    let whole = whole.settled();
    // The memberships outside the timeline are there, by the seeded state.
    for user in ["@dave:remote.example", "@erin:remote.example"] {
        assert!(whole.contains_key(&keys::user_room(Keyspace::Membership, user, &room.id)));
    }

    // Whether the run ended before it was killed.
    let kill_after = |writes: u64| {
        let target = Target::new();
        let store = target.store();
        let killed = target.run(&manifest, &bundle, &store, &mut |stage| {
            if matches!(stage, Stage::Checked(_)) {
                store.inject_fault(Fault::AfterWrites(writes));
            }
            Ok(())
        });
        drop(store);
        assert!(target.news().is_empty(), "{writes}: history is news");
        if killed.is_ok() {
            return true;
        }
        let report = target.run(&manifest, &bundle, &target.store(), &mut |_| Ok(()));
        let outcome = report.unwrap().rooms[&room.id].outcome;
        let row = Row::read(target.store().as_ref(), &room.id)
            .unwrap()
            .unwrap();
        // Killed by the last sync, the run had written all there is.
        assert!(matches!(
            json!(outcome).as_str(),
            Some("installed" | "already_applied")
        ));
        assert!(row.complete, "{writes}");
        assert!(target.news().is_empty(), "{writes}: history is news");
        let rows = target.settled();
        for (key, value) in &whole {
            let keyspace = Keyspace::from_tag(key[1]);
            assert_eq!(rows.get(key), Some(value), "{writes}: {keyspace:?} {key:?}");
        }
        assert_eq!(rows.len(), whole.len(), "{writes}: rows too many");
        false
    };
    let kill_after = &kill_after;
    // Four at a time, until a run is not killed any more.
    let ended = (0..100_u64).any(|step| {
        std::thread::scope(|scope| {
            let runs = [0, 1, 2, 3].map(|lane| scope.spawn(move || kill_after(step * 4 + lane)));
            runs.map(|run| run.join().unwrap()).contains(&true)
        })
    });
    assert!(ended, "no run got to its end");
}

/// The membership rows follow their event in commits of their own. Without
/// the row of a departure, the stint it ended reads as one that went on.
#[test]
fn a_lost_history_row_does_not_open_what_was_said_while_the_user_was_out() {
    let Some(mut source) = Source::new() else {
        return;
    };
    let (room, unseen, left) = two_stints(&mut source, "stints");
    let (_, bundle) = source.plan(&[&room.id]);
    let target = Target::new();
    let alice = target.register("alice");
    let position = || {
        let raw = target
            .store()
            .get(&keys::event_position(&room.id, &left))
            .unwrap();
        raw.map(|raw| i64::from_be_bytes(raw.try_into().unwrap()))
    };
    // Create, join, power levels, join rules, bob, message, visibility, leave.
    let batches = std::cell::Cell::new(0);
    target.cut_short(&mut source, &bundle, |stage| {
        batches.set(batches.get() + usize::from(matches!(stage, Stage::Batch)));
        batches.get() == 4
    });
    let row = keys::member_history(ALICE, &room.id, position().unwrap());
    let store = target.store();
    assert!(store.get(&row).unwrap().is_some());
    store.delete(&row).unwrap();
    drop(store);

    let output = target.apply(&mut source, &bundle);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(target.outcome(&room.id).0, "installed");
    assert_eq!(
        target.rows().get(&row).map(Vec::as_slice),
        Some(&b"leave"[..])
    );
    let (status, body) = target.get(&alice, &format!("rooms/{}/event/{unseen}", room.id));
    assert_eq!(status, 404, "{body}");
}

/// Whoever used the room or decided about it in between is not overruled.
#[test]
fn an_unfinished_room_that_changed_is_not_resumed() {
    let Some(mut source) = Source::new() else {
        return;
    };
    let (room, ..) = two_departures(&mut source, "changed");
    let (_, bundle) = source.plan(&[&room.id]);
    let id = room.id.as_str();
    let stranger = "@stranger:fixture.example";
    let cut = Target::new();
    cut.cut_short(&mut source, &bundle, |stage| matches!(stage, Stage::Batch));
    let log = keys::room_prefix(Keyspace::Log, id);
    for (key, value) in [
        (keys::user_room(Keyspace::PendingInvite, ALICE, id), "{}"),
        (keys::user_room(Keyspace::PendingKnock, stranger, id), "{}"),
        // Neither user is in the room, or forgot it, by the source.
        (keys::user_room(Keyspace::Membership, stranger, id), "leave"),
        (keys::user_room(Keyspace::Forgotten, ALICE, id), ""),
        (keys::room_block(id), "{}"),
        (keys::purge_watermark(id), "\0\0\0\0\0\0\0\x01"),
        (keys::partial_state_room(id), "{}"),
        (keys::owed_event(id, "$owed"), "{}"),
        (keys::federation_gap(id, "$gap"), "{}"),
        (keys::pending_redaction(id, "$target"), "{}"),
        // Stands for the whole log: somebody removed it.
        (log.clone(), ""),
    ] {
        let target = Target::new();
        let store = target.store();
        for (row, value) in cut.rows() {
            if key != log || !row.starts_with(&log) {
                store.put(&row, &value).unwrap();
            }
        }
        if key == log {
            store
                .delete(&keys::room_prefix(Keyspace::RoomMeta, id))
                .unwrap();
        } else {
            store.put(&key, value.as_bytes()).unwrap();
        }
        drop(store);
        let keyspace = Keyspace::from_tag(key[1]);
        let before = target.rows();
        let output = target.apply(&mut source, &bundle);
        assert_eq!(output.status.code(), Some(2), "{keyspace:?} {output:?}");
        let (outcome, reason) = target.outcome(id);
        assert_eq!(outcome, "conflict", "{keyspace:?}");
        assert!(reason.contains("interrupted"), "{reason}");
        assert_eq!(target.rows(), before, "{keyspace:?}");
    }
}

/// Somebody started the server on an unfinished room. If nobody touched the
/// room, the recovery goes on. If Alice, who has not left yet in the part that
/// is there, says something, it does not, and the room works like any other.
#[test]
fn an_unfinished_room_that_was_served_still_delivers_what_is_new() {
    let Some(mut source) = Source::new() else {
        return;
    };
    let (room, ..) = two_departures(&mut source, "served");
    let (_, bundle) = source.plan(&[&room.id]);
    for used in [false, true] {
        let target = Target::new();
        let alice = target.register("alice");
        target.cut_short(&mut source, &bundle, |stage| matches!(stage, Stage::Batch));
        let (status, sync) = target.get(&alice, "sync");
        assert_eq!(status, 200, "{sync}");
        let send = |transaction: &str| {
            let path = format!("rooms/{}/send/m.room.message/{transaction}", room.id);
            let body = json!({"msgtype": "m.text", "body": "still here"});
            let (status, body) = target.serve(&[("PUT", path, &alice, body)]).remove(0);
            assert_eq!(status, 200, "{body}");
            body["event_id"].clone()
        };
        let mut said = Vec::new();
        if used {
            said.push(send("1"));
        }
        let output = target.apply(&mut source, &bundle);
        let (outcome, _) = target.outcome(&room.id);
        if used {
            assert_eq!(output.status.code(), Some(2), "{output:?}");
            assert_eq!(outcome, "conflict");
            said.push(send("2"));
        } else {
            assert_eq!(output.status.code(), Some(0), "{output:?}");
            assert_eq!(outcome, "installed");
        }
        // What was said since is delivered, and none of the history is.
        let news: Vec<Value> = target
            .news()
            .into_iter()
            .filter(|(id, _)| *id == room.id)
            .map(|(_, event)| event["event_id"].clone())
            .collect();
        assert_eq!(news, said);
    }
}

#[test]
fn a_room_the_target_knows_is_left_as_it_is() {
    let Some(mut source) = Source::new() else {
        return;
    };
    let (room, seen, _) = two_departures(&mut source, "known");
    let id = room.id.as_str();
    let (_, bundle) = source.plan(&[id]);
    let stranger = "@stranger:fixture.example";
    for (key, value, outcome) in [
        (
            keys::room_prefix(Keyspace::RoomMeta, id),
            &b"x"[..],
            "needs_coalescing",
        ),
        (
            keys::user_room(Keyspace::PendingInvite, stranger, id),
            b"{}",
            "conflict",
        ),
        (
            keys::user_room(Keyspace::PendingKnock, ALICE, id),
            b"{}",
            "conflict",
        ),
        (
            keys::user_room(Keyspace::Membership, ALICE, id),
            b"leave",
            "conflict",
        ),
        (keys::member_history(ALICE, id, 3), b"leave", "conflict"),
        (
            keys::user_room(Keyspace::Forgotten, ALICE, id),
            b"",
            "conflict",
        ),
        (keys::room_block(id), b"{}", "conflict"),
        // An event of the room, under another room.
        (
            keys::event_room(&seen),
            b"!other:remote.example",
            "conflict",
        ),
    ] {
        let target = Target::new();
        target.put(&key, value);
        let before = target.rows();
        let output = target.apply(&mut source, &bundle);
        let keyspace = Keyspace::from_tag(key[1]);
        assert_eq!(output.status.code(), Some(2), "{keyspace:?} {output:?}");
        assert_eq!(target.outcome(id).0, outcome, "{keyspace:?}");
        assert_eq!(target.rows(), before, "{keyspace:?}");
    }
}

#[test]
fn only_archived_rooms_are_installed_and_no_invite_goes_live() {
    let Some(mut source) = Source::new() else {
        return;
    };
    let mut invited = source.room("invited");
    source.outlier(&mut invited, BOB, ALICE, "invite");
    let mut custody = source.room("custody");
    source.outlier(&mut custody, ALICE, ALICE, "leave");
    // Archived, with an invite after the departure: one outside the timeline
    // stays evidence, and one inside would be live.
    let mut outside = source.conversation("outside");
    source.member(&mut outside, ALICE, "leave");
    source.close(&outside);
    source.outlier(&mut outside, BOB, ALICE, "invite");
    let mut inside = source.conversation("inside");
    source.member(&mut inside, ALICE, "leave");
    source.send(
        &mut inside,
        Standing::Accepted,
        ("m.room.member", Some(ALICE)),
        BOB,
        &json!({"membership": "invite"}),
    );
    source.close(&inside);

    let rooms = [&invited.id, &custody.id, &outside.id, &inside.id];
    let (_, bundle) = source.plan(&rooms.map(String::as_str));
    let target = Target::new();
    let output = target.apply(&mut source, &bundle);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let outcomes = rooms.map(|id| target.outcome(id).0);
    assert_eq!(
        outcomes,
        ["not_archived", "not_archived", "installed", "conflict"]
    );
    for (key, value) in target.rows() {
        let keyspace = Keyspace::from_tag(key[1]);
        assert_ne!(keyspace, Some(Keyspace::PendingInvite));
        assert!(keyspace != Some(Keyspace::Membership) || value != b"invite");
        if keyspace == Some(Keyspace::Log) {
            assert_eq!(keys::room_from_prefixed(&key), Some(outside.id.as_str()));
        }
    }
}

#[test]
fn a_source_or_a_bundle_that_does_not_match_changes_nothing() {
    let Some(mut source) = Source::new() else {
        return;
    };
    // The first room is good. It is not installed either.
    let (good, ..) = two_departures(&mut source, "aaaa");
    let (room, seen, _) = two_departures(&mut source, "bbbb");
    let (_, path) = source.plan(&[&good.id, &room.id]);
    let bundle = read(&path);
    let target = Target::new();
    let before = target.rows();
    let refused = |source: &mut Source, bundle: &Value, expected: &str| {
        let path = source.write("edited.json", &bundle.to_string());
        let output = target.apply(source, &path);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let error = String::from_utf8_lossy(&output.stderr).into_owned();
        assert!(error.contains(expected), "{expected}: {error}");
        assert_eq!(target.rows(), before, "{expected}");
        assert!(!target.report_path().exists());
    };

    let mut edited = bundle.clone();
    edited["rooms"][1]["local_members"][0]["archive_head"]["position"] = json!(1);
    refused(&mut source, &edited, "not the room the bundle describes");
    let mut edited = bundle.clone();
    edited["source"]["max_stream_ordering"] = json!(1);
    refused(&mut source, &edited, "planned from another source");
    let mut edited = bundle.clone();
    edited["rooms"][1] = edited["rooms"][0].clone();
    refused(&mut source, &edited, "names a room twice");
    // One body differs. The identifier, the stream and the counts do not.
    source
        .client
        .execute(
            "UPDATE event_json SET json = json || ' ' WHERE event_id = $1",
            &[&seen],
        )
        .unwrap();
    refused(&mut source, &bundle, "not the room the bundle describes");
}

/// Needs no database: the store and the files are judged before the source.
#[test]
fn an_apply_needs_a_stopped_server_and_its_own_files() {
    let target = Target::new();
    let file = |name: &str, value: &Value| {
        let path = target.work.path().join(name);
        std::fs::write(&path, value.to_string()).unwrap();
        path
    };
    let identity = json!({"server_name": SERVER, "system_identifier": "1", "database": "d",
        "max_stream_ordering": 1});
    let bundle = file(
        "bundle.json",
        &json!({"format_version": 1, "spindle_version": "0", "source": identity, "rooms": []}),
    );
    let manifest = file(
        "manifest.json",
        &json!({"format_version": 1, "server_name": SERVER, "postgres": "host=127.0.0.1 port=1",
            "system_identifier": "1", "max_stream_ordering": 1}),
    );
    let refused = |target: &Target, report: &Path, expected: &str| {
        let output = target.apply_from(&manifest, &bundle, report);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let error = String::from_utf8_lossy(&output.stderr).into_owned();
        assert!(error.contains(expected), "{expected}: {error}");
    };

    let running = target.store();
    refused(&target, &target.report_path(), "stop the server");
    drop(running);
    let before = std::fs::read(&bundle).unwrap();
    refused(&target, &bundle, "not a report of this command");
    assert_eq!(std::fs::read(&bundle).unwrap(), before);
    refused(
        &target,
        &target.report_path(),
        "cannot connect to the source",
    );
    std::fs::remove_dir_all(target.work.path().join("store")).unwrap();
    refused(&target, &target.report_path(), "no store at the configured");
    assert!(!target.work.path().join("store").exists());
}

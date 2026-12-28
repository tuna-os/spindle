//! The built-in `homeserver` driver: what an administrator does to one
//! account, device or room, run as an operation.
//!
//! The console's People and Rooms pages read a homeserver directly
//! ([`crate::homeserver`]). Changing one goes through here instead, so that
//! a lock or a block has what every other change has: a plan, the policy's
//! approval, a record of who asked, evidence of before and after, and a
//! way back where there is one.
//!
//! A deployment of this driver names one connection, and the driver calls
//! that homeserver's Synapse-compatible admin API with the connection's
//! credential.
//!
//! Planning looks at the target first. An action that would change nothing,
//! or whose target is not there, is refused before an operation exists,
//! because a failed operation keeps its deployment's lease until a person
//! settles it. The look is also what keeps a lock safe: the call that
//! locks an account creates the account when there is none.

use std::collections::BTreeMap;
use std::time::Duration;

use reqwest::Method;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::config::Credential;
use crate::driver::{BoxFuture, Driver, DriverRequest, Evidence, Observation, StepOutput};
use crate::error::ApiError;
use crate::homeserver::call;
use crate::model::{Connection, Finding, Risk, Severity, StepSpec};

/// The driver name a deployment uses. A configured program cannot take it.
pub const DRIVER: &str = "homeserver";

/// The spec's bound on a user, room or device ID.
const MAX_ID_BYTES: usize = 255;

pub struct Administration {
    http: reqwest::Client,
    credentials: BTreeMap<String, Credential>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AccountParams {
    user_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceParams {
    user_id: String,
    device_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RoomParams {
    room_id: String,
}

/// One action, with its parameters checked.
enum Action {
    /// Lock (`true`) or unlock an account.
    Lock {
        user: String,
        wanted: bool,
    },
    SignOut {
        user: String,
        device: String,
    },
    /// Block (`true`) or unblock a room.
    Block {
        room: String,
        wanted: bool,
    },
}

impl Action {
    fn parse(request: &DriverRequest) -> Result<Self, String> {
        fn params<T: serde::de::DeserializeOwned>(value: &Value) -> Result<T, String> {
            serde_json::from_value(value.clone()).map_err(|error| error.to_string())
        }
        let action = match request.action.as_str() {
            name @ ("lock-account" | "unlock-account") => {
                let AccountParams { user_id } = params(&request.params)?;
                Action::Lock {
                    user: identifier("user_id", '@', user_id)?,
                    wanted: name == "lock-account",
                }
            }
            "sign-out-device" => {
                let DeviceParams { user_id, device_id } = params(&request.params)?;
                // A URL parser resolves `.` and `..` even when they are
                // escaped, so such an ID would name another resource.
                if device_id.is_empty()
                    || device_id.len() > MAX_ID_BYTES
                    || matches!(device_id.as_str(), "." | "..")
                {
                    return Err("device_id is not a device ID".to_owned());
                }
                Action::SignOut {
                    user: identifier("user_id", '@', user_id)?,
                    device: device_id,
                }
            }
            name @ ("block-room" | "unblock-room") => {
                let RoomParams { room_id } = params(&request.params)?;
                Action::Block {
                    room: identifier("room_id", '!', room_id)?,
                    wanted: name == "block-room",
                }
            }
            other => return Err(format!("the homeserver driver has no action `{other}`")),
        };
        Ok(action)
    }

    /// Whether the step can be undone. A signed-out device cannot be
    /// signed in again: its session and keys are gone.
    fn compensable(&self) -> bool {
        !matches!(self, Action::SignOut { .. })
    }
}

fn identifier(what: &str, sigil: char, id: String) -> Result<String, String> {
    if id.starts_with(sigil) && id.len() > 1 && id.len() <= MAX_ID_BYTES {
        Ok(id)
    } else {
        Err(format!("{what} must be an ID that starts with `{sigil}`"))
    }
}

/// One path segment. `byte_serialize` is the form encoding, whose `+` for
/// a space means a plus sign in a path.
fn segment(raw: &str) -> String {
    form_urlencoded::byte_serialize(raw.as_bytes())
        .collect::<String>()
        .replace('+', "%20")
}

fn connection(request: &DriverRequest) -> Result<&Connection, String> {
    match request.connections.as_slice() {
        [one] => Ok(one),
        _ => Err("a homeserver deployment names exactly one connection".to_owned()),
    }
}

impl Administration {
    /// # Errors
    /// When the HTTP client cannot be built.
    pub fn new(
        timeout: Duration,
        credentials: BTreeMap<String, Credential>,
    ) -> Result<Self, reqwest::Error> {
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Administration { http, credentials })
    }

    async fn ask(
        &self,
        connection: &Connection,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value, ApiError> {
        call(
            &self.http,
            &self.credentials,
            connection,
            method,
            path,
            body,
        )
        .await
    }

    /// Whether the action's effect is in place now. For a lock and a block
    /// that is the flag itself; for a device, that it is gone.
    async fn in_effect(&self, connection: &Connection, action: &Action) -> Result<bool, String> {
        match action {
            Action::Lock { user, wanted } => {
                let account = self.account(connection, user).await?;
                let locked = account["locked"]
                    .as_bool()
                    .ok_or("the homeserver does not say whether the account is locked")?;
                Ok(locked == *wanted)
            }
            Action::SignOut { user, device } => {
                let path = format!("/_synapse/admin/v2/users/{}/devices", segment(user));
                let body = self
                    .ask(connection, Method::GET, &path, None)
                    .await
                    .map_err(|error| error.message)?;
                let devices = body["devices"]
                    .as_array()
                    .ok_or("the homeserver did not list the account's devices")?;
                Ok(!devices.iter().any(|entry| entry["device_id"] == **device))
            }
            Action::Block { room, wanted } => {
                let body = self
                    .ask(connection, Method::GET, &block_path(room), None)
                    .await
                    .map_err(|error| error.message)?;
                let blocked = body["block"]
                    .as_bool()
                    .ok_or("the homeserver does not say whether the room is blocked")?;
                Ok(blocked == *wanted)
            }
        }
    }

    async fn account(&self, connection: &Connection, user: &str) -> Result<Value, String> {
        self.ask(connection, Method::GET, &account_path(user), None)
            .await
            .map_err(|error| {
                if error.code == "not_found" {
                    format!("the homeserver has no account {user}")
                } else {
                    error.message
                }
            })
    }

    /// What must hold before the change, checked when it is planned.
    async fn preflight(&self, connection: &Connection, action: &Action) -> Result<(), String> {
        match action {
            Action::Lock { user, wanted } => {
                let account = self.account(connection, user).await?;
                if *wanted && account["admin"] == true {
                    // The operator's own credential is an admin account's.
                    return Err(format!(
                        "{user} is a server administrator; remove that right before locking it"
                    ));
                }
                if account["deactivated"] == true {
                    return Err(format!("{user} is deactivated"));
                }
            }
            Action::SignOut { user, device } => {
                let me = self
                    .ask(
                        connection,
                        Method::GET,
                        "/_matrix/client/v3/account/whoami",
                        None,
                    )
                    .await
                    .map_err(|error| error.message)?;
                if me["user_id"] == **user && me["device_id"] == **device {
                    return Err("that device is the operator's own credential".to_owned());
                }
            }
            Action::Block { .. } => {}
        }
        if self.in_effect(connection, action).await? {
            return Err(match action {
                Action::Lock { user, wanted: true } => format!("{user} is already locked"),
                Action::Lock { user, .. } => format!("{user} is not locked"),
                Action::SignOut { user, device } => format!("{user} has no device {device}"),
                Action::Block { room, wanted: true } => format!("{room} is already blocked"),
                Action::Block { room, .. } => format!("{room} is not blocked"),
            });
        }
        Ok(())
    }

    /// Make the change. Safe to repeat: each call sets a state.
    async fn change(&self, connection: &Connection, action: &Action) -> Result<(), String> {
        match action {
            Action::Lock { user, wanted } => {
                // Looked up again, because this PUT creates a missing account.
                self.account(connection, user).await?;
                self.ask(
                    connection,
                    Method::PUT,
                    &account_path(user),
                    Some(&json!({ "locked": wanted })),
                )
                .await
                .map_err(|error| error.message)?;
            }
            Action::SignOut { user, device } => {
                let path = format!(
                    "/_synapse/admin/v2/users/{}/devices/{}",
                    segment(user),
                    segment(device)
                );
                match self.ask(connection, Method::DELETE, &path, None).await {
                    Ok(_) => {}
                    // Gone already, which is what was asked for.
                    Err(error) if error.code == "not_found" => {}
                    Err(error) => return Err(error.message),
                }
            }
            Action::Block { room, wanted } => {
                self.ask(
                    connection,
                    Method::PUT,
                    &block_path(room),
                    Some(&json!({ "block": wanted })),
                )
                .await
                .map_err(|error| error.message)?;
            }
        }
        // A homeserver that accepts the call and ignores the field (an
        // older Synapse, or one whose accounts live elsewhere) must not
        // read as a completed change.
        if self.in_effect(connection, action).await? {
            Ok(())
        } else {
            Err("the homeserver accepted the change and did not make it".to_owned())
        }
    }
}

fn account_path(user: &str) -> String {
    format!("/_synapse/admin/v2/users/{}", segment(user))
}

fn block_path(room: &str) -> String {
    format!("/_synapse/admin/v1/rooms/{}/block", segment(room))
}

impl Driver for Administration {
    fn plan(&self, request: DriverRequest) -> BoxFuture<'_, Result<Vec<StepSpec>, String>> {
        Box::pin(async move {
            let action = Action::parse(&request)?;
            self.preflight(connection(&request)?, &action).await?;
            Ok(vec![StepSpec {
                name: request.action.clone(),
                // Low: each touches one account or room and is what an
                // incident calls for at once. Signing out loses a session,
                // not data the homeserver holds.
                risk: Risk::Low,
                mutation: true,
                compensable: action.compensable(),
            }])
        })
    }

    fn assess(&self, request: DriverRequest) -> BoxFuture<'_, Result<Vec<Finding>, String>> {
        Box::pin(async move {
            let connection = connection(&request)?;
            let answer = self
                .ask(
                    connection,
                    Method::GET,
                    "/_synapse/admin/v2/users?limit=1",
                    None,
                )
                .await;
            Ok(vec![match answer {
                Ok(_) => Finding {
                    code: "administration.available".to_owned(),
                    severity: Severity::Info,
                    summary: "the homeserver accepts the connection's admin credential".to_owned(),
                },
                Err(error) => Finding {
                    code: "administration.unavailable".to_owned(),
                    severity: Severity::Blocker,
                    summary: error.message,
                },
            }])
        })
    }

    fn execute(&self, request: DriverRequest) -> BoxFuture<'_, Result<StepOutput, String>> {
        Box::pin(async move {
            let action = Action::parse(&request)?;
            self.change(connection(&request)?, &action).await?;
            Ok(StepOutput {
                checkpoint: Value::Null,
                evidence: vec![Evidence {
                    name: request.action.clone(),
                    content: json!({
                        "action": request.action,
                        "target": request.params,
                        "confirmed": "read back from the homeserver after the change",
                    }),
                }],
            })
        })
    }

    fn observe(&self, request: DriverRequest) -> BoxFuture<'_, Result<Observation, String>> {
        Box::pin(async move {
            let action = Action::parse(&request)?;
            Ok(if self.in_effect(connection(&request)?, &action).await? {
                Observation::Applied {
                    checkpoint: Value::Null,
                }
            } else {
                Observation::NotApplied
            })
        })
    }

    /// The plan refused a change that was already in effect, so the state
    /// before this step is always the opposite one.
    fn compensate(&self, request: DriverRequest) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let undo = match Action::parse(&request)? {
                Action::Lock { user, wanted } => Action::Lock {
                    user,
                    wanted: !wanted,
                },
                Action::Block { room, wanted } => Action::Block {
                    room,
                    wanted: !wanted,
                },
                Action::SignOut { .. } => {
                    return Err("a signed-out device cannot be signed in again".to_owned());
                }
            };
            self.change(connection(&request)?, &undo).await
        })
    }
}

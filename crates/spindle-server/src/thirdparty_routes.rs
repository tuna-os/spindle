//! Third-party lookup: which remote networks the bridges here reach, and
//! which rooms and users stand for a place or a person on one of them.
//!
//! This server knows none of it. Each answer comes from the application
//! services, asked at the time.

use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{Path, RawQuery, State},
    http::StatusCode,
    routing::get,
};
use futures_util::future::join_all;
use serde_json::{Map, Value};

use crate::AppState;
use crate::appservices::Registration;
use crate::auth::Authenticated;
use crate::errors::MatrixError;
use crate::federation::path_segment;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/_matrix/client/v3/thirdparty/protocols", get(protocols))
        .route(
            "/_matrix/client/v3/thirdparty/protocol/{protocol}",
            get(protocol),
        )
        .route("/_matrix/client/v3/thirdparty/location", get(alias_places))
        .route(
            "/_matrix/client/v3/thirdparty/location/{protocol}",
            get(locations),
        )
        .route("/_matrix/client/v3/thirdparty/user", get(user_identities))
        .route("/_matrix/client/v3/thirdparty/user/{protocol}", get(users))
}

/// `GET /_matrix/client/v3/thirdparty/protocols`
async fn protocols(
    State(state): State<AppState>,
    Authenticated(_identity): Authenticated,
) -> Json<Value> {
    let mut names: Vec<&String> = state
        .appservices
        .all()
        .iter()
        .flat_map(|service| service.protocols.iter().flatten())
        .collect();
    names.sort_unstable();
    names.dedup();
    let answers = join_all(names.into_iter().map(|name| async {
        let metadata = metadata_of(&state, name).await?;
        Some((name.clone(), metadata))
    }))
    .await;
    Json(Value::Object(answers.into_iter().flatten().collect()))
}

/// `GET /_matrix/client/v3/thirdparty/protocol/{protocol}`
async fn protocol(
    State(state): State<AppState>,
    Authenticated(_identity): Authenticated,
    Path(protocol): Path<String>,
) -> Result<Json<Value>, MatrixError> {
    metadata_of(&state, &protocol)
        .await
        .map(Json)
        .ok_or_else(|| not_found("no application service here serves that protocol"))
}

/// `GET /_matrix/client/v3/thirdparty/location/{protocol}`
async fn locations(
    State(state): State<AppState>,
    Authenticated(_identity): Authenticated,
    Path(protocol): Path<String>,
    RawQuery(query): RawQuery,
) -> Result<Json<Value>, MatrixError> {
    let path = format!("location/{}", path_segment(&protocol));
    let asked = speakers(&state, &protocol);
    let found = gather(asked, &path, &fields_of(query.as_deref()), "alias").await;
    batch(found, "no portal room matches those fields")
}

/// `GET /_matrix/client/v3/thirdparty/user/{protocol}`
async fn users(
    State(state): State<AppState>,
    Authenticated(_identity): Authenticated,
    Path(protocol): Path<String>,
    RawQuery(query): RawQuery,
) -> Result<Json<Value>, MatrixError> {
    let path = format!("user/{}", path_segment(&protocol));
    let asked = speakers(&state, &protocol);
    let found = gather(asked, &path, &fields_of(query.as_deref()), "userid").await;
    batch(found, "no user matches those fields")
}

/// `GET /_matrix/client/v3/thirdparty/location?alias=`
async fn alias_places(
    State(state): State<AppState>,
    Authenticated(_identity): Authenticated,
    RawQuery(query): RawQuery,
) -> Result<Json<Value>, MatrixError> {
    let alias = parameter(query.as_deref(), "alias")?;
    // Only the services that claim the alias are asked. The others have
    // nothing to say, and would learn what the user looked up.
    let asked = state
        .appservices
        .all()
        .iter()
        .filter(|service| {
            service
                .namespaces
                .aliases
                .iter()
                .any(|namespace| namespace.matches(&alias))
        })
        .collect();
    let query = encode([("alias", alias.as_str())]);
    let found = gather(asked, "location", &query, "alias").await;
    batch(found, "no application service knows that alias")
}

/// `GET /_matrix/client/v3/thirdparty/user?userid=`
async fn user_identities(
    State(state): State<AppState>,
    Authenticated(_identity): Authenticated,
    RawQuery(query): RawQuery,
) -> Result<Json<Value>, MatrixError> {
    let user = parameter(query.as_deref(), "userid")?;
    let asked = state
        .appservices
        .all()
        .iter()
        .filter(|service| service.may_masquerade_as(&user, &state.config.server.name))
        .collect();
    let query = encode([("userid", user.as_str())]);
    let found = gather(asked, "user", &query, "userid").await;
    batch(found, "no application service knows that user")
}

/// The services that declare `protocol`. The name in the path is the
/// client's, so it reaches a service only when that service declared it.
fn speakers<'a>(state: &'a AppState, protocol: &str) -> Vec<&'a Arc<Registration>> {
    state
        .appservices
        .all()
        .iter()
        .filter(|service| service.speaks(protocol))
        .collect()
}

/// One protocol's metadata. Two services can bridge the same network, each
/// with instances of its own; the first gives the fields and icon, and the
/// instances of all of them are listed.
async fn metadata_of(state: &AppState, protocol: &str) -> Option<Value> {
    let path = format!("protocol/{}", path_segment(protocol));
    let path = path.as_str();
    let answers = join_all(
        speakers(state, protocol)
            .into_iter()
            .map(|service| async move {
                let Value::Object(mut metadata) = service.third_party(path, "").await? else {
                    return None;
                };
                let mut instances = match metadata.remove("instances") {
                    Some(Value::Array(instances)) => instances,
                    _ => Vec::new(),
                };
                instances.retain(Value::is_object);
                for instance in &mut instances {
                    // The homeserver adds this one. A network ID is unique only
                    // within its service, so the service's ID goes in front.
                    let network = instance["network_id"].as_str().unwrap_or_default();
                    instance["instance_id"] = Value::String(format!("{}|{network}", service.id));
                }
                Some((metadata, instances))
            }),
    )
    .await;
    let mut merged: Option<(Map<String, Value>, Vec<Value>)> = None;
    for (metadata, instances) in answers.into_iter().flatten() {
        match &mut merged {
            Some((_, all)) => all.extend(instances),
            None => merged = Some((metadata, instances)),
        }
    }
    let (mut metadata, instances) = merged?;
    metadata.insert("instances".to_owned(), Value::Array(instances));
    Some(Value::Object(metadata))
}

/// What the services answer, in registration order. A result without the
/// members the spec requires is dropped: a client would trip over it.
async fn gather(
    asked: Vec<&Arc<Registration>>,
    path: &str,
    query: &str,
    id_field: &str,
) -> Vec<Value> {
    join_all(
        asked
            .into_iter()
            .map(|service| service.third_party(path, query)),
    )
    .await
    .into_iter()
    .flatten()
    .filter_map(|answer| match answer {
        Value::Array(results) => Some(results),
        _ => None,
    })
    .flatten()
    .filter(|result| {
        result[id_field].is_string()
            && result["protocol"].is_string()
            && result["fields"].is_object()
    })
    .collect()
}

fn batch(found: Vec<Value>, nothing: &str) -> Result<Json<Value>, MatrixError> {
    if found.is_empty() {
        return Err(not_found(nothing));
    }
    Ok(Json(Value::Array(found)))
}

/// The client's query as the service gets it: every field but the access
/// token, which a client may still send in the query and which is not the
/// service's to see.
fn fields_of(query: Option<&str>) -> String {
    encode(
        form_urlencoded::parse(query.unwrap_or_default().as_bytes())
            .filter(|(name, _)| name != "access_token"),
    )
}

fn encode<K: AsRef<str>, V: AsRef<str>>(pairs: impl IntoIterator<Item = (K, V)>) -> String {
    form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish()
}

fn parameter(query: Option<&str>, name: &str) -> Result<String, MatrixError> {
    form_urlencoded::parse(query.unwrap_or_default().as_bytes())
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
        .ok_or_else(|| {
            MatrixError::new(
                StatusCode::BAD_REQUEST,
                "M_MISSING_PARAM",
                format!("{name} is required"),
            )
        })
}

fn not_found(message: &str) -> MatrixError {
    MatrixError::new(StatusCode::NOT_FOUND, "M_NOT_FOUND", message)
}

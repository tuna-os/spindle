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
    let services = state.appservices.all();
    let names = protocol_names(services);
    let answers = join_all(names.into_iter().map(|name| async move {
        let metadata = metadata_of(services, name).await?;
        Some((name.to_owned(), metadata))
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
    metadata_of(state.appservices.all(), &protocol)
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
    let asked = speakers(state.appservices.all(), &protocol);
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
    let asked = speakers(state.appservices.all(), &protocol);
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
    let asked = alias_claimants(state.appservices.all(), &alias);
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
    let asked = user_claimants(state.appservices.all(), &user, &state.config.server.name);
    let query = encode([("userid", user.as_str())]);
    let found = gather(asked, "user", &query, "userid").await;
    batch(found, "no application service knows that user")
}

/// Every protocol a service here declares, sorted, each one once.
fn protocol_names(services: &[Arc<Registration>]) -> Vec<&str> {
    let mut names: Vec<&str> = services
        .iter()
        .flat_map(|service| service.protocols.iter().flatten())
        .map(String::as_str)
        .collect();
    names.sort_unstable();
    names.dedup();
    names
}

/// The services that declare `protocol`. The name in the path is the
/// client's, so it reaches a service only when that service declared it.
fn speakers<'a>(services: &'a [Arc<Registration>], protocol: &str) -> Vec<&'a Arc<Registration>> {
    services
        .iter()
        .filter(|service| service.speaks(protocol))
        .collect()
}

/// The services to ask about `alias`.
fn alias_claimants<'a>(
    services: &'a [Arc<Registration>],
    alias: &str,
) -> Vec<&'a Arc<Registration>> {
    // Only the services that claim the alias are asked. The others have
    // nothing to say, and would learn what the user looked up.
    services
        .iter()
        .filter(|service| {
            service
                .namespaces
                .aliases
                .iter()
                .any(|namespace| namespace.matches(alias))
        })
        .collect()
}

/// The services to ask about `user`: those that may act as that user, for
/// the same reason as in [`alias_claimants`].
fn user_claimants<'a>(
    services: &'a [Arc<Registration>],
    user: &str,
    server_name: &str,
) -> Vec<&'a Arc<Registration>> {
    services
        .iter()
        .filter(|service| service.may_masquerade_as(user, server_name))
        .collect()
}

/// One service's metadata for a protocol, and the instances taken out of it.
type ServiceMetadata = (Map<String, Value>, Vec<Value>);

/// One protocol's metadata, from every service that declares it.
async fn metadata_of(services: &[Arc<Registration>], protocol: &str) -> Option<Value> {
    let path = format!("protocol/{}", path_segment(protocol));
    let path = path.as_str();
    let answers = join_all(
        speakers(services, protocol)
            .into_iter()
            .map(|service| async move {
                service_metadata(&service.id, service.third_party(path, "").await?)
            }),
    )
    .await;
    merge_metadata(answers.into_iter().flatten())
}

/// What the service `service_id` answered, or `None` when it is no object.
fn service_metadata(service_id: &str, answer: Value) -> Option<ServiceMetadata> {
    let Value::Object(mut metadata) = answer else {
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
        instance["instance_id"] = Value::String(format!("{service_id}|{network}"));
    }
    Some((metadata, instances))
}

/// Two services can bridge the same network, each with instances of its
/// own; the first gives the fields and icon, and the instances of all of
/// them are listed.
fn merge_metadata(answers: impl IntoIterator<Item = ServiceMetadata>) -> Option<Value> {
    let mut answers = answers.into_iter();
    let (mut metadata, mut instances) = answers.next()?;
    instances.extend(answers.flat_map(|(_, more)| more));
    metadata.insert("instances".to_owned(), Value::Array(instances));
    Some(Value::Object(metadata))
}

/// What the services answer, in registration order.
async fn gather(
    asked: Vec<&Arc<Registration>>,
    path: &str,
    query: &str,
    id_field: &str,
) -> Vec<Value> {
    let answers = join_all(
        asked
            .into_iter()
            .map(|service| service.third_party(path, query)),
    )
    .await;
    complete_results(answers.into_iter().flatten(), id_field)
}

/// The results in the services' answers. A result without the members the
/// spec requires is dropped: a client would trip over it.
fn complete_results(answers: impl IntoIterator<Item = Value>, id_field: &str) -> Vec<Value> {
    answers
        .into_iter()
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

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::appservices::Appservices;

    const SERVER: &str = "example.org";

    /// Two IRC bridges, one of which also speaks gitter, and a bot that
    /// declares no protocol.
    fn services() -> Appservices {
        let dir = tempfile::TempDir::new().unwrap();
        let paths: Vec<String> = [
            ("one", "protocols: [irc, gitter]"),
            ("two", "protocols: [irc]"),
            ("bot", ""),
        ]
        .into_iter()
        .map(|(id, protocols)| {
            let path = dir.path().join(format!("{id}.yaml"));
            let yaml = format!(
                "id: {id}\n\
                 url: ~\n\
                 as_token: as_{id}\n\
                 hs_token: hs_{id}\n\
                 sender_localpart: {id}\n\
                 namespaces:\n\
                 \x20 users:\n\
                 \x20   - regex: '@{id}_.*:example\\.org'\n\
                 \x20 aliases:\n\
                 \x20   - regex: '#{id}_.*:example\\.org'\n\
                 {protocols}\n"
            );
            std::fs::write(&path, yaml).unwrap();
            path.display().to_string()
        })
        .collect();
        Appservices::load(&paths).unwrap()
    }

    fn ids(asked: Vec<&Arc<Registration>>) -> Vec<&str> {
        asked
            .into_iter()
            .map(|service| service.id.as_str())
            .collect()
    }

    #[track_caller]
    fn assert_refused<T: std::fmt::Debug>(
        result: Result<T, MatrixError>,
        status: StatusCode,
        errcode: &str,
        message: &str,
    ) {
        let error = result.unwrap_err();
        assert_eq!(error.status, status);
        assert_eq!(error.errcode, errcode);
        assert_eq!(error.error, message);
    }

    #[test]
    fn protocol_names_are_sorted_and_listed_once() {
        let services = services();
        assert_eq!(protocol_names(services.all()), ["gitter", "irc"]);
        // The bot alone, which declares none.
        assert!(protocol_names(&services.all()[2..]).is_empty());
        assert!(protocol_names(&[]).is_empty());
    }

    #[test]
    fn only_the_services_that_declare_a_protocol_speak_it() {
        let services = services();
        assert_eq!(ids(speakers(services.all(), "irc")), ["one", "two"]);
        assert_eq!(ids(speakers(services.all(), "gitter")), ["one"]);
        assert!(speakers(services.all(), "slack").is_empty());
    }

    #[test]
    fn an_alias_selects_only_the_services_that_claim_it() {
        let services = services();
        let asked = |alias| ids(alias_claimants(services.all(), alias));
        assert_eq!(asked("#two_rust:example.org"), ["two"]);
        assert!(asked("#lobby:example.org").is_empty());
        // The user namespace does not claim an alias.
        assert!(asked("@two_rust:example.org").is_empty());
    }

    #[test]
    fn a_user_selects_only_the_services_that_may_act_as_them() {
        let services = services();
        let asked = |user| ids(user_claimants(services.all(), user, SERVER));
        assert_eq!(asked("@two_ann:example.org"), ["two"]);
        assert!(asked("@ann:example.org").is_empty());
        // The sender is outside the namespace and still the service's own,
        // on this server only.
        assert_eq!(asked("@bot:example.org"), ["bot"]);
        assert!(asked("@bot:elsewhere.example").is_empty());
    }

    #[test]
    fn instances_get_an_id_that_starts_with_the_service() {
        let (metadata, instances) = service_metadata(
            "one",
            json!({
                "icon": "mxc://example.org/irc",
                "instances": [
                    {"network_id": "libera", "desc": "Libera"},
                    "not an instance",
                    {"desc": "no network"},
                ],
            }),
        )
        .unwrap();
        assert_eq!(
            Value::Object(metadata),
            json!({"icon": "mxc://example.org/irc"})
        );
        assert_eq!(
            instances,
            [
                json!({"network_id": "libera", "desc": "Libera", "instance_id": "one|libera"}),
                json!({"desc": "no network", "instance_id": "one|"}),
            ]
        );
    }

    #[test]
    fn metadata_without_an_instance_list_has_no_instances() {
        for answer in [json!({}), json!({"instances": "libera"})] {
            let (metadata, instances) = service_metadata("one", answer).unwrap();
            assert!(metadata.is_empty());
            assert!(instances.is_empty());
        }
    }

    #[test]
    fn an_answer_that_is_no_object_is_no_metadata() {
        for answer in [Value::Null, json!([]), json!("irc")] {
            assert!(service_metadata("one", answer).is_none());
        }
    }

    #[test]
    fn the_first_service_gives_the_fields_and_all_give_instances() {
        let answer = |id: &str, icon: &str| {
            let instances = json!([{"network_id": "a"}, {"network_id": "b"}]);
            service_metadata(id, json!({"icon": icon, "instances": instances})).unwrap()
        };
        let merged = merge_metadata([answer("two", "first"), answer("one", "second")]).unwrap();
        assert_eq!(
            merged,
            json!({
                "icon": "first",
                "instances": [
                    {"network_id": "a", "instance_id": "two|a"},
                    {"network_id": "b", "instance_id": "two|b"},
                    {"network_id": "a", "instance_id": "one|a"},
                    {"network_id": "b", "instance_id": "one|b"},
                ],
            })
        );
    }

    #[test]
    fn merging_no_answers_gives_nothing() {
        assert!(merge_metadata([]).is_none());
        // One answer with no instances still lists them, as empty.
        let only = service_metadata("one", json!({})).unwrap();
        assert_eq!(merge_metadata([only]), Some(json!({"instances": []})));
    }

    #[test]
    fn results_keep_their_order_and_incomplete_ones_are_dropped() {
        let result = |alias: &str| json!({"alias": alias, "protocol": "irc", "fields": {}});
        let found = complete_results(
            [
                json!([
                    result("#b:example.org"),
                    {"protocol": "irc", "fields": {}},
                    {"alias": 1, "protocol": "irc", "fields": {}},
                    {"alias": "#x:example.org", "fields": {}},
                    {"alias": "#x:example.org", "protocol": 1, "fields": {}},
                    {"alias": "#x:example.org", "protocol": "irc"},
                    {"alias": "#x:example.org", "protocol": "irc", "fields": []},
                    {"userid": "@x:example.org", "protocol": "irc", "fields": {}},
                    "not a result",
                ]),
                // A whole answer that is no list, although it reads as a result.
                result("#x:example.org"),
                json!([result("#a:example.org")]),
            ],
            "alias",
        );
        assert_eq!(found, [result("#b:example.org"), result("#a:example.org")]);
    }

    #[test]
    fn the_id_field_is_the_one_the_caller_names() {
        let user = json!({"userid": "@x:example.org", "protocol": "irc", "fields": {}});
        let answer = json!([user]);
        assert_eq!(complete_results([answer.clone()], "userid"), [user]);
        assert!(complete_results([answer], "alias").is_empty());
    }

    #[test]
    fn the_services_get_the_fields_without_the_access_token() {
        assert_eq!(
            fields_of(Some(
                "channel=%23rust%26go&access_token=secret&network=libera"
            )),
            "channel=%23rust%26go&network=libera"
        );
        assert_eq!(fields_of(None), "");
    }

    #[test]
    fn a_missing_parameter_is_refused() {
        assert_eq!(
            parameter(Some("a=b&alias=%23x%3Aexample.org"), "alias").unwrap(),
            "#x:example.org"
        );
        for query in [None, Some("userid=x")] {
            assert_refused(
                parameter(query, "alias"),
                StatusCode::BAD_REQUEST,
                "M_MISSING_PARAM",
                "alias is required",
            );
        }
    }

    #[test]
    fn an_empty_batch_is_not_found() {
        assert_eq!(batch(vec![json!(1)], "nothing").unwrap().0, json!([1]));
        assert_refused(
            batch(Vec::new(), "nothing"),
            StatusCode::NOT_FOUND,
            "M_NOT_FOUND",
            "nothing",
        );
    }
}

//! Synapse's federation admin API: `GET /federation/destinations`, one
//! destination, the rooms shared with it, and `reset_connection`.
//!
//! Element Admin's Federation page reads these. Synapse answers from its
//! `destinations` table, which names every server it has ever sent to.
//! This server has no such table; the set it reports is every server it
//! shares a room with, every server with deliveries waiting in the
//! outbox, and every server the outbox has tried since this process
//! started. The retry columns come from the outbox loop
//! (`Federation::delivery_health`), so they say how delivery stands now.
//! A destination that was failing when the process stopped is reported,
//! and waited on, as failing after it starts: the outbox keeps its backoff
//! in the store (#801).

use std::collections::{BTreeMap, BTreeSet};

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};
use spindle_core::keys;
use spindle_store::ReadView;

use crate::AppState;
use crate::admin::AdminActor;
use crate::errors::MatrixError;
use crate::federation::DeliveryHealth;
use crate::user_ids::server_of;

pub fn routes() -> Router<AppState> {
    let group = |prefix: &str| {
        Router::new()
            .route(
                &format!("{prefix}/federation/destinations"),
                get(list_destinations),
            )
            .route(
                &format!("{prefix}/federation/destinations/{{destination}}"),
                get(get_destination),
            )
            .route(
                &format!("{prefix}/federation/destinations/{{destination}}/rooms"),
                get(destination_rooms),
            )
            .route(
                &format!("{prefix}/federation/destinations/{{destination}}/reset_connection"),
                post(reset_connection),
            )
            // Spindle's own (Synapse has no server-wide deny list), but
            // served under both prefixes like the rest of the admin API.
            .route(
                &format!("{prefix}/federation/deny"),
                get(get_deny).put(put_deny),
            )
    };
    group("/_synapse/admin/v1").merge(group("/_spindle/admin/v1"))
}

/// Every remote server this server shares a room with, and the rooms.
fn shared_rooms(
    state: &AppState,
    actor: &AdminActor,
) -> Result<BTreeMap<String, BTreeSet<String>>, MatrixError> {
    let ours = state.config.server.name.as_str();
    let mut shared: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for room_id in state
        .rooms
        .admin(actor)
        .all_room_ids()
        .map_err(|error| MatrixError::internal(&error.to_string()))?
    {
        let Ok(members) = state.rooms.joined_member_ids(&room_id) else {
            continue;
        };
        for server in members.iter().filter_map(|user| server_of(user)) {
            if server != ours {
                shared
                    .entry(server.to_owned())
                    .or_default()
                    .insert(room_id.clone());
            }
        }
    }
    Ok(shared)
}

/// Every destination this server knows, with how delivery to it stands.
fn known_destinations(
    state: &AppState,
    actor: &AdminActor,
) -> Result<BTreeMap<String, DeliveryHealth>, MatrixError> {
    let mut known: BTreeMap<String, DeliveryHealth> = shared_rooms(state, actor)?
        .into_keys()
        .map(|server| (server, DeliveryHealth::default()))
        .collect();
    // Visited rather than collected: a destination that has been down a
    // while can have thousands of PDUs queued, and only the keys matter.
    ReadView::visit_prefix(
        state.store.as_ref(),
        &keys::federation_outbox_all(),
        &mut |key, _| {
            if let Some(destination) = keys::federation_outbox_destination(key) {
                known.entry(destination).or_default();
            }
            Ok(())
        },
    )
    .map_err(|error| MatrixError::internal(&error.to_string()))?;
    known.extend(state.federation.delivery_health());
    known.remove(&state.config.server.name);
    Ok(known)
}

fn destination_json(destination: &str, health: &DeliveryHealth) -> Value {
    json!({
        "destination": destination,
        "retry_last_ts": health.retry_last_ts,
        "retry_interval": health.retry_interval,
        "failure_ts": health.failure_ts,
        "last_successful_stream_ordering": health.last_successful_stream_ordering,
    })
}

fn invalid(message: impl Into<String>) -> MatrixError {
    MatrixError::new(StatusCode::BAD_REQUEST, "M_INVALID_PARAM", message)
}

fn unknown_destination() -> MatrixError {
    MatrixError::new(StatusCode::NOT_FOUND, "M_NOT_FOUND", "Unknown destination")
}

/// Synapse's paging parameters: `from` an offset, `limit` the page size,
/// `dir` the direction.
#[derive(Deserialize)]
struct PageQuery {
    from: Option<String>,
    limit: Option<i64>,
    order_by: Option<String>,
    dir: Option<String>,
    destination: Option<String>,
}

fn page_bounds(query: &PageQuery) -> Result<(usize, usize), MatrixError> {
    let from = match query.from.as_deref() {
        None => 0,
        Some(from) => from.parse::<usize>().map_err(|_| {
            invalid("Query parameter from must be a string representing a positive integer.")
        })?,
    };
    let limit = query.limit.unwrap_or(100);
    let limit = usize::try_from(limit)
        .map_err(|_| invalid("Query parameter limit must be a positive integer."))?;
    Ok((from, limit))
}

fn ascending(dir: Option<&str>) -> Result<bool, MatrixError> {
    match dir.unwrap_or("f") {
        "f" => Ok(true),
        "b" => Ok(false),
        other => Err(invalid(format!("Unknown direction: {other}"))),
    }
}

/// The destinations whose name contains `needle`, ignoring case.
fn matching_destinations(
    known: BTreeMap<String, DeliveryHealth>,
    needle: Option<&str>,
) -> Vec<(String, DeliveryHealth)> {
    let needle = needle.map(str::to_lowercase);
    known
        .into_iter()
        .filter(|(destination, _)| {
            needle
                .as_deref()
                .is_none_or(|needle| destination.to_lowercase().contains(needle))
        })
        .collect()
}

/// Synapse's orderings, ties broken by name; a null sorts as the
/// smallest value, so it comes first ascending and last descending.
fn order_destinations(
    rows: &mut [(String, DeliveryHealth)],
    order_by: Option<&str>,
    forward: bool,
) -> Result<(), MatrixError> {
    let order = order_by.unwrap_or("destination");
    let key = |health: &DeliveryHealth| -> Option<u64> {
        match order {
            "retry_last_ts" => Some(health.retry_last_ts),
            "retry_interval" => Some(health.retry_interval),
            "failure_ts" => health.failure_ts,
            "last_successful_stream_ordering" => health.last_successful_stream_ordering,
            _ => None,
        }
    };
    match order {
        "destination" => rows.sort_by(|a, b| a.0.cmp(&b.0)),
        "retry_last_ts" | "retry_interval" | "failure_ts" | "last_successful_stream_ordering" => {
            rows.sort_by(|a, b| key(&a.1).cmp(&key(&b.1)).then_with(|| a.0.cmp(&b.0)));
        }
        other => return Err(invalid(format!("Unknown value for order_by: {other}"))),
    }
    if !forward {
        rows.reverse();
    }
    Ok(())
}

/// One page of the listing, with the count of all matching destinations.
fn destinations_page(rows: &[(String, DeliveryHealth)], from: usize, limit: usize) -> Value {
    let total = rows.len();
    let page: Vec<Value> = rows
        .iter()
        .skip(from)
        .take(limit)
        .map(|(destination, health)| destination_json(destination, health))
        .collect();
    let next = from + page.len();
    let mut body = json!({ "destinations": page, "total": total });
    if next < total && limit > 0 {
        body["next_token"] = json!(next.to_string());
    }
    body
}

/// `GET /federation/destinations?from&limit&order_by&dir&destination`
async fn list_destinations(
    State(state): State<AppState>,
    actor: AdminActor,
    Query(query): Query<PageQuery>,
) -> Result<Json<Value>, MatrixError> {
    let (from, limit) = page_bounds(&query)?;
    let forward = ascending(query.dir.as_deref())?;
    let mut rows = matching_destinations(
        known_destinations(&state, &actor)?,
        query.destination.as_deref(),
    );
    order_destinations(&mut rows, query.order_by.as_deref(), forward)?;
    Ok(Json(destinations_page(&rows, from, limit)))
}

/// `GET /federation/destinations/{destination}`
async fn get_destination(
    State(state): State<AppState>,
    actor: AdminActor,
    Path(destination): Path<String>,
) -> Result<Json<Value>, MatrixError> {
    let known = known_destinations(&state, &actor)?;
    let health = known.get(&destination).ok_or_else(unknown_destination)?;
    Ok(Json(destination_json(&destination, health)))
}

/// `GET /federation/destinations/{destination}/rooms?from&limit&dir`
///
/// The rooms this server shares with the destination. Synapse also gives
/// each one the stream position last sent there; this server's outbox
/// does not record that per room, so it is `null`.
async fn destination_rooms(
    State(state): State<AppState>,
    actor: AdminActor,
    Path(destination): Path<String>,
    Query(query): Query<PageQuery>,
) -> Result<Json<Value>, MatrixError> {
    let (from, limit) = page_bounds(&query)?;
    let forward = ascending(query.dir.as_deref())?;
    if !known_destinations(&state, &actor)?.contains_key(&destination) {
        return Err(unknown_destination());
    }
    let mut rooms: Vec<String> = shared_rooms(&state, &actor)?
        .remove(&destination)
        .unwrap_or_default()
        .into_iter()
        .collect();
    if !forward {
        rooms.reverse();
    }
    let total = rooms.len();
    let page: Vec<Value> = rooms
        .iter()
        .skip(from)
        .take(limit)
        .map(|room_id| json!({ "room_id": room_id, "stream_ordering": null }))
        .collect();
    let mut body = json!({ "rooms": page, "total": total });
    if from + page.len() < total && limit > 0 {
        body["next_token"] = json!((from + page.len()).to_string());
    }
    Ok(Json(body))
}

/// `POST /federation/destinations/{destination}/reset_connection`
///
/// Clear the destination's backoff so the outbox tries it on its next
/// pass. As in Synapse, a destination that is not backing off has nothing
/// to reset, and that is a 400.
async fn reset_connection(
    State(state): State<AppState>,
    actor: AdminActor,
    Path(destination): Path<String>,
) -> Result<Json<Value>, MatrixError> {
    let known = known_destinations(&state, &actor)?;
    let health = known.get(&destination).ok_or_else(unknown_destination)?;
    if health.retry_last_ts == 0 {
        return Err(MatrixError::new(
            StatusCode::BAD_REQUEST,
            "M_UNKNOWN",
            "The retry timing does not need to be reset for this destination.",
        ));
    }
    state.federation.reset_delivery(&destination);
    crate::admin::audit(
        &state,
        &actor.identity().user_id,
        "reset_connection",
        &destination,
        &json!({}),
    )?;
    Ok(Json(json!({})))
}

/// `GET /_spindle/admin/v1/federation/deny`: the deny list from the file
/// and the one the admin API holds.
async fn get_deny(State(state): State<AppState>, _actor: AdminActor) -> Json<Value> {
    Json(json!({
        "configured": state.federation.configured_deny(),
        "deny": state.federation.added_deny(),
    }))
}

#[derive(Deserialize)]
struct DenyBody {
    deny: Vec<String>,
}

/// `PUT /_spindle/admin/v1/federation/deny`: replace the admin API's deny
/// list. It applies to the next request, and the audit log records what
/// was added and removed.
async fn put_deny(
    State(state): State<AppState>,
    actor: AdminActor,
    Json(body): Json<DenyBody>,
) -> Result<Json<Value>, MatrixError> {
    let mut list: Vec<String> = Vec::new();
    for pattern in body.deny {
        let pattern = pattern.trim().to_ascii_lowercase();
        if pattern.is_empty() || pattern.len() > 255 || pattern.contains(char::is_whitespace) {
            return Err(invalid(format!("{pattern:?} is not a server name pattern")));
        }
        if !list.contains(&pattern) {
            list.push(pattern);
        }
    }
    // A pattern that matches this server would cut it off from its own
    // key requests and tests; refuse it rather than lock the operator out.
    if crate::server_acl::matches_any(&list, &state.config.server.name) {
        return Err(invalid(
            "The deny list must not match this server's own name",
        ));
    }
    // The replaced list comes back from the replace itself, read under
    // its write guard, so the audit diff is against the list that was
    // actually in force, not one a concurrent replace already changed.
    let before = state
        .federation
        .set_added_deny(list.clone())
        .map_err(|error| MatrixError::internal(&error.to_string()))?;
    let added: Vec<&String> = list.iter().filter(|p| !before.contains(p)).collect();
    let removed: Vec<&String> = before.iter().filter(|p| !list.contains(p)).collect();
    crate::admin::audit(
        &state,
        &actor.identity().user_id,
        "set_federation_deny",
        "federation",
        &json!({ "added": added, "removed": removed }),
    )?;
    Ok(Json(json!({ "deny": list })))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refusal<T: std::fmt::Debug>(result: Result<T, MatrixError>) -> (StatusCode, String, String) {
        let error = result.expect_err("refused");
        (error.status, error.errcode.to_string(), error.error)
    }

    fn refused(message: &str) -> (StatusCode, String, String) {
        (
            StatusCode::BAD_REQUEST,
            "M_INVALID_PARAM".to_owned(),
            message.to_owned(),
        )
    }

    fn query(from: Option<&str>, limit: Option<i64>) -> PageQuery {
        PageQuery {
            from: from.map(str::to_owned),
            limit,
            order_by: None,
            dir: None,
            destination: None,
        }
    }

    fn health(number: u64, optional: Option<u64>) -> DeliveryHealth {
        DeliveryHealth {
            retry_last_ts: number,
            retry_interval: number,
            failure_ts: optional,
            last_successful_stream_ordering: optional,
            ..DeliveryHealth::default()
        }
    }

    fn rows() -> Vec<(String, DeliveryHealth)> {
        vec![
            ("c.example".to_owned(), health(1, Some(5))),
            ("a.example".to_owned(), health(2, None)),
            ("d.example".to_owned(), health(1, None)),
            ("b.example".to_owned(), health(0, Some(3))),
        ]
    }

    fn initials<'a>(names: impl Iterator<Item = &'a str>) -> String {
        names.filter_map(|name| name.chars().next()).collect()
    }

    fn ordered(order_by: Option<&str>, forward: bool) -> String {
        let mut rows = rows();
        order_destinations(&mut rows, order_by, forward).unwrap();
        initials(rows.iter().map(|row| row.0.as_str()))
    }

    #[test]
    fn page_parameters() {
        assert_eq!(page_bounds(&query(None, None)).unwrap(), (0, 100));
        assert_eq!(page_bounds(&query(Some("2"), Some(0))).unwrap(), (2, 0));
        for from in ["-1", "x", ""] {
            assert_eq!(
                refusal(page_bounds(&query(Some(from), Some(-1)))),
                refused("Query parameter from must be a string representing a positive integer.")
            );
        }
        assert_eq!(
            refusal(page_bounds(&query(None, Some(-1)))),
            refused("Query parameter limit must be a positive integer.")
        );
    }

    #[test]
    fn directions() {
        assert!(ascending(None).unwrap());
        assert!(ascending(Some("f")).unwrap());
        assert!(!ascending(Some("b")).unwrap());
        assert_eq!(
            refusal(ascending(Some("x"))),
            refused("Unknown direction: x")
        );
    }

    #[test]
    fn name_filter_ignores_case() {
        let names = |needle| {
            let known = ["Alpha.Example", "beta.example", "gamma.test"]
                .map(|name| (name.to_owned(), DeliveryHealth::default()));
            matching_destinations(BTreeMap::from(known), needle)
                .into_iter()
                .map(|row| row.0)
                .collect::<Vec<_>>()
        };
        assert_eq!(names(None).len(), 3);
        assert_eq!(names(Some("EXAMPLE")), ["Alpha.Example", "beta.example"]);
        assert_eq!(names(Some("alpha")), ["Alpha.Example"]);
        assert!(names(Some("delta")).is_empty());
    }

    #[test]
    fn ordering_tie_break_and_direction() {
        assert_eq!(ordered(None, true), "abcd");
        assert_eq!(ordered(Some("destination"), false), "dcba");
        for order in ["retry_last_ts", "retry_interval"] {
            assert_eq!(ordered(Some(order), true), "bcda");
            assert_eq!(ordered(Some(order), false), "adcb");
        }
        // A null sorts as the smallest value.
        for order in ["failure_ts", "last_successful_stream_ordering"] {
            assert_eq!(ordered(Some(order), true), "adbc");
            assert_eq!(ordered(Some(order), false), "cbda");
        }
        assert_eq!(
            refusal(order_destinations(&mut rows(), Some("name"), true)),
            refused("Unknown value for order_by: name")
        );
    }

    #[test]
    fn page_boundaries() {
        let page = |from, limit| {
            let body = destinations_page(&rows(), from, limit);
            assert_eq!(body["total"], 4);
            let names = body["destinations"].as_array().unwrap().iter();
            (
                initials(names.filter_map(|row| row["destination"].as_str())),
                body.get("next_token").cloned(),
            )
        };
        assert_eq!(page(0, 2), ("ca".to_owned(), Some(json!("2"))));
        assert_eq!(page(2, 2), ("db".to_owned(), None));
        assert_eq!(page(3, 9), ("b".to_owned(), None));
        assert_eq!(page(4, 2), (String::new(), None));
        assert_eq!(page(9, 2), (String::new(), None));
        assert_eq!(page(0, 0), (String::new(), None));
    }
}

//! Moderation and reporting endpoints.
//!
//! User-facing report endpoints for rooms, users, and events.
//! Reports are filed for operator review via the admin API.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::auth::Authenticated;
use crate::errors::MatrixError;
use crate::routes::{internal, localpart_of, may_read_room};
use crate::{AppState, accounts::Accounts};
use spindle_store::Store;

/// The longest reason a report carries. A reason is a sentence or two
/// for an operator; anything longer is data looking for a store, and
/// the report row is not one.
const MAX_REASON_BYTES: usize = 2000;

/// Bound the reason of a report. Pure, so a test needs no `AppState`.
fn check_reason(reason: Option<&str>) -> Result<(), MatrixError> {
    if reason.is_some_and(|reason| reason.len() > MAX_REASON_BYTES) {
        return Err(MatrixError::bad_json(format!(
            "reason must be at most {MAX_REASON_BYTES} bytes"
        )));
    }
    Ok(())
}

/// The spec's range for an event report's score. It is signed: a score
/// runs from -100 (worst) to 0, so a positive number is a caller who has
/// misread the API rather than one paying a compliment.
fn check_score(score: Option<i64>) -> Result<(), MatrixError> {
    if let Some(score) = score
        && !(-100..=0).contains(&score)
    {
        return Err(MatrixError::bad_json(format!(
            "score must be between -100 and 0, not {score}"
        )));
    }
    Ok(())
}

/// Whether `user_id` names an existing account on this server. It takes
/// the account store, not `AppState`, so a test needs only a store.
fn is_local_account<S: Store>(
    accounts: &Accounts<'_, S>,
    server_name: &str,
    user_id: &str,
) -> Result<bool, MatrixError> {
    Ok(user_id.ends_with(&format!(":{server_name}"))
        && accounts
            .account(&localpart_of(user_id))
            .map_err(|error| internal(&error))?
            .is_some())
}

/// Spend the reporter's report budget and bound the reason, before any
/// of the three report routes files anything.
fn limit_report(state: &AppState, reporter: &str, reason: Option<&str>) -> Result<(), MatrixError> {
    check_reason(reason)?;
    crate::ratelimit::limit_write(state, crate::ratelimit::Budget::Report, reporter)
}

/// `POST /_matrix/client/v3/rooms/{room_id}/report`
///
/// A user tells the server's operators that a room is a problem.
/// The report is filed for operator review via the admin API.
async fn report_room(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    Path(room_id): Path<String>,
    Json(request): Json<ReasonOnly>,
) -> Result<Json<Value>, MatrixError> {
    // Deliberately open to strangers. A report is how somebody *outside*
    // a room tells the admins about it (spec v1.13 says a reporter need
    // not be joined), so the caller's own view of the room is not the
    // gate here. What is checked is that the room exists at all: a
    // member already knows that, and a stranger learns nothing more from
    // the 404 than they would from a join attempt.
    limit_report(&state, &identity.user_id, request.reason.as_deref())?;
    if may_read_room(&state, &identity.user_id, &room_id).is_err() {
        // A stranger: still allowed to report, but only a room that exists.
        if state.rooms.summary(&room_id).is_err() {
            return Err(MatrixError::new(
                StatusCode::NOT_FOUND,
                "M_NOT_FOUND",
                "no such room",
            ));
        }
    }
    let report_id = crate::admin::file_report(
        &state,
        &identity.user_id,
        Some(&room_id),
        None,
        None,
        request.reason.as_deref(),
        None,
    )?;
    // The audit row names the report; the reason lives on the report
    // itself, so it is kept once, not twice.
    crate::admin::audit(
        &state,
        &identity.user_id,
        "report",
        &room_id,
        &json!({ "room_id": room_id, "report_id": report_id }),
    )?;
    Ok(Json(json!({})))
}

/// `POST /_matrix/client/v3/users/{userId}/report` (spec v1.14)
///
/// A report about a user. Only a local user can be reported here: a
/// report about somebody else's user belongs to their server, and this
/// one has nothing to act on. An unknown local user is a 404.
async fn report_user(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    Path(user_id): Path<String>,
    Json(request): Json<ReasonOnly>,
) -> Result<Json<Value>, MatrixError> {
    let accounts = Accounts::new(state.store.as_ref(), &state.config.server.name);
    if !is_local_account(&accounts, &state.config.server.name, &user_id)? {
        return Err(MatrixError::new(
            StatusCode::NOT_FOUND,
            "M_NOT_FOUND",
            "no such user here",
        ));
    }
    limit_report(&state, &identity.user_id, request.reason.as_deref())?;
    let report_id = crate::admin::file_report(
        &state,
        &identity.user_id,
        None,
        None,
        Some(&user_id),
        request.reason.as_deref(),
        None,
    )?;
    crate::admin::audit(
        &state,
        &identity.user_id,
        "report",
        &user_id,
        &json!({ "user_id": user_id, "report_id": report_id }),
    )?;
    Ok(Json(json!({})))
}

/// `POST /_matrix/client/v3/rooms/{room_id}/report/{event_id}`
///
/// A user tells the server's operators that an event is a problem. The
/// report is filed where the admin API's `/event_reports` reads it, by
/// an id an operator can quote, and a line goes into the audit log too,
/// which is the feed an operator already reads -- a report stored
/// somewhere nobody looks is not a moderation feature, it is the
/// appearance of one.
///
/// **404 covers both "no such event" and "you cannot see it", deliberately
/// and per the spec.** Distinguishing them would turn this endpoint into an
/// oracle for whether a given event ID exists in a room the caller is not
/// in, which is exactly the thing a reporting endpoint must not become.
async fn report_event(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    Path((room_id, event_id)): Path<(String, String)>,
    Json(request): Json<ReportRequest>,
) -> Result<Json<Value>, MatrixError> {
    check_score(request.score)?;
    limit_report(&state, &identity.user_id, request.reason.as_deref())?;
    let not_found = || MatrixError::new(StatusCode::NOT_FOUND, "M_NOT_FOUND", "no such event");
    if may_read_room(&state, &identity.user_id, &room_id).is_err() {
        return Err(not_found());
    }
    let event = state
        .rooms
        .event(&room_id, &event_id)
        .map_err(|_| not_found())?;

    let report_id = crate::admin::file_event_report(
        &state,
        &identity.user_id,
        &room_id,
        &event_id,
        event["sender"].as_str(),
        request.reason.as_deref(),
        request.score,
    )?;
    crate::admin::audit(
        &state,
        &identity.user_id,
        "report",
        &event_id,
        &json!({
            "room_id": room_id,
            "score": request.score,
            "report_id": report_id,
        }),
    )?;
    Ok(Json(json!({})))
}

/// Moderation reporting routes.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/_matrix/client/v3/rooms/{room_id}/report",
            post(report_room),
        )
        .route(
            "/_matrix/client/v3/users/{user_id}/report",
            post(report_user),
        )
        .route(
            "/_matrix/client/v3/rooms/{room_id}/report/{event_id}",
            post(report_event),
        )
}

#[derive(Debug, Deserialize, Serialize)]
struct ReasonOnly {
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ReportRequest {
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    score: Option<i64>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use spindle_store::FjallStore;

    #[test]
    fn reason_is_bounded() {
        assert!(check_reason(None).is_ok());
        assert!(check_reason(Some(&"a".repeat(MAX_REASON_BYTES))).is_ok());
        assert!(check_reason(Some(&"a".repeat(MAX_REASON_BYTES + 1))).is_err());
    }

    #[test]
    fn score_is_between_minus_100_and_0() {
        for ok in [None, Some(-100), Some(-1), Some(0)] {
            assert!(check_score(ok).is_ok(), "{ok:?}");
        }
        for bad in [Some(1), Some(-101)] {
            assert!(check_score(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn local_account_check_needs_only_a_store() {
        let dir = tempfile::tempdir().unwrap();
        let store = FjallStore::open(dir.path()).unwrap();
        let accounts = Accounts::new(&store, "example.org");
        // No account exists yet, so nothing is local.
        assert!(!is_local_account(&accounts, "example.org", "@alice:example.org").unwrap());
        assert!(!is_local_account(&accounts, "example.org", "@alice:other.example").unwrap());
    }
}

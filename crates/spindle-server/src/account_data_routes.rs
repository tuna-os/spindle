//! Per-user data that is not in any room's log: account data, room tags and
//! sync filters.

use crate::AppState;
use crate::account_data::AccountData;
use crate::auth::Authenticated;
use crate::errors::MatrixError;
use crate::filters::{Filter, Filters};
use crate::routes::{account_data_error, limit_exceeded};
use axum::{Json, Router, extract::State, http::StatusCode, routing::get, routing::post};
use serde_json::{Value, json};

/// Account data, tags and filters.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/_matrix/client/v3/user/{user_id}/account_data/{event_type}",
            get(get_account_data).put(set_account_data),
        )
        .route(
            "/_matrix/client/v3/user/{user_id}/rooms/{room_id}/account_data/{event_type}",
            get(get_room_account_data).put(set_room_account_data),
        )
        // Tags are not their own storage: the spec models them as the `m.tag`
        // room account-data event, and these endpoints are views over it.
        // That is what makes them appear in /sync's per-room account data
        // with no extra wiring -- there is only one value to keep true.
        .route(
            "/_matrix/client/v3/user/{user_id}/rooms/{room_id}/tags",
            get(get_tags),
        )
        .route(
            "/_matrix/client/v3/user/{user_id}/rooms/{room_id}/tags/{tag}",
            axum::routing::put(set_tag).delete(delete_tag),
        )
        .route(
            "/_matrix/client/v3/user/{user_id}/filter",
            post(create_filter),
        )
        .route(
            "/_matrix/client/v3/user/{user_id}/filter/{filter_id}",
            get(get_filter),
        )
}

/// `GET /_matrix/client/v3/user/{user_id}/account_data/{event_type}`
async fn get_account_data(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path((user_id, event_type)): axum::extract::Path<(String, String)>,
) -> Result<Json<Value>, MatrixError> {
    own_account(&identity.user_id, &user_id)?;
    stored_value(&state.account_data, &user_id, "", &event_type).map(Json)
}

/// `PUT /_matrix/client/v3/user/{user_id}/account_data/{event_type}`
async fn set_account_data(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path((user_id, event_type)): axum::extract::Path<(String, String)>,
    Json(content): Json<Value>,
) -> Result<Json<Value>, MatrixError> {
    own_account(&identity.user_id, &user_id)?;
    let cap = state.config.limits.account_data_per_user;
    check_write(&state.account_data, &user_id, "", &event_type, cap)?;
    store_and_wake(&state, &user_id, "", &event_type, &content)
}

/// `GET /_matrix/client/v3/user/{user_id}/rooms/{room_id}/account_data/{event_type}`
async fn get_room_account_data(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path((user_id, room_id, event_type)): axum::extract::Path<(
        String,
        String,
        String,
    )>,
) -> Result<Json<Value>, MatrixError> {
    own_account(&identity.user_id, &user_id)?;
    stored_value(&state.account_data, &user_id, &room_id, &event_type).map(Json)
}

/// `PUT /_matrix/client/v3/user/{user_id}/rooms/{room_id}/account_data/{event_type}`
async fn set_room_account_data(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path((user_id, room_id, event_type)): axum::extract::Path<(
        String,
        String,
        String,
    )>,
    Json(content): Json<Value>,
) -> Result<Json<Value>, MatrixError> {
    own_account(&identity.user_id, &user_id)?;
    let cap = state.config.limits.account_data_per_user;
    check_write(&state.account_data, &user_id, &room_id, &event_type, cap)?;
    store_and_wake(&state, &user_id, &room_id, &event_type, &content)
}

/// Account data is per-user and private, so the `user_id` in the path has to
/// be the caller's.
///
/// The spec says `M_FORBIDDEN` for someone else's, and that is the right code
/// even though the data may not exist: answering `M_NOT_FOUND` for a user who
/// has set nothing and `M_FORBIDDEN` for one who has would turn this endpoint
/// into an oracle for what other people have configured.
///
/// Like the other rules below it takes only the values it reads, not
/// `AppState`, so a test needs at most a store (#498).
fn own_account(caller: &str, user_id: &str) -> Result<(), MatrixError> {
    if caller == user_id {
        return Ok(());
    }
    Err(MatrixError::forbidden(
        "account data belongs to the user who set it",
    ))
}

/// One stored entry, or the 404 for a type the user never set. An empty
/// `room_id` is the global kind, here and below.
fn stored_value(
    account_data: &AccountData,
    user_id: &str,
    room_id: &str,
    event_type: &str,
) -> Result<Value, MatrixError> {
    account_data
        .get(user_id, room_id, event_type)
        .map_err(|error| account_data_error(&error))?
        .ok_or_else(|| {
            MatrixError::new(
                StatusCode::NOT_FOUND,
                "M_NOT_FOUND",
                format!("no {event_type} for {user_id}"),
            )
        })
}

/// Account-data types this endpoint must not write.
///
/// Both have an endpoint of their own that does more than store bytes:
/// `m.push_rules` is edited a rule at a time through `/pushrules/`, and
/// `m.fully_read` moves a receipt through `/read_markers`. Letting a client
/// `PUT` them here would put a second writer on a value the server also
/// maintains, and the two would drift.
const RESERVED_ACCOUNT_DATA: [&str; 2] = ["m.push_rules", "m.fully_read"];

/// Whether a `PUT` of `event_type` may go ahead, with at most `cap` entries
/// held for the user.
fn check_write(
    account_data: &AccountData,
    user_id: &str,
    room_id: &str,
    event_type: &str,
    cap: usize,
) -> Result<(), MatrixError> {
    if RESERVED_ACCOUNT_DATA.contains(&event_type) {
        return Err(MatrixError::new(
            StatusCode::METHOD_NOT_ALLOWED,
            "M_BAD_JSON",
            format!("{event_type} has its own endpoint and cannot be set here"),
        ));
    }
    // The server keeps the bytes and has no opinion about them, so there is no
    // validation of the content beyond it being JSON -- which the extractor has
    // already established. A client inventing a new `event_type` has to work
    // on a server that has never heard of it.
    //
    // What it may not do is invent them without end. A replacement never
    // counts: the cap is on how much is held, not on how often it changes.
    let is_new = account_data
        .get(user_id, room_id, event_type)
        .map_err(|error| account_data_error(&error))?
        .is_none();
    if is_new
        && account_data
            .count(user_id)
            .map_err(|error| account_data_error(&error))?
            >= cap
    {
        return Err(limit_exceeded("account data entries", cap));
    }
    Ok(())
}

/// Store an entry that passed its checks and wake the syncs that wait for it.
/// Account data and tags share this, because a tag write is an `m.tag` write.
fn store_and_wake(
    state: &AppState,
    user_id: &str,
    room_id: &str,
    event_type: &str,
    content: &Value,
) -> Result<Json<Value>, MatrixError> {
    let stream_write = state.rooms.reserve_stream_id();
    let position = stream_write.id();
    state
        .account_data
        .put(user_id, room_id, event_type, content, position)
        .map_err(|error| account_data_error(&error))?;
    state.rooms.wake_sync_waiters();
    if room_id.is_empty() && event_type == crate::account_data::IGNORED_USER_LIST {
        // The unread counts were scored under the old list.
        state.rooms.forget_scores(user_id);
    }
    Ok(Json(json!({})))
}

/// Store `filter` and return its id, with at most `cap` held for the user.
fn add_filter(
    filters: &Filters,
    user_id: &str,
    filter: &Filter,
    cap: usize,
) -> Result<String, MatrixError> {
    // Every upload mints a new id, so every upload is growth; a client that
    // wants the same filter back is expected to keep the id it was given.
    if filters
        .count(user_id)
        .map_err(|error| MatrixError::internal(&error.to_string()))?
        >= cap
    {
        return Err(limit_exceeded("filters", cap));
    }
    filters
        .put(user_id, filter)
        .map_err(|error| MatrixError::internal(&error.to_string()))
}

/// The body of a filter the user uploaded, or the 404 for an unknown id.
fn find_filter(filters: &Filters, user_id: &str, filter_id: &str) -> Result<Value, MatrixError> {
    let filter = filters
        .get(user_id, filter_id)
        .map_err(|error| MatrixError::internal(&error.to_string()))?
        .ok_or_else(|| {
            MatrixError::new(
                StatusCode::NOT_FOUND,
                "M_NOT_FOUND",
                format!("no filter {filter_id}"),
            )
        })?;
    Ok(serde_json::to_value(filter).unwrap_or_else(|_| json!({})))
}

/// The room account-data type that the tag endpoints are views over.
const TAG_TYPE: &str = "m.tag";

/// The user's `m.tag` value for a room.
///
/// A user who never tagged anything gets an empty map, not a 404: "no
/// tags" is an ordinary answer here, where for general account data an
/// unset type is a 404. The difference is that this endpoint's shape is
/// fixed by the spec and a client iterates the map unconditionally.
///
/// A stored value that is not an object gets the same empty map. `m.tag` is
/// also writable as plain account data, unvalidated, and the callers index
/// this value mutably, which panics on an array or a string.
fn room_tags(
    account_data: &AccountData,
    user_id: &str,
    room_id: &str,
) -> Result<Value, MatrixError> {
    Ok(account_data
        .get(user_id, room_id, TAG_TYPE)
        .map_err(|error| account_data_error(&error))?
        .filter(Value::is_object)
        .unwrap_or_else(|| json!({ "tags": {} })))
}

/// The room's `m.tag` value once `tag` is set to `content`.
fn tags_with(
    account_data: &AccountData,
    user_id: &str,
    room_id: &str,
    tag: &str,
    content: Value,
) -> Result<Value, MatrixError> {
    let mut tags = room_tags(account_data, user_id, room_id)?;
    if !tags["tags"].is_object() {
        tags["tags"] = json!({});
    }
    // The body is the tag's content -- `order` and whatever else the client
    // keeps there. Stored as given: the server has no opinion about tag
    // content for the same reason it has none about account data generally.
    tags["tags"][tag] = content;
    Ok(tags)
}

/// The room's `m.tag` value once `tag` is gone, or the 404 when it is absent.
fn tags_without(
    account_data: &AccountData,
    user_id: &str,
    room_id: &str,
    tag: &str,
) -> Result<Value, MatrixError> {
    let mut tags = room_tags(account_data, user_id, room_id)?;
    let removed = tags["tags"]
        .as_object_mut()
        .is_some_and(|map| map.remove(tag).is_some());
    if !removed {
        // The spec's own answer for deleting a tag that is not there. Quietly
        // returning {} would be defensible; 404 is what Synapse does and what
        // clients therefore already handle.
        return Err(MatrixError::new(
            StatusCode::NOT_FOUND,
            "M_NOT_FOUND",
            format!("{room_id} is not tagged {tag}"),
        ));
    }
    Ok(tags)
}

/// `POST /_matrix/client/v3/user/{user_id}/filter`
///
/// The filter is parsed here rather than stored as opaque bytes, so a
/// malformed one is refused at upload instead of on every sync that quotes it.
async fn create_filter(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path(user_id): axum::extract::Path<String>,
    Json(filter): Json<Filter>,
) -> Result<Json<Value>, MatrixError> {
    own_account(&identity.user_id, &user_id)?;
    let cap = state.config.limits.filters_per_user;
    let filter_id = add_filter(&state.filters, &user_id, &filter, cap)?;
    Ok(Json(json!({ "filter_id": filter_id })))
}

/// `GET /_matrix/client/v3/user/{user_id}/filter/{filter_id}`
async fn get_filter(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path((user_id, filter_id)): axum::extract::Path<(String, String)>,
) -> Result<Json<Value>, MatrixError> {
    own_account(&identity.user_id, &user_id)?;
    find_filter(&state.filters, &user_id, &filter_id).map(Json)
}

/// `GET /_matrix/client/v3/user/{user_id}/rooms/{room_id}/tags`
async fn get_tags(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path((user_id, room_id)): axum::extract::Path<(String, String)>,
) -> Result<Json<Value>, MatrixError> {
    own_account(&identity.user_id, &user_id)?;
    room_tags(&state.account_data, &user_id, &room_id).map(Json)
}

/// `PUT /_matrix/client/v3/user/{user_id}/rooms/{room_id}/tags/{tag}`
async fn set_tag(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path((user_id, room_id, tag)): axum::extract::Path<(String, String, String)>,
    Json(content): Json<Value>,
) -> Result<Json<Value>, MatrixError> {
    own_account(&identity.user_id, &user_id)?;
    let tags = tags_with(&state.account_data, &user_id, &room_id, &tag, content)?;
    store_and_wake(&state, &user_id, &room_id, TAG_TYPE, &tags)
}

/// `DELETE /_matrix/client/v3/user/{user_id}/rooms/{room_id}/tags/{tag}`
async fn delete_tag(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path((user_id, room_id, tag)): axum::extract::Path<(String, String, String)>,
) -> Result<Json<Value>, MatrixError> {
    own_account(&identity.user_id, &user_id)?;
    let tags = tags_without(&state.account_data, &user_id, &room_id, &tag)?;
    store_and_wake(&state, &user_id, &room_id, TAG_TYPE, &tags)
}

#[cfg(test)]
mod tests {
    use super::*;
    use spindle_store::FjallStore;
    use std::sync::Arc;

    const ALICE: &str = "@alice:example.org";
    const BOB: &str = "@bob:example.org";
    const ROOM: &str = "!room:example.org";

    /// Runs `test` over an empty store: no `AppState`, no router.
    fn with_store(test: impl FnOnce(&AccountData, &Filters)) {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(FjallStore::open(dir.path()).unwrap());
        test(&AccountData::new(store.clone()), &Filters::new(store));
    }

    #[track_caller]
    fn assert_refused<T: std::fmt::Debug>(
        result: Result<T, MatrixError>,
        status: StatusCode,
        errcode: &str,
    ) {
        let error = result.unwrap_err();
        assert_eq!(error.status, status);
        assert_eq!(error.errcode, errcode);
    }

    #[test]
    fn another_users_data_is_forbidden() {
        assert!(own_account(ALICE, ALICE).is_ok());
        assert_refused(
            own_account(ALICE, BOB),
            StatusCode::FORBIDDEN,
            "M_FORBIDDEN",
        );
    }

    #[test]
    fn unset_data_is_not_found() {
        with_store(|data, _| {
            data.put(ALICE, "", "org.example", &json!({ "a": 1 }), 1)
                .unwrap();
            assert_eq!(
                stored_value(data, ALICE, "", "org.example").unwrap(),
                json!({ "a": 1 })
            );
            // Neither another room's entry nor another user's stands in for it.
            for (user_id, room_id) in [(ALICE, ROOM), (BOB, "")] {
                assert_refused(
                    stored_value(data, user_id, room_id, "org.example"),
                    StatusCode::NOT_FOUND,
                    "M_NOT_FOUND",
                );
            }
        });
    }

    #[test]
    fn a_type_with_its_own_endpoint_is_refused() {
        with_store(|data, _| {
            for event_type in ["m.push_rules", "m.fully_read"] {
                assert_refused(
                    check_write(data, ALICE, "", event_type, 10),
                    StatusCode::METHOD_NOT_ALLOWED,
                    "M_BAD_JSON",
                );
            }
        });
    }

    #[test]
    fn at_the_cap_only_a_replacement_is_allowed() {
        with_store(|data, _| {
            check_write(data, ALICE, "", "org.example.a", 1).unwrap();
            data.put(ALICE, "", "org.example.a", &json!({}), 1).unwrap();

            check_write(data, ALICE, "", "org.example.a", 1).unwrap();
            // Global and per-room entries count against one cap.
            for (room_id, event_type) in [("", "org.example.b"), (ROOM, "org.example.a")] {
                let error = check_write(data, ALICE, room_id, event_type, 1).unwrap_err();
                let expected = limit_exceeded("account data entries", 1);
                assert_eq!(error.status, expected.status);
                assert_eq!(error.errcode, expected.errcode);
            }
            check_write(data, BOB, "", "org.example.b", 1).unwrap();
        });
    }

    #[test]
    fn filters_stop_at_the_cap_and_an_unknown_id_is_not_found() {
        with_store(|_, filters| {
            let filter: Filter =
                serde_json::from_value(json!({ "room": { "timeline": { "limit": 3 } } })).unwrap();
            let id = add_filter(filters, ALICE, &filter, 1).unwrap();
            assert_eq!(
                find_filter(filters, ALICE, &id).unwrap()["room"]["timeline"]["limit"],
                3
            );

            let error = add_filter(filters, ALICE, &filter, 1).unwrap_err();
            let expected = limit_exceeded("filters", 1);
            assert_eq!(error.status, expected.status);
            assert_eq!(error.errcode, expected.errcode);
            assert_eq!(filters.count(ALICE).unwrap(), 1);

            for (user_id, filter_id) in [(ALICE, "nope"), (BOB, id.as_str())] {
                assert_refused(
                    find_filter(filters, user_id, filter_id),
                    StatusCode::NOT_FOUND,
                    "M_NOT_FOUND",
                );
            }
        });
    }

    #[test]
    fn setting_a_tag_keeps_the_others() {
        with_store(|data, _| {
            assert_eq!(room_tags(data, ALICE, ROOM).unwrap(), json!({ "tags": {} }));

            let tags = tags_with(data, ALICE, ROOM, "u.work", json!({ "order": 0.5 })).unwrap();
            data.put(ALICE, ROOM, TAG_TYPE, &tags, 1).unwrap();
            assert_eq!(
                tags_with(data, ALICE, ROOM, "m.favourite", json!({})).unwrap(),
                json!({ "tags": { "u.work": { "order": 0.5 }, "m.favourite": {} } })
            );
        });
    }

    #[test]
    fn setting_a_tag_repairs_tags_that_are_not_an_object() {
        with_store(|data, _| {
            // `m.tag` is also writable as plain account data, unvalidated.
            data.put(ALICE, ROOM, TAG_TYPE, &json!({ "tags": 7 }), 1)
                .unwrap();
            assert_eq!(
                tags_with(data, ALICE, ROOM, "u.work", json!({})).unwrap(),
                json!({ "tags": { "u.work": {} } })
            );
        });
    }

    /// Runs `check` once for each stored `m.tag` value that is not an object.
    fn with_each_non_object_tag_value(check: impl Fn(&AccountData)) {
        for stored in [json!(["u.work"]), json!("u.work"), json!(null)] {
            with_store(|data, _| {
                data.put(ALICE, ROOM, TAG_TYPE, &stored, 1).unwrap();
                check(data);
            });
        }
    }

    #[test]
    fn reading_tags_that_are_not_an_object_gives_an_empty_map() {
        with_each_non_object_tag_value(|data| {
            assert_eq!(room_tags(data, ALICE, ROOM).unwrap(), json!({ "tags": {} }));
        });
    }

    #[test]
    fn setting_a_tag_replaces_a_value_that_is_not_an_object() {
        with_each_non_object_tag_value(|data| {
            assert_eq!(
                tags_with(data, ALICE, ROOM, "u.work", json!({ "order": 0.5 })).unwrap(),
                json!({ "tags": { "u.work": { "order": 0.5 } } })
            );
        });
    }

    #[test]
    fn deleting_a_tag_from_a_value_that_is_not_an_object_is_not_found() {
        with_each_non_object_tag_value(|data| {
            assert_refused(
                tags_without(data, ALICE, ROOM, "u.work"),
                StatusCode::NOT_FOUND,
                "M_NOT_FOUND",
            );
        });
    }

    #[test]
    fn deleting_a_tag_leaves_the_others_and_needs_it_present() {
        with_store(|data, _| {
            assert_refused(
                tags_without(data, ALICE, ROOM, "u.work"),
                StatusCode::NOT_FOUND,
                "M_NOT_FOUND",
            );
            let tags = json!({ "tags": { "u.work": {}, "m.favourite": { "order": 1 } } });
            data.put(ALICE, ROOM, TAG_TYPE, &tags, 1).unwrap();
            assert_refused(
                tags_without(data, ALICE, ROOM, "u.play"),
                StatusCode::NOT_FOUND,
                "M_NOT_FOUND",
            );
            assert_eq!(
                tags_without(data, ALICE, ROOM, "u.work").unwrap(),
                json!({ "tags": { "m.favourite": { "order": 1 } } })
            );
        });
    }
}

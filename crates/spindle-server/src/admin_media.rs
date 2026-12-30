//! Synapse's media admin API, as far as this server's media store can
//! answer it: a user's uploads, one item's details, deletion, quarantine
//! of one item, a user's uploads or a room's media, and a purge of the
//! remote media cache.
//!
//! Protection (`protect`/`unprotect`) marks an item that purge and the cache
//! caps never remove. A protected item is still served, and bulk
//! quarantine of a user's or a room's media skips it, as Synapse's
//! `safe_from_quarantine` does. Quarantining one item by name still
//! applies, and a quarantined item is not served whether protected or not.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::AppState;
use crate::admin::AdminActor;
use crate::errors::MatrixError;
use crate::media::{Media, MediaRecord};

pub fn routes() -> Router<AppState> {
    let group = |prefix: &str| {
        Router::new()
            .route(
                &format!("{prefix}/users/{{user_id}}/media"),
                get(list_user_media).delete(delete_user_media),
            )
            .route(
                &format!("{prefix}/media/{{server_name}}/{{media_id}}"),
                get(media_info).delete(delete_media),
            )
            .route(
                &format!("{prefix}/media/quarantine/{{server_name}}/{{media_id}}"),
                post(quarantine_media),
            )
            .route(
                &format!("{prefix}/media/unquarantine/{{server_name}}/{{media_id}}"),
                post(unquarantine_media),
            )
            .route(
                &format!("{prefix}/media/protect/{{media_id}}"),
                post(protect_local_media),
            )
            .route(
                &format!("{prefix}/media/unprotect/{{media_id}}"),
                post(unprotect_local_media),
            )
            .route(
                &format!("{prefix}/media/protect/{{server_name}}/{{media_id}}"),
                post(protect_media),
            )
            .route(
                &format!("{prefix}/media/unprotect/{{server_name}}/{{media_id}}"),
                post(unprotect_media),
            )
            .route(
                &format!("{prefix}/room/{{room_id}}/media/quarantine"),
                post(quarantine_room_media),
            )
            .route(
                &format!("{prefix}/user/{{user_id}}/media/quarantine"),
                post(quarantine_user_media),
            )
            .route(
                &format!("{prefix}/purge_media_cache"),
                post(purge_media_cache),
            )
    };
    group("/_synapse/admin/v1").merge(group("/_spindle/admin/v1"))
}

fn media_error(error: &crate::media::MediaError) -> MatrixError {
    MatrixError::internal(&error.to_string())
}

fn invalid(message: impl Into<String>) -> MatrixError {
    MatrixError::new(StatusCode::BAD_REQUEST, "M_INVALID_PARAM", message)
}

fn local_user(state: &AppState, user_id: &str) -> Result<(), MatrixError> {
    let localpart = crate::admin::local_localpart(state, user_id)
        .ok_or_else(|| invalid("Can only look up local users"))?;
    crate::accounts::Accounts::new(state.store.as_ref(), &state.config.server.name)
        .account(&localpart)
        .map_err(|error| MatrixError::internal(&error.to_string()))?
        .ok_or_else(|| MatrixError::new(StatusCode::NOT_FOUND, "M_NOT_FOUND", "Unknown user"))?;
    Ok(())
}

/// The local uploads of `user_id`, by media ID. Cached remote media is
/// not anyone's upload here, so it is left out.
fn uploads_of(state: &AppState, user_id: &str) -> Result<Vec<(String, MediaRecord)>, MatrixError> {
    let mut uploads: Vec<(String, MediaRecord)> = state
        .media
        .records()
        .map_err(|error| media_error(&error))?
        .into_iter()
        .filter(|(id, record)| record.uploaded_by == user_id && !id.contains('/'))
        .collect();
    uploads.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(uploads)
}

/// One upload as Synapse's user media listing shows it. When it was
/// last read is not recorded here, and is `null`.
fn upload_json(media_id: &str, record: &MediaRecord) -> Value {
    json!({
        "media_id": media_id,
        "media_type": record.content_type,
        "media_length": record.size,
        "upload_name": record.filename,
        "created_ts": record.created_ts,
        "last_access_ts": null,
        "quarantined_by": record.quarantined_by,
        "safe_from_quarantine": record.protected_by.is_some(),
    })
}

#[derive(Deserialize)]
struct MediaQuery {
    from: Option<i64>,
    limit: Option<i64>,
    order_by: Option<String>,
    dir: Option<String>,
}

/// `from` and `limit` as an offset and a page size.
fn page_params(from: Option<i64>, limit: Option<i64>) -> Result<(usize, usize), MatrixError> {
    let from = usize::try_from(from.unwrap_or(0)).map_err(|_| {
        invalid("Query parameter from must be a string representing a positive integer.")
    })?;
    let limit = usize::try_from(limit.unwrap_or(100)).map_err(|_| {
        invalid("Query parameter limit must be a string representing a positive integer.")
    })?;
    Ok((from, limit))
}

/// Order uploads, given by media ID, as `order_by` and `dir` ask.
fn order_uploads(
    uploads: &mut [Value],
    order_by: Option<&str>,
    dir: Option<&str>,
) -> Result<(), MatrixError> {
    let order_by = order_by.unwrap_or("created_ts");
    match order_by {
        // Not recorded: every value is null, so the media ID decides.
        "created_ts"
        | "last_access_ts"
        | "quarantined_by"
        | "safe_from_quarantine"
        | "media_id" => {}
        "upload_name" | "media_type" => uploads.sort_by(|a, b| {
            a[order_by]
                .as_str()
                .unwrap_or_default()
                .cmp(b[order_by].as_str().unwrap_or_default())
        }),
        "media_length" => uploads.sort_by_key(|upload| upload["media_length"].as_u64()),
        other => return Err(invalid(format!("Unknown value for order_by: {other}"))),
    }
    match dir.unwrap_or("f") {
        "f" => {}
        "b" => uploads.reverse(),
        other => return Err(invalid(format!("Unknown direction: {other}"))),
    }
    Ok(())
}

/// One page of the listing, with the count of all uploads.
fn uploads_page(uploads: Vec<Value>, from: usize, limit: usize) -> Value {
    let total = uploads.len();
    let page: Vec<Value> = uploads.into_iter().skip(from).take(limit).collect();
    let mut body = json!({ "media": page, "total": total });
    if from + limit < total && limit > 0 {
        body["next_token"] = json!(from + limit);
    }
    body
}

/// `GET /users/{userId}/media?from&limit&order_by&dir`
async fn list_user_media(
    State(state): State<AppState>,
    _actor: AdminActor,
    Path(user_id): Path<String>,
    Query(query): Query<MediaQuery>,
) -> Result<Json<Value>, MatrixError> {
    local_user(&state, &user_id)?;
    let (from, limit) = page_params(query.from, query.limit)?;
    let mut uploads: Vec<Value> = uploads_of(&state, &user_id)?
        .iter()
        .map(|(id, record)| upload_json(id, record))
        .collect();
    order_uploads(
        &mut uploads,
        query.order_by.as_deref(),
        query.dir.as_deref(),
    )?;
    Ok(Json(uploads_page(uploads, from, limit)))
}

/// `DELETE /users/{userId}/media` — every upload the user made.
async fn delete_user_media(
    State(state): State<AppState>,
    actor: AdminActor,
    Path(user_id): Path<String>,
) -> Result<Json<Value>, MatrixError> {
    local_user(&state, &user_id)?;
    let uploads: Vec<String> = uploads_of(&state, &user_id)?
        .into_iter()
        .map(|(media_id, _)| media_id)
        .collect();
    // One pass over the records for the batch: deleting upload by
    // upload re-read every media record for each one.
    let deleted = state
        .media
        .delete_many(&uploads)
        .await
        .map_err(|error| media_error(&error))?;
    crate::admin::audit(
        &state,
        &actor.identity().user_id,
        "delete_user_media",
        &user_id,
        &json!({ "deleted_media": deleted }),
    )?;
    Ok(Json(
        json!({ "total": deleted.len(), "deleted_media": deleted }),
    ))
}

/// The store ID of `server_name`'s `media_id`.
fn stored_id(state: &AppState, server_name: &str, media_id: &str) -> String {
    if state.media.is_ours(server_name) {
        media_id.to_owned()
    } else {
        Media::remote_id(server_name, media_id)
    }
}

/// `GET /media/{serverName}/{mediaId}` — `{media_info}`.
async fn media_info(
    State(state): State<AppState>,
    _actor: AdminActor,
    Path((server_name, media_id)): Path<(String, String)>,
) -> Result<Json<Value>, MatrixError> {
    let record = state
        .media
        .record(&stored_id(&state, &server_name, &media_id))
        .map_err(|error| media_error(&error))?
        .ok_or_else(|| MatrixError::new(StatusCode::NOT_FOUND, "M_NOT_FOUND", "Media not found"))?;
    let local = state.media.is_ours(&server_name);
    Ok(Json(json!({
        "media_info": {
            "media_origin": server_name,
            "user_id": if local { Value::String(record.uploaded_by.clone()) } else { Value::Null },
            "media_id": media_id,
            "media_type": record.content_type,
            "media_length": record.size,
            "upload_name": record.filename,
            "created_ts": record.created_ts,
            "last_access_ts": null,
            "quarantined_by": record.quarantined_by,
            "authenticated": null,
            "safe_from_quarantine": record.protected_by.is_some(),
            "sha256": null,
        }
    })))
}

/// `DELETE /media/{serverName}/{mediaId}` — local media only, as in
/// Synapse: remote media is the other server's to delete.
async fn delete_media(
    State(state): State<AppState>,
    actor: AdminActor,
    Path((server_name, media_id)): Path<(String, String)>,
) -> Result<Json<Value>, MatrixError> {
    if !state.media.is_ours(&server_name) {
        return Err(invalid("Can only delete local media"));
    }
    if !state
        .media
        .delete(&media_id)
        .await
        .map_err(|error| media_error(&error))?
    {
        return Err(MatrixError::new(
            StatusCode::NOT_FOUND,
            "M_NOT_FOUND",
            "Unknown media",
        ));
    }
    crate::admin::audit(
        &state,
        &actor.identity().user_id,
        "delete_media",
        &format!("mxc://{server_name}/{media_id}"),
        &json!({}),
    )?;
    Ok(Json(json!({ "deleted_media": [media_id], "total": 1 })))
}

fn not_found(message: &'static str) -> MatrixError {
    MatrixError::new(StatusCode::NOT_FOUND, "M_NOT_FOUND", message)
}

/// `POST /media/quarantine/{serverName}/{mediaId}`. Remote media is
/// quarantined whether or not it is cached; an unknown local ID is a 404,
/// because `{}` for media that is not there would say the report was dealt
/// with.
async fn quarantine_media(
    State(state): State<AppState>,
    actor: AdminActor,
    Path((server_name, media_id)): Path<(String, String)>,
) -> Result<Json<Value>, MatrixError> {
    let by = actor.identity().user_id.clone();
    if state.media.is_ours(&server_name) {
        if !state
            .media
            .set_quarantine(&media_id, Some(&by))
            .map_err(|error| media_error(&error))?
        {
            return Err(not_found("Unknown media"));
        }
    } else {
        state
            .media
            .quarantine_remote(&server_name, &media_id, &by)
            .map_err(|error| media_error(&error))?;
    }
    crate::admin::audit(
        &state,
        &by,
        "quarantine_media",
        &format!("mxc://{server_name}/{media_id}"),
        &json!({}),
    )?;
    Ok(Json(json!({})))
}

/// `POST /media/unquarantine/{serverName}/{mediaId}`.
async fn unquarantine_media(
    State(state): State<AppState>,
    actor: AdminActor,
    Path((server_name, media_id)): Path<(String, String)>,
) -> Result<Json<Value>, MatrixError> {
    if !state
        .media
        .set_quarantine(&stored_id(&state, &server_name, &media_id), None)
        .map_err(|error| media_error(&error))?
    {
        return Err(not_found("Unknown media"));
    }
    crate::admin::audit(
        &state,
        &actor.identity().user_id,
        "unquarantine_media",
        &format!("mxc://{server_name}/{media_id}"),
        &json!({}),
    )?;
    Ok(Json(json!({})))
}

/// `POST /user/{userId}/media/quarantine` — every upload the user made.
async fn quarantine_user_media(
    State(state): State<AppState>,
    actor: AdminActor,
    Path(user_id): Path<String>,
) -> Result<Json<Value>, MatrixError> {
    local_user(&state, &user_id)?;
    let by = actor.identity().user_id.clone();
    let mut count = 0_usize;
    for (media_id, record) in uploads_of(&state, &user_id)? {
        if record.protected_by.is_none()
            && state
                .media
                .set_quarantine(&media_id, Some(&by))
                .map_err(|error| media_error(&error))?
        {
            count += 1;
        }
    }
    crate::admin::audit(
        &state,
        &by,
        "quarantine_user_media",
        &user_id,
        &json!({ "num_quarantined": count }),
    )?;
    Ok(Json(json!({ "num_quarantined": count })))
}

/// Every `mxc://` URI anywhere in `value`: `url`, `file.url`,
/// `info.thumbnail_url`, `info.thumbnail_file.url`, and whatever else an
/// event carries, since a reported attachment can sit in any of them.
fn collect_mxc(value: &Value, out: &mut std::collections::BTreeSet<(String, String)>) {
    match value {
        Value::String(text) => {
            if let Some((server, id)) = text
                .strip_prefix("mxc://")
                .and_then(|rest| rest.split_once('/'))
                .filter(|(server, id)| !server.is_empty() && !id.is_empty() && !id.contains('/'))
            {
                out.insert((server.to_owned(), id.to_owned()));
            }
        }
        Value::Array(items) => items.iter().for_each(|item| collect_mxc(item, out)),
        Value::Object(map) => map.values().for_each(|item| collect_mxc(item, out)),
        _ => {}
    }
}

/// `POST /room/{roomId}/media/quarantine` — every item the room's events
/// point at, local or remote.
async fn quarantine_room_media(
    State(state): State<AppState>,
    actor: AdminActor,
    Path(room_id): Path<String>,
) -> Result<Json<Value>, MatrixError> {
    let mut uris = std::collections::BTreeSet::new();
    let mut from = None;
    loop {
        let (events, next) = state
            .rooms
            .admin(&actor)
            .admin_timeline(&room_id, from, 500, true)
            .map_err(crate::routes::room_error)?;
        for entry in &events {
            if let Some(event) = &entry.json {
                collect_mxc(&event["content"], &mut uris);
            }
        }
        match next {
            Some(token) => from = Some(token),
            None => break,
        }
    }
    let by = actor.identity().user_id.clone();
    let mut count = 0_usize;
    for (server, id) in &uris {
        if state.media.is_ours(server) {
            let protected = state
                .media
                .record(id)
                .map_err(|error| media_error(&error))?
                .is_some_and(|record| record.protected_by.is_some());
            // A URI naming an upload that is gone is not an item to hold.
            if protected
                || !state
                    .media
                    .set_quarantine(id, Some(&by))
                    .map_err(|error| media_error(&error))?
            {
                continue;
            }
        } else {
            state
                .media
                .quarantine_remote(server, id, &by)
                .map_err(|error| media_error(&error))?;
        }
        count += 1;
    }
    crate::admin::audit(
        &state,
        &by,
        "quarantine_room_media",
        &room_id,
        &json!({ "num_quarantined": count }),
    )?;
    Ok(Json(json!({ "num_quarantined": count })))
}

/// Protect or unprotect the record under `id`, and audit it.
fn set_protection(
    state: &AppState,
    actor: &AdminActor,
    id: &str,
    uri: &str,
    protect: bool,
) -> Result<Json<Value>, MatrixError> {
    let by = actor.identity().user_id.clone();
    if !state
        .media
        .set_protected(id, protect.then_some(by.as_str()))
        .map_err(|error| media_error(&error))?
    {
        return Err(not_found("Unknown media"));
    }
    crate::admin::audit(
        state,
        &by,
        if protect {
            "protect_media"
        } else {
            "unprotect_media"
        },
        uri,
        &json!({}),
    )?;
    Ok(Json(json!({})))
}

/// `POST /media/protect/{mediaId}`, Synapse's form: this server's media.
async fn protect_local_media(
    State(state): State<AppState>,
    actor: AdminActor,
    Path(media_id): Path<String>,
) -> Result<Json<Value>, MatrixError> {
    let uri = state.media.mxc(&media_id);
    set_protection(&state, &actor, &media_id, &uri, true)
}

/// `POST /media/unprotect/{mediaId}`.
async fn unprotect_local_media(
    State(state): State<AppState>,
    actor: AdminActor,
    Path(media_id): Path<String>,
) -> Result<Json<Value>, MatrixError> {
    let uri = state.media.mxc(&media_id);
    set_protection(&state, &actor, &media_id, &uri, false)
}

/// `POST /media/protect/{serverName}/{mediaId}`. Spindle's extension:
/// only cached remote media is ever purged or capped, so protection has to
/// reach it. An uncached remote item is a 404.
async fn protect_media(
    State(state): State<AppState>,
    actor: AdminActor,
    Path((server_name, media_id)): Path<(String, String)>,
) -> Result<Json<Value>, MatrixError> {
    let id = stored_id(&state, &server_name, &media_id);
    set_protection(
        &state,
        &actor,
        &id,
        &format!("mxc://{server_name}/{media_id}"),
        true,
    )
}

/// `POST /media/unprotect/{serverName}/{mediaId}`.
async fn unprotect_media(
    State(state): State<AppState>,
    actor: AdminActor,
    Path((server_name, media_id)): Path<(String, String)>,
) -> Result<Json<Value>, MatrixError> {
    let id = stored_id(&state, &server_name, &media_id);
    set_protection(
        &state,
        &actor,
        &id,
        &format!("mxc://{server_name}/{media_id}"),
        false,
    )
}

#[derive(Deserialize)]
struct PurgeQuery {
    before_ts: Option<u64>,
}

/// `POST /purge_media_cache?before_ts=` — delete cached remote media
/// cached before the timestamp (milliseconds). Local uploads and
/// quarantined or protected items stay.
async fn purge_media_cache(
    State(state): State<AppState>,
    actor: AdminActor,
    Query(query): Query<PurgeQuery>,
) -> Result<Json<Value>, MatrixError> {
    let before_ts = query
        .before_ts
        .ok_or_else(|| MatrixError::missing_param("Missing integer query parameter before_ts"))?;
    let purged = state
        .media
        .purge_remote(before_ts)
        .await
        .map_err(|error| media_error(&error))?;
    crate::admin::audit(
        &state,
        &actor.identity().user_id,
        "purge_media_cache",
        "remote media cache",
        &json!({ "before_ts": before_ts, "deleted": purged.len() }),
    )?;
    Ok(Json(json!({ "deleted": purged.len() })))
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

    /// Three uploads in media ID order, as `uploads_of` returns them.
    fn uploads() -> Vec<Value> {
        vec![
            json!({ "media_id": "a", "upload_name": "z", "media_type": "b/b", "media_length": 2 }),
            json!({ "media_id": "b", "upload_name": null, "media_type": "c/c", "media_length": 3 }),
            json!({ "media_id": "c", "upload_name": "m", "media_type": "a/a", "media_length": 1 }),
        ]
    }

    fn ids(media: &[Value]) -> String {
        media
            .iter()
            .filter_map(|m| m["media_id"].as_str())
            .collect()
    }

    fn sorted(order_by: Option<&str>, dir: Option<&str>) -> String {
        let mut media = uploads();
        order_uploads(&mut media, order_by, dir).unwrap();
        ids(&media)
    }

    #[test]
    fn page_parameters() {
        assert_eq!(page_params(None, None).unwrap(), (0, 100));
        assert_eq!(page_params(Some(0), Some(0)).unwrap(), (0, 0));
        assert_eq!(page_params(Some(2), Some(5)).unwrap(), (2, 5));
        assert_eq!(
            refusal(page_params(Some(-1), Some(-1))),
            refused("Query parameter from must be a string representing a positive integer.")
        );
        assert_eq!(
            refusal(page_params(None, Some(-1))),
            refused("Query parameter limit must be a string representing a positive integer.")
        );
    }

    #[test]
    fn ordering_and_direction() {
        for unsorted in [
            "created_ts",
            "last_access_ts",
            "quarantined_by",
            "safe_from_quarantine",
            "media_id",
        ] {
            assert_eq!(sorted(Some(unsorted), None), "abc");
            assert_eq!(sorted(Some(unsorted), Some("b")), "cba");
        }
        assert_eq!(sorted(None, Some("f")), "abc");
        assert_eq!(sorted(Some("upload_name"), None), "bca");
        assert_eq!(sorted(Some("upload_name"), Some("b")), "acb");
        assert_eq!(sorted(Some("media_type"), None), "cab");
        assert_eq!(sorted(Some("media_length"), None), "cab");
        assert_eq!(sorted(Some("media_length"), Some("b")), "bac");
    }

    #[test]
    fn unknown_ordering_is_refused_before_unknown_direction() {
        assert_eq!(
            refusal(order_uploads(&mut uploads(), Some("size"), Some("x"))),
            refused("Unknown value for order_by: size")
        );
        assert_eq!(
            refusal(order_uploads(&mut uploads(), None, Some("x"))),
            refused("Unknown direction: x")
        );
    }

    #[test]
    fn page_boundaries() {
        let page = |from, limit| {
            let body = uploads_page(uploads(), from, limit);
            assert_eq!(body["total"], 3);
            (
                ids(body["media"].as_array().unwrap()),
                body.get("next_token").cloned(),
            )
        };
        assert_eq!(page(0, 2), ("ab".to_owned(), Some(json!(2))));
        assert_eq!(page(1, 2), ("bc".to_owned(), None));
        assert_eq!(page(0, 3), ("abc".to_owned(), None));
        assert_eq!(page(3, 2), (String::new(), None));
        assert_eq!(page(0, 0), (String::new(), None));
    }
}

//! Global profile endpoints: read anyone's profile, write your own.

use crate::AppState;
use crate::accounts::{AccountError, Accounts};
use crate::auth::Authenticated;
use crate::errors::MatrixError;
use crate::profiles::{FieldRefusal, Profile, Profiles};
use crate::rooms::WRITES_A_SYNC;
use crate::routes::{internal, room_error};
use axum::{Json, Router, extract::State, http::StatusCode, routing::get};
use serde::Deserialize;
use serde_json::{Value, json};
use spindle_store::Store;

/// Registration, login, and the per-user data that is not in any room.
/// The global-profile surface: read anyone's, write your own.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/_matrix/client/v3/profile/{user_id}",
            get(get_profile).put(put_profile),
        )
        // MSC4437 is merged but not released, so the unstable spelling is
        // served beside the one the spec will name.
        .route(
            "/_matrix/client/unstable/com.beeper.msc4437/profile/{user_id}",
            axum::routing::put(put_profile),
        )
        .route(
            "/_matrix/client/v3/profile/{user_id}/displayname",
            get(get_profile_displayname).put(put_profile_displayname),
        )
        .route(
            "/_matrix/client/v3/profile/{user_id}/avatar_url",
            get(get_profile_avatar).put(put_profile_avatar),
        )
        .route(
            "/_matrix/client/v3/profile/{user_id}/{key}",
            get(get_profile_field)
                .put(put_profile_field)
                .delete(delete_profile_field),
        )
}

/// Where a profile is read from.
#[derive(Debug, PartialEq, Eq)]
enum ProfileHome<'a> {
    /// This server, under this localpart.
    Local(&'a str),
    /// The server of this name.
    Remote(&'a str),
}

/// Which server holds `user_id`'s profile.
fn profile_home<'a>(user_id: &'a str, server_name: &str) -> Result<ProfileHome<'a>, MatrixError> {
    let Some((_, domain)) = user_id.split_once(':') else {
        return Err(MatrixError::bad_json(format!("{user_id} is not a user ID")));
    };
    if domain != server_name {
        return Ok(ProfileHome::Remote(domain));
    }
    // Without the `@` the whole input is the localpart, so no account
    // matches it and the read is a 404.
    let localpart = user_id.strip_prefix('@').map_or(user_id, |rest| {
        rest.split_once(':')
            .map_or(rest, |(localpart, _)| localpart)
    });
    Ok(ProfileHome::Local(localpart))
}

/// Whether this server has an account under `localpart`.
fn account_exists<S: Store>(
    accounts: &Accounts<'_, S>,
    localpart: &str,
) -> Result<bool, MatrixError> {
    Ok(accounts
        .account(localpart)
        .map_err(|error| MatrixError::internal(&error.to_string()))?
        .is_some())
}

fn not_here(user_id: &str) -> MatrixError {
    MatrixError::new(
        StatusCode::NOT_FOUND,
        "M_NOT_FOUND",
        format!("{user_id} is not here"),
    )
}

/// The stored profile of a local user, as the response carries it.
fn local_profile(profiles: &Profiles, user_id: &str) -> Result<Value, MatrixError> {
    let profile = profiles
        .get(user_id)
        .map_err(|error| MatrixError::internal(&error.to_string()))?;
    serde_json::to_value(profile).map_err(|error| MatrixError::internal(&error.to_string()))
}

/// The body of the literal `displayname` and `avatar_url` reads: a field
/// that is not set is left out, and is not an error.
fn optional_field(profile: &Value, key: &str) -> Value {
    let mut body = serde_json::Map::new();
    if let Some(value) = profile.get(key).filter(|value| !value.is_null()) {
        body.insert(key.to_owned(), value.clone());
    }
    Value::Object(body)
}

/// The body of the generic field read: a field that is not set is a 404.
fn required_field(profile: &Value, user_id: &str, key: &str) -> Result<Value, MatrixError> {
    match profile.get(key).filter(|value| !value.is_null()) {
        Some(value) => Ok(json!({ key: value })),
        None => Err(MatrixError::new(
            StatusCode::NOT_FOUND,
            "M_NOT_FOUND",
            format!("{user_id} has no {key}"),
        )),
    }
}

/// Read a profile, wherever the user lives.
///
/// A local user's profile is the stored row. A remote user's is their
/// server's to answer, over `query/profile` — which is how a client here
/// renders the name of someone it has never shared a room with.
pub(crate) async fn profile_of(state: &AppState, user_id: &str) -> Result<Value, MatrixError> {
    let server_name = state.config.server.name.as_str();
    let domain = match profile_home(user_id, server_name)? {
        ProfileHome::Remote(domain) => domain,
        ProfileHome::Local(localpart) => {
            let accounts = Accounts::new(state.store.as_ref(), server_name);
            // The classic appservice user query: a namespace ghost may exist
            // the moment its service is asked, so an unknown local user gets
            // one chance to be provisioned before the 404 stands.
            let known = account_exists(&accounts, localpart)?
                || (state.appservices.query_user(user_id, server_name).await
                    && account_exists(&accounts, localpart)?);
            if !known {
                return Err(not_here(user_id));
            }
            return local_profile(&state.profiles, user_id);
        }
    };
    state
        .federation
        .remote_query_profile(domain, user_id)
        .await
        .map_err(|error| {
            MatrixError::new(
                StatusCode::NOT_FOUND,
                "M_NOT_FOUND",
                format!("{domain} did not answer for {user_id}: {error}"),
            )
        })
}

/// `GET /_matrix/client/v3/profile/{userId}`
async fn get_profile(
    State(state): State<AppState>,
    axum::extract::Path(user_id): axum::extract::Path<String>,
) -> Result<Json<Value>, MatrixError> {
    Ok(Json(profile_of(&state, &user_id).await?))
}

/// `GET /_matrix/client/v3/profile/{userId}/displayname`
async fn get_profile_displayname(
    State(state): State<AppState>,
    axum::extract::Path(user_id): axum::extract::Path<String>,
) -> Result<Json<Value>, MatrixError> {
    let profile = profile_of(&state, &user_id).await?;
    Ok(Json(optional_field(&profile, "displayname")))
}

/// `GET /_matrix/client/v3/profile/{userId}/avatar_url`
async fn get_profile_avatar(
    State(state): State<AppState>,
    axum::extract::Path(user_id): axum::extract::Path<String>,
) -> Result<Json<Value>, MatrixError> {
    let profile = profile_of(&state, &user_id).await?;
    Ok(Json(optional_field(&profile, "avatar_url")))
}

#[derive(Debug, Deserialize)]
struct DisplaynameRequest {
    displayname: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AvatarRequest {
    avatar_url: Option<String>,
}

/// `GET /_matrix/client/v3/profile/{userId}/{keyName}` (spec v1.16)
///
/// One field of a profile, `displayname` and `avatar_url` included; the
/// literal routes for those two still answer first. A field that is not
/// set is a 404, which is the spec's answer and the one a client can act
/// on.
async fn get_profile_field(
    State(state): State<AppState>,
    axum::extract::Path((user_id, key)): axum::extract::Path<(String, String)>,
) -> Result<Json<Value>, MatrixError> {
    let profile = profile_of(&state, &user_id).await?;
    Ok(Json(required_field(&profile, &user_id, &key)?))
}

/// The user's own profile, or a server admin acting for them. The admin
/// lookup reads the store, so it runs only for someone else's profile.
fn check_edit(
    actor: &str,
    user_id: &str,
    is_admin: impl FnOnce() -> Result<bool, AccountError>,
) -> Result<(), MatrixError> {
    if actor == user_id || is_admin().map_err(|error| internal(&error))? {
        Ok(())
    } else {
        Err(not_the_owner())
    }
}

fn not_the_owner() -> MatrixError {
    MatrixError::forbidden("a profile belongs to its user")
}

fn may_edit_profile(state: &AppState, actor: &str, user_id: &str) -> Result<(), MatrixError> {
    check_edit(actor, user_id, || {
        crate::admin::is_server_admin(state, actor)
    })
}

pub(crate) fn field_refusal(refusal: FieldRefusal) -> MatrixError {
    match refusal {
        FieldRefusal::KeyTooLarge => MatrixError::new(
            StatusCode::BAD_REQUEST,
            "M_KEY_TOO_LARGE",
            format!(
                "a profile key is at most {} bytes",
                crate::profiles::MAX_KEY_BYTES
            ),
        ),
        FieldRefusal::ProfileTooLarge => MatrixError::new(
            StatusCode::BAD_REQUEST,
            "M_PROFILE_TOO_LARGE",
            format!(
                "a profile is at most {} bytes",
                crate::profiles::MAX_PROFILE_BYTES
            ),
        ),
        FieldRefusal::BadTimeZone => MatrixError::new(
            StatusCode::BAD_REQUEST,
            "M_INVALID_PARAM",
            "m.tz is an IANA time zone name, such as Europe/Paris",
        ),
        FieldRefusal::NotAString => MatrixError::bad_json("displayname and avatar_url are strings"),
    }
}

/// The value a field write carries: the body names the key again.
fn named_value(mut body: serde_json::Map<String, Value>, key: &str) -> Result<Value, MatrixError> {
    body.remove(key)
        .ok_or_else(|| MatrixError::bad_json(format!("the body must carry {key}")))
}

/// Set one profile field, or clear it with `None`.
fn write_field(
    profiles: &Profiles,
    user_id: &str,
    key: &str,
    value: Option<Value>,
) -> Result<(), MatrixError> {
    profiles
        .set_field(user_id, key, value)
        .map_err(|error| MatrixError::internal(&error.to_string()))?
        .map_err(field_refusal)?;
    Ok(())
}

/// The literal `displayname` write. Only the owner may make it: unlike
/// [`check_edit`], it has no exception for a server admin.
fn set_own_displayname(
    profiles: &Profiles,
    actor: &str,
    user_id: &str,
    displayname: Option<String>,
) -> Result<(), MatrixError> {
    if actor != user_id {
        return Err(not_the_owner());
    }
    profiles
        .set(user_id, Some(displayname), None)
        .map_err(|error| MatrixError::internal(&error.to_string()))?
        .map_err(field_refusal)?;
    Ok(())
}

/// The literal `avatar_url` write, owner-only like [`set_own_displayname`].
fn set_own_avatar(
    profiles: &Profiles,
    actor: &str,
    user_id: &str,
    avatar_url: Option<String>,
) -> Result<(), MatrixError> {
    if actor != user_id {
        return Err(not_the_owner());
    }
    profiles
        .set(user_id, None, Some(avatar_url))
        .map_err(|error| MatrixError::internal(&error.to_string()))?
        .map_err(field_refusal)?;
    Ok(())
}

/// Replace the whole profile. Returns it before and after.
fn replace_profile(
    profiles: &Profiles,
    user_id: &str,
    fields: serde_json::Map<String, Value>,
) -> Result<(Profile, Profile), MatrixError> {
    profiles
        .replace(user_id, fields)
        .map_err(|error| MatrixError::internal(&error.to_string()))?
        .map_err(field_refusal)
}

/// Whether a member event copies this field, so that a write to it has to
/// reach the user's rooms.
fn is_member_field(key: &str) -> bool {
    key == "displayname" || key == "avatar_url"
}

/// Whether a replaced profile changed anything a member event copies.
fn member_fields_changed(before: &Profile, after: &Profile) -> bool {
    before.displayname != after.displayname || before.avatar_url != after.avatar_url
}

/// The content of the member event that carries `profile` into a room.
fn member_content(profile: &Profile) -> Value {
    let mut content = json!({ "membership": "join" });
    if let Some(name) = &profile.displayname {
        content["displayname"] = json!(name);
    }
    if let Some(url) = &profile.avatar_url {
        content["avatar_url"] = json!(url);
    }
    content
}

/// `PUT /_matrix/client/v3/profile/{userId}` (MSC4437)
///
/// Replaces the whole profile with the body, so bridges and bots set it in
/// one request. Every field is checked before anything is written, and a
/// member event is propagated only when `displayname` or `avatar_url`
/// changed, once per room however many of the two changed.
async fn put_profile(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path(user_id): axum::extract::Path<String>,
    Json(request): Json<serde_json::Map<String, Value>>,
) -> Result<Json<Value>, MatrixError> {
    may_edit_profile(&state, &identity.user_id, &user_id)?;
    let (before, after) = replace_profile(&state.profiles, &user_id, request)?;
    if member_fields_changed(&before, &after) {
        propagate_profile(&state, &user_id).await?;
    }
    Ok(Json(json!({})))
}

/// `PUT /_matrix/client/v3/profile/{userId}/{keyName}` (spec v1.16)
///
/// The body names the key again, as the spec has it; a body that names
/// a different key is a request that does not agree with itself.
async fn put_profile_field(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path((user_id, key)): axum::extract::Path<(String, String)>,
    Json(request): Json<serde_json::Map<String, Value>>,
) -> Result<Json<Value>, MatrixError> {
    may_edit_profile(&state, &identity.user_id, &user_id)?;
    let value = named_value(request, &key)?;
    write_field(&state.profiles, &user_id, &key, Some(value))?;
    if is_member_field(&key) {
        propagate_profile(&state, &user_id).await?;
    }
    Ok(Json(json!({})))
}

/// `DELETE /_matrix/client/v3/profile/{userId}/{keyName}` (spec v1.16)
async fn delete_profile_field(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path((user_id, key)): axum::extract::Path<(String, String)>,
) -> Result<Json<Value>, MatrixError> {
    may_edit_profile(&state, &identity.user_id, &user_id)?;
    write_field(&state.profiles, &user_id, &key, None)?;
    if is_member_field(&key) {
        propagate_profile(&state, &user_id).await?;
    }
    Ok(Json(json!({})))
}

/// Store one profile field and copy it into every joined room's member
/// event — the propagation the spec asks for, and the step that carries a
/// renamed user across federation, because member events fan out and
/// profile rows do not.
///
/// A room with no other server in it, whose member event already says all
/// of this, gets no new one. A bot that sets its name each time it starts
/// would otherwise add an event, and wait for a disk sync, in every room it
/// is in. The rooms are asked, not the profile, so repeating a change that
/// stopped halfway finishes it.
///
/// A room other servers are in always gets one: the event is stored before
/// it is queued for them, so the copy here does not show they were sent it,
/// and setting the name again is what sends it.
///
/// The rooms share their disk syncs: one each made a change of name take as
/// many as its user has rooms.
pub(crate) async fn propagate_profile(state: &AppState, user_id: &str) -> Result<(), MatrixError> {
    let profile = state
        .profiles
        .get(user_id)
        .map_err(|error| MatrixError::internal(&error.to_string()))?;
    let rooms = state
        .rooms
        .joined(user_id)
        .map_err(|error| MatrixError::internal(&error.to_string()))?;
    let content = member_content(&profile);
    for rooms in rooms.chunks(WRITES_A_SYNC) {
        let showing = Box::pin(show_profile(state, user_id, rooms, &content));
        state
            .rooms
            .share_sync(showing)
            .await
            .map_err(room_error)??;
    }
    state.rooms.wake_sync_waiters();
    Ok(())
}

/// Put `content` in the member event of `user_id` in each of `rooms` that
/// does not show it.
async fn show_profile(
    state: &AppState,
    user_id: &str,
    rooms: &[String],
    content: &Value,
) -> Result<(), MatrixError> {
    for room_id in rooms {
        let shown = state
            .rooms
            .state_event_full(room_id, "m.room.member", user_id);
        if shown.is_ok_and(|event| event["sender"] == user_id && event["content"] == *content)
            && !state
                .rooms
                .reaches_other_servers(room_id)
                .map_err(room_error)?
        {
            continue;
        }
        state
            .rooms
            .set_state_checked(
                room_id,
                user_id,
                state.key.pair(),
                "m.room.member",
                user_id,
                content,
            )
            .await
            .map_err(room_error)?;
    }
    Ok(())
}

/// `PUT /_matrix/client/v3/profile/{userId}/displayname`
async fn put_profile_displayname(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path(user_id): axum::extract::Path<String>,
    Json(request): Json<DisplaynameRequest>,
) -> Result<Json<Value>, MatrixError> {
    set_own_displayname(
        &state.profiles,
        &identity.user_id,
        &user_id,
        request.displayname,
    )?;
    propagate_profile(&state, &user_id).await?;
    Ok(Json(json!({})))
}

/// `PUT /_matrix/client/v3/profile/{userId}/avatar_url`
async fn put_profile_avatar(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path(user_id): axum::extract::Path<String>,
    Json(request): Json<AvatarRequest>,
) -> Result<Json<Value>, MatrixError> {
    set_own_avatar(
        &state.profiles,
        &identity.user_id,
        &user_id,
        request.avatar_url,
    )?;
    propagate_profile(&state, &user_id).await?;
    Ok(Json(json!({})))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profiles::{MAX_KEY_BYTES, MAX_PROFILE_BYTES};
    use spindle_store::FjallStore;
    use std::sync::Arc;

    const SERVER: &str = "example.org";
    const ALICE: &str = "@alice:example.org";
    const BOB: &str = "@bob:example.org";

    /// Runs `test` over an empty store: no `AppState`, no router.
    fn with_store(test: impl FnOnce(&Arc<FjallStore>)) {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(FjallStore::open(dir.path()).unwrap());
        test(&store);
    }

    fn with_profiles(test: impl FnOnce(&Profiles)) {
        with_store(|store| test(&Profiles::new(Arc::clone(store))));
    }

    fn fields(value: Value) -> serde_json::Map<String, Value> {
        serde_json::from_value(value).unwrap()
    }

    fn profile(value: Value) -> Profile {
        serde_json::from_value(value).unwrap()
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
    fn a_user_of_this_server_is_local() {
        assert_eq!(
            profile_home(ALICE, SERVER).unwrap(),
            ProfileHome::Local("alice")
        );
    }

    #[test]
    fn a_local_id_without_the_sigil_keeps_its_server_part() {
        assert_eq!(
            profile_home("alice:example.org", SERVER).unwrap(),
            ProfileHome::Local("alice:example.org")
        );
    }

    #[test]
    fn a_user_of_another_server_is_remote() {
        // The first colon splits, so a port stays with the domain.
        for (user_id, domain) in [
            ("@alice:elsewhere.example", "elsewhere.example"),
            ("@alice:example.org:8448", "example.org:8448"),
            ("@alice:x:example.org", "x:example.org"),
            ("alice:elsewhere.example", "elsewhere.example"),
        ] {
            assert_eq!(
                profile_home(user_id, SERVER).unwrap(),
                ProfileHome::Remote(domain)
            );
        }
    }

    #[test]
    fn an_id_without_a_server_is_bad_json() {
        assert_refused(
            profile_home("@alice", SERVER),
            StatusCode::BAD_REQUEST,
            "M_BAD_JSON",
            "@alice is not a user ID",
        );
    }

    #[test]
    fn only_a_registered_account_exists() {
        with_store(|store| {
            let accounts = Accounts::new(store.as_ref(), SERVER);
            accounts.register_service("alice").unwrap();
            assert!(account_exists(&accounts, "alice").unwrap());
            assert!(!account_exists(&accounts, "bob").unwrap());
        });
    }

    #[test]
    fn an_unknown_local_user_is_not_found() {
        assert_refused::<()>(
            Err(not_here(BOB)),
            StatusCode::NOT_FOUND,
            "M_NOT_FOUND",
            "@bob:example.org is not here",
        );
    }

    #[test]
    fn a_local_profile_is_the_stored_row() {
        with_profiles(|profiles| {
            assert_eq!(local_profile(profiles, ALICE).unwrap(), json!({}));
            write_field(profiles, ALICE, "displayname", Some(json!("Alice"))).unwrap();
            write_field(profiles, ALICE, "org.example.k", Some(json!([1]))).unwrap();
            assert_eq!(
                local_profile(profiles, ALICE).unwrap(),
                json!({ "displayname": "Alice", "org.example.k": [1] })
            );
            assert_eq!(local_profile(profiles, BOB).unwrap(), json!({}));
        });
    }

    #[test]
    fn a_literal_read_leaves_out_a_field_that_is_not_set() {
        let profile = json!({ "displayname": "Alice", "avatar_url": null });
        assert_eq!(
            optional_field(&profile, "displayname"),
            json!({ "displayname": "Alice" })
        );
        assert_eq!(optional_field(&profile, "avatar_url"), json!({}));
        assert_eq!(optional_field(&json!({}), "displayname"), json!({}));
    }

    #[test]
    fn a_generic_read_refuses_a_field_that_is_not_set() {
        let profile = json!({ "org.example.k": { "a": 1 }, "org.example.null": null });
        assert_eq!(
            required_field(&profile, ALICE, "org.example.k").unwrap(),
            json!({ "org.example.k": { "a": 1 } })
        );
        for key in ["org.example.null", "org.example.unset"] {
            assert_refused(
                required_field(&profile, ALICE, key),
                StatusCode::NOT_FOUND,
                "M_NOT_FOUND",
                &format!("@alice:example.org has no {key}"),
            );
        }
    }

    #[test]
    fn an_owner_edits_without_an_admin_lookup() {
        check_edit(ALICE, ALICE, || panic!("the owner needs no admin lookup")).unwrap();
    }

    #[test]
    fn an_admin_edits_for_another_user_and_a_stranger_does_not() {
        check_edit(BOB, ALICE, || Ok(true)).unwrap();
        assert_refused(
            check_edit(BOB, ALICE, || Ok(false)),
            StatusCode::FORBIDDEN,
            "M_FORBIDDEN",
            "a profile belongs to its user",
        );
    }

    #[test]
    fn a_failed_admin_lookup_is_not_a_refusal() {
        // `Busy` has its own answer in `routes::internal`, so this also
        // shows that the error goes through that mapping.
        let error = check_edit(BOB, ALICE, || Err(AccountError::Busy)).unwrap_err();
        assert_eq!(error.status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(error.errcode, "M_LIMIT_EXCEEDED");
    }

    #[test]
    fn a_body_must_carry_the_key_of_its_path() {
        let body = fields(json!({ "displayname": "Alice", "m.tz": null }));
        assert_eq!(
            named_value(body.clone(), "displayname").unwrap(),
            json!("Alice")
        );
        // A null is a value: it clears the field.
        assert_eq!(named_value(body.clone(), "m.tz").unwrap(), Value::Null);
        assert_refused(
            named_value(body, "avatar_url"),
            StatusCode::BAD_REQUEST,
            "M_BAD_JSON",
            "the body must carry avatar_url",
        );
    }

    #[test]
    fn a_field_write_sets_and_clears() {
        with_profiles(|profiles| {
            write_field(profiles, ALICE, "avatar_url", Some(json!("mxc://a/b"))).unwrap();
            assert_eq!(
                profiles.get(ALICE).unwrap().avatar_url.as_deref(),
                Some("mxc://a/b")
            );
            write_field(profiles, ALICE, "avatar_url", None).unwrap();
            assert_eq!(profiles.get(ALICE).unwrap().avatar_url, None);
        });
    }

    #[test]
    fn an_owner_sets_and_clears_the_display_name() {
        with_profiles(|profiles| {
            write_field(profiles, ALICE, "avatar_url", Some(json!("mxc://a/b"))).unwrap();
            set_own_displayname(profiles, ALICE, ALICE, Some("Alice".to_owned())).unwrap();
            assert_eq!(
                local_profile(profiles, ALICE).unwrap(),
                json!({ "displayname": "Alice", "avatar_url": "mxc://a/b" })
            );
            set_own_displayname(profiles, ALICE, ALICE, None).unwrap();
            assert_eq!(
                local_profile(profiles, ALICE).unwrap(),
                json!({ "avatar_url": "mxc://a/b" })
            );
        });
    }

    #[test]
    fn an_owner_sets_and_clears_the_avatar() {
        with_profiles(|profiles| {
            write_field(profiles, ALICE, "displayname", Some(json!("Alice"))).unwrap();
            set_own_avatar(profiles, ALICE, ALICE, Some("mxc://a/b".to_owned())).unwrap();
            assert_eq!(
                local_profile(profiles, ALICE).unwrap(),
                json!({ "displayname": "Alice", "avatar_url": "mxc://a/b" })
            );
            set_own_avatar(profiles, ALICE, ALICE, None).unwrap();
            assert_eq!(
                local_profile(profiles, ALICE).unwrap(),
                json!({ "displayname": "Alice" })
            );
        });
    }

    #[test]
    fn a_literal_clear_works_on_a_profile_already_over_the_cap() {
        // Rows from before the cap reached the literal routes can be over
        // it in both fields, so one clear does not bring them under.
        with_store(|store| {
            let profiles = Profiles::new(Arc::clone(store));
            let big = "x".repeat(MAX_PROFILE_BYTES);
            let row = json!({ "displayname": big, "avatar_url": big });
            Store::put(
                store.as_ref(),
                &spindle_core::keys::profile(ALICE),
                &serde_json::to_vec(&row).unwrap(),
            )
            .unwrap();
            set_own_displayname(&profiles, ALICE, ALICE, None).unwrap();
            assert_eq!(
                local_profile(&profiles, ALICE).unwrap(),
                json!({ "avatar_url": big })
            );
            set_own_avatar(&profiles, ALICE, ALICE, None).unwrap();
            assert_eq!(local_profile(&profiles, ALICE).unwrap(), json!({}));
        });
    }

    #[test]
    fn a_literal_write_to_another_users_profile_stores_nothing() {
        with_profiles(|profiles| {
            let stored = json!({ "displayname": "Alice", "avatar_url": "mxc://a/b" });
            replace_profile(profiles, ALICE, fields(stored.clone())).unwrap();
            for value in [Some("mxc://b/b".to_owned()), None] {
                for result in [
                    set_own_displayname(profiles, BOB, ALICE, value.clone()),
                    set_own_avatar(profiles, BOB, ALICE, value),
                ] {
                    assert_refused(
                        result,
                        StatusCode::FORBIDDEN,
                        "M_FORBIDDEN",
                        "a profile belongs to its user",
                    );
                }
            }
            assert_eq!(local_profile(profiles, ALICE).unwrap(), stored);
            assert_eq!(local_profile(profiles, BOB).unwrap(), json!({}));
        });
    }

    #[test]
    fn a_replace_returns_the_profile_before_and_after() {
        with_profiles(|profiles| {
            write_field(profiles, ALICE, "displayname", Some(json!("Alice"))).unwrap();
            let (before, after) = replace_profile(
                profiles,
                ALICE,
                fields(json!({ "avatar_url": "mxc://a/b" })),
            )
            .unwrap();
            assert_eq!(before.displayname.as_deref(), Some("Alice"));
            assert_eq!(after.displayname, None);
            assert_eq!(after.avatar_url.as_deref(), Some("mxc://a/b"));
        });
    }

    #[test]
    fn each_field_refusal_has_its_status_and_errcode() {
        let long_key = "k".repeat(MAX_KEY_BYTES + 1);
        let cases = [
            (
                long_key.as_str(),
                json!("v"),
                "M_KEY_TOO_LARGE",
                "a profile key is at most 255 bytes",
            ),
            (
                "org.example.big",
                json!("v".repeat(MAX_PROFILE_BYTES)),
                "M_PROFILE_TOO_LARGE",
                "a profile is at most 65536 bytes",
            ),
            (
                "m.tz",
                json!("not a zone"),
                "M_INVALID_PARAM",
                "m.tz is an IANA time zone name, such as Europe/Paris",
            ),
            (
                "displayname",
                json!(1),
                "M_BAD_JSON",
                "displayname and avatar_url are strings",
            ),
        ];
        with_profiles(|profiles| {
            for (key, value, errcode, message) in cases {
                let mut body = serde_json::Map::new();
                body.insert(key.to_owned(), value.clone());
                assert_refused(
                    write_field(profiles, ALICE, key, Some(value)),
                    StatusCode::BAD_REQUEST,
                    errcode,
                    message,
                );
                assert_refused(
                    replace_profile(profiles, ALICE, body),
                    StatusCode::BAD_REQUEST,
                    errcode,
                    message,
                );
            }
            assert_eq!(local_profile(profiles, ALICE).unwrap(), json!({}));
        });
    }

    #[test]
    fn only_the_name_and_avatar_are_member_fields() {
        assert!(is_member_field("displayname"));
        assert!(is_member_field("avatar_url"));
        assert!(!is_member_field("m.tz"));
        assert!(!is_member_field("Displayname"));
    }

    #[test]
    fn a_replace_reaches_rooms_only_for_a_changed_name_or_avatar() {
        let before = profile(json!({ "displayname": "A", "avatar_url": "mxc://a/b" }));
        for (after, changed) in [
            (
                json!({ "displayname": "A", "avatar_url": "mxc://a/b" }),
                false,
            ),
            (
                json!({ "displayname": "A", "avatar_url": "mxc://a/b", "m.tz": "UTC" }),
                false,
            ),
            (
                json!({ "displayname": "B", "avatar_url": "mxc://a/b" }),
                true,
            ),
            (
                json!({ "displayname": "A", "avatar_url": "mxc://a/c" }),
                true,
            ),
            (json!({ "displayname": "A" }), true),
            (json!({}), true),
        ] {
            assert_eq!(
                member_fields_changed(&before, &profile(after.clone())),
                changed,
                "{after}"
            );
        }
    }

    #[test]
    fn member_content_has_only_the_fields_that_are_set() {
        for (stored, content) in [
            (json!({ "m.tz": "UTC" }), json!({ "membership": "join" })),
            (
                json!({ "displayname": "A" }),
                json!({ "membership": "join", "displayname": "A" }),
            ),
            (
                json!({ "avatar_url": "mxc://a/b" }),
                json!({ "membership": "join", "avatar_url": "mxc://a/b" }),
            ),
            (
                json!({ "displayname": "A", "avatar_url": "mxc://a/b" }),
                json!({
                    "membership": "join",
                    "displayname": "A",
                    "avatar_url": "mxc://a/b",
                }),
            ),
        ] {
            assert_eq!(member_content(&profile(stored)), content);
        }
    }
}

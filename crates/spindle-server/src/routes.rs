//! The route table, and the router built from it.
//!
//! One table, so [`surface`](crate::surface)'s claims can be checked against
//! what is actually mounted rather than against a second list that agrees with
//! the first only until someone edits one of them.

use crate::AppState;
use crate::accounts::{AccountError, Accounts};
use crate::errors::MatrixError;
use axum::extract::{ConnectInfo, Request};
use axum::http::{HeaderValue, header};
use axum::middleware::Next;
use axum::response::Response;
use axum::{Json, Router, extract::State, http::StatusCode, response::IntoResponse};
use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::net::SocketAddr;

/// Every path this server answers.
///
/// Exposed so a test can compare it against [`surface::required_routes`].
/// The coverage gate (`scripts/coverage-dashboard.py --check`) compares
/// this table against the router itself and fails on any served path it
/// lacks, so the table cannot drift from the router again (#930). The one
/// part of the served surface that is not here is the config-gated paths:
/// they answer `M_UNRECOGNIZED` until their switch is on, so this table,
/// which the surface test holds to a minimal-config server, cannot claim
/// them. The gate keeps them in its `MOUNTED_EXCLUSIONS`, each with the
/// switch that gates it.
pub const MOUNTED: &[&str] = &[
    "/.well-known/matrix/client",
    "/.well-known/matrix/server",
    "/.well-known/matrix/support",
    "/_matrix/client/unstable/im.nheko.summary/rooms/{room_id_or_alias}/summary",
    "/_matrix/client/unstable/io.element.msc4195/rtc/livekit/delegate_delayed_leave",
    "/_matrix/client/unstable/io.element.msc4195/rtc/livekit/get_token",
    "/_matrix/client/unstable/io.element.msc4388/rendezvous",
    "/_matrix/client/unstable/io.element.msc4388/rendezvous/{id}",
    "/_matrix/client/unstable/io.element.msc4388/rendezvous/{id}/{txn_id}",
    "/_matrix/client/unstable/io.element.msc4502/rooms/{room_id}/is_joined",
    "/_matrix/client/unstable/io.element.msc4512/appservice/fed_proxy",
    "/_matrix/client/unstable/com.beeper.msc4437/profile/{user_id}",
    "/_matrix/client/unstable/org.matrix.msc3814.v1/dehydrated_device",
    "/_matrix/client/unstable/org.matrix.msc3814.v1/dehydrated_device/{device_id}/events",
    "/_matrix/client/unstable/org.matrix.msc3916/media/config",
    "/_matrix/client/unstable/org.matrix.msc3916/media/download/{server_name}/{media_id}",
    "/_matrix/client/unstable/org.matrix.msc3916/media/download/{server_name}/{media_id}/{file_name}",
    "/_matrix/client/unstable/org.matrix.msc3916/media/preview_url",
    "/_matrix/client/unstable/org.matrix.msc3916/media/thumbnail/{server_name}/{media_id}",
    "/_matrix/client/unstable/org.matrix.msc4108/rendezvous",
    "/_matrix/client/unstable/org.matrix.msc4140/delayed_events",
    "/_matrix/client/unstable/org.matrix.msc4140/delayed_events/{delay_id}",
    "/_matrix/client/unstable/org.matrix.msc4140/delayed_events/{delay_id}/{action}",
    "/_matrix/client/unstable/org.matrix.msc4140/rooms/{room_id}/delayed_event/{event_type}/{txn_id}",
    "/_matrix/client/unstable/org.matrix.msc4143/rtc/transports",
    "/_matrix/client/unstable/org.matrix.simplified_msc3575/sync",
    "/_matrix/client/v1/admin/lock/{user_id}",
    "/_matrix/client/v1/admin/suspend/{user_id}",
    "/_matrix/client/v1/appservice/fed_proxy",
    "/_matrix/client/v1/appservice/{appservice_id}/ping",
    "/_matrix/client/v1/delayed_events/{delay_id}",
    "/_matrix/client/v1/delayed_events/{delay_id}/{action}",
    "/_matrix/client/v1/login/get_token",
    "/_matrix/client/v1/media/config",
    "/_matrix/client/v1/media/download/{server_name}/{media_id}",
    "/_matrix/client/v1/rendezvous",
    "/_matrix/client/v1/rendezvous/{id}",
    "/_matrix/client/v1/rendezvous/{id}/{txn_id}",
    "/_matrix/client/v1/media/download/{server_name}/{media_id}/{file_name}",
    "/_matrix/client/v1/media/preview_url",
    "/_matrix/client/v1/media/thumbnail/{server_name}/{media_id}",
    "/_matrix/client/v1/mutual_rooms",
    "/_matrix/client/v1/register/m.login.registration_token/validity",
    "/_matrix/client/v1/room_summary/{room_id_or_alias}",
    "/_matrix/client/v1/rooms/{room_id}/hierarchy",
    "/_matrix/client/v1/rooms/{room_id}/relations/{event_id}",
    "/_matrix/client/v1/rooms/{room_id}/relations/{event_id}/{rel_type}",
    "/_matrix/client/v1/rooms/{room_id}/relations/{event_id}/{rel_type}/{event_type}",
    "/_matrix/client/v1/rooms/{room_id}/threads",
    "/_matrix/client/v1/rooms/{room_id}/timestamp_to_event",
    "/_matrix/client/v1/rtc/transports",
    "/_matrix/client/v3/account/3pid",
    "/_matrix/client/v3/account/3pid/add",
    "/_matrix/client/v3/account/3pid/delete",
    "/_matrix/client/v3/account/3pid/email/requestToken",
    "/_matrix/client/v3/account/deactivate",
    "/_matrix/client/v3/account/password",
    "/_matrix/client/v3/account/password/email/requestToken",
    "/_matrix/client/v3/account/whoami",
    "/_matrix/client/v3/admin/whois/{user_id}",
    "/_matrix/client/v3/auth/{auth_type}/fallback/web",
    "/_matrix/client/v3/capabilities",
    "/_matrix/client/v3/createRoom",
    "/_matrix/client/v3/delete_devices",
    "/_matrix/client/v3/devices",
    "/_matrix/client/v3/devices/{device_id}",
    "/_matrix/client/v3/directory/list/room/{room_id}",
    "/_matrix/client/v3/directory/room/{room_alias}",
    "/_matrix/client/v3/join/{room_id_or_alias}",
    "/_matrix/client/v3/joined_rooms",
    "/_matrix/client/v3/keys/changes",
    "/_matrix/client/v3/keys/claim",
    "/_matrix/client/v3/keys/device_signing/upload",
    "/_matrix/client/v3/keys/query",
    "/_matrix/client/v3/keys/signatures/upload",
    "/_matrix/client/v3/keys/upload",
    "/_matrix/client/v3/knock/{room_id_or_alias}",
    "/_matrix/client/v3/login",
    "/_matrix/client/v3/logout",
    "/_matrix/client/v3/logout/all",
    "/_matrix/client/v3/notifications",
    "/_matrix/client/v3/presence/{user_id}/status",
    "/_matrix/client/v3/profile/{user_id}",
    "/_matrix/client/v3/profile/{user_id}/avatar_url",
    "/_matrix/client/v3/profile/{user_id}/displayname",
    "/_matrix/client/v3/profile/{user_id}/{key}",
    "/_matrix/client/v3/publicRooms",
    "/_matrix/client/v3/pushers",
    "/_matrix/client/v3/pushers/set",
    "/_matrix/client/v3/pushrules/",
    "/_matrix/client/v3/pushrules/global/",
    "/_matrix/client/v3/pushrules/{scope}/{kind}/{rule_id}",
    "/_matrix/client/v3/pushrules/{scope}/{kind}/{rule_id}/actions",
    "/_matrix/client/v3/pushrules/{scope}/{kind}/{rule_id}/enabled",
    "/_matrix/client/v3/refresh",
    "/_matrix/client/v3/register",
    "/_matrix/client/v3/register/available",
    "/_matrix/client/v3/register/email/requestToken",
    "/_matrix/client/v3/room_keys/keys",
    "/_matrix/client/v3/room_keys/keys/{room_id}",
    "/_matrix/client/v3/room_keys/keys/{room_id}/{session_id}",
    "/_matrix/client/v3/room_keys/version",
    "/_matrix/client/v3/room_keys/version/{version}",
    "/_matrix/client/v3/rooms/{room_id}/aliases",
    "/_matrix/client/v3/rooms/{room_id}/ban",
    "/_matrix/client/v3/rooms/{room_id}/context/{event_id}",
    "/_matrix/client/v3/rooms/{room_id}/delayed_event/{event_type}/{txn_id}",
    "/_matrix/client/v3/rooms/{room_id}/event/{event_id}",
    "/_matrix/client/v3/rooms/{room_id}/forget",
    "/_matrix/client/v3/rooms/{room_id}/initialSync",
    "/_matrix/client/v3/rooms/{room_id}/invite",
    "/_matrix/client/v3/rooms/{room_id}/is_joined",
    "/_matrix/client/v3/rooms/{room_id}/join",
    "/_matrix/client/v3/rooms/{room_id}/joined_members",
    "/_matrix/client/v3/rooms/{room_id}/kick",
    "/_matrix/client/v3/rooms/{room_id}/leave",
    "/_matrix/client/v3/rooms/{room_id}/members",
    "/_matrix/client/v3/rooms/{room_id}/messages",
    "/_matrix/client/v3/rooms/{room_id}/read_markers",
    "/_matrix/client/v3/rooms/{room_id}/receipt/{receipt_type}/{event_id}",
    "/_matrix/client/v3/rooms/{room_id}/redact/{event_id}/{txn_id}",
    "/_matrix/client/v3/rooms/{room_id}/report",
    "/_matrix/client/v3/rooms/{room_id}/report/{event_id}",
    "/_matrix/client/v3/rooms/{room_id}/send/{event_type}/{txn_id}",
    "/_matrix/client/v3/rooms/{room_id}/state",
    "/_matrix/client/v3/rooms/{room_id}/state/{event_type}",
    "/_matrix/client/v3/rooms/{room_id}/state/{event_type}/",
    "/_matrix/client/v3/rooms/{room_id}/state/{event_type}/{state_key}",
    "/_matrix/client/v3/rooms/{room_id}/typing/{user_id}",
    "/_matrix/client/v3/rooms/{room_id}/unban",
    "/_matrix/client/v3/rooms/{room_id}/upgrade",
    "/_matrix/client/v3/rtc/livekit/delegate_delayed_leave",
    "/_matrix/client/v3/rtc/livekit/get_token",
    "/_matrix/client/v3/search",
    "/_matrix/client/v3/sendToDevice/{event_type}/{txn_id}",
    "/_matrix/client/v3/sync",
    "/_matrix/client/v3/thirdparty/location",
    "/_matrix/client/v3/thirdparty/location/{protocol}",
    "/_matrix/client/v3/thirdparty/protocol/{protocol}",
    "/_matrix/client/v3/thirdparty/protocols",
    "/_matrix/client/v3/thirdparty/user",
    "/_matrix/client/v3/thirdparty/user/{protocol}",
    "/_matrix/client/v3/user/{user_id}/account_data/{event_type}",
    "/_matrix/client/v3/user/{user_id}/filter",
    "/_matrix/client/v3/user/{user_id}/filter/{filter_id}",
    "/_matrix/client/v3/user/{user_id}/openid/request_token",
    "/_matrix/client/v3/user/{user_id}/rooms/{room_id}/account_data/{event_type}",
    "/_matrix/client/v3/user/{user_id}/rooms/{room_id}/tags",
    "/_matrix/client/v3/user/{user_id}/rooms/{room_id}/tags/{tag}",
    "/_matrix/client/v3/user_directory/search",
    "/_matrix/client/v3/users/{user_id}/report",
    "/_matrix/client/v3/voip/turnServer",
    "/_matrix/client/versions",
    "/_matrix/federation/unstable/io.element.msc4195/rtc/livekit/get_token",
    "/_matrix/federation/v1/backfill/{room_id}",
    "/_matrix/federation/v1/event/{event_id}",
    "/_matrix/federation/v1/event_auth/{room_id}/{event_id}",
    "/_matrix/federation/v1/get_missing_events/{room_id}",
    "/_matrix/federation/v1/hierarchy/{room_id}",
    "/_matrix/federation/v1/make_join/{room_id}/{user_id}",
    "/_matrix/federation/v1/make_knock/{room_id}/{user_id}",
    "/_matrix/federation/v1/make_leave/{room_id}/{user_id}",
    "/_matrix/federation/v1/media/download/{media_id}",
    "/_matrix/federation/v1/media/thumbnail/{media_id}",
    "/_matrix/federation/v1/openid/userinfo",
    "/_matrix/federation/v1/publicRooms",
    "/_matrix/federation/v1/query/directory",
    "/_matrix/federation/v1/query/profile",
    "/_matrix/federation/v1/rtc/livekit/get_token",
    "/_matrix/federation/v1/send/{txn_id}",
    "/_matrix/federation/v1/send_knock/{room_id}/{event_id}",
    "/_matrix/federation/v1/state/{room_id}",
    "/_matrix/federation/v1/state_ids/{room_id}",
    "/_matrix/federation/v1/timestamp_to_event/{room_id}",
    "/_matrix/federation/v1/user/devices/{user_id}",
    "/_matrix/federation/v1/user/keys/claim",
    "/_matrix/federation/v1/user/keys/query",
    "/_matrix/federation/v1/version",
    "/_matrix/federation/v2/invite/{room_id}/{event_id}",
    "/_matrix/federation/v2/send_join/{room_id}/{event_id}",
    "/_matrix/federation/v2/send_leave/{room_id}/{event_id}",
    "/_matrix/key/v2/query",
    "/_matrix/key/v2/query/{server_name}",
    "/_matrix/key/v2/server",
    "/_matrix/media/v1/create",
    "/_matrix/media/v3/config",
    "/_matrix/media/v3/download/{server_name}/{media_id}",
    "/_matrix/media/v3/download/{server_name}/{media_id}/{file_name}",
    "/_matrix/media/v3/thumbnail/{server_name}/{media_id}",
    "/_matrix/media/v3/upload",
    "/_matrix/media/v3/upload/{server_name}/{media_id}",
    "/_spindle/admin/ui",
    "/_spindle/admin/ui/app.js",
    "/_spindle/admin/ui/styles.css",
    "/_spindle/admin/v1/audit",
    "/_spindle/admin/v1/auth_providers/{provider}/users/{external_id}",
    "/_spindle/admin/v1/backup",
    "/_spindle/admin/v1/backup/stream",
    "/_spindle/admin/v1/event_reports",
    "/_spindle/admin/v1/event_reports/{report_id}",
    "/_spindle/admin/v1/federation/deny",
    "/_spindle/admin/v1/federation/destinations",
    "/_spindle/admin/v1/federation/destinations/{destination}",
    "/_spindle/admin/v1/federation/destinations/{destination}/reset_connection",
    "/_spindle/admin/v1/federation/destinations/{destination}/rooms",
    "/_spindle/admin/v1/media/protect/{media_id}",
    "/_spindle/admin/v1/media/protect/{server_name}/{media_id}",
    "/_spindle/admin/v1/media/quarantine/{server_name}/{media_id}",
    "/_spindle/admin/v1/media/unprotect/{media_id}",
    "/_spindle/admin/v1/media/unprotect/{server_name}/{media_id}",
    "/_spindle/admin/v1/media/unquarantine/{server_name}/{media_id}",
    "/_spindle/admin/v1/media/{server_name}/{media_id}",
    "/_spindle/admin/v1/purge_media_cache",
    "/_spindle/admin/v1/registration_tokens",
    "/_spindle/admin/v1/registration_tokens/new",
    "/_spindle/admin/v1/registration_tokens/{token}",
    "/_spindle/admin/v1/registrations/pending",
    "/_spindle/admin/v1/registrations/pending/{user_id}/approve",
    "/_spindle/admin/v1/registrations/pending/{user_id}/reject",
    "/_spindle/admin/v1/room/{room_id}/media/quarantine",
    "/_spindle/admin/v1/rooms",
    "/_spindle/admin/v1/rooms/{room_id}",
    "/_spindle/admin/v1/rooms/{room_id}/block",
    "/_spindle/admin/v1/rooms/{room_id}/make_room_admin",
    "/_spindle/admin/v1/rooms/{room_id}/members",
    "/_spindle/admin/v1/rooms/{room_id}/purge_history",
    "/_spindle/admin/v1/rooms/{room_id}/state",
    "/_spindle/admin/v1/rooms/{room_id}/state_at",
    "/_spindle/admin/v1/rooms/{room_id}/timeline",
    "/_spindle/admin/v1/rtc/sfu",
    "/_spindle/admin/v1/scheduled_tasks",
    "/_spindle/admin/v1/send_server_notice",
    "/_spindle/admin/v1/server_version",
    "/_spindle/admin/v1/user/{user_id}/media/quarantine",
    "/_spindle/admin/v1/username_available",
    "/_spindle/admin/v1/users",
    "/_spindle/admin/v1/users/{user_id}",
    "/_spindle/admin/v1/users/{user_id}/admin",
    "/_spindle/admin/v1/users/{user_id}/deactivate",
    "/_spindle/admin/v1/users/{user_id}/devices",
    "/_spindle/admin/v1/users/{user_id}/devices/{device_id}",
    "/_spindle/admin/v1/users/{user_id}/joined_rooms",
    "/_spindle/admin/v1/users/{user_id}/media",
    "/_spindle/admin/v1/users/{user_id}/password_hash",
    "/_spindle/admin/v1/users/{user_id}/reset_link",
    "/_spindle/admin/v1/users/{user_id}/reset_password",
    "/_spindle/admin/v1/whois/{user_id}",
    "/_spindle/rtc/livekit/get_token",
    "/_spindle/rtc/livekit/sfu/get",
    "/_spindle/rtc/livekit/sfu/webhook",
    "/_synapse/admin/v1/audit",
    "/_synapse/admin/v1/auth_providers/{provider}/users/{external_id}",
    "/_synapse/admin/v1/backup",
    "/_synapse/admin/v1/deactivate/{user_id}",
    "/_synapse/admin/v1/event_reports",
    "/_synapse/admin/v1/event_reports/{report_id}",
    "/_synapse/admin/v1/federation/deny",
    "/_synapse/admin/v1/federation/destinations",
    "/_synapse/admin/v1/federation/destinations/{destination}",
    "/_synapse/admin/v1/federation/destinations/{destination}/reset_connection",
    "/_synapse/admin/v1/federation/destinations/{destination}/rooms",
    "/_synapse/admin/v1/media/protect/{media_id}",
    "/_synapse/admin/v1/media/protect/{server_name}/{media_id}",
    "/_synapse/admin/v1/media/quarantine/{server_name}/{media_id}",
    "/_synapse/admin/v1/media/unprotect/{media_id}",
    "/_synapse/admin/v1/media/unprotect/{server_name}/{media_id}",
    "/_synapse/admin/v1/media/unquarantine/{server_name}/{media_id}",
    "/_synapse/admin/v1/media/{server_name}/{media_id}",
    "/_synapse/admin/v1/purge_history/{room_id}",
    "/_synapse/admin/v1/purge_media_cache",
    "/_synapse/admin/v1/register",
    "/_synapse/admin/v1/registration_tokens",
    "/_synapse/admin/v1/registration_tokens/new",
    "/_synapse/admin/v1/registration_tokens/{token}",
    "/_synapse/admin/v1/registrations/pending",
    "/_synapse/admin/v1/registrations/pending/{user_id}/approve",
    "/_synapse/admin/v1/registrations/pending/{user_id}/reject",
    "/_synapse/admin/v1/reset_password/{user_id}",
    "/_synapse/admin/v1/room/{room_id}/media/quarantine",
    "/_synapse/admin/v1/rooms",
    "/_synapse/admin/v1/rooms/{room_id}",
    "/_synapse/admin/v1/rooms/{room_id}/block",
    "/_synapse/admin/v1/rooms/{room_id}/make_room_admin",
    "/_synapse/admin/v1/rooms/{room_id}/members",
    "/_synapse/admin/v1/rooms/{room_id}/purge_history",
    "/_synapse/admin/v1/rooms/{room_id}/state",
    "/_synapse/admin/v1/rooms/{room_id}/state_at",
    "/_synapse/admin/v1/rooms/{room_id}/timeline",
    "/_synapse/admin/v1/rtc/sfu",
    "/_synapse/admin/v1/scheduled_tasks",
    "/_synapse/admin/v1/send_server_notice",
    "/_synapse/admin/v1/server_version",
    "/_synapse/admin/v1/user/{user_id}/media/quarantine",
    "/_synapse/admin/v1/username_available",
    "/_synapse/admin/v1/users",
    "/_synapse/admin/v1/users/{user_id}",
    "/_synapse/admin/v1/users/{user_id}/admin",
    "/_synapse/admin/v1/users/{user_id}/deactivate",
    "/_synapse/admin/v1/users/{user_id}/devices",
    "/_synapse/admin/v1/users/{user_id}/devices/{device_id}",
    "/_synapse/admin/v1/users/{user_id}/joined_rooms",
    "/_synapse/admin/v1/users/{user_id}/media",
    "/_synapse/admin/v1/users/{user_id}/password_hash",
    "/_synapse/admin/v1/users/{user_id}/reset_link",
    "/_synapse/admin/v1/users/{user_id}/reset_password",
    "/_synapse/admin/v1/whois/{user_id}",
    "/_synapse/admin/v2/rooms/delete_status/{delete_id}",
    "/_synapse/admin/v2/rooms/{room_id}",
    "/_synapse/admin/v2/rooms/{room_id}/delete_status",
    "/_synapse/admin/v2/users",
    "/_synapse/admin/v2/users/{user_id}",
    "/_synapse/admin/v2/users/{user_id}/delete_devices",
    "/_synapse/admin/v2/users/{user_id}/devices",
    "/_synapse/admin/v2/users/{user_id}/devices/{device_id}",
    "/_synapse/client/rendezvous/{session_id}",
    "/_synapse/mas/allow_cross_signing_reset",
    "/_synapse/mas/delete_device",
    "/_synapse/mas/delete_user",
    "/_synapse/mas/is_localpart_available",
    "/_synapse/mas/provision_user",
    "/_synapse/mas/query_user",
    "/_synapse/mas/reactivate_user",
    "/_synapse/mas/set_displayname",
    "/_synapse/mas/sync_devices",
    "/_synapse/mas/unset_displayname",
    "/_synapse/mas/update_device_display_name",
    "/_synapse/mas/upsert_device",
    "/account/cross-signing-reset",
    "/account/deactivate",
    "/account/emails/add",
    "/account/emails/remove",
    "/account/logout",
    "/account/password",
    "/account/profile",
    "/account/recovery/generate",
    "/account/sessions/end",
    "/health",
    "/oauth2/device_authorization",
    "/oauth2/registration",
    "/oauth2/revoke",
    "/oauth2/token",
    "/ready",
];

/// The server's routes.
///
/// Split by what a route is *about* rather than by spec section, because the
/// spec's own grouping cuts across the same path prefixes: `/rooms/{id}/...`
/// holds membership, timeline and state alike. Each domain's builder lives
/// in the `*_routes` module that holds its handlers, so this function only
/// assembles them.
pub fn router(state: AppState) -> Router {
    let routes = Router::new()
        .merge(crate::account_routes::routes())
        .merge(crate::room_routes::routes())
        .merge(crate::keys_routes::routes())
        .merge(crate::sync_routes::routes())
        .merge(crate::account_data_routes::routes())
        .merge(crate::moderation_routes::routes())
        .merge(crate::profile_routes::routes())
        .merge(crate::push_routes::routes())
        .merge(crate::appservice_routes::routes())
        .merge(crate::dehydrated::routes())
        .merge(crate::device_routes::routes())
        .merge(crate::presence_routes::routes())
        .merge(crate::directory_routes::routes())
        .merge(crate::timeline_routes::routes())
        .merge(crate::thirdparty_routes::routes())
        .merge(crate::voip_routes::routes())
        .merge(crate::delayed_routes::routes())
        .merge(crate::media_routes::routes(state.media.max_upload_bytes()))
        .merge(crate::discovery_routes::routes())
        .merge(crate::federation_routes::routes())
        .merge(crate::mas::routes())
        .merge(crate::admin::routes())
        .merge(crate::admin_tasks::routes())
        .merge(crate::admin_ui::routes())
        .merge(crate::admin_federation::routes())
        .merge(crate::admin_media::routes())
        .merge(crate::oidc::routes())
        .merge(crate::account::routes())
        .merge(crate::email::routes())
        .merge(crate::threepid::routes())
        .merge(crate::upstream::routes())
        .merge(crate::reauth::routes())
        .merge(crate::recovery::routes())
        .merge(crate::openid::routes())
        .merge(crate::rendezvous::routes())
        .merge(crate::livekit::routes())
        .merge(crate::appservice_proxy::routes());
    // MSC3995 hub mode (#22): mounted only in a build with the feature and
    // only with `[federation.hub] enabled`. Unmounted, its paths fall to
    // the fallback below like any path this server does not speak.
    #[cfg(feature = "hub-mode")]
    let routes = if state.config.federation.hub.enabled {
        routes.merge(crate::hub::routes())
    } else {
        routes
    };
    let issuer_path = state.config.oidc_issuer_path();
    let routes = routes
        // SPEC: an endpoint the server does not recognize answers 404
        // M_UNRECOGNIZED — a JSON verdict, not a bare status. Clients (and
        // Complement's TestUnknownEndpoints) read the errcode to tell "this
        // server does not speak that" from "the thing was not found".
        // …unless an application service has claimed the path (MSC4512),
        // in which case it is forwarded there.
        .fallback(crate::appservice_proxy::proxy_or_unknown)
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            federation_gate,
        ))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            allow_inline_assets,
        ))
        .layer(axum::middleware::from_fn(cors))
        .layer(axum::middleware::from_fn(key_fetch_budget))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            resolve_client_addr,
        ))
        .layer(axum::middleware::from_fn_with_state(state.clone(), observe))
        .with_state(state);
    // The prefix rewrite has to run *before* routing, and a layer on a
    // router runs after it, so the router sits behind the rewrite as the
    // only service of an outer one.
    let routes = tower::Layer::layer(&axum::middleware::map_request(legacy_prefix), routes);
    if issuer_path.is_empty() {
        return Router::new().fallback_service(routes);
    }
    Router::new().fallback_service(tower::Layer::layer(
        &axum::middleware::from_fn_with_state(
            std::sync::Arc::<str>::from(issuer_path),
            issuer_path_prefix,
        ),
        routes,
    ))
}

/// Whether `path` is one of the built-in provider's own: its discovery
/// document, the OAuth endpoints, the account pages and the upstream
/// sign-in. These are what an issuer with a path (#609) moves.
fn is_provider_path(path: &str) -> bool {
    path == "/account"
        || path == "/.well-known/openid-configuration"
        || ["/account/", "/oauth2/", "/upstream/"]
            .iter()
            .any(|prefix| path.starts_with(prefix))
}

/// Serve the built-in provider under the path of its issuer (#609).
///
/// A reverse proxy publishing the provider at `https://example.org/auth/`
/// either strips `/auth` or passes it through; both work, because a
/// provider path arriving with the prefix has it taken off before routing.
/// The pages are written as if they lived at the root, so on the way out
/// the prefix goes back on: on a `Location` that is a path on this
/// server, and on the `href="/` and `action="/` of a page. That rewrite
/// is sound because every value a page interpolates is HTML-escaped, so
/// no `"` from a request can make one of those sequences appear.
async fn issuer_path_prefix(
    State(prefix): State<std::sync::Arc<str>>,
    mut request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let path = request.uri().path();
    let stripped = path
        .strip_prefix(&*prefix)
        .filter(|rest| is_provider_path(rest))
        .map(str::to_owned);
    if let Some(rest) = stripped {
        let with_query = match request.uri().query() {
            Some(query) => format!("{rest}?{query}"),
            None => rest,
        };
        let mut parts = request.uri().clone().into_parts();
        if let Ok(path_and_query) = with_query.parse() {
            parts.path_and_query = Some(path_and_query);
            if let Ok(uri) = axum::http::Uri::from_parts(parts) {
                *request.uri_mut() = uri;
            }
        }
    }
    if !is_provider_path(request.uri().path()) {
        return next.run(request).await;
    }
    let response = next.run(request).await;
    let (mut parts, body) = response.into_parts();
    if let Some(location) = parts
        .headers
        .get(axum::http::header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .filter(|location| location.starts_with('/') && !location.starts_with("//"))
        .and_then(|location| axum::http::HeaderValue::from_str(&format!("{prefix}{location}")).ok())
    {
        parts.headers.insert(axum::http::header::LOCATION, location);
    }
    let html = parts
        .headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.starts_with("text/html"));
    if !html {
        return axum::response::Response::from_parts(parts, body);
    }
    // The pages are a few kilobytes; the bound only keeps a mistake from
    // buffering something that is not one.
    let Ok(bytes) = axum::body::to_bytes(body, 1 << 20).await else {
        return axum::response::Response::from_parts(parts, axum::body::Body::empty());
    };
    let page = String::from_utf8_lossy(&bytes)
        .replace("href=\"/", &format!("href=\"{prefix}/"))
        .replace("action=\"/", &format!("action=\"{prefix}/"));
    parts.headers.remove(axum::http::header::CONTENT_LENGTH);
    axum::response::Response::from_parts(parts, axum::body::Body::from(page))
}

/// Serve the `r0` client and media API prefixes as the `v3` ones.
///
/// `r0` is what every client built before spec v1.1 (late 2021) asks for,
/// and what matrix-js-sdk kept asking for on some endpoints for two years
/// after -- Element Call's full-mesh branch, the peer-to-peer call client
/// (contrib/element-call-full-mesh), registers at `/r0/register` and gets
/// `M_UNRECOGNIZED` from a server that answers only `v3`. The spec has
/// deprecated `r0` but every homeserver in the wild still serves it, and
/// a client that speaks it is refused for no reason a user could act on.
/// The paths are the same endpoints; only the prefix moved.
async fn legacy_prefix(mut request: axum::extract::Request) -> axum::extract::Request {
    const REWRITES: [(&str, &str); 2] = [
        ("/_matrix/client/r0/", "/_matrix/client/v3/"),
        ("/_matrix/media/r0/", "/_matrix/media/v3/"),
    ];
    let path = request.uri().path();
    let Some((from, to)) = REWRITES.iter().find(|(from, _)| path.starts_with(from)) else {
        return request;
    };
    let rewritten = format!("{to}{}", &path[from.len()..]);
    let mut parts = request.uri().clone().into_parts();
    let with_query = match request.uri().query() {
        Some(query) => format!("{rewritten}?{query}"),
        None => rewritten,
    };
    if let Ok(path_and_query) = with_query.parse() {
        parts.path_and_query = Some(path_and_query);
        if let Ok(uri) = axum::http::Uri::from_parts(parts) {
            *request.uri_mut() = uri;
        }
    }
    request
}

/// Time every request and count it, by the route the router matched.
///
/// `MatchedPath` rather than the URI: the raw path carries room and user
/// IDs, so a label taken from it would let any caller mint series until
/// the scrape falls over. The matched path is the template the router
/// holds, so the label set is bounded by the code (#166).
///
/// A request that matched no route has no template, and is counted under
/// a single `unmatched` label rather than by whatever it asked for —
/// otherwise a scanner walking random URLs is an unbounded label source.
async fn observe(
    State(state): State<AppState>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let route = request
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .map_or_else(|| "unmatched".to_owned(), |path| path.as_str().to_owned());
    let method = request.method().to_string();
    let started = std::time::Instant::now();
    // One span per request, named by the matched route rather than the
    // path for the same reason the metric is: the template is bounded, the
    // path is whatever was asked. The fields are OpenTelemetry's HTTP
    // semantic conventions, so an exported trace reads like every other
    // service's. Free when no exporter is configured: the log subscriber
    // shows it only at a level operators do not run at.
    let span = tracing::info_span!(
        "request",
        otel.name = %format!("{method} {route}"),
        http.request.method = %method,
        http.route = %route,
        http.response.status_code = tracing::field::Empty,
    );
    let response = {
        use tracing::Instrument as _;
        next.run(request).instrument(span.clone()).await
    };
    span.record("http.response.status_code", response.status().as_u16());
    let long_poll = response
        .extensions()
        .get::<crate::metrics::LongPoll>()
        .is_some();
    state.metrics.observe_request(
        &route,
        &method,
        response.status().as_u16(),
        started.elapsed(),
        long_poll,
    );
    response
}

/// SPEC (client-server, Web Browser Clients): every response carries the
/// recommended CORS headers, and a preflight `OPTIONS` succeeds without
/// reaching a handler. Without this, no client running *in a browser* —
/// Element Web first among them — can make a single request: the
/// browser blocks every cross-origin response before the app sees it,
/// which presents as "cannot reach homeserver" against a server that is
/// reachable fine from curl and every native client. Complement's Go
/// client never sends an Origin header, which is why no ratcheted test
/// could have caught the omission — a real browser did.
async fn cors(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let preflight = request.method() == axum::http::Method::OPTIONS;
    let mut response = if preflight {
        axum::response::Response::new(axum::body::Body::empty())
    } else {
        next.run(request).await
    };
    let headers = response.headers_mut();
    headers.insert(
        "access-control-allow-origin",
        axum::http::HeaderValue::from_static("*"),
    );
    headers.insert(
        "access-control-allow-methods",
        axum::http::HeaderValue::from_static("GET, POST, PUT, DELETE, OPTIONS"),
    );
    headers.insert(
        "access-control-allow-headers",
        axum::http::HeaderValue::from_static(
            "X-Requested-With, Content-Type, Authorization, If-Match, If-None-Match",
        ),
    );
    response
}

/// Any `/_matrix` path no route above claimed.
/// Answer the server-server API as unknown when `[federation] enabled` is
/// off. A server that does not federate has no federation surface: nothing
/// on the network can ask it to sign, join or serve anything as its
/// `server_name`.
async fn federation_gate(
    State(state): State<AppState>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let path = request.uri().path();
    if !state.config.federation.enabled
        && (path.starts_with("/_matrix/federation/") || path.starts_with("/_matrix/key/"))
    {
        return unknown_endpoint().into_response();
    }
    next.run(request).await
}

fn unknown_endpoint() -> MatrixError {
    MatrixError::new(
        StatusCode::NOT_FOUND,
        "M_UNRECOGNIZED",
        "unrecognized endpoint".to_owned(),
    )
}

/// The registration behind this request's bearer token, if it is an
/// appservice token. Deliberately not derived from the authenticated
/// identity: device IDs are client-chosen at login, so anything derived
/// from them can be worn as a costume by an ordinary account.
pub(crate) fn appservice_of<'a>(
    state: &'a AppState,
    headers: &axum::http::HeaderMap,
) -> Option<&'a std::sync::Arc<crate::appservices::Registration>> {
    let token = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .map(str::trim)?;
    state.appservices.by_token(token)
}

/// `@alice:example.org` and `alice` both mean the same localpart.
pub(crate) fn localpart_of(user: &str) -> String {
    // Folded to lowercase for the same reason registration folds: the
    // grammar is lowercase, and "Alice" logging in means the alice who
    // registered.
    user.strip_prefix('@')
        .and_then(|rest| rest.split(':').next())
        .unwrap_or(user)
        .to_lowercase()
}

/// An account operation that failed for none of the reasons a route
/// answers itself: a 500, except a busy password hasher (#571). That is
/// load, not a fault, and the caller is told when to try again.
pub(crate) fn internal(error: &AccountError) -> MatrixError {
    match error {
        AccountError::Busy => MatrixError::limit_exceeded(crate::passwords::BUSY_RETRY_AFTER_MS),
        // A pending account (MSC3866) is told so by every path that mints
        // a session, so a client can tell "wait" from "wrong".
        AccountError::AwaitingApproval => MatrixError::awaiting_approval(),
        AccountError::Deactivated => MatrixError::forbidden("this account is deactivated"),
        _ => MatrixError::internal(&error.to_string()),
    }
}

/// The caller's address, as far as it can be known.
///
/// The peer address, unless the peer is in `[server] trusted_proxies`; then
/// the address that proxy reports ([`crate::client_addr`] says how far that
/// is believed). Without it every client behind a reverse proxy shares one
/// source key (#831). `resolve_client_addr` does the work once per request,
/// so a handler only reads the answer.
#[derive(Clone)]
pub struct ClientAddr(String);

impl std::fmt::Display for ClientAddr {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl<S: Send + Sync> axum::extract::FromRequestParts<S> for ClientAddr {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        Ok(parts
            .extensions
            .get::<Self>()
            .cloned()
            .unwrap_or_else(|| Self("unknown".to_owned())))
    }
}

/// The policy every built-in page starts with; see [`crate::web`].
const PAGE_POLICY: &str = "default-src 'none'; style-src 'unsafe-inline';";

/// On a branded server, let the built-in pages use inline (`data:`)
/// images and fonts, which is what the logo and a stylesheet's own assets
/// are. Nothing may still be fetched from a URL.
async fn allow_inline_assets(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let mut response = next.run(request).await;
    if state.branding.is_none() {
        return response;
    }
    let widened = response
        .headers()
        .get(header::CONTENT_SECURITY_POLICY)
        .and_then(|value| value.to_str().ok())
        .filter(|policy| policy.starts_with(PAGE_POLICY))
        .and_then(|policy| {
            HeaderValue::from_str(&format!("{policy}; img-src data:; font-src data:")).ok()
        });
    if let Some(policy) = widened {
        response
            .headers_mut()
            .insert(header::CONTENT_SECURITY_POLICY, policy);
    }
    response
}

/// Charge the key fetches a federation request starts to its source (#943).
///
/// Both the X-Matrix check of a server not seen before and the key notary
/// can start a fetch, and a name that fails fast leaves a negative-cache
/// entry. The budget is spent where the fetch starts
/// ([`crate::federation::Federation`]); this layer only names the source
/// and turns a refusal into 429 with `retry_after_ms`. A refused X-Matrix
/// check would otherwise read as a bad signature (401), and the notary as
/// a server with no keys, and neither tells the caller to back off.
async fn key_fetch_budget(
    source: ClientAddr,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let path = request.uri().path();
    if !path.starts_with("/_matrix/federation/") && !path.starts_with("/_matrix/key/") {
        return next.run(request).await;
    }
    let notary = path.starts_with("/_matrix/key/v2/query");
    let (response, refused) =
        crate::federation::with_key_fetch_source(source.to_string(), next.run(request)).await;
    match refused {
        Some(wait) if notary || response.status() == StatusCode::UNAUTHORIZED => {
            MatrixError::limit_exceeded(wait).into_response()
        }
        _ => response,
    }
}

/// Work out the [`ClientAddr`] of a request, before any handler runs.
async fn resolve_client_addr(
    State(state): State<AppState>,
    mut request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let key = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map_or_else(
            || "unknown".to_owned(),
            |info| {
                let forwarded: Vec<&str> = request
                    .headers()
                    .get_all("x-forwarded-for")
                    .iter()
                    .filter_map(|value| value.to_str().ok())
                    .collect();
                crate::client_addr::source_key(
                    info.0.ip(),
                    &forwarded,
                    &state.config.server.trusted_proxies,
                )
            },
        );
    request.extensions_mut().insert(ClientAddr(key));
    next.run(request).await
}

/// The longest transaction id `federation_send` accepts.
pub(crate) const MAX_TXN_ID_LEN: usize = 255;

/// Put an accepted federated invite where the invitee's server will find it.
///
/// Two shapes, because there are two situations. An invite arrives out of
/// band precisely because the invitee's server is usually *not* in the room,
/// so the inviter cannot reach it through an ordinary transaction; then the
/// pending record and its stripped state are the whole of what the invitee's
/// client has to render the room from.
///
/// When this server *is* in the room, that reasoning does not apply and the
/// invite is an event in a log we hold. Recording only the pending row would
/// leave our copy saying the user is still gone, so their own join is refused
/// by the rules reading our state while the inviting server believes it told
/// us. Synapse and Continuwuity both add the invite to a room they hold.
///
/// Idempotent against the copy that may also arrive in a transaction:
/// `ingest` returns early for an event already in the log.
pub(crate) fn record_invite(
    state: &AppState,
    origin: &str,
    room_id: &str,
    event_id: &str,
    target: &str,
    body: &Value,
    signed: &Value,
) -> Result<(), MatrixError> {
    match state.rooms.receive_remote(room_id, event_id, signed) {
        Ok(()) => {
            state.rooms.wake_sync_waiters();
            return Ok(());
        }
        // Held, with a local member, so our copy is current: a refusal by
        // the rules is the verdict on this invite, not a reason to record
        // it out of band. Recording it anyway would show the user an
        // invite the room's power levels or bans never allowed.
        Err(error @ crate::rooms::RoomError::Forbidden(_)) if has_local_member(state, room_id) => {
            return Err(room_error(error));
        }
        // Not held, the out-of-band case the pending record exists for; or
        // a gap (parents not here yet) or a stale copy, where it still
        // stands in. `record_pending_invite` refuses to let it replace a
        // `join` in any of them.
        Err(_) => {}
    }
    // The invite itself goes in, in place of any copy the inviter sent: a
    // client renders an invite from the user's own `invite` membership,
    // and Synapse leaves it out of `invite_room_state` because its own
    // /sync adds it on the way out. This server serves the stored list as
    // it is, so without it an invite from Synapse was never listed (#795).
    let mut invite_state: Vec<Value> = body["invite_room_state"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|event| !(event["type"] == "m.room.member" && event["state_key"] == target))
        // Clients get stripped state only (MSC4311 keeps the client API as
        // it was), while a federated invite may now carry full PDUs.
        .map(|event| {
            let mut stripped = json!({
                "type": event["type"],
                "state_key": event["state_key"],
                "sender": event["sender"],
                "content": event["content"],
            });
            if event["state_key"].is_null() {
                stripped.as_object_mut().map(|o| o.remove("state_key"));
            }
            stripped
        })
        .collect();
    invite_state.push(json!({
        "type": "m.room.member",
        "state_key": target,
        "sender": signed["sender"],
        "content": signed["content"],
    }));
    state
        .rooms
        .record_pending_invite(target, room_id, origin, event_id, &invite_state)
        .map_err(room_error)?;
    state.rooms.wake_sync_waiters();
    Ok(())
}

/// Whether one of this server's users is joined to `room_id`: the test for
/// "our copy of the room is live", the same one the local join path uses.
fn has_local_member(state: &AppState, room_id: &str) -> bool {
    state
        .rooms
        .joined_member_ids(room_id)
        .map(|ids| {
            ids.iter().any(|id| {
                id.split_once(':').map(|(_, domain)| domain)
                    == Some(state.config.server.name.as_str())
            })
        })
        .unwrap_or(false)
}

pub(crate) fn directory_error(error: &crate::directory::DirectoryError) -> MatrixError {
    use crate::directory::DirectoryError as Error;
    match error {
        // One arm for both: an alias this server cannot speak for and one that
        // is not an alias at all are the same answer to the caller -- the name
        // you sent is not one this server will act on -- and they differ only
        // in the message, which `error.to_string()` already carries.
        Error::Malformed(_) | Error::NotOurs(_) => MatrixError::new(
            StatusCode::BAD_REQUEST,
            "M_INVALID_PARAM",
            error.to_string(),
        ),
        Error::Taken(_) => {
            MatrixError::new(StatusCode::CONFLICT, "M_ROOM_IN_USE", error.to_string())
        }
        Error::Unknown(_) => {
            MatrixError::new(StatusCode::NOT_FOUND, "M_NOT_FOUND", error.to_string())
        }
        Error::Forbidden(_) => MatrixError::forbidden(error.to_string()),
        other => MatrixError::internal(&other.to_string()),
    }
}

/// Parse a request body that the spec allows to be absent.
///
/// `/leave` takes an optional `reason`, and clients send all three of an empty
/// body, `{}`, and a populated object. Extracting `Json<T>` would reject the
/// first with a 400 that the spec does not license, so the bytes are taken raw
/// and only parsed when there are some. A body that is present but malformed
/// is still an error -- silently defaulting there would swallow a client's
/// typo'd `reason` rather than reporting it.
pub(crate) fn optional_body<T: Default + serde::de::DeserializeOwned>(
    body: &axum::body::Bytes,
) -> Result<T, MatrixError> {
    if body.is_empty() {
        return Ok(T::default());
    }
    serde_json::from_slice(body).map_err(|error| MatrixError::bad_json(error.to_string()))
}

pub(crate) fn account_data_error(error: &crate::account_data::AccountDataError) -> MatrixError {
    MatrixError::internal(&error.to_string())
}

/// A per-account cap from `[limits]` has been reached (#268).
///
/// The same code and shape the delayed-events cap answers with, so a
/// client meets one refusal for "you are holding too much here" wherever
/// it meets it. The limit is named because the operator set it, and the
/// client can only act on a number it can see.
pub(crate) fn limit_exceeded(what: &str, limit: usize) -> MatrixError {
    MatrixError::new(
        StatusCode::BAD_REQUEST,
        "M_LIMIT_EXCEEDED",
        format!("at most {limit} {what} may be held for one account"),
    )
}

/// The caller's ruleset, seeded from the defaults if they have never edited it.
///
/// Seeding on read rather than at registration is deliberate: the defaults
/// change as the spec adds rules, and a user who registered before a rule
/// existed should get it. Only an edit freezes a ruleset, because only then is
/// there something of the user's to preserve.
///
/// Shared rather than owned, because the unedited case -- most users -- is
/// the memoized default ruleset, and the evaluators only read it. A caller
/// that edits takes its own copy with [`std::sync::Arc::unwrap_or_clone`].
pub(crate) fn ruleset_of(
    state: &AppState,
    user_id: &str,
) -> Result<std::sync::Arc<Value>, MatrixError> {
    Ok(state
        .account_data
        .get(user_id, "", crate::push_rules::TYPE)
        .map_err(|error| account_data_error(&error))?
        .map_or_else(
            || crate::push_rules::shared_defaults(user_id),
            |stored| std::sync::Arc::new(crate::push_rules::with_defaults(stored, user_id)),
        ))
}

/// The `device_lists` of a sync: who to query keys for again, and who to
/// stop tracking.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct DeviceListUpdates {
    pub changed: Vec<String>,
    pub left: Vec<String>,
}

impl DeviceListUpdates {
    pub(crate) fn is_empty(&self) -> bool {
        self.changed.is_empty() && self.left.is_empty()
    }
}

/// The asker's rooms, as a caller of [`device_list_updates`] read them.
#[derive(Clone, Copy)]
pub(crate) struct KnownRooms<'a> {
    pub joined: &'a [String],
    /// Departed rooms: every one, or at least each that had an event in the
    /// window, since only a departure in the window is news.
    pub departed: &'a [String],
}

impl<'a> KnownRooms<'a> {
    /// The joined and the departed among them that had an event in
    /// `(since, until]`. Asked for all of them together: each on its own is
    /// a scan for every room the asker is in, on every sync.
    fn touched(
        self,
        state: &AppState,
        since: u64,
        until: u64,
    ) -> Result<(Vec<&'a String>, Vec<&'a String>), MatrixError> {
        let all = self.joined.iter().chain(self.departed);
        let touched = state
            .rooms
            .changed_rooms(all.map(String::as_str), since, until)
            .map_err(room_error)?;
        let of = |rooms: &'a [String]| {
            rooms
                .iter()
                .filter(|room_id| touched.contains(*room_id))
                .collect()
        };
        Ok((of(self.joined), of(self.departed)))
    }
}

/// The device-list updates in `(since, until]` for `identity`, as Synapse
/// computes them (#904).
///
/// `changed` is everyone who shares a room with the asker and whose keys
/// changed, and the asker if their own did. It is also everyone who came
/// into one of the asker's rooms in the window (joined, invited or
/// knocked, from none of those), and every member of a room the asker
/// joined in the window. Without that, a client never fetched the keys of
/// a user who joined its encrypted room, never shared the room key with
/// that user's devices, and the newcomer could not decrypt a thing.
///
/// `left` is everyone who went out of one of the asker's rooms in the
/// window, and every member of a room the asker left in it, who now shares
/// no room with the asker. The client stops tracking them. A user who
/// left one room but shares another is in neither list, as on Synapse.
///
/// Like Synapse, every shared room counts, not only encrypted ones: a
/// client tracks only the users of its encrypted rooms and ignores the
/// rest. Unlike Synapse, an invitee shares the room too: a client that
/// shares room keys with invited members (history visibility other than
/// `joined`) must not be told to stop tracking one. A wrong name in `left`
/// makes a client drop a user's sessions; one in `changed` costs a key
/// query.
///
/// The watermark scan names everyone; this narrows it to the asker's own
/// account plus users they share a room with. Not an optimization — an
/// unnarrowed list would tell any account which strangers reprovisioned a
/// device and when, which is surveillance the room graph never granted.
/// For the same reason a room the asker left is read as it stood when they
/// left: someone who joined it after that is none of their business.
///
/// `known` is the asker's rooms when the caller has already read them:
/// both kinds of sync have, and reading the membership index again cost a row
/// per room on every sync (`sync_cost.rs`).
pub(crate) fn device_list_updates(
    state: &AppState,
    identity: &crate::accounts::Identity,
    since: u64,
    until: u64,
    known: Option<KnownRooms<'_>>,
) -> Result<DeviceListUpdates, MatrixError> {
    let me = identity.user_id.as_str();
    let read;
    let known = if let Some(known) = known {
        known
    } else {
        read = state.rooms.joined_and_departed(me).map_err(room_error)?;
        KnownRooms {
            joined: &read.0,
            departed: &read.1,
        }
    };
    // Built when somebody's rooms are compared with the asker's, which a
    // window where nobody's devices or rooms changed never does.
    let mine = std::cell::LazyCell::new(|| {
        let joined = known.joined.iter().map(String::as_str);
        joined.collect::<std::collections::HashSet<&str>>()
    });
    let in_room =
        |membership: Option<&str>| matches!(membership, Some("join" | "invite" | "knock"));
    let mut changed = std::collections::BTreeSet::new();
    let mut gone = std::collections::BTreeSet::new();
    // Users sure to share a room with the asker: those joined to or
    // invited to a room of theirs that this looked at anyway. Spares a
    // membership scan for each of them below.
    let mut sharing = std::collections::HashSet::new();

    // Only a room with an event in the window can have a member who moved.
    let (joined, departed) = known.touched(state, since, until)?;
    for room_id in joined {
        let moves = state
            .rooms
            .membership_moves(room_id, since, until)
            .map_err(room_error)?;
        if moves.is_empty() {
            continue;
        }
        let roster = state.rooms.roster(room_id).map_err(room_error)?;
        sharing.extend(roster.joined.iter().chain(roster.invited.iter()).cloned());
        for change in moves {
            let (before, after) = (change.before.as_deref(), change.after.as_deref());
            if change.user_id == me {
                // The asker joined in the window: everyone in the room may
                // be new to them.
                if before != Some("join") && after == Some("join") {
                    changed.extend(roster.joined.iter().filter(|user| *user != me).cloned());
                }
            } else if in_room(after) && !in_room(before) {
                changed.insert(change.user_id);
            } else if in_room(before) && !in_room(after) {
                gone.insert(change.user_id);
            }
        }
    }
    for room_id in departed {
        let moves = state
            .rooms
            .membership_moves(room_id, since, until)
            .map_err(room_error)?;
        let left_now = moves.iter().any(|change| {
            change.user_id == me
                && change.before.as_deref() == Some("join")
                && change.after.as_deref() != Some("join")
        });
        if !left_now {
            continue;
        }
        // Everyone the room had joined when the asker left, by the asker's
        // own read of it, which ends where they left.
        let Ok(reader) = state.rooms.reader(me, room_id) else {
            continue;
        };
        for member in reader.members().map_err(room_error)? {
            if member["content"]["membership"] == "join"
                && let Some(user_id) = member["state_key"].as_str()
            {
                gone.insert(user_id.to_owned());
            }
        }
    }

    let shares = |user_id: &str| -> Result<bool, MatrixError> {
        if sharing.contains(user_id) {
            return Ok(true);
        }
        let joined = state.rooms.joined(user_id).map_err(room_error)?;
        let invited = state.rooms.invited(user_id).map_err(room_error)?;
        Ok(joined
            .iter()
            .chain(invited.iter())
            .any(|room_id| mine.contains(room_id.as_str())))
    };
    for user_id in state
        .devices
        .device_lists_changed(since, Some(until))
        .map_err(|error| MatrixError::internal(&error.to_string()))?
    {
        // One's own changes are always visible: the account that grew a new
        // device is exactly the account whose other devices must hear it,
        // rooms or no rooms.
        if user_id == me || changed.contains(&user_id) || shares(&user_id)? {
            changed.insert(user_id);
        }
    }
    let mut left = Vec::new();
    for user_id in gone {
        if user_id != me && !changed.contains(&user_id) && !shares(&user_id)? {
            left.push(user_id);
        }
    }
    Ok(DeviceListUpdates {
        changed: changed.into_iter().collect(),
        left,
    })
}

/// Pre-serialize a value so it can sit beside an already-rendered one.
///
/// `serde_json::Value` cannot hold raw JSON, which is the whole reason the
/// sync body is assembled from `RawValue`s rather than as one `Value`: the
/// state block is served from a cache that already holds the exact bytes,
/// and parsing them back into a `Value` so they can be serialized again is
/// the cost this avoids.
pub(crate) fn raw<T: serde::Serialize>(value: &T) -> Result<Box<RawValue>, MatrixError> {
    serde_json::value::to_raw_value(value)
        .map_err(|error| MatrixError::internal(&error.to_string()))
}

#[derive(Debug, Deserialize)]
pub(crate) struct TimestampToEventQuery {
    ts: Option<u64>,
    dir: Option<String>,
}

/// The lookup behind both spellings of `timestamp_to_event`.
pub(crate) fn timestamp_lookup(
    state: &AppState,
    room_id: &str,
    query: &TimestampToEventQuery,
) -> Result<Json<Value>, MatrixError> {
    let ts = query
        .ts
        .ok_or_else(|| MatrixError::missing_param("ts is required"))?;
    let direction = match query.dir.as_deref() {
        Some("f") => crate::rooms::TimestampDirection::Forward,
        Some("b") => crate::rooms::TimestampDirection::Backward,
        Some(other) => {
            return Err(MatrixError::bad_json(format!(
                "dir must be 'f' or 'b', not {other:?}"
            )));
        }
        None => return Err(MatrixError::missing_param("dir is required")),
    };
    let (event_id, origin_server_ts) = state
        .rooms
        .event_at_timestamp(room_id, ts, direction)
        .map_err(room_error)?;
    Ok(Json(json!({
        "event_id": event_id,
        "origin_server_ts": origin_server_ts,
    })))
}

/// MSC4140's delay, spelled as the unstable query parameter.
///
/// `serde` renames it rather than the field being called that, because the
/// wire name is not an identifier and will change when the MSC stabilises --
/// at which point this is one line, not a search for every use.
#[derive(Debug, Deserialize)]
pub(crate) struct DelayQuery {
    #[serde(rename = "org.matrix.msc4140.delay")]
    pub(crate) delay: Option<u64>,
    /// MSC4354's sticky duration, spelled as its unstable query parameter.
    /// Capped at an hour by the room layer rather than refused, as the
    /// MSC computes it.
    #[serde(rename = "org.matrix.msc4354.sticky_duration_ms")]
    pub(crate) sticky: Option<u64>,
    /// The same as spec v1.20 names it. Read through [`Self::sticky_ms`],
    /// because the spec gives it to message events and not to state.
    sticky_duration_ms: Option<u64>,
}

impl DelayQuery {
    /// How long a message event is to be sticky, under either name.
    pub(crate) fn sticky_ms(&self) -> Result<Option<u64>, MatrixError> {
        positive_sticky(self.sticky_duration_ms).map(|stable| stable.or(self.sticky))
    }
}

/// `sticky_duration_ms` as the spec takes it: a positive integer.
pub(crate) fn positive_sticky(duration: Option<u64>) -> Result<Option<u64>, MatrixError> {
    if duration == Some(0) {
        return Err(MatrixError::new(
            StatusCode::BAD_REQUEST,
            "M_INVALID_PARAM",
            "sticky_duration_ms must be greater than zero",
        ));
    }
    Ok(duration)
}

/// Turn a delay failure into the response a client can act on.
///
/// The error codes are MSC4140's as merged. `stable` picks the spelling of
/// the one code the MSC gives an unstable form: a delay past the cap is
/// `M_DELAY_TOO_LARGE` on the stable endpoint and
/// `ORG.MATRIX.MSC4140_DELAY_TOO_LARGE` on the unstable ones, with the cap
/// itself beside it under the key Synapse has always sent it as, which is
/// the one key a client could read to retry with less.
pub(crate) fn delay_error_as(error: crate::delayed::DelayError, stable: bool) -> MatrixError {
    use crate::delayed::DelayError;
    match error {
        DelayError::NotFound => MatrixError::new(
            StatusCode::NOT_FOUND,
            "M_NOT_FOUND",
            "no such delayed event",
        ),
        DelayError::TooLong { limit_ms } => {
            let mut extra = serde_json::Map::new();
            extra.insert("org.matrix.msc4140.max_delay".to_owned(), json!(limit_ms));
            MatrixError {
                extra: Some(Box::new(extra)),
                ..MatrixError::new(
                    StatusCode::BAD_REQUEST,
                    if stable {
                        "M_DELAY_TOO_LARGE"
                    } else {
                        "ORG.MATRIX.MSC4140_DELAY_TOO_LARGE"
                    },
                    format!("the maximum delay is {limit_ms}ms"),
                )
            }
        }
        // 429 with the wait until the caller's first pending delay is due:
        // nothing about the request was wrong, and the same request works
        // once one of the delays it already holds fires or is cancelled.
        DelayError::TooMany { retry_after_ms, .. } => MatrixError {
            error: error.to_string(),
            ..MatrixError::limit_exceeded(retry_after_ms)
        },
        DelayError::NotPositive => MatrixError::new(
            StatusCode::BAD_REQUEST,
            "M_INVALID_PARAM",
            "a delay must be a whole number of milliseconds greater than zero",
        ),
        DelayError::Conflict => MatrixError::new(
            StatusCode::CONFLICT,
            "M_UNKNOWN",
            "the delayed event has already finished, and not in the way asked for",
        ),
        DelayError::Store(inner) => MatrixError::internal(&inner.to_string()),
    }
}

/// [`delay_error_as`] for the unstable endpoints, which is all of them but
/// the stable scheduling one.
pub(crate) fn delay_error(error: crate::delayed::DelayError) -> MatrixError {
    delay_error_as(error, false)
}

/// The transports this deployment offers, rendered as MSC4143 sends them.
///
/// One renderer for both surfaces on purpose. The same list is served
/// authenticated at `/rtc/transports` and unauthenticated in
/// `.well-known/matrix/client`, and a client that reads one and then the
/// other has to find them consistent -- Element Call reads well-known
/// before login and the endpoint after it, so a deployment whose two
/// answers disagree is one where a call works or does not depending on
/// which surface the client happened to believe.
///
/// The order is the operator's, carried through untouched: MSC4143 has
/// clients read the list as a priority ordering. The one addition is the
/// built-in `LiveKit` service (#38), listed first when `[rtc.livekit]` is
/// set: it is this server's own, and a deployment that configured it did
/// so to use it.
pub(crate) fn rtc_transports(state: &AppState) -> Vec<Value> {
    // The built-in service advertises only while the program is on. Off —
    // by switch or by absence — reads exactly like unconfigured: the
    // operator's `foci` alone, or the empty list, and well-known omitting
    // the key when that list is empty.
    let builtin = if crate::livekit::effective_enabled(&state.config, &state.store) {
        crate::livekit::service_url(&state.config)
            .map(|url| json!({ "type": "livekit", "livekit_service_url": url }))
            .into_iter()
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    builtin
        .into_iter()
        .chain(state.config.rtc.foci.iter().map(|focus| {
            json!({
                "type": focus.kind,
                "livekit_service_url": focus.livekit_service_url,
            })
        }))
        .collect()
}

/// Attach `unsigned.m.relations` to an event a response is about to carry.
///
/// `unsigned` is the right home because it is the one part of the body the
/// event ID does not cover: an aggregate changes every time someone reacts,
/// and anything under the hash must never change.
fn with_bundle(state: &AppState, room_id: &str, viewer: &str, mut event: Value) -> Value {
    let Some(event_id) = event["event_id"].as_str().map(str::to_owned) else {
        return event;
    };
    match state.rooms.bundle_relations(room_id, &event_id, viewer) {
        Ok(Some(bundle)) => {
            let unsigned = event
                .as_object_mut()
                .expect("a stored event is an object")
                .entry("unsigned")
                .or_insert_with(|| Value::Object(serde_json::Map::new()));
            if let Some(unsigned) = unsigned.as_object_mut() {
                unsigned.insert("m.relations".to_owned(), bundle);
            }
            event
        }
        // No relations, or a read failure. The event itself is the answer the
        // client asked for; a bundle that cannot be computed must not turn a
        // working /messages into an error.
        _ => event,
    }
}

/// Map a room failure onto the status a client can act on.
///
/// `M_NOT_FOUND` covers three different absences — the room, a state entry,
/// and an event body — and that is correct: from a client's side they are the
/// same answer, "there is nothing here". What must not collapse is the
/// difference between absent and *refused*, which is why `Forbidden` has its
/// own arm.
pub(crate) fn room_error(error: crate::rooms::RoomError) -> MatrixError {
    match error {
        crate::rooms::RoomError::UnknownRoom(_) => {
            MatrixError::new(StatusCode::NOT_FOUND, "M_NOT_FOUND", "no such room")
        }
        crate::rooms::RoomError::UnknownState(what) => {
            MatrixError::new(StatusCode::NOT_FOUND, "M_NOT_FOUND", format!("no {what}"))
        }
        crate::rooms::RoomError::MissingBody(_) => {
            MatrixError::new(StatusCode::NOT_FOUND, "M_NOT_FOUND", "no such event")
        }
        crate::rooms::RoomError::InvalidPowerLevels(why) => MatrixError::new(
            StatusCode::BAD_REQUEST,
            "M_INVALID_PARAM",
            format!("power_level_content_override: {why}"),
        ),
        // The message is ruma's own wording for the rule that refused, which
        // is the same explanation a federating peer would give. A generic
        // "forbidden" would make a client's bug report useless.
        crate::rooms::RoomError::Forbidden(rule) => MatrixError::forbidden(rule),
        crate::rooms::RoomError::Policy(error) => *error,
        crate::rooms::RoomError::UnsupportedVersion(version) => MatrixError::new(
            StatusCode::BAD_REQUEST,
            "M_UNSUPPORTED_ROOM_VERSION",
            format!("this server does not support room version {version}"),
        ),
        other => MatrixError::internal(&other.to_string()),
    }
}

/// Stamp `unsigned.transaction_id` on an event the reading device sent.
///
/// The spec scopes it to the device: the same user on another device gets
/// no `transaction_id`, since that device never chose one and a client
/// that sees one it did not send would try to match a local echo it does
/// not have.
pub(crate) fn with_transaction_id(
    state: &AppState,
    identity: &crate::accounts::Identity,
    mut event: Value,
) -> Value {
    let Some(event_id) = event["event_id"].as_str() else {
        return event;
    };
    if event["sender"].as_str() != Some(identity.user_id.as_str()) {
        return event;
    }
    let key = spindle_core::keys::transaction_echo(&identity.user_id, event_id);
    let Ok(Some(raw)) = spindle_store::ReadView::get(state.store.as_ref(), &key) else {
        // No transaction: perhaps a delay sent it, which MSC4140 stamps in
        // the transaction's place.
        return with_delay_id(state, identity, event);
    };
    let Some((device_id, txn_id)) = spindle_core::keys::transaction_echo_parts(&raw) else {
        return event;
    };
    if device_id != identity.device_id {
        return event;
    }
    if let Some(unsigned) = event.as_object_mut().and_then(|object| {
        object
            .entry("unsigned")
            .or_insert_with(|| Value::Object(serde_json::Map::new()))
            .as_object_mut()
    }) {
        unsigned.insert("transaction_id".to_owned(), Value::String(txn_id));
    }
    event
}

/// Stamp MSC4140's delay ID on an event the reader sent through a delay.
///
/// For the sender only, on every device: the delay is the user's, not one
/// device's, and any of their clients may be the one watching for it.
fn with_delay_id(
    state: &AppState,
    identity: &crate::accounts::Identity,
    mut event: Value,
) -> Value {
    let Some(event_id) = event["event_id"].as_str() else {
        return event;
    };
    if event["sender"].as_str() != Some(identity.user_id.as_str()) {
        return event;
    }
    let key = spindle_core::keys::delay_echo(&identity.user_id, event_id);
    let Ok(Some(raw)) = spindle_store::ReadView::get(state.store.as_ref(), &key) else {
        return event;
    };
    let Ok(delay_id) = String::from_utf8(raw) else {
        return event;
    };
    if let Some(unsigned) = event.as_object_mut().and_then(|object| {
        object
            .entry("unsigned")
            .or_insert_with(|| Value::Object(serde_json::Map::new()))
            .as_object_mut()
    }) {
        unsigned.insert(
            "org.matrix.msc4140.delay_id".to_owned(),
            Value::String(delay_id),
        );
    }
    event
}

/// An event as the reading device sees it: its own transaction ID, and
/// the relations bundled on it.
pub(crate) fn as_seen_by(
    state: &AppState,
    room_id: &str,
    identity: &crate::accounts::Identity,
    event: Value,
) -> Value {
    with_transaction_id(
        state,
        identity,
        with_bundle(state, room_id, &identity.user_id, event),
    )
}

/// One page of the room directory.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct PublicRoomsQuery {
    pub(crate) limit: Option<usize>,
    pub(crate) since: Option<String>,
    /// Another server's directory. Not served yet -- see the handler.
    pub(crate) server: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct PublicRoomsFilter {
    pub(crate) generic_search_term: Option<String>,
    #[serde(default)]
    pub(crate) room_types: Vec<Option<String>>,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct PublicRoomsRequest {
    pub(crate) limit: Option<usize>,
    pub(crate) since: Option<String>,
    #[serde(default)]
    pub(crate) filter: PublicRoomsFilter,
    pub(crate) server: Option<String>,
}

/// The directory's default and maximum page size.
///
/// A client that asks for everything gets a page, not everything: the
/// directory is the one endpoint a stranger can call to make this server
/// render every published room's state at once.
const DIRECTORY_PAGE: usize = 50;

const DIRECTORY_PAGE_MAX: usize = 200;

pub(crate) fn chunk_of(summary: &crate::rooms::RoomSummary) -> Value {
    let mut entry = serde_json::Map::new();
    entry.insert("room_id".to_owned(), json!(summary.room_id));
    entry.insert(
        "num_joined_members".to_owned(),
        json!(summary.num_joined_members),
    );
    entry.insert("world_readable".to_owned(), json!(summary.world_readable));
    entry.insert("guest_can_join".to_owned(), json!(summary.guest_can_join));
    for (field, value) in [
        ("name", summary.name.clone()),
        ("topic", summary.topic.clone()),
        ("avatar_url", summary.avatar_url.clone()),
        ("canonical_alias", summary.canonical_alias.clone()),
        ("join_rule", summary.join_rule.clone()),
        ("room_type", summary.room_type.clone()),
    ] {
        if let Some(value) = value {
            entry.insert(field.to_owned(), json!(value));
        }
    }
    Value::Object(entry)
}

fn matches_term(summary: &crate::rooms::RoomSummary, term: &str) -> bool {
    let needle = term.trim().to_lowercase();
    if needle.is_empty() {
        return true;
    }
    [
        summary.name.as_deref(),
        summary.topic.as_deref(),
        summary.canonical_alias.as_deref(),
    ]
    .into_iter()
    .flatten()
    .any(|field| field.to_lowercase().contains(&needle))
}

/// Build one page of the directory.
///
/// `since` is an offset into the room-ID-ordered list rather than a cursor
/// into storage. That is honest about what it is: the directory is a
/// materialised list rebuilt per request, so a token pointing at a room could
/// name one that has since been unpublished, and an offset degrades more
/// gracefully -- a page boundary shifts by one instead of the whole listing
/// failing.
pub(crate) fn directory_page(
    state: &AppState,
    limit: Option<usize>,
    since: Option<&str>,
    term: Option<&str>,
    room_types: &[Option<String>],
) -> Result<Value, MatrixError> {
    let limit = limit.unwrap_or(DIRECTORY_PAGE).clamp(1, DIRECTORY_PAGE_MAX);
    let offset: usize = match since {
        Some(token) => token.parse().map_err(|_| {
            MatrixError::bad_json("since is not a directory token this server issued")
        })?,
        None => 0,
    };

    let published = state
        .directory
        .published()
        .map_err(|error| directory_error(&error))?;

    // A published room whose summary cannot be read is skipped rather than
    // failing the page. The directory is a list of pointers, and one dangling
    // pointer -- a room purged while still published -- must not take the
    // whole listing down with it.
    let mut visible: Vec<crate::rooms::RoomSummary> = Vec::new();
    for room_id in &published {
        let Ok(summary) = state.rooms.summary(room_id) else {
            continue;
        };
        if term.is_some_and(|term| !matches_term(&summary, term)) {
            continue;
        }
        if !room_types.is_empty() && !room_types.contains(&summary.room_type) {
            continue;
        }
        visible.push(summary);
    }

    let total = visible.len();
    let page: Vec<Value> = visible
        .iter()
        .skip(offset)
        .take(limit)
        .map(chunk_of)
        .collect();

    let mut body = serde_json::Map::new();
    body.insert("chunk".to_owned(), Value::Array(page));
    body.insert("total_room_count_estimate".to_owned(), json!(total));
    if offset + limit < total {
        body.insert("next_batch".to_owned(), json!((offset + limit).to_string()));
    }
    if offset > 0 {
        body.insert(
            "prev_batch".to_owned(),
            json!(offset.saturating_sub(limit).to_string()),
        );
    }
    Ok(Value::Object(body))
}

pub(crate) const SEARCH_LIMIT_MAX: usize = 100;

/// A `/search` `next_batch` or `/notifications` `next_token`, parsed:
/// `s<stream position>;` and then the per-room cursor (see
/// [`page_by_stream`]). The position is where the walk's first page
/// stood; every later page is cut to it, so an event or a room arriving
/// mid-walk waits for the next walk instead of landing out of order on a
/// later page.
///
/// A token from before the position was added is the bare per-room
/// cursor. It still parses, with no position, and resumes each room where
/// it says (no repeats, no skips within a room it names). `param` names
/// the query parameter in the error a malformed token gets.
pub(crate) fn parse_stream_cursor(
    token: &str,
    param: &str,
) -> Result<(Option<u64>, BTreeMap<String, i64>), MatrixError> {
    let malformed = || MatrixError::bad_json(format!("{param} is not a pagination token"));
    // A cursor pair starts with a position (a digit or `-`), so a leading
    // `s` is unambiguous.
    let (position, rooms) = match token.strip_prefix('s') {
        Some(rest) => {
            let (position, rooms) = rest.split_once(';').unwrap_or((rest, ""));
            (
                Some(position.parse::<u64>().map_err(|_| malformed())?),
                rooms,
            )
        }
        None => (None, token),
    };
    // Each room's pair is `li:room_id`, the position first because a room
    // ID has colons of its own.
    let mut cursor = BTreeMap::new();
    for pair in rooms.split(';').filter(|pair| !pair.is_empty()) {
        let (li, room_id) = pair.split_once(':').ok_or_else(malformed)?;
        let li = li.parse::<i64>().map_err(|_| malformed())?;
        cursor.insert(room_id.to_owned(), li);
    }
    Ok((position, cursor))
}

/// The token [`parse_stream_cursor`] reads back.
pub(crate) fn stream_cursor(snapshot: u64, cursor: &BTreeMap<String, i64>) -> String {
    let rooms = cursor
        .iter()
        .map(|(room_id, li)| format!("{li}:{room_id}"))
        .collect::<Vec<_>>()
        .join(";");
    format!("s{snapshot};{rooms}")
}

/// One search hit, with where it came from.
pub(crate) struct SearchHit {
    pub(crate) room_id: String,
    pub(crate) event: crate::rooms::TimelineEvent,
}

pub(crate) fn origin_server_ts(hit: &SearchHit) -> i64 {
    hit.event.json["origin_server_ts"].as_i64().unwrap_or(0)
}

/// One room's events placed in the server-wide stream order.
///
/// Each event's key is the highest stream id at or below its position in
/// the room. An indexed event gets its own id (ids rise with position, as
/// both are assigned under the room's append lock); an event with no index
/// row inherits the one below it. Taking the running maximum makes the key
/// never fall as the position rises, which is what [`page_by_stream`]
/// needs, whatever the index holds.
pub(crate) struct RoomStreamOrder {
    /// `(li, key)`, ascending in both.
    rows: Vec<(i64, u64)>,
}

impl RoomStreamOrder {
    /// The order of the room whose reverse stream index is `rows`
    /// ([`crate::rooms::Rooms::stream_rows`]).
    pub(crate) fn new(mut rows: Vec<(i64, u64)>) -> Self {
        rows.sort_unstable();
        let mut high = 0;
        for row in &mut rows {
            high = high.max(row.1);
            row.1 = high;
        }
        Self { rows }
    }

    pub(crate) fn key(&self, li: i64) -> u64 {
        match self.rows.partition_point(|(at, _)| *at <= li) {
            0 => 0,
            n => self.rows[n - 1].1,
        }
    }

    /// The exclusive `from` that keeps a walk to the events at or before
    /// stream position `snapshot`, or `None` when that is all of them.
    pub(crate) fn bound(&self, snapshot: u64) -> Option<i64> {
        let first_after = self.rows.partition_point(|(_, key)| *key <= snapshot);
        self.rows.get(first_after).map(|(li, _)| *li)
    }

    /// Where this room's walk starts: below `resume`, the room's entry in
    /// the token, and below what arrived after `snapshot`.
    pub(crate) fn start(&self, resume: Option<i64>, snapshot: u64) -> Option<i64> {
        match (resume, self.bound(snapshot)) {
            (Some(resume), Some(bound)) => Some(resume.min(bound)),
            (resume, bound) => resume.or(bound),
        }
    }
}

/// Cut a walk of several rooms to one page, newest first by stream key
/// (see [`RoomStreamOrder`]), then room, then position: a total order.
/// Advances the per-room cursor to where the next page starts and returns
/// whether the cut left anything behind.
///
/// Each room is walked by position and resumes below the oldest position
/// taken from it; a room nothing was taken from resumes where it was, and
/// finds the same hits again. The merge across rooms is exact only if the
/// sort key never rises as the position falls, which is why the key is
/// not `origin_server_ts`: a federated event can carry any `ts`, and the
/// local clock can step back. Then a page takes an older position first,
/// the cursor drops below a newer one, and that event is never served
/// (#635 for `/notifications`, #637 for `/search`). The stream key cannot
/// do this.
pub(crate) fn page_by_stream(
    hits: &mut Vec<(u64, SearchHit)>,
    limit: usize,
    cursor: &mut BTreeMap<String, i64>,
) -> bool {
    newest_first(hits);
    let more = hits.len() > limit;
    hits.truncate(limit);
    for (_, hit) in hits.iter() {
        cursor
            .entry(hit.room_id.clone())
            .and_modify(|from| *from = (*from).min(hit.event.li))
            .or_insert(hit.event.li);
    }
    more
}

/// The order that [`page_by_stream`] cuts in.
fn newest_first(hits: &mut [(u64, SearchHit)]) {
    hits.sort_by(|(a_key, a), (b_key, b)| {
        b_key
            .cmp(a_key)
            .then_with(|| a.room_id.cmp(&b.room_id))
            .then_with(|| b.event.li.cmp(&a.event.li))
    });
}

/// Drop the hits that the page of `limit` cannot have, while the rooms are
/// still being walked, and say whether any were: then a further page
/// exists. Each room gives up to a page of hits, so without this a walk of
/// a thousand rooms holds a thousand pages to serve one. Two pages are kept
/// before a cut, so that the sorts cost little.
///
/// The page is the same: a hit that `limit` others come before now is not
/// on it, whatever the later rooms hold.
pub(crate) fn shed_beyond_page(hits: &mut Vec<(u64, SearchHit)>, limit: usize) -> bool {
    if hits.len() <= limit.saturating_mul(2) {
        return false;
    }
    newest_first(hits);
    hits.truncate(limit);
    true
}

/// What the evaluator needs of a room, gathered once per room per page.
pub(crate) struct RoomRuleContext {
    member_count: usize,
    power_levels: Value,
}

impl RoomRuleContext {
    /// The room-kind facts the rules ask about: the joined count and the
    /// power levels.
    ///
    /// The count comes from the roster, not from the member events: `/sync`
    /// builds this for every room whose new events it scores, and reading
    /// and parsing every member's body to keep `.len()` of them made a
    /// one-event delta cost a read per member (#701).
    pub(crate) fn of(state: &AppState, room_id: &str) -> Result<Self, MatrixError> {
        Ok(Self {
            member_count: state
                .rooms
                .joined_member_count(room_id)
                .map_err(room_error)?,
            power_levels: state
                .rooms
                .state_event_unscoped(room_id, "m.room.power_levels", "")
                .unwrap_or_else(|_| json!({})),
        })
    }

    pub(crate) fn for_reader<'a>(
        &'a self,
        user_id: &'a str,
        display_name: Option<&'a str>,
        room_id: &'a str,
    ) -> crate::push_rules::Context<'a> {
        crate::push_rules::Context {
            user_id,
            display_name,
            room_id,
            member_count: self.member_count,
            power_levels: &self.power_levels,
        }
    }
}

/// The two callers no user-interactive stage applies to: see
/// [`password_uia`].
pub(crate) fn uia_exempt(state: &AppState, headers: &axum::http::HeaderMap) -> bool {
    state.delegated.is_some()
        || appservice_of(state, headers).is_some_and(|registration| registration.device_management)
}

/// Re-prove the password before a change a stolen access token must not be
/// enough to make.
///
/// Returns `Ok(Some(challenge))` when the caller should answer 401 with it,
/// and `Ok(None)` when the stage is satisfied. Two bypasses, both deliberate
/// and both pre-existing: an appservice with `device_management` is already
/// acting for the user by a stronger credential than their password, and a
/// server delegating auth (MSC3861) has no password to check -- the identity
/// provider owns that stage.
///
/// With `password_login = false` this function has no stage to offer: the
/// change is refused, never waved through. [`crate::reauth::uia`] comes
/// first for the changes that a new sign-in at the upstream provider can
/// confirm, and falls back to this one. The callers that still come here
/// directly are refused on purpose.
///
/// # Errors
///
/// A wrong password, a spent budget, or passwords turned off.
pub(crate) fn password_uia(
    state: &AppState,
    localpart: &str,
    headers: &axum::http::HeaderMap,
    auth: Option<&Value>,
    session: &'static str,
) -> Result<Option<Json<Value>>, MatrixError> {
    if uia_exempt(state, headers) {
        return Ok(None);
    }
    state.require_password_login()?;
    // `session` is optional in the Matrix UIA auth dict for a single-stage
    // flow (and clients such as matrix-rust-sdk omit it when answering a
    // password challenge directly).
    let auth = auth.filter(|auth| auth["type"] == "m.login.password");
    let Some(auth) = auth else {
        return Ok(Some(Json(json!({
            "flows": [{ "stages": ["m.login.password"] }],
            "params": {},
            "session": session,
        }))));
    };
    let accounts = Accounts::new(state.store.as_ref(), &state.config.server.name);
    let password = auth["password"].as_str().unwrap_or_default();
    // The per-account budget login spends, checked before the hash. This
    // re-check exists for the changes a stolen access token must not be
    // enough to make; without a budget the token is also unlimited
    // guesses at the password, and a loop of them keeps the password
    // hasher full for everyone else. The key is login's own, deliberately:
    // guesses here and guesses there are the same attack on the same
    // password, and a success clears it as a login does.
    let account_key = format!("login:account:{localpart}");
    if let Err(retry) = state
        .limiter
        .check(&account_key, crate::ratelimit::FAILED_LOGIN_PER_ACCOUNT)
    {
        return Err(MatrixError::limit_exceeded(retry.as_millis()));
    }
    if !accounts
        .verify_password(localpart, password)
        .map_err(|error| internal(&error))?
    {
        return Err(MatrixError::forbidden("wrong password"));
    }
    state.limiter.forget(&account_key);
    Ok(None)
}

/// May `user_id` read `room_id`'s contents at all?
///
/// **One rule, one place, for the whole read surface.** Membership was
/// enforced on `/joined_members` and `/aliases` and nowhere else in the
/// timeline/state group, so `/state`, `/state/{type}/{key}`, `/messages`,
/// `/event/{id}`, `/context/{id}`, `/relations/…` and `/threads` each
/// answered 200 with a private room's full contents to any account that knew
/// its room ID -- including one registered a moment earlier and joined to
/// nothing. The underlying `Rooms` methods do not check either: they take a
/// room id and no user, and `with_room_read` is an existence check.
///
/// The federation surface never had this hole -- `federation_room_origin`
/// refuses a server with no member in the room -- so a remote server was held
/// to a stricter rule than a local account. That asymmetry is the clearest
/// statement of what was wrong.
///
/// Two ways in, and no third:
///
/// - joined, which is a point read and the overwhelmingly common case, so it
///   is answered first and the rest is never reached;
/// - `m.room.history_visibility` of `world_readable`, which is the room
///   saying that anyone may read it. This is about *history*, not about
///   joining: a `public` room is one anyone may enter, not one anyone may
///   read without entering, and conflating them would leave the hole open for
///   every public room on the server.
///
/// A room this server does not hold gets the same refusal as a room the
/// caller may not see. The alternative is a 404-versus-403 oracle that tells
/// a stranger which room IDs exist, which is the smaller half of the same
/// question they were asking.
pub(crate) fn may_read_room(
    state: &AppState,
    user_id: &str,
    room_id: &str,
) -> Result<(), MatrixError> {
    state.rooms.may_read(user_id, room_id).map_err(room_error)
}

/// The `m.space.child` events of a room, in the spec's order.
///
/// Ordered by the child's `order` field then its room ID, because a space
/// with no explicit order still has to paginate stably -- the same argument
/// the room directory makes.
pub(crate) fn space_children(state: &AppState, room_id: &str, suggested_only: bool) -> Vec<Value> {
    // Asked for by key: a space's members are state too, and reading each
    // of their events to throw it away made the walk cost the membership.
    let Ok(events) = state
        .rooms
        .state_where(room_id, |key| key.event_type().as_str() == "m.space.child")
    else {
        return Vec::new();
    };
    let mut children: Vec<Value> = events
        .into_iter()
        // A child with no `via` is not a child: the spec says an
        // `m.space.child` without it is to be ignored, and that is also how a
        // child is *removed* -- by replacing its content with an empty one.
        .filter(|event| {
            event["content"]["via"]
                .as_array()
                .is_some_and(|via| !via.is_empty())
        })
        .filter(|event| !suggested_only || event["content"]["suggested"].as_bool().unwrap_or(false))
        .collect();
    children.sort_by(|left, right| {
        let key = |event: &Value| {
            (
                event["content"]["order"].as_str().unwrap_or("").to_owned(),
                event["state_key"].as_str().unwrap_or("").to_owned(),
            )
        };
        key(left).cmp(&key(right))
    });
    children
}

#[cfg(test)]
mod stream_order_tests {
    use std::collections::BTreeMap;

    use serde_json::json;

    use super::{
        RoomStreamOrder, SearchHit, page_by_stream, parse_stream_cursor, shed_beyond_page,
        stream_cursor,
    };

    /// One stored event: its room, position, stream id and timestamp.
    #[derive(Clone)]
    struct Stored {
        room: &'static str,
        li: i64,
        stream: u64,
        ts: i64,
    }

    /// Events in arrival order across three rooms, every one stamped the
    /// same millisecond (the tie the CI flake hit), and one late federated
    /// event in `!c` whose `ts` is older than everything else (the case a
    /// timestamp order skips).
    fn history() -> Vec<Stored> {
        let rooms = [
            "!c:x", "!a:x", "!b:x", "!a:x", "!c:x", "!b:x", "!b:x", "!a:x", "!c:x",
        ];
        let mut next_li: BTreeMap<&str, i64> = BTreeMap::new();
        rooms
            .iter()
            .enumerate()
            .map(|(n, room)| {
                let li = next_li.entry(room).or_insert(10);
                *li += 1;
                Stored {
                    room,
                    li: *li,
                    stream: n as u64 + 1,
                    ts: if n == 8 { 5 } else { 1_000 },
                }
            })
            .collect()
    }

    /// The room walk the store does: the newest `limit` positions below
    /// `from`, and whether more remain.
    fn walk(
        history: &[Stored],
        room: &str,
        from: Option<i64>,
        limit: usize,
    ) -> (Vec<Stored>, bool) {
        let mut below: Vec<Stored> = history
            .iter()
            .filter(|event| event.room == room && from.is_none_or(|from| event.li < from))
            .cloned()
            .collect();
        below.sort_by_key(|event| std::cmp::Reverse(event.li));
        let more = below.len() > limit;
        below.truncate(limit);
        (below, more)
    }

    fn hit(event: &Stored) -> SearchHit {
        SearchHit {
            room_id: event.room.to_owned(),
            event: crate::rooms::TimelineEvent {
                event_id: format!("${}", event.stream),
                li: event.li,
                json: json!({ "origin_server_ts": event.ts }),
            },
        }
    }

    /// Page through `history` at `limit` the way the handler does, a token
    /// round trip between pages, and return the stream ids served. `after`
    /// arrives once the first page is out.
    fn page_through(history: &[Stored], after: &[Stored], limit: usize) -> Vec<u64> {
        let mut store = history.to_vec();
        let mut token: Option<String> = None;
        let mut served = Vec::new();
        for _ in 0..=store.len() + after.len() {
            let (snapshot, mut cursor) = match &token {
                Some(token) => parse_stream_cursor(token, "from").unwrap(),
                None => (None, BTreeMap::new()),
            };
            let snapshot =
                snapshot.unwrap_or_else(|| store.iter().map(|e| e.stream).max().unwrap_or(0));
            let mut hits = Vec::new();
            let mut more = false;
            for room in ["!a:x", "!b:x", "!c:x", "!d:x"] {
                let order = RoomStreamOrder::new(
                    store
                        .iter()
                        .filter(|e| e.room == room)
                        .map(|e| (e.li, e.stream))
                        .collect(),
                );
                let from = order.start(cursor.get(room).copied(), snapshot);
                let (found, next) = walk(&store, room, from, limit);
                more |= next;
                hits.extend(found.iter().map(|e| (order.key(e.li), hit(e))));
                more |= shed_beyond_page(&mut hits, limit);
                assert!(hits.len() <= 2 * limit, "a page for each room is held");
            }
            more |= page_by_stream(&mut hits, limit, &mut cursor);
            served.extend(hits.iter().map(|(key, _)| *key));
            if token.is_none() {
                store.extend_from_slice(after);
            }
            if !more {
                return served;
            }
            token = Some(stream_cursor(snapshot, &cursor));
        }
        panic!("paging at {limit} did not end");
    }

    #[test]
    fn every_page_size_serves_the_stream_newest_first_exactly_once() {
        let history = history();
        let expected: Vec<u64> = (1..=history.len() as u64).rev().collect();
        for limit in 1..=history.len() + 1 {
            assert_eq!(
                page_through(&history, &[], limit),
                expected,
                "limit {limit}"
            );
        }
    }

    #[test]
    fn what_arrives_mid_walk_waits_for_the_next_walk() {
        let history = history();
        let next = history.len() as u64 + 1;
        // A newer event in a room already walked, and one in a room the
        // first page never saw.
        let after = [
            Stored {
                room: "!a:x",
                li: 100,
                stream: next,
                ts: 2_000,
            },
            Stored {
                room: "!d:x",
                li: 1,
                stream: next + 1,
                ts: 2_000,
            },
        ];
        let expected: Vec<u64> = (1..=history.len() as u64).rev().collect();
        for limit in 1..=history.len() {
            assert_eq!(
                page_through(&history, &after, limit),
                expected,
                "limit {limit}"
            );
        }
    }

    #[test]
    fn an_event_with_no_index_row_takes_the_key_below_it() {
        let order = RoomStreamOrder::new(vec![(5, 40), (2, 10), (8, 30)]);
        assert_eq!(order.key(1), 0);
        assert_eq!(order.key(2), 10);
        assert_eq!(order.key(4), 10);
        assert_eq!(order.key(5), 40);
        // A row out of step with its position cannot make the key fall.
        assert_eq!(order.key(8), 40);
        assert_eq!(order.bound(10), Some(5));
        assert_eq!(order.bound(40), None);
        assert_eq!(order.bound(0), Some(2));
    }

    #[test]
    fn a_token_from_before_the_snapshot_still_parses() {
        let parse = |token: &str| parse_stream_cursor(token, "from");
        let (snapshot, rooms) = parse("12:!a:x;7:!b:x").unwrap();
        assert_eq!(snapshot, None);
        assert_eq!(rooms.get("!a:x"), Some(&12));
        assert_eq!(rooms.get("!b:x"), Some(&7));
        let (snapshot, rooms) = parse("s99;12:!a:x").unwrap();
        assert_eq!(snapshot, Some(99));
        assert_eq!(rooms.get("!a:x"), Some(&12));
        assert_eq!(
            parse(&stream_cursor(5, &BTreeMap::new())).unwrap(),
            (Some(5), BTreeMap::new())
        );
        assert!(parse("sx;1:!a:x").is_err());
        assert!(parse("garbage").is_err());
    }
}

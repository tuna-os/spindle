//! Uploading and fetching media, over the client and federation APIs.

use crate::AppState;
use crate::auth::{AccountAuthenticated, Authenticated};
use crate::config::SupportConfig;
use crate::errors::MatrixError;
use crate::inbound::federation_origin;
use crate::media::{MediaError, MediaRecord, Quota};
use crate::previews::PreviewError;
use crate::ratelimit::{Budget, limit_write};
use axum::{Json, Router, extract::State, http::StatusCode, routing::get, routing::post};
use serde::Deserialize;
use serde_json::{Value, json};

/// Uploading and fetching files.
///
/// The authenticated surface, plus the frozen unauthenticated download and
/// thumbnail endpoints as pure capability URLs.
///
/// The spec froze and deprecated the unauthenticated `/media/v3/download`
/// endpoints, but did not remove them, and every reference server still
/// serves them — while this server advertises no spec version or flag that
/// would move a client onto the authenticated ones, refusing them turns
/// every avatar and thumbnail in those clients into a 404. Media IDs are
/// 128 random bits (ADR 0003), so possession of the URI is the capability
/// here exactly as it is on the authenticated routes; the only difference
/// is that no token is bound alongside it.
pub fn routes(max_upload_bytes: usize) -> Router<AppState> {
    Router::new()
        .route(
            "/_matrix/media/v3/upload",
            post(upload_media)
                // Axum's default body limit is 2 MiB, which would reject an
                // upload before the handler ever saw it -- with a bare 413 and
                // no Matrix error code. The server would then be advertising a
                // configured limit in `/config` and enforcing 2 MiB, which is the
                // worst kind of disagreement: the client is told the file is
                // fine, sends it, and gets an opaque failure.
                //
                // The extractor limit is set one byte above ours so that
                // `Media::put` is the thing that refuses, and refuses with
                // `M_TOO_LARGE`.
                .layer(axum::extract::DefaultBodyLimit::max(
                    max_upload_bytes.saturating_add(1),
                )),
        )
        .route("/_matrix/media/v1/create", post(create_media))
        .route(
            "/_matrix/media/v3/upload/{server_name}/{media_id}",
            axum::routing::put(upload_reserved_media).layer(axum::extract::DefaultBodyLimit::max(
                max_upload_bytes.saturating_add(1),
            )),
        )
        .route("/_matrix/media/v3/config", get(media_config))
        .route("/_matrix/client/v1/media/config", get(media_config))
        .route("/_matrix/client/v1/media/preview_url", get(preview_url))
        .route(
            "/_matrix/client/v1/media/download/{server_name}/{media_id}",
            get(download_media),
        )
        .route(
            "/_matrix/client/v1/media/download/{server_name}/{media_id}/{file_name}",
            get(download_media_named),
        )
        .route(
            "/_matrix/client/v1/media/thumbnail/{server_name}/{media_id}",
            get(thumbnail_media),
        )
        .route(
            "/_matrix/media/v3/download/{server_name}/{media_id}",
            get(download_media_legacy),
        )
        .route(
            "/_matrix/media/v3/download/{server_name}/{media_id}/{file_name}",
            get(download_media_legacy_named),
        )
        .route(
            "/_matrix/media/v3/thumbnail/{server_name}/{media_id}",
            get(thumbnail_media_legacy),
        )
        // MSC3916's unstable prefix: the same endpoints before v1.11 named
        // them `v1`. Element X 26.11 still asks here, for every image and
        // avatar, though `/versions` names `org.matrix.msc3916.stable`; with
        // only the `v1` routes, every one of those requests was a 404.
        .route(
            "/_matrix/client/unstable/org.matrix.msc3916/media/config",
            get(media_config),
        )
        .route(
            "/_matrix/client/unstable/org.matrix.msc3916/media/preview_url",
            get(preview_url),
        )
        .route(
            "/_matrix/client/unstable/org.matrix.msc3916/media/download/{server_name}/{media_id}",
            get(download_media),
        )
        .route(
            "/_matrix/client/unstable/org.matrix.msc3916/media/download/{server_name}/{media_id}/{file_name}",
            get(download_media_named),
        )
        .route(
            "/_matrix/client/unstable/org.matrix.msc3916/media/thumbnail/{server_name}/{media_id}",
            get(thumbnail_media),
        )
        .route(
            "/_matrix/federation/v1/media/thumbnail/{media_id}",
            get(federation_media_thumbnail),
        )
        .route(
            "/_matrix/federation/v1/media/download/{media_id}",
            get(federation_media_download),
        )
}

/// `POST /_matrix/media/v3/upload`
async fn upload_media(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Query(query): axum::extract::Query<UploadQuery>,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> Result<Json<Value>, MatrixError> {
    limit_write(&state, Budget::MediaUpload, &identity.user_id)?;
    let media_id = state
        .media
        .put(
            &body,
            declared_content_type(&headers),
            query.filename.as_deref(),
            &identity.user_id,
            upload_quota(&state, &identity.user_id)?,
        )
        .await
        .map_err(|error| {
            upload_error(&error, state.config.server.support.as_ref(), || {
                state.config.client_base_url()
            })
        })?;
    Ok(Json(json!({
        "content_uri": format!("mxc://{}/{media_id}", state.config.server.name),
    })))
}

/// The type the uploader declared, or the one for bytes of no known type.
fn declared_content_type(headers: &axum::http::HeaderMap) -> &str {
    // The uploader's claim about the type, not a guess at it. Sniffing would
    // mean the server deciding a file is HTML and then having to be right
    // about that forever; taking the claim and refusing to render anything
    // risky inline is the safer half of the same problem.
    headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("application/octet-stream")
}

/// [`quota_for`], for `user_id` on this server.
fn upload_quota(state: &AppState, user_id: &str) -> Result<Quota, MatrixError> {
    quota_for(state.media.quota_bytes(), || {
        crate::ratelimit::exempt_from_write_limits(state, user_id)
    })
}

/// Whether an upload is held to the media quota: not when there is none, and
/// not for the accounts the write budgets exempt. `exempt` reads the account,
/// so it is asked only when there is a quota to be exempt from.
fn quota_for(
    quota_bytes: Option<u64>,
    exempt: impl FnOnce() -> Result<bool, MatrixError>,
) -> Result<Quota, MatrixError> {
    if quota_bytes.is_none() || exempt()? {
        return Ok(Quota::Exempt);
    }
    Ok(Quota::Enforced)
}

/// [`media_error`], with the fields MSC4335 (spec v1.18) requires on
/// `M_USER_LIMIT_EXCEEDED`: `info_uri` is a MUST, so a server with no
/// `[server.support]` contact falls back to its own base URL. `can_upgrade`
/// is false because Spindle has no account tiers. `admin_contact` stays for
/// clients that read the older `M_RESOURCE_LIMIT_EXCEEDED` shape.
fn upload_error(
    error: &MediaError,
    support: Option<&SupportConfig>,
    client_base_url: impl FnOnce() -> String,
) -> MatrixError {
    let mut refusal = media_error(error);
    if matches!(error, MediaError::QuotaExceeded { .. }) {
        let contact = admin_contact(support);
        let mut extra = serde_json::Map::new();
        extra.insert(
            "info_uri".to_owned(),
            Value::String(contact.clone().unwrap_or_else(client_base_url)),
        );
        extra.insert("can_upgrade".to_owned(), Value::Bool(false));
        if let Some(contact) = contact {
            extra.insert("admin_contact".to_owned(), Value::String(contact));
        }
        refusal.extra = Some(Box::new(extra));
    }
    refusal
}

/// A URI for reaching this server's administrator, from
/// `[server.support]`: the support page, else an admin's address, else
/// anyone's.
fn admin_contact(support: Option<&SupportConfig>) -> Option<String> {
    let support = support?;
    if let Some(page) = &support.support_page {
        return Some(page.clone());
    }
    let mut contacts: Vec<_> = support.contacts.iter().collect();
    // Admins first; a stable sort keeps the operator's order otherwise.
    contacts.sort_by_key(|contact| contact.role != "m.role.admin");
    contacts.iter().find_map(|contact| {
        contact
            .email_address
            .as_ref()
            .map(|address| format!("mailto:{address}"))
            .or_else(|| {
                contact
                    .matrix_id
                    .as_ref()
                    .map(|id| format!("https://matrix.to/#/{id}"))
            })
    })
}

#[derive(Debug, Deserialize)]
struct UploadQuery {
    filename: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PreviewQuery {
    url: String,
    // `ts` (the point in history to preview at) is accepted and ignored: we
    // keep no preview history, and serving the current preview for any ts
    // is within what the spec allows.
    #[allow(dead_code)]
    ts: Option<u64>,
}

/// `GET /_matrix/client/v1/media/preview_url`
async fn preview_url(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Query(query): axum::extract::Query<PreviewQuery>,
) -> Result<Json<Value>, MatrixError> {
    if !state.config.previews.enabled {
        // MSC4452: a disabled endpoint is a refusal, not a missing route.
        return Err(MatrixError::forbidden(
            "URL previews are disabled on this server",
        ));
    }
    // Before the cache lookup and the fetch: this is the only point where
    // the server has spent nothing on the caller's say-so yet.
    limit_write(&state, Budget::UrlPreview, &identity.user_id)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0);
    state
        .previews
        .preview(&query.url, now)
        .await
        .map(Json)
        .map_err(|error| preview_error(&error))
}

/// A refused URL and an unfetchable page must stay distinguishable: the
/// refusal is policy and retrying is pointless; the fetch failure is the
/// internet being the internet.
fn preview_error(error: &PreviewError) -> MatrixError {
    match error {
        PreviewError::Refused(why) => MatrixError::forbidden(why),
        PreviewError::Unfetchable(why) => MatrixError::new(
            StatusCode::BAD_GATEWAY,
            "M_UNKNOWN",
            format!("cannot preview that page: {why}"),
        ),
        PreviewError::Storage(why) => MatrixError::internal(why),
    }
}

/// `GET /_matrix/media/v3/config` and its `/client/v1` twin.
async fn media_config(State(state): State<AppState>) -> Json<Value> {
    // Stated rather than discovered: a client that knows the limit can refuse
    // a file before spending a minute sending it.
    Json(json!({ "m.upload.size": state.media.max_upload_bytes() }))
}

/// `GET /_matrix/client/v1/media/download/{server_name}/{media_id}`
async fn download_media(
    State(state): State<AppState>,
    AccountAuthenticated(identity): AccountAuthenticated,
    axum::extract::Path((server_name, media_id)): axum::extract::Path<(String, String)>,
) -> Result<axum::response::Response, MatrixError> {
    serve_media(
        &state,
        &server_name,
        &media_id,
        Remote::Fetch(&identity.user_id),
    )
    .await
}

/// The same, with a filename the client would like the browser to use.
///
/// The name in the path is ignored. The one that goes in the header is the one
/// recorded at upload: letting the *downloader* choose it would let a link
/// dictate what a file appears to be, which is how a `.png` turns into a
/// `.exe` in someone's downloads folder.
async fn download_media_named(
    State(state): State<AppState>,
    AccountAuthenticated(identity): AccountAuthenticated,
    axum::extract::Path((server_name, media_id, _file_name)): axum::extract::Path<(
        String,
        String,
        String,
    )>,
) -> Result<axum::response::Response, MatrixError> {
    serve_media(
        &state,
        &server_name,
        &media_id,
        Remote::Fetch(&identity.user_id),
    )
    .await
}

/// `GET /_matrix/media/v3/download/{server_name}/{media_id}`, and the
/// `{file_name}` twin.
///
/// The frozen unauthenticated surface, served as a pure capability URL:
/// the media ID is 128 random bits (ADR 0003), so holding the URI is the
/// authorization, exactly as on the authenticated routes — only without a
/// token bound alongside it. This is what clients that predate MSC3916, or
/// that gate on a spec version this server does not claim, ask for; without
/// it every avatar and thumbnail in those clients is a 404.
///
/// Frozen as Synapse freezes it: remote media is served only once this
/// server has cached it, and is never fetched on an unauthenticated
/// request. A fetch there would let anyone with no account make this
/// server download, and keep, whatever a peer of their choosing serves.
async fn download_media_legacy(
    State(state): State<AppState>,
    axum::extract::Path((server_name, media_id)): axum::extract::Path<(String, String)>,
) -> Result<axum::response::Response, MatrixError> {
    serve_media(&state, &server_name, &media_id, Remote::CachedOnly).await
}

/// The same, with a filename the client would like the browser to use.
///
/// As on the authenticated twin, the name in the path is ignored in favour
/// of the one recorded at upload.
async fn download_media_legacy_named(
    State(state): State<AppState>,
    axum::extract::Path((server_name, media_id, _file_name)): axum::extract::Path<(
        String,
        String,
        String,
    )>,
) -> Result<axum::response::Response, MatrixError> {
    serve_media(&state, &server_name, &media_id, Remote::CachedOnly).await
}

/// What a media route may do about remote media this server holds no copy
/// of.
#[derive(Debug, Clone, Copy)]
enum Remote<'a> {
    /// Fetch it over federation and cache it: the authenticated routes.
    /// Carries the asking account, whose fetch budget the fetch spends.
    Fetch(&'a str),
    /// Answer from the cache alone: the frozen unauthenticated routes. An
    /// uncached item is the plain `M_NOT_FOUND` an unknown local ID gets,
    /// with nothing about any peer in it.
    CachedOnly,
}

/// The local store ID that `server_name`/`media_id` is served from: the ID
/// itself for this server's media, the cache ID for a peer's.
async fn stored_media_id(
    state: &AppState,
    server_name: &str,
    media_id: &str,
    remote: Remote<'_>,
) -> Result<String, MatrixError> {
    if state.media.is_ours(server_name) {
        return Ok(media_id.to_owned());
    }
    match remote {
        Remote::Fetch(user_id) => cached_remote_media(state, server_name, media_id, user_id).await,
        Remote::CachedOnly => {
            let cache_id = crate::media::Media::remote_id(server_name, media_id);
            let cached = state
                .media
                .record(&cache_id)
                .map_err(|error| media_error(&error))?
                .is_some();
            if cached {
                Ok(cache_id)
            } else {
                Err(media_error(&MediaError::Unknown(media_id.to_owned())))
            }
        }
    }
}

/// Serves the bytes for a media URI the caller holds, local or federated.
/// On the authenticated routes the caller additionally presents a token
/// (bound and then, by ADR 0003, not consulted); on the frozen legacy
/// routes the URI alone is the capability, as the spec and every reference
/// server have it. `docs/architecture-decisions/0003-media-authorization.md`
/// says why, and what would supersede it.
async fn serve_media(
    state: &AppState,
    server_name: &str,
    media_id: &str,
    remote: Remote<'_>,
) -> Result<axum::response::Response, MatrixError> {
    let media_id = stored_media_id(state, server_name, media_id, remote).await?;
    let (record, bytes) = state
        .media
        .bytes(&media_id)
        .await
        .map_err(|error| media_error(&error))?;
    download_response(&record, bytes)
}

/// A file as the client download routes send it.
fn download_response(
    record: &MediaRecord,
    bytes: Vec<u8>,
) -> Result<axum::response::Response, MatrixError> {
    axum::response::Response::builder()
        .status(StatusCode::OK)
        .header(axum::http::header::CONTENT_TYPE, &record.content_type)
        .header(
            axum::http::header::CONTENT_DISPOSITION,
            record.content_disposition(),
        )
        // Without this a browser may decide for itself that an
        // `application/octet-stream` is really HTML, and run it.
        .header("x-content-type-options", "nosniff")
        // Belt and braces around the same risk: even if something renders,
        // it can load nothing, run nothing, and frame nothing.
        .header(
            "content-security-policy",
            "sandbox; default-src 'none'; script-src 'none'; plugin-types application/pdf; \
             style-src 'unsafe-inline'; object-src 'self';",
        )
        .header("cross-origin-resource-policy", "cross-origin")
        .body(axum::body::Body::from(bytes))
        .map_err(|error| MatrixError::internal(&error.to_string()))
}

/// The local cache ID for a remote server's media, fetching and caching it
/// on first sight.
///
/// The fetch happens once: the blob is content-addressed and the record
/// write idempotent, so every later request — downloads and thumbnails
/// alike — is served from local storage.
async fn cached_remote_media(
    state: &AppState,
    server_name: &str,
    media_id: &str,
    user_id: &str,
) -> Result<String, MatrixError> {
    let cache_id = crate::media::Media::remote_id(server_name, media_id);
    let cached = state
        .media
        .record(&cache_id)
        .map_err(|error| media_error(&error))?
        .is_some_and(|record| counts_as_copy(&record));
    if !cached {
        // Only a fetch spends: a hit costs this server nothing, and the
        // budget exists for the fetch and the bytes it leaves behind.
        limit_write(state, Budget::RemoteMedia, user_id)?;
        let (content_type, filename, bytes) = state
            .federation
            .remote_media_download(server_name, media_id, state.media.max_upload_bytes())
            .await
            .map_err(|error| {
                MatrixError::new(
                    StatusCode::NOT_FOUND,
                    "M_NOT_FOUND",
                    format!("{server_name} did not yield {media_id}: {error}"),
                )
            })?;
        state
            .media
            .put_remote(
                server_name,
                media_id,
                &bytes,
                &content_type,
                filename.as_deref(),
            )
            .await
            .map_err(|error| media_error(&error))?;
    }
    Ok(cache_id)
}

/// Whether the record cached for a remote item stands in for fetching it.
///
/// An empty record is not a copy. Servers before the `Location` fix cached a
/// CDN-hosted file as zero bytes, and federation no longer yields one, so an
/// empty record is always that and is fetched again. Not one an admin has
/// marked: the fetch writes a fresh record, and that would lift a quarantine
/// or a protection.
fn counts_as_copy(record: &MediaRecord) -> bool {
    record.size > 0 || record.quarantined_by.is_some() || record.protected_by.is_some()
}

/// `GET /_matrix/federation/v1/media/download/{mediaId}` (MSC3916).
///
/// Serves this server's own media to an authenticated peer, as
/// `multipart/mixed`: a JSON metadata part, then the file — the shape the
/// MSC fixes, and the one the outbound client parses.
async fn federation_media_download(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    axum::extract::Path(media_id): axum::extract::Path<String>,
    request: axum::http::Request<axum::body::Body>,
) -> Result<axum::response::Response, MatrixError> {
    let uri = request
        .uri()
        .path_and_query()
        .map_or_else(|| request.uri().path().to_owned(), ToString::to_string);
    federation_origin(&state, &headers, "GET", &uri, None).await?;
    let (record, bytes) = state
        .media
        .bytes(&media_id)
        .await
        .map_err(|error| media_error(&error))?;
    multipart_media(
        &record.content_type,
        Some(&record.content_disposition()),
        &bytes,
    )
}

/// `GET /_matrix/federation/v1/media/thumbnail/{mediaId}` (spec v1.11)
///
/// The authenticated-media twin of the client thumbnail, in the same
/// `multipart/mixed` framing as the federation download.
async fn federation_media_thumbnail(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    axum::extract::Path(media_id): axum::extract::Path<String>,
    // Every field optional so a missing one is refused after the
    // signature check, in the spec's JSON shape, not by the extractor.
    axum::extract::Query(query): axum::extract::Query<FederationThumbnailQuery>,
    request: axum::http::Request<axum::body::Body>,
) -> Result<axum::response::Response, MatrixError> {
    let uri = request
        .uri()
        .path_and_query()
        .map_or_else(|| request.uri().path().to_owned(), ToString::to_string);
    federation_origin(&state, &headers, "GET", &uri, None).await?;
    let (Some(width), Some(height)) = (query.width, query.height) else {
        return Err(MatrixError::missing_param("width and height are required"));
    };
    check_thumbnail_size(width, height)?;
    let crop = is_crop(query.method.as_deref());
    let (content_type, bytes) = state
        .media
        .thumbnail(&media_id, width, height, crop)
        .await
        .map_err(|error| media_error(&error))?;
    multipart_media(&content_type, None, &bytes)
}

#[derive(Debug, Default, Deserialize)]
struct FederationThumbnailQuery {
    width: Option<u32>,
    height: Option<u32>,
    method: Option<String>,
}

/// The `multipart/mixed` body authenticated federation media travels in:
/// an empty JSON metadata part, then the bytes.
fn multipart_media(
    content_type: &str,
    disposition: Option<&str>,
    bytes: &[u8],
) -> Result<axum::response::Response, MatrixError> {
    // The boundary need only be absent from the payload's *framing*, and a
    // random 32-hex string followed by the exact dash-CRLF framing has no
    // way to occur inside the file; fixed randomness per response keeps
    // this simple and stateless.
    let boundary = {
        use std::fmt::Write as _;
        let mut raw = [0_u8; 16];
        crate::secrets::fill(&mut raw);
        raw.iter().fold(String::with_capacity(32), |mut out, b| {
            let _ = write!(out, "{b:02x}");
            out
        })
    };
    let mut body: Vec<u8> = Vec::with_capacity(bytes.len() + 512);
    body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
    body.extend_from_slice(b"content-type: application/json\r\n\r\n{}\r\n");
    body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
    body.extend_from_slice(format!("content-type: {content_type}\r\n").as_bytes());
    if let Some(disposition) = disposition {
        body.extend_from_slice(format!("content-disposition: {disposition}\r\n").as_bytes());
    }
    body.extend_from_slice(b"\r\n");
    body.extend_from_slice(bytes);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

    axum::response::Response::builder()
        .status(StatusCode::OK)
        .header(
            axum::http::header::CONTENT_TYPE,
            format!("multipart/mixed; boundary={boundary}"),
        )
        .body(axum::body::Body::from(body))
        .map_err(|error| MatrixError::internal(&error.to_string()))
}

#[derive(Debug, Deserialize)]
struct ThumbnailQuery {
    width: u32,
    height: u32,
    method: Option<String>,
}

/// `GET /_matrix/client/v1/media/thumbnail/{server_name}/{media_id}`
///
/// Authenticated, and open to any account holding the URI, for the reason
/// [`serve_media`] gives (ADR 0003). An account-level session is enough —
/// Element Admin's device-less admin token renders avatars through this —
/// since reading media acts on no device.
async fn thumbnail_media(
    State(state): State<AppState>,
    AccountAuthenticated(identity): AccountAuthenticated,
    axum::extract::Path((server_name, media_id)): axum::extract::Path<(String, String)>,
    axum::extract::Query(query): axum::extract::Query<ThumbnailQuery>,
) -> Result<axum::response::Response, MatrixError> {
    let remote = Remote::Fetch(&identity.user_id);
    serve_thumbnail(&state, &server_name, &media_id, query, remote).await
}

/// `GET /_matrix/media/v3/thumbnail/{server_name}/{media_id}`.
///
/// The frozen unauthenticated twin of the route above, served as a pure
/// capability URL for the same reason [`download_media_legacy`] gives, and
/// frozen the same way: remote media only from the cache. This is the
/// endpoint clients fetch avatars and thumbnails from until they move to
/// authenticated media.
async fn thumbnail_media_legacy(
    State(state): State<AppState>,
    axum::extract::Path((server_name, media_id)): axum::extract::Path<(String, String)>,
    axum::extract::Query(query): axum::extract::Query<ThumbnailQuery>,
) -> Result<axum::response::Response, MatrixError> {
    serve_thumbnail(&state, &server_name, &media_id, query, Remote::CachedOnly).await
}

async fn serve_thumbnail(
    state: &AppState,
    server_name: &str,
    media_id: &str,
    query: ThumbnailQuery,
    remote: Remote<'_>,
) -> Result<axum::response::Response, MatrixError> {
    let media_id = stored_media_id(state, server_name, media_id, remote).await?;
    check_thumbnail_size(query.width, query.height)?;
    let crop = is_crop(query.method.as_deref());
    let (content_type, bytes) = state
        .media
        .thumbnail(&media_id, query.width, query.height, crop)
        .await
        .map_err(|error| media_error(&error))?;
    thumbnail_response(&content_type, bytes)
}

fn check_thumbnail_size(width: u32, height: u32) -> Result<(), MatrixError> {
    if width == 0 || height == 0 {
        return Err(MatrixError::new(
            StatusCode::BAD_REQUEST,
            "M_INVALID_PARAM",
            "width and height must be positive",
        ));
    }
    Ok(())
}

/// Every method but `crop` scales, one this server does not know included.
fn is_crop(method: Option<&str>) -> bool {
    method == Some("crop")
}

/// A thumbnail as the client routes send it.
fn thumbnail_response(
    content_type: &str,
    bytes: Vec<u8>,
) -> Result<axum::response::Response, MatrixError> {
    axum::response::Response::builder()
        .status(StatusCode::OK)
        .header(axum::http::header::CONTENT_TYPE, content_type)
        .header("x-content-type-options", "nosniff")
        .header("cross-origin-resource-policy", "cross-origin")
        .body(axum::body::Body::from(bytes))
        .map_err(|error| MatrixError::internal(&error.to_string()))
}

fn media_error(error: &MediaError) -> MatrixError {
    use MediaError as Error;
    match error {
        Error::Unknown(_) | Error::Missing { .. } => {
            MatrixError::new(StatusCode::NOT_FOUND, "M_NOT_FOUND", error.to_string())
        }
        // 504, as the spec has it: the bytes are on their way from another
        // client, and the asker should try again rather than give up.
        Error::NotYetUploaded(_) => MatrixError::new(
            StatusCode::GATEWAY_TIMEOUT,
            "M_NOT_YET_UPLOADED",
            error.to_string(),
        ),
        Error::AlreadyUploaded(_) => MatrixError::new(
            StatusCode::CONFLICT,
            "M_CANNOT_OVERWRITE_MEDIA",
            error.to_string(),
        ),
        Error::NotReserver(_) => MatrixError::forbidden(error.to_string()),
        Error::TooManyPending(_) => MatrixError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "M_LIMIT_EXCEEDED",
            error.to_string(),
        ),
        // An image over the thumbnail pixel budget is refused for its size too.
        Error::TooLarge { .. } | Error::ImageTooLarge { .. } => MatrixError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "M_TOO_LARGE",
            error.to_string(),
        ),
        // 403, because the spec's `/upload` lists "the user has reached a
        // quota for uploaded content" under 403 -- not 413 `M_TOO_LARGE`,
        // which says *this file* is too big and sends a client to
        // `/media/config` to learn a limit the file is already under.
        // `M_USER_LIMIT_EXCEEDED` (MSC4335, spec v1.18) rather than plain
        // `M_FORBIDDEN` so a client can tell "over quota" from "not allowed";
        // the quota is per account, not a server-wide resource.
        Error::QuotaExceeded { .. } => MatrixError::new(
            StatusCode::FORBIDDEN,
            "M_USER_LIMIT_EXCEEDED",
            error.to_string(),
        ),
        // The spec's own code for "this cannot be thumbnailed". Unreadable
        // bytes get the same answer as an unsupported type: either way the
        // uploader's declared type cannot be honoured, and the distinction
        // belongs in the message, not the status.
        Error::Unsupported(_) | Error::Unreadable(_) => {
            MatrixError::new(StatusCode::BAD_REQUEST, "M_UNSUPPORTED", error.to_string())
        }
        other => MatrixError::internal(&other.to_string()),
    }
}

/// `POST /_matrix/media/v1/create` (spec v1.7)
///
/// An `mxc://` URI ahead of its bytes, so a client can put the URI in an
/// event while the upload is still going.
async fn create_media(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
) -> Result<Json<Value>, MatrixError> {
    // Counted here, on the mint, and not again on the `PUT` that fills it:
    // a create and its fill are one upload, as `POST /upload` is.
    limit_write(&state, Budget::MediaUpload, &identity.user_id)?;
    let (media_id, unused_expires_at) = state
        .media
        .reserve(&identity.user_id)
        .map_err(|error| media_error(&error))?;
    Ok(Json(json!({
        "content_uri": state.media.mxc(&media_id),
        "unused_expires_at": unused_expires_at,
    })))
}

/// `PUT /_matrix/media/v3/upload/{serverName}/{mediaId}` (spec v1.7)
async fn upload_reserved_media(
    State(state): State<AppState>,
    Authenticated(identity): Authenticated,
    axum::extract::Path((server_name, media_id)): axum::extract::Path<(String, String)>,
    axum::extract::Query(query): axum::extract::Query<UploadQuery>,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> Result<Json<Value>, MatrixError> {
    if !state.media.is_ours(&server_name) {
        return Err(MatrixError::new(
            StatusCode::NOT_FOUND,
            "M_NOT_FOUND",
            format!("{server_name} is not this server"),
        ));
    }
    state
        .media
        .put_reserved(
            &media_id,
            &body,
            declared_content_type(&headers),
            query.filename.as_deref(),
            &identity.user_id,
            upload_quota(&state, &identity.user_id)?,
        )
        .await
        .map_err(|error| {
            upload_error(&error, state.config.server.support.as_ref(), || {
                state.config.client_base_url()
            })
        })?;
    Ok(Json(json!({})))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::SupportContact;
    use axum::http::{HeaderMap, HeaderValue, header};
    use axum::response::Response;

    fn contact(role: &str, email: Option<&str>, matrix_id: Option<&str>) -> SupportContact {
        SupportContact {
            matrix_id: matrix_id.map(str::to_owned),
            email_address: email.map(str::to_owned),
            role: role.to_owned(),
        }
    }

    fn support(page: Option<&str>, contacts: Vec<SupportContact>) -> SupportConfig {
        SupportConfig {
            contacts,
            support_page: page.map(str::to_owned),
        }
    }

    fn record(content_type: &str, filename: Option<&str>, size: usize) -> MediaRecord {
        MediaRecord {
            hash: "00".to_owned(),
            content_type: content_type.to_owned(),
            filename: filename.map(str::to_owned),
            size,
            uploaded_by: "@alice:example.org".to_owned(),
            created_ts: None,
            quarantined_by: None,
            protected_by: None,
        }
    }

    fn quota_exceeded() -> MediaError {
        MediaError::QuotaExceeded {
            used: 90,
            size: 20,
            quota: 100,
        }
    }

    /// Every header, sorted by name, so an added one fails the test too.
    fn headers_of(response: &Response) -> Vec<(&str, &str)> {
        let mut headers: Vec<_> = response
            .headers()
            .iter()
            .map(|(name, value)| (name.as_str(), value.to_str().unwrap()))
            .collect();
        headers.sort_unstable();
        headers
    }

    async fn body_of(response: Response) -> Vec<u8> {
        axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec()
    }

    #[test]
    fn the_declared_type_is_the_header_or_octet_stream() {
        let mut headers = HeaderMap::new();
        assert_eq!(declared_content_type(&headers), "application/octet-stream");
        headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("image/png"));
        assert_eq!(declared_content_type(&headers), "image/png");
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_bytes(b"image/\xff").unwrap(),
        );
        assert_eq!(declared_content_type(&headers), "application/octet-stream");
    }

    #[test]
    fn the_exemption_is_read_only_when_there_is_a_quota() {
        let unread = quota_for(None, || panic!("no quota, so nothing to be exempt from"));
        assert!(matches!(unread, Ok(Quota::Exempt)));
        assert!(matches!(
            quota_for(Some(100), || Ok(true)),
            Ok(Quota::Exempt)
        ));
        assert!(matches!(
            quota_for(Some(100), || Ok(false)),
            Ok(Quota::Enforced)
        ));
        let failed = quota_for(Some(100), || Err(MatrixError::forbidden("no")));
        assert_eq!(failed.err().unwrap().error, "no");
    }

    #[test]
    fn the_admin_contact_prefers_the_page_then_an_admin_then_anyone() {
        let security = contact("m.role.security", Some("sec@example.org"), None);
        let admin = contact(
            "m.role.admin",
            Some("admin@example.org"),
            Some("@admin:example.org"),
        );
        let both = vec![security.clone(), admin];

        let page = support(Some("https://example.org/help"), both.clone());
        assert_eq!(
            admin_contact(Some(&page)).as_deref(),
            Some("https://example.org/help")
        );
        assert_eq!(
            admin_contact(Some(&support(None, both))).as_deref(),
            Some("mailto:admin@example.org")
        );

        let empty_admin = contact("m.role.admin", None, None);
        assert_eq!(
            admin_contact(Some(&support(None, vec![empty_admin.clone(), security]))).as_deref(),
            Some("mailto:sec@example.org")
        );
        let by_id = contact("m.role.admin", None, Some("@admin:example.org"));
        assert_eq!(
            admin_contact(Some(&support(None, vec![by_id]))).as_deref(),
            Some("https://matrix.to/#/@admin:example.org")
        );
        assert_eq!(admin_contact(Some(&support(None, vec![empty_admin]))), None);
        assert_eq!(admin_contact(None), None);
    }

    #[test]
    fn a_quota_refusal_names_the_contact_or_the_base_url() {
        let base = || "https://matrix.example.org".to_owned();
        let unnamed = upload_error(&quota_exceeded(), None, base);
        assert_eq!(unnamed.status, StatusCode::FORBIDDEN);
        assert_eq!(unnamed.errcode, "M_USER_LIMIT_EXCEEDED");
        assert_eq!(
            Value::Object(*unnamed.extra.unwrap()),
            json!({ "info_uri": "https://matrix.example.org", "can_upgrade": false })
        );

        let page = support(Some("https://example.org/help"), Vec::new());
        let named = upload_error(&quota_exceeded(), Some(&page), || {
            panic!("the contact is the info_uri")
        });
        assert_eq!(
            Value::Object(*named.extra.unwrap()),
            json!({
                "info_uri": "https://example.org/help",
                "can_upgrade": false,
                "admin_contact": "https://example.org/help",
            })
        );
    }

    #[test]
    fn other_upload_errors_get_no_extra_fields() {
        let page = support(Some("https://example.org/help"), Vec::new());
        let error = MediaError::TooLarge { size: 2, limit: 1 };
        let refusal = upload_error(&error, Some(&page), || panic!("not a quota refusal"));
        assert_eq!(refusal.errcode, "M_TOO_LARGE");
        assert_eq!(refusal.error, error.to_string());
        assert!(refusal.extra.is_none());
    }

    #[test]
    fn each_media_error_has_its_status_and_code() {
        let id = || "abc".to_owned();
        let cases = [
            (MediaError::Unknown(id()), 404, "M_NOT_FOUND"),
            (
                MediaError::Missing {
                    media_id: id(),
                    hash: "00".to_owned(),
                },
                404,
                "M_NOT_FOUND",
            ),
            (MediaError::NotYetUploaded(id()), 504, "M_NOT_YET_UPLOADED"),
            (
                MediaError::AlreadyUploaded(id()),
                409,
                "M_CANNOT_OVERWRITE_MEDIA",
            ),
            (MediaError::NotReserver(id()), 403, "M_FORBIDDEN"),
            (MediaError::TooManyPending(5), 429, "M_LIMIT_EXCEEDED"),
            (
                MediaError::TooLarge { size: 2, limit: 1 },
                413,
                "M_TOO_LARGE",
            ),
            (
                MediaError::ImageTooLarge {
                    pixels: 2,
                    limit: 1,
                },
                413,
                "M_TOO_LARGE",
            ),
            (quota_exceeded(), 403, "M_USER_LIMIT_EXCEEDED"),
            (
                MediaError::Unsupported("text/plain".to_owned()),
                400,
                "M_UNSUPPORTED",
            ),
            (
                MediaError::Unreadable("bad png".to_owned()),
                400,
                "M_UNSUPPORTED",
            ),
        ];
        for (error, status, errcode) in cases {
            let refusal = media_error(&error);
            assert_eq!(refusal.status.as_u16(), status, "{error:?}");
            assert_eq!(refusal.errcode, errcode, "{error:?}");
            assert_eq!(refusal.error, error.to_string());
        }
        let other = media_error(&MediaError::Io("disk".to_owned()));
        assert_eq!(other.status, StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[test]
    fn a_refused_preview_differs_from_an_unfetchable_one() {
        let refused = preview_error(&PreviewError::Refused("private address".to_owned()));
        assert_eq!(refused.status, StatusCode::FORBIDDEN);
        assert_eq!(refused.errcode, "M_FORBIDDEN");
        assert_eq!(refused.error, "private address");

        let unfetchable = preview_error(&PreviewError::Unfetchable("timed out".to_owned()));
        assert_eq!(unfetchable.status, StatusCode::BAD_GATEWAY);
        assert_eq!(unfetchable.errcode, "M_UNKNOWN");
        assert_eq!(unfetchable.error, "cannot preview that page: timed out");

        let storage = preview_error(&PreviewError::Storage("disk".to_owned()));
        let internal = MatrixError::internal("disk");
        assert_eq!(storage.status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(storage.errcode, internal.errcode);
        assert_eq!(storage.error, internal.error);
    }

    #[test]
    fn an_empty_record_is_a_copy_only_when_an_admin_marked_it() {
        let empty = record("image/png", None, 0);
        assert!(!counts_as_copy(&empty));
        assert!(counts_as_copy(&record("image/png", None, 1)));
        let admin = Some("@admin:example.org".to_owned());
        assert!(counts_as_copy(&MediaRecord {
            quarantined_by: admin.clone(),
            ..empty.clone()
        }));
        assert!(counts_as_copy(&MediaRecord {
            protected_by: admin,
            ..empty
        }));
    }

    #[test]
    fn a_thumbnail_needs_a_positive_width_and_height() {
        for (width, height) in [(0, 1), (1, 0), (0, 0)] {
            let refusal = check_thumbnail_size(width, height).unwrap_err();
            assert_eq!(refusal.status, StatusCode::BAD_REQUEST);
            assert_eq!(refusal.errcode, "M_INVALID_PARAM");
            assert_eq!(refusal.error, "width and height must be positive");
        }
        assert!(check_thumbnail_size(1, 1).is_ok());
    }

    #[test]
    fn only_the_crop_method_crops() {
        assert!(is_crop(Some("crop")));
        for method in [None, Some("scale"), Some("CROP"), Some("")] {
            assert!(!is_crop(method), "{method:?}");
        }
    }

    #[tokio::test]
    async fn a_download_carries_exactly_these_headers() {
        let page = record("text/html", Some("a\"b.html"), 3);
        let response = download_response(&page, vec![0, 0xff, b'\n']).unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            headers_of(&response),
            [
                (
                    "content-disposition",
                    "attachment; filename=\"a\\\"b.html\""
                ),
                (
                    "content-security-policy",
                    "sandbox; default-src 'none'; script-src 'none'; \
                     plugin-types application/pdf; style-src 'unsafe-inline'; \
                     object-src 'self';"
                ),
                ("content-type", "text/html"),
                ("cross-origin-resource-policy", "cross-origin"),
                ("x-content-type-options", "nosniff"),
            ]
        );
        assert_eq!(body_of(response).await, [0, 0xff, b'\n']);
    }

    #[tokio::test]
    async fn a_thumbnail_carries_exactly_these_headers() {
        let response = thumbnail_response("image/png", vec![0, 0xff]).unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            headers_of(&response),
            [
                ("content-type", "image/png"),
                ("cross-origin-resource-policy", "cross-origin"),
                ("x-content-type-options", "nosniff"),
            ]
        );
        assert_eq!(body_of(response).await, [0, 0xff]);
    }

    #[tokio::test]
    async fn federation_media_is_framed_as_metadata_then_the_file() {
        // Not UTF-8, and with line breaks and dashes the framing also uses.
        let file = b"\x00\xff\r\n--\r\n\x80";
        for (disposition, line) in [
            (Some("inline"), "content-disposition: inline\r\n"),
            (None, ""),
        ] {
            let response = multipart_media("image/png", disposition, file).unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let headers = headers_of(&response);
            assert_eq!(headers.len(), 1);
            assert_eq!(headers[0].0, "content-type");
            let boundary = headers[0]
                .1
                .strip_prefix("multipart/mixed; boundary=")
                .unwrap()
                .to_owned();
            assert_eq!(boundary.len(), 32);

            let mut expected = format!(
                "--{boundary}\r\ncontent-type: application/json\r\n\r\n{{}}\r\n\
                 --{boundary}\r\ncontent-type: image/png\r\n{line}\r\n"
            )
            .into_bytes();
            expected.extend_from_slice(file);
            expected.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
            assert_eq!(body_of(response).await, expected);
        }
    }
}

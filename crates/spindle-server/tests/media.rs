//! Uploading and fetching files.
//!
//! Most of what is worth testing here is security rather than function.
//! Uploaded bytes are attacker-controlled, the filename is attacker-chosen,
//! and the content type is attacker-declared — so the tests that matter are
//! the ones that check none of those three can turn into script running on
//! this server's origin, or into a header the uploader wrote.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use spindle_store::FjallStore;
use tempfile::TempDir;
use tower::ServiceExt;

struct Harness {
    _dir: TempDir,
    app: axum::Router,
}

impl Harness {
    fn new() -> Self {
        Self::with_config("")
    }

    fn with_config(extra: &str) -> Self {
        let dir = TempDir::new().unwrap();
        let store = Arc::new(FjallStore::open(dir.path()).unwrap());
        let config = spindle_server::Config::parse(&format!(
            "[server]\nname = \"example.org\"\n[storage]\npath = \"{}\"\n[ratelimit]\nenabled = false\n{extra}",
            dir.path().display()
        ))
        .unwrap();
        let app = spindle_server::app(config, store).expect("a signing key is established");
        Self { _dir: dir, app }
    }

    async fn raw(&self, request: Request<Body>) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024 * 1024)
            .await
            .unwrap();
        (status, headers, bytes.to_vec())
    }

    async fn call(&self, request: Request<Body>) -> (StatusCode, Value) {
        let (status, _, bytes) = self.raw(request).await;
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn register(&self, username: &str) -> String {
        let (status, body) = self
            .call(
                Request::builder()
                    .method("POST")
                    .uri("/_matrix/client/v3/register")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "username": username,
                            "password": "hunter2",
                            "auth": { "type": "m.login.dummy", "session": "register" },
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["access_token"].as_str().unwrap().to_owned()
    }

    /// Upload bytes, returning the `mxc://` URI.
    async fn upload(
        &self,
        token: &str,
        content_type: &str,
        filename: Option<&str>,
        bytes: &[u8],
    ) -> (StatusCode, Value) {
        let uri = match filename {
            Some(name) => format!("/_matrix/media/v3/upload?filename={}", urlencode(name)),
            None => "/_matrix/media/v3/upload".to_owned(),
        };
        self.call(
            Request::builder()
                .method("POST")
                .uri(uri)
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", content_type)
                .body(Body::from(bytes.to_vec()))
                .unwrap(),
        )
        .await
    }

    async fn download(
        &self,
        token: &str,
        mxc: &str,
    ) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
        let rest = mxc.strip_prefix("mxc://").unwrap();
        let (server, media_id) = rest.split_once('/').unwrap();
        self.raw(
            Request::builder()
                .uri(format!(
                    "/_matrix/client/v1/media/download/{server}/{media_id}"
                ))
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
    }
}

fn urlencode(value: &str) -> String {
    value
        .bytes()
        .map(|byte| {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
                (byte as char).to_string()
            } else {
                format!("%{byte:02X}")
            }
        })
        .collect()
}

fn header(headers: &axum::http::HeaderMap, name: &str) -> String {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned()
}

#[tokio::test]
async fn configured_limit_applies_to_both_upload_paths_and_config_endpoints() {
    let harness = Harness::with_config("[media]\nmax_upload_bytes=3\n");
    let token = harness.register("limit-user").await;
    for endpoint in [
        "/_matrix/media/v3/config",
        "/_matrix/client/v1/media/config",
    ] {
        let (status, body) = harness
            .call(
                Request::builder()
                    .uri(endpoint)
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["m.upload.size"], 3);
    }
    let (status, _) = harness
        .upload(&token, "application/octet-stream", None, b"123")
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = harness
        .upload(&token, "application/octet-stream", None, b"1234")
        .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(body["errcode"], "M_TOO_LARGE");
    let (status, created) = harness
        .call(
            Request::builder()
                .method("POST")
                .uri("/_matrix/media/v1/create")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{created}");
    let media_id = created["content_uri"]
        .as_str()
        .unwrap()
        .strip_prefix("mxc://example.org/")
        .unwrap();
    for (bytes, expected) in [
        (b"1234".as_slice(), StatusCode::PAYLOAD_TOO_LARGE),
        (b"123".as_slice(), StatusCode::OK),
    ] {
        let (status, body) = harness
            .call(
                Request::builder()
                    .method("PUT")
                    .uri(format!("/_matrix/media/v3/upload/example.org/{media_id}"))
                    .header("authorization", format!("Bearer {token}"))
                    .header("content-type", "application/octet-stream")
                    .body(Body::from(bytes.to_vec()))
                    .unwrap(),
            )
            .await;
        assert_eq!(status, expected, "{body}");
        if expected == StatusCode::PAYLOAD_TOO_LARGE {
            assert_eq!(body["errcode"], "M_TOO_LARGE");
        }
    }
    // Extractor rejection remains bounded for bodies beyond the handler sentinel.
    let (status, _) = harness
        .upload(&token, "application/octet-stream", None, b"12345")
        .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn a_migrated_100_mib_limit_accepts_uploads_above_the_default() {
    let harness = Harness::with_config("[media]\nmax_upload_bytes=104857600\n");
    let token = harness.register("large-limit-user").await;
    let payload = vec![7; 100 * 1024 * 1024];
    let (status, body) = harness
        .upload(&token, "application/octet-stream", None, &payload)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let mut over_limit = payload;
    over_limit.push(8);
    let (status, body) = harness
        .upload(&token, "application/octet-stream", None, &over_limit)
        .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{body}");
    assert_eq!(body["errcode"], "M_TOO_LARGE");
}

#[tokio::test]
async fn an_upload_round_trips() {
    let harness = Harness::new();
    let alice = harness.register("alice").await;
    let payload = b"\x89PNG\r\n\x1a\n not really a png but the bytes are mine";

    let (status, body) = harness
        .upload(&alice, "image/png", Some("cat.png"), payload)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let mxc = body["content_uri"].as_str().unwrap();
    assert!(mxc.starts_with("mxc://example.org/"), "{mxc}");

    let (status, headers, bytes) = harness.download(&alice, mxc).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bytes, payload, "the bytes come back unchanged");
    assert_eq!(header(&headers, "content-type"), "image/png");
    assert_eq!(
        header(&headers, "content-disposition"),
        r#"inline; filename="cat.png""#
    );
}

#[tokio::test]
async fn the_media_id_is_not_the_content_hash() {
    // A hash-addressed URL is an existence oracle: anyone holding a file could
    // confirm this server has it, and for a file from a small set, recover
    // which one a user uploaded. Content addressing is a storage decision and
    // must not become an addressing one.
    let harness = Harness::new();
    let alice = harness.register("alice").await;
    let payload = b"the same bytes both times";

    let (_, first) = harness.upload(&alice, "text/plain", None, payload).await;
    let (_, second) = harness.upload(&alice, "text/plain", None, payload).await;
    let first = first["content_uri"].as_str().unwrap().to_owned();
    let second = second["content_uri"].as_str().unwrap().to_owned();

    assert_ne!(
        first, second,
        "identical bytes must not produce the same URL"
    );
    let hash = blake3::hash(payload).to_hex().to_string();
    assert!(
        !first.contains(&hash) && !second.contains(&hash),
        "the content hash must not appear in the URL: {first} {second}"
    );

    // And both still resolve to the same bytes, which is the dedup working.
    for mxc in [&first, &second] {
        let (status, _, bytes) = harness.download(&alice, mxc).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(bytes, payload);
    }
}

#[tokio::test]
async fn uploaded_html_is_never_served_inline() {
    // The one that matters most. A homeserver that renders uploaded HTML
    // inline has handed every user a stored-XSS primitive against its own
    // origin, and every session token on it.
    let harness = Harness::new();
    let alice = harness.register("alice").await;
    let payload = b"<script>alert(document.cookie)</script>";

    for content_type in ["text/html", "image/svg+xml", "application/xhtml+xml"] {
        let (status, body) = harness
            .upload(&alice, content_type, Some("evil.html"), payload)
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let mxc = body["content_uri"].as_str().unwrap();

        let (status, headers, _) = harness.download(&alice, mxc).await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            header(&headers, "content-disposition").starts_with("attachment"),
            "{content_type} must download, not render: {:?}",
            header(&headers, "content-disposition")
        );
        assert_eq!(
            header(&headers, "x-content-type-options"),
            "nosniff",
            "a browser must not second-guess the type"
        );
        let csp = header(&headers, "content-security-policy");
        assert!(csp.contains("sandbox"), "no sandbox in CSP: {csp}");
        assert!(
            csp.contains("script-src 'none'"),
            "scripts not blocked: {csp}"
        );
    }
}

#[tokio::test]
async fn a_filename_cannot_inject_a_response_header() {
    // The uploader chooses the name and it goes into a header. A CRLF in it
    // would end the header and begin one the uploader wrote.
    let harness = Harness::new();
    let alice = harness.register("alice").await;

    let (status, body) = harness
        .upload(
            &alice,
            "application/octet-stream",
            Some("safe.txt\r\nX-Injected: yes"),
            b"payload",
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let mxc = body["content_uri"].as_str().unwrap();

    let (status, headers, _) = harness.download(&alice, mxc).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        headers.get("x-injected").is_none(),
        "the uploader wrote a header: {headers:?}"
    );
    let disposition = header(&headers, "content-disposition");
    assert!(
        !disposition.contains('\r') && !disposition.contains('\n'),
        "{disposition}"
    );
}

#[tokio::test]
async fn download_needs_a_token() {
    // The authenticated download binds a token (and then, by ADR 0003, does
    // not consult it): without one it is a 401, not a redirect to login.
    let harness = Harness::new();
    let alice = harness.register("alice").await;
    let (_, body) = harness.upload(&alice, "text/plain", None, b"private").await;
    let mxc = body["content_uri"].as_str().unwrap();
    let rest = mxc.strip_prefix("mxc://").unwrap();
    let (server, media_id) = rest.split_once('/').unwrap();

    let (status, _, _) = harness
        .raw(
            Request::builder()
                .uri(format!(
                    "/_matrix/client/v1/media/download/{server}/{media_id}"
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn legacy_download_and_thumbnail_serve_without_a_token() {
    // The frozen unauthenticated surface is served as pure capability URLs:
    // clients that predate authenticated media, or gate on a spec version
    // this server does not claim, fetch avatars and thumbnails here. The
    // media ID is 128 random bits, so holding the URI is the authorization.
    let harness = Harness::new();
    let alice = harness.register("alice").await;
    let (_, body) = harness
        .upload(&alice, "image/png", Some("dot.png"), &small_png())
        .await;
    let mxc = body["content_uri"].as_str().unwrap();
    let rest = mxc.strip_prefix("mxc://").unwrap();
    let (server, media_id) = rest.split_once('/').unwrap();

    let (status, _, bytes) = harness
        .raw(
            Request::builder()
                .uri(format!("/_matrix/media/v3/download/{server}/{media_id}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bytes, small_png());

    // The filename in the path is ignored in favour of the recorded one.
    let (status, headers, bytes) = harness
        .raw(
            Request::builder()
                .uri(format!(
                    "/_matrix/media/v3/download/{server}/{media_id}/whatever.bin"
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bytes, small_png());
    assert_eq!(
        header(&headers, "content-disposition"),
        r#"inline; filename="dot.png""#
    );

    // Thumbnails too: a decodable PNG at a ladder size, no token attached.
    let (status, headers, bytes) = harness
        .raw(
            Request::builder()
                .uri(format!(
                    "/_matrix/media/v3/thumbnail/{server}/{media_id}?width=50&height=50"
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(header(&headers, "content-type"), "image/png");
    image::load_from_memory(&bytes).expect("a decodable thumbnail");

    // An ID nothing is stored under is still a 404 with a reason, not a
    // recognition failure: the routes exist now.
    for uri in [
        format!("/_matrix/media/v3/download/{server}/deadbeefdeadbeefdeadbeefdeadbeef"),
        format!(
            "/_matrix/media/v3/thumbnail/{server}/deadbeefdeadbeefdeadbeefdeadbeef?width=50&height=50"
        ),
    ] {
        let (status, body) = harness
            .call(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(body["errcode"], "M_NOT_FOUND", "{body}");
    }
}

#[tokio::test]
async fn an_unknown_media_id_is_a_404() {
    let harness = Harness::new();
    let alice = harness.register("alice").await;
    let (status, _, _) = harness
        .download(&alice, "mxc://example.org/deadbeefdeadbeefdeadbeefdeadbeef")
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn media_for_another_server_is_a_404_not_an_empty_file() {
    // Remote media needs federation to fetch. A client that gets bytes back
    // believes it has the attachment, so an empty 200 would be a lie.
    let harness = Harness::new();
    let alice = harness.register("alice").await;
    let (status, _, bytes) = harness.download(&alice, "mxc://elsewhere.org/abcdef").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_ne!(bytes, b"".to_vec(), "a 404 still says why");
}

#[tokio::test]
async fn the_upload_limit_is_advertised_and_enforced() {
    let harness = Harness::new();
    let alice = harness.register("alice").await;

    let (status, body) = harness
        .call(
            Request::builder()
                .uri("/_matrix/client/v1/media/config")
                .header("authorization", format!("Bearer {alice}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let limit = body["m.upload.size"].as_u64().unwrap();
    assert_eq!(limit, 50 * 1024 * 1024);

    // The pre-v1.11 spelling of the same endpoint is still served, and a
    // client on the old path must read the same number.
    let (status, body) = harness
        .call(
            Request::builder()
                .uri("/_matrix/media/v3/config")
                .header("authorization", format!("Bearer {alice}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["m.upload.size"].as_u64().unwrap(), limit);

    // A file comfortably over axum's own 2 MiB default but well under the
    // advertised limit must succeed. Without an explicit body limit on the
    // route the extractor rejects it first, and the server ends up
    // advertising 50 MiB while enforcing 2 MiB -- the client is told the file
    // is fine, sends it, and gets an opaque 413 with no Matrix error in it.
    let four_mib = vec![7_u8; 4 * 1024 * 1024];
    let (status, body) = harness
        .upload(&alice, "application/octet-stream", None, &four_mib)
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "4 MiB is under the advertised limit and must be accepted: {body}"
    );
    let mxc = body["content_uri"].as_str().unwrap();
    let (status, _, bytes) = harness.download(&alice, mxc).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bytes.len(), four_mib.len(), "all of it came back");

    // A file one byte over the stated limit is refused, and refused with the
    // code the spec names rather than a generic error.
    let too_big = vec![0_u8; usize::try_from(limit).unwrap() + 1];
    let (status, body) = harness
        .upload(&alice, "application/octet-stream", None, &too_big)
        .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{body}");
    assert_eq!(body["errcode"], "M_TOO_LARGE");
}

#[tokio::test]
async fn a_name_in_the_path_does_not_override_the_recorded_one() {
    // Letting the downloader choose the filename would let a link dictate what
    // a file appears to be, which is how a .png becomes a .exe in someone's
    // downloads folder.
    let harness = Harness::new();
    let alice = harness.register("alice").await;
    let (_, body) = harness
        .upload(&alice, "image/png", Some("cat.png"), b"bytes")
        .await;
    let mxc = body["content_uri"].as_str().unwrap();
    let rest = mxc.strip_prefix("mxc://").unwrap();
    let (server, media_id) = rest.split_once('/').unwrap();

    let (status, headers, _) = harness
        .raw(
            Request::builder()
                .uri(format!(
                    "/_matrix/client/v1/media/download/{server}/{media_id}/totally-safe.exe"
                ))
                .header("authorization", format!("Bearer {alice}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        header(&headers, "content-disposition"),
        r#"inline; filename="cat.png""#,
        "the recorded name wins over the one in the path"
    );
}

/// A tiny valid PNG: 8x8, red.
fn small_png() -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut image = image::RgbImage::new(8, 8);
    for pixel in image.pixels_mut() {
        *pixel = image::Rgb([255, 0, 0]);
    }
    image::DynamicImage::ImageRgb8(image)
        .write_to(
            &mut std::io::Cursor::new(&mut bytes),
            image::ImageFormat::Png,
        )
        .unwrap();
    bytes
}

#[tokio::test]
async fn a_thumbnail_comes_back_at_a_ladder_size() {
    let harness = Harness::new();
    let alice = harness.register("alice").await;
    let (_, body) = harness
        .upload(&alice, "image/png", Some("dot.png"), &small_png())
        .await;
    let mxc = body["content_uri"].as_str().unwrap();
    let rest = mxc.strip_prefix("mxc://").unwrap();
    let (server, media_id) = rest.split_once('/').unwrap();

    // 50x50 is between the 32 and 96 rungs, so the 96 rung answers: never
    // less than asked for. The response is a decodable PNG of that size.
    let (status, headers, bytes) = harness
        .raw(
            Request::builder()
                .uri(format!(
                    "/_matrix/client/v1/media/thumbnail/{server}/{media_id}?width=50&height=50"
                ))
                .header("authorization", format!("Bearer {alice}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(header(&headers, "content-type"), "image/png");
    let decoded = image::load_from_memory(&bytes).expect("a decodable thumbnail");
    assert!(
        decoded.width() <= 96 && decoded.height() <= 96,
        "{}x{}",
        decoded.width(),
        decoded.height()
    );
}

/// A photograph as a phone sends it, near enough: a JPEG whose every pixel
/// differs a little from the one beside it.
fn photo() -> Vec<u8> {
    let mut noise = 1_u32;
    let image = image::RgbImage::from_fn(1200, 900, |x, y| {
        let mut channel = |base: f32| {
            noise = noise.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let grain = f32::from(u8::try_from(noise >> 28).unwrap());
            #[allow(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "a colour between 0 and 255"
            )]
            let value = (base + grain).clamp(0.0, 255.0) as u8;
            value
        };
        #[allow(clippy::cast_precision_loss, reason = "coordinates under 1200")]
        let (x, y) = (x as f32, y as f32);
        let light = 110.0 + 70.0 * (x / 90.0).sin() * (y / 70.0).cos();
        image::Rgb([
            channel(light),
            channel(light * 0.8 + 20.0),
            channel(light * 0.6 + 40.0),
        ])
    });
    let mut bytes = Vec::new();
    image::DynamicImage::ImageRgb8(image)
        .write_with_encoder(image::codecs::jpeg::JpegEncoder::new_with_quality(
            &mut bytes, 92,
        ))
        .unwrap();
    bytes
}

/// The thumbnail of a photograph is a JPEG, and a fraction of the PNG of the
/// same pixels, both when it is made and when it comes from the cache.
#[tokio::test]
async fn the_thumbnail_of_a_photo_is_a_small_jpeg() {
    let harness = Harness::new();
    let alice = harness.register("alice").await;
    let (_, body) = harness
        .upload(&alice, "image/jpeg", Some("photo.jpg"), &photo())
        .await;
    let mxc = body["content_uri"].as_str().unwrap();
    let rest = mxc.strip_prefix("mxc://").unwrap();

    for asked in ["made", "cached"] {
        let (status, headers, bytes) = harness
            .raw(
                Request::builder()
                    .uri(format!(
                        "/_matrix/client/v1/media/thumbnail/{rest}?width=640&height=480&method=scale"
                    ))
                    .header("authorization", format!("Bearer {alice}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        let thumbnail = image::load_from_memory(&bytes).expect("a decodable thumbnail");
        assert_eq!((thumbnail.width(), thumbnail.height()), (640, 480));
        let mut png = Vec::new();
        thumbnail
            .write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png)
            .unwrap();
        eprintln!("{asked}: {} bytes, {} as PNG", bytes.len(), png.len());
        assert!(
            bytes.len() * 4 < png.len(),
            "{asked}: the thumbnail is {} bytes, and {} as PNG",
            bytes.len(),
            png.len()
        );
        assert_eq!(header(&headers, "content-type"), "image/jpeg", "{asked}");
        assert_eq!(
            image::guess_format(&bytes).unwrap(),
            image::ImageFormat::Jpeg
        );
    }
}

#[tokio::test]
async fn arbitrary_dimensions_cannot_mint_arbitrary_cache_files() {
    // Disk amplification: honouring every width x height would let one client
    // mint an unbounded family of cached files from one upload. The ladder
    // makes 50x50 and 51x51 the same thumbnail.
    let harness = Harness::new();
    let alice = harness.register("alice").await;
    let (_, body) = harness
        .upload(&alice, "image/png", None, &small_png())
        .await;
    let mxc = body["content_uri"].as_str().unwrap();
    let rest = mxc.strip_prefix("mxc://").unwrap();
    let (server, media_id) = rest.split_once('/').unwrap();

    let fetch = |width: u32, height: u32| {
        let harness = &harness;
        let alice = &alice;
        async move {
            harness
                .raw(
                    Request::builder()
                        .uri(format!(
                            "/_matrix/client/v1/media/thumbnail/{server}/{media_id}?width={width}&height={height}"
                        ))
                        .header("authorization", format!("Bearer {alice}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .2
        }
    };
    let first = fetch(50, 50).await;
    let second = fetch(51, 51).await;
    assert_eq!(first, second, "both requests snap to the same rung");
}

#[tokio::test]
async fn a_lying_content_type_is_unsupported_not_a_crash() {
    // The uploader's declared type is checked exactly when it is first relied
    // upon: bytes that are not the image they claim to be are a 400, and the
    // decoder never sees a type we would not thumbnail.
    let harness = Harness::new();
    let alice = harness.register("alice").await;
    let (_, body) = harness
        .upload(&alice, "image/png", None, b"this is not a png")
        .await;
    let mxc = body["content_uri"].as_str().unwrap();
    let rest = mxc.strip_prefix("mxc://").unwrap();
    let (server, media_id) = rest.split_once('/').unwrap();

    let (status, _, bytes) = harness
        .raw(
            Request::builder()
                .uri(format!(
                    "/_matrix/client/v1/media/thumbnail/{server}/{media_id}?width=96&height=96"
                ))
                .header("authorization", format!("Bearer {alice}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let error: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(error["errcode"], "M_UNSUPPORTED", "{error}");

    // And a type that is never thumbnailed gets the same code -- SVG above
    // all, which is an image type and also a script container.
    let (_, body) = harness
        .upload(&alice, "image/svg+xml", None, b"<svg/>")
        .await;
    let mxc = body["content_uri"].as_str().unwrap();
    let rest = mxc.strip_prefix("mxc://").unwrap();
    let (server, media_id) = rest.split_once('/').unwrap();
    let (status, _, _) = harness
        .raw(
            Request::builder()
                .uri(format!(
                    "/_matrix/client/v1/media/thumbnail/{server}/{media_id}?width=96&height=96"
                ))
                .header("authorization", format!("Bearer {alice}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_uploads_of_identical_bytes_all_land_intact() {
    // The ordinary case in a content-addressed store: several uploads of
    // the same bytes racing (Complement's parallel media subtests upload
    // one PNG three times at once). A staging file named only by the
    // content hash lets one writer rename another's half-written file
    // into place, or fail its own rename because the file already moved —
    // so every one of these must succeed, and every download must return
    // the full bytes.
    let harness = std::sync::Arc::new(Harness::new());
    let alice = harness.register("alice").await;
    let payload: Vec<u8> = (0u32..40_000).flat_map(u32::to_le_bytes).collect();

    let uploads = (0..16).map(|index| {
        let harness = harness.clone();
        let alice = alice.clone();
        let payload = payload.clone();
        tokio::spawn(async move {
            harness
                .upload(
                    &alice,
                    "application/octet-stream",
                    Some(&format!("copy-{index}")),
                    &payload,
                )
                .await
        })
    });
    let mut uris = Vec::new();
    for upload in uploads {
        let (status, body) = upload.await.unwrap();
        assert_eq!(status, StatusCode::OK, "{body}");
        uris.push(body["content_uri"].as_str().unwrap().to_owned());
    }
    for uri in uris {
        let (status, _, bytes) = harness.download(&alice, &uri).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(bytes, payload, "a racing writer tore the blob");
    }
}

/// ADR 0003: possession of the URI is the capability.
///
/// Bob shares no room with alice and has never been sent this file. He
/// has the URI, and that is what the spec makes sufficient -- authenticated
/// media requires a token, not a relationship to the uploader. This is a
/// decision, not an oversight; the ADR says why, and what would supersede
/// it. If this test starts failing, either the ADR was revisited or a
/// media ACL crept in without one.
#[tokio::test]
async fn any_account_may_fetch_media_it_holds_the_uri_for() {
    let harness = Harness::new();
    let alice = harness.register("alice").await;
    let bob = harness.register("bob").await;
    let (status, body) = harness
        .upload(&alice, "text/plain", None, b"for whoever holds the link")
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let mxc = body["content_uri"].as_str().unwrap();

    let (status, _, bytes) = harness.download(&bob, mxc).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bytes, b"for whoever holds the link");
}

/// The other half of that decision: it is only sound while a URI cannot be
/// guessed. Sixteen random bytes, hex-encoded, and never the same twice.
#[tokio::test]
async fn a_media_id_is_128_random_bits() {
    let harness = Harness::new();
    let alice = harness.register("alice").await;
    let mut ids = std::collections::BTreeSet::new();
    for _ in 0..8 {
        let (status, body) = harness
            .upload(&alice, "text/plain", None, b"the same bytes every time")
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let mxc = body["content_uri"].as_str().unwrap();
        let (_, media_id) = mxc.strip_prefix("mxc://").unwrap().split_once('/').unwrap();
        assert_eq!(media_id.len(), 32, "{media_id}");
        assert!(
            media_id.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "{media_id}"
        );
        ids.insert(media_id.to_owned());
    }
    // Identical content, eight distinct IDs: the ID is not the hash, and it
    // is not a counter.
    assert_eq!(ids.len(), 8);
}

/// A PNG that declares `width` x `height` and then carries a few junk bytes
/// where the pixel data should be: a few dozen bytes on the wire, the shape
/// of a small file that claims a huge canvas.
fn png_declaring(width: u32, height: u32) -> Vec<u8> {
    fn crc32(bytes: &[u8]) -> u32 {
        let mut crc = !0_u32;
        for byte in bytes {
            crc ^= u32::from(*byte);
            for _ in 0..8 {
                crc = if crc & 1 == 1 {
                    (crc >> 1) ^ 0xEDB8_8320
                } else {
                    crc >> 1
                };
            }
        }
        !crc
    }
    fn chunk(out: &mut Vec<u8>, kind: [u8; 4], data: &[u8]) {
        out.extend_from_slice(&u32::try_from(data.len()).unwrap().to_be_bytes());
        let mut body = kind.to_vec();
        body.extend_from_slice(data);
        out.extend_from_slice(&body);
        out.extend_from_slice(&crc32(&body).to_be_bytes());
    }
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut header = Vec::new();
    header.extend_from_slice(&width.to_be_bytes());
    header.extend_from_slice(&height.to_be_bytes());
    header.extend_from_slice(&[8, 2, 0, 0, 0]);
    chunk(&mut out, *b"IHDR", &header);
    chunk(&mut out, *b"IDAT", &[0x78, 0x9c, 0x01, 0x02, 0x03]);
    out
}

impl Harness {
    async fn thumbnail_of(&self, token: &str, content_uri: &str) -> (StatusCode, Value) {
        let (server, media_id) = content_uri
            .strip_prefix("mxc://")
            .unwrap()
            .split_once('/')
            .unwrap();
        self.call(
            Request::builder()
                .uri(format!(
                    "/_matrix/client/v1/media/thumbnail/{server}/{media_id}?width=32&height=32"
                ))
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
    }
}

#[tokio::test]
async fn an_image_declaring_too_many_pixels_is_refused_before_decoding() {
    // Counting, not timing: the declared canvas is 11000x11000 in a file of
    // a few dozen bytes. The refusal must be the size one (413 M_TOO_LARGE),
    // which only the header read can produce; a decode attempt would have
    // failed on the corrupt pixel data as 400 M_UNSUPPORTED instead.
    let harness = Harness::new();
    let alice = harness.register("alice").await;
    let (_, body) = harness
        .upload(&alice, "image/png", None, &png_declaring(11_000, 11_000))
        .await;
    let (status, body) = harness
        .thumbnail_of(&alice, body["content_uri"].as_str().unwrap())
        .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{body}");
    assert_eq!(body["errcode"], "M_TOO_LARGE");
}

#[tokio::test]
async fn the_thumbnail_pixel_budget_is_exact() {
    // A budget of N pixels thumbnails an N-pixel image and refuses N+1.
    let harness = Harness::with_config("[media]\nmax_thumbnail_pixels = 100\n");
    let alice = harness.register("alice").await;
    let png = |width, height| {
        let mut bytes = Vec::new();
        image::DynamicImage::ImageRgb8(image::RgbImage::new(width, height))
            .write_to(
                &mut std::io::Cursor::new(&mut bytes),
                image::ImageFormat::Png,
            )
            .unwrap();
        bytes
    };
    let (_, exact) = harness
        .upload(&alice, "image/png", None, &png(10, 10))
        .await;
    let (status, body) = harness
        .thumbnail_of(&alice, exact["content_uri"].as_str().unwrap())
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (_, over) = harness
        .upload(&alice, "image/png", None, &png(11, 10))
        .await;
    let (status, body) = harness
        .thumbnail_of(&alice, over["content_uri"].as_str().unwrap())
        .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{body}");
    assert_eq!(body["errcode"], "M_TOO_LARGE");
}

/// Element X (matrix-rust-sdk) uses the authenticated media endpoints only
/// when `/versions` carries v1.11 or this flag. The bare `org.matrix.msc3916`
/// stays unadvertised: the unstable prefix is served, but no client needs the
/// flag to find it.
#[tokio::test]
async fn versions_advertises_stable_authenticated_media() {
    let harness = Harness::new();
    let (status, versions) = harness
        .call(
            Request::builder()
                .uri("/_matrix/client/versions")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        versions["unstable_features"]["org.matrix.msc3916.stable"],
        true
    );
    assert!(versions["unstable_features"]["org.matrix.msc3916"].is_null());
}

/// A record whose type says nothing is thumbnailed by what its bytes are.
/// Remote media cached before the store sniffed types still says
/// `application/octet-stream`; an upload so labelled reaches the same
/// check, and so stands in for it here.
#[tokio::test]
async fn an_image_stored_as_octet_stream_is_thumbnailed_by_its_bytes() {
    let harness = Harness::new();
    let alice = harness.register("alice").await;
    let (_, image) = harness
        .upload(&alice, "application/octet-stream", None, &small_png())
        .await;
    let (status, body) = harness
        .thumbnail_of(&alice, image["content_uri"].as_str().unwrap())
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (_, other) = harness
        .upload(
            &alice,
            "application/octet-stream",
            None,
            b"%PDF-1.7 not a picture",
        )
        .await;
    let (status, body) = harness
        .thumbnail_of(&alice, other["content_uri"].as_str().unwrap())
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["errcode"], "M_UNSUPPORTED");
}

/// Element X 26.11 asks for every image and avatar at MSC3916's unstable
/// prefix, though `/versions` names `org.matrix.msc3916.stable`. With only the
/// `v1` routes, each request was a 404 and every image failed to load. Each
/// unstable twin serves what its `v1` route does.
#[tokio::test]
async fn the_unstable_msc3916_prefix_serves_what_v1_serves() {
    let harness = Harness::new();
    let alice = harness.register("alice").await;
    let (_, uploaded) = harness
        .upload(&alice, "image/png", Some("a.png"), &small_png())
        .await;
    let content_uri = uploaded["content_uri"].as_str().unwrap();
    let (server, media_id) = content_uri
        .strip_prefix("mxc://")
        .unwrap()
        .split_once('/')
        .unwrap();
    let unstable = "/_matrix/client/unstable/org.matrix.msc3916/media";
    for path in [
        format!("{unstable}/config"),
        format!("{unstable}/download/{server}/{media_id}"),
        format!("{unstable}/download/{server}/{media_id}/a.png"),
        format!(
            "{unstable}/thumbnail/{server}/{media_id}?width=32&height=32&method=scale&animated=false"
        ),
    ] {
        let (status, _, bytes) = harness
            .raw(
                Request::builder()
                    .uri(&path)
                    .header("authorization", format!("Bearer {alice}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{path}");
        assert!(!bytes.is_empty(), "{path}");
    }
    let (status, _, _) = harness
        .raw(
            Request::builder()
                .uri(format!("{unstable}/download/{server}/{media_id}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "authenticated, as v1 is");
}

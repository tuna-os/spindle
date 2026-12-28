//! gzip for the few answers that are large enough to be slow on a slow link.
//!
//! Each route asks for this by name, where it is registered. It is not a
//! layer on the whole router, so a new route answers uncompressed until
//! somebody decides otherwise. The routes that ask are the large JSON reads
//! of rooms: both syncs, `/messages`, `/members`, `/joined_members` and the
//! full `/state`. Sign-in, tokens, account pages and key backup do not ask,
//! and media does not because most of it is compressed already.

use axum::body::Body;
use axum::http::StatusCode;
use axum::http::header::CONTENT_ENCODING;
use axum::response::{IntoResponse as _, Response};
use axum::routing::MethodRouter;
use tower_http::compression::predicate::SizeAbove;
use tower_http::compression::{CompressionLayer, CompressionLevel};

/// Answers below this go out as they are. That covers a long poll that ends
/// with nothing or with one event, which is most of them: such an answer is
/// a few packets either way, so gzip would cost CPU and save no round trip.
const MIN_BYTES: u16 = 4096;

/// gzip the route's answer when the client accepts it and the answer has at
/// least [`MIN_BYTES`].
///
/// The handler has built the whole answer before this sees it, so a long
/// poll is not held back.
pub(crate) fn large_answers<S>(route: MethodRouter<S>) -> MethodRouter<S>
where
    S: Clone + Send + Sync + 'static,
{
    route
        .layer(
            CompressionLayer::new()
                // The level for speed: the higher ones cost more CPU than
                // the bytes they save are worth on the small machines this
                // runs on.
                .quality(CompressionLevel::Fastest)
                .compress_when(SizeAbove::new(MIN_BYTES)),
        )
        .layer(axum::middleware::map_response(off_the_workers))
}

/// Make the compressed body on a blocking thread, and send it whole.
///
/// The layer above compresses as the connection asks for bytes, on the
/// runtime's own threads. With a fast client and a 13 MB sync that keeps one
/// of them busy to the end, and a small server has two: other requests then
/// waited up to 100 ms. Yielding between pieces instead makes the connection
/// send the piece it has, and the short last packet of each piece then waits
/// for the client's delayed acknowledgement.
///
/// Whole, the answer also has a `Content-Length`, and the uncompressed bytes
/// are freed before a slow client starts to read.
async fn off_the_workers(response: Response) -> Response {
    if !response.headers().contains_key(CONTENT_ENCODING) {
        return response;
    }
    let (parts, body) = response.into_parts();
    let runtime = tokio::runtime::Handle::current();
    // The body is in memory already, so this computes and never waits.
    let made = tokio::task::spawn_blocking(move || {
        runtime.block_on(axum::body::to_bytes(body, usize::MAX))
    })
    .await;
    match made {
        Ok(Ok(bytes)) => Response::from_parts(parts, Body::from(bytes)),
        // Neither happens to a body in memory, short of a panic or the
        // runtime stopping.
        Ok(Err(error)) => failed(&error),
        Err(error) => failed(&error),
    }
}

fn failed(error: &dyn std::error::Error) -> Response {
    tracing::error!(%error, "could not compress an answer");
    StatusCode::INTERNAL_SERVER_ERROR.into_response()
}

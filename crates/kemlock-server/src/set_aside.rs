//! The address a copy of another server's account is stored under here
//! (`<id>@shared-space-copy.invalid`) says nothing to anyone, and leaves in no answer: the field
//! that would hold it is empty. One layer over every route, so a new one needs nothing of its own.

use axum::body::{Body, to_bytes};
use axum::extract::Request;
use axum::http::StatusCode;
use axum::http::header::{CONTENT_LENGTH, CONTENT_TYPE};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use kemlock_domain::hide_set_aside;
use std::borrow::Cow;

/// Takes the made-up addresses out of a JSON or CSV answer. Files and other bodies pass as they
/// are.
pub(crate) async fn hide_set_aside_addresses(request: Request, next: Next) -> Response {
    let response = next.run(request).await;
    let readable = response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|kind| kind.contains("json") || kind.starts_with("text/csv"));
    if !readable {
        return response;
    }
    let (mut parts, body) = response.into_parts();
    let Ok(bytes) = to_bytes(body, usize::MAX).await else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let hidden = match std::str::from_utf8(&bytes).map(|text| hide_set_aside(text, "")) {
        Ok(Cow::Owned(hidden)) => Some(hidden),
        _ => None,
    };
    match hidden {
        Some(hidden) => {
            parts.headers.remove(CONTENT_LENGTH);
            Response::from_parts(parts, Body::from(hidden))
        }
        None => Response::from_parts(parts, Body::from(bytes)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::routing::get;
    use tower::ServiceExt;

    #[tokio::test]
    async fn an_answer_carries_no_made_up_address() {
        const MADE_UP: &str = "0123456789abcdef0123456789abcdef@shared-space-copy.invalid";
        let router = Router::new()
            .route(
                "/members",
                get(|| async { axum::Json(vec![MADE_UP, "ada@example.com"]) }),
            )
            .route("/file", get(|| async { MADE_UP.as_bytes().to_vec() }))
            .layer(axum::middleware::from_fn(hide_set_aside_addresses));
        let read = |path: &'static str| {
            let router = router.clone();
            async move {
                let request = Request::builder()
                    .uri(path)
                    .body(Body::empty())
                    .expect("a request");
                let response = router.oneshot(request).await.expect("an answer");
                to_bytes(response.into_body(), usize::MAX)
                    .await
                    .expect("a body")
            }
        };
        assert_eq!(&read("/members").await[..], br#"["","ada@example.com"]"#);
        assert_eq!(&read("/file").await[..], MADE_UP.as_bytes());
    }
}

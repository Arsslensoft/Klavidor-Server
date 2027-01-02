//! The address a copy of another server's account is stored under here
//! (`<id>@shared-space-copy.invalid`) says nothing to anyone, and leaves in no answer: the field
//! that would hold it is empty. One layer over every route, so a new one needs nothing of its own.
//!
//! The answer is filtered as it passes, never collected: the long lists are written a few records
//! at a time so that they are never whole in memory. A JSON answer is read as JSON escapes it, so
//! that a hex digit that belongs to an escape (the `b` of `\b`) is left where it is.

use axum::body::{Body, Bytes, to_bytes};
use axum::extract::Request;
use axum::http::StatusCode;
use axum::http::header::{CONTENT_LENGTH, CONTENT_TYPE};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use hyper::body::{Body as HttpBody, Frame};
use kemlock_domain::SPACE_COPY_DOMAIN;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

/// The hex digits of the id a made-up address starts with.
const ID_DIGITS: usize = 32;
/// What an account that is moving has in front of its id.
const MOVING: &[u8] = b"moving-";

#[derive(Clone, Copy)]
enum Escape {
    None,
    /// Just after a `\`.
    Backslash,
    /// Inside a `\uXXXX`, with this many digits left.
    Unicode(u8),
}

/// Takes the made-up addresses out of text that arrives in pieces. It holds back the few bytes
/// that could still turn out to be part of one.
struct Filter {
    json: bool,
    escape: Escape,
    /// The text not yet given out.
    pending: Vec<u8>,
    /// How many hex digits that are themselves (not part of an escape) end `pending`.
    run: usize,
    /// How much of `@` and the domain ends `pending`.
    matched: usize,
}

impl Filter {
    fn new(json: bool) -> Self {
        Filter {
            json,
            escape: Escape::None,
            pending: Vec::new(),
            run: 0,
            matched: 0,
        }
    }

    fn push(&mut self, byte: u8) {
        self.pending.push(byte);
        let domain = SPACE_COPY_DOMAIN.as_bytes();
        if self.matched > 0 {
            if domain.get(self.matched - 1) == Some(&byte) {
                self.matched += 1;
                if self.matched > domain.len() {
                    let address = ID_DIGITS + 1 + domain.len();
                    let mut start = self.pending.len().saturating_sub(address);
                    if self.pending[..start].ends_with(MOVING) {
                        start -= MOVING.len();
                    }
                    self.pending.truncate(start);
                    self.matched = 0;
                    self.run = 0;
                }
                return;
            }
            self.matched = 0;
            self.run = 0;
        }
        if byte == b'@' && self.run >= ID_DIGITS {
            self.matched = 1;
            return;
        }
        let digit = match (self.json, self.escape) {
            (true, Escape::None) if byte == b'\\' => {
                self.escape = Escape::Backslash;
                false
            }
            (true, Escape::Backslash) => {
                self.escape = if byte == b'u' {
                    Escape::Unicode(4)
                } else {
                    Escape::None
                };
                false
            }
            (true, Escape::Unicode(left)) => {
                self.escape = if left > 1 {
                    Escape::Unicode(left - 1)
                } else {
                    Escape::None
                };
                false
            }
            _ => byte.is_ascii_hexdigit(),
        };
        self.run = if digit { self.run.saturating_add(1) } else { 0 };
    }

    /// Takes `data` in and gives out what can no longer be part of an address.
    fn feed(&mut self, data: &[u8]) -> Option<Bytes> {
        self.pending.reserve(data.len());
        for &byte in data {
            self.push(byte);
        }
        let held = self.run.min(ID_DIGITS) + MOVING.len() + self.matched;
        let ready = self.pending.len().checked_sub(held).filter(|n| *n > 0)?;
        let rest = self.pending.split_off(ready);
        Some(Bytes::from(std::mem::replace(&mut self.pending, rest)))
    }

    /// What was held back, once the text has ended.
    fn finish(&mut self) -> Bytes {
        Bytes::from(std::mem::take(&mut self.pending))
    }
}

/// `inner` as the filter lets it through.
struct Hidden {
    inner: Body,
    filter: Filter,
    ended: bool,
}

impl HttpBody for Hidden {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        let this = self.get_mut();
        while !this.ended {
            match ready!(Pin::new(&mut this.inner).poll_frame(cx)) {
                Some(Ok(frame)) => {
                    // No answer here has trailers.
                    let Ok(data) = frame.into_data() else {
                        continue;
                    };
                    if let Some(piece) = this.filter.feed(&data) {
                        return Poll::Ready(Some(Ok(Frame::data(piece))));
                    }
                }
                Some(Err(error)) => {
                    this.ended = true;
                    return Poll::Ready(Some(Err(error)));
                }
                None => {
                    this.ended = true;
                    let last = this.filter.finish();
                    if !last.is_empty() {
                        return Poll::Ready(Some(Ok(Frame::data(last))));
                    }
                }
            }
        }
        Poll::Ready(None)
    }
}

/// Takes the made-up addresses out of a JSON or CSV answer. Files and other bodies pass as they
/// are.
pub(crate) async fn hide_set_aside_addresses(request: Request, next: Next) -> Response {
    let response = next.run(request).await;
    let kind = response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok());
    let json = kind.is_some_and(|kind| kind.contains("json"));
    if !json && !kind.is_some_and(|kind| kind.starts_with("text/csv")) {
        return response;
    }
    let (mut parts, body) = response.into_parts();
    let length = body.size_hint().exact();
    let hidden = Body::new(Hidden {
        inner: body,
        filter: Filter::new(json),
        ended: false,
    });
    // A body of a known length is whole in memory already, and keeps having a length; a streamed
    // one stays a stream.
    let Some(length) = length else {
        parts.headers.remove(CONTENT_LENGTH);
        return Response::from_parts(parts, hidden);
    };
    let Ok(bytes) = to_bytes(hidden, usize::try_from(length).unwrap_or(usize::MAX)).await else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    if bytes.len() as u64 != length {
        parts.headers.remove(CONTENT_LENGTH);
    }
    Response::from_parts(parts, Body::from(bytes))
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

    fn filtered(json: bool, pieces: &[&str]) -> String {
        let mut filter = Filter::new(json);
        let mut out = Vec::new();
        for piece in pieces {
            if let Some(ready) = filter.feed(piece.as_bytes()) {
                out.extend_from_slice(&ready);
            }
        }
        out.extend_from_slice(&filter.finish());
        String::from_utf8(out).expect("utf-8")
    }

    #[test]
    fn an_address_split_across_pieces_is_still_taken_out() {
        let text = format!(
            "[\"0123456789abcdef0123456789abcdef@{SPACE_COPY_DOMAIN}\",\
             \"moving-0123456789abcdef0123456789abcdef@{SPACE_COPY_DOMAIN}\",\"ada@x.y\"]"
        );
        let expected = "[\"\",\"\",\"ada@x.y\"]";
        for at in 0..=text.len() {
            assert_eq!(
                filtered(true, &[&text[..at], &text[at..]]),
                expected,
                "{at}"
            );
        }
        let bytes: Vec<String> = text.chars().map(String::from).collect();
        let pieces: Vec<&str> = bytes.iter().map(String::as_str).collect();
        assert_eq!(filtered(true, &pieces), expected);
    }

    #[test]
    fn a_name_made_to_look_like_an_address_leaves_the_json_whole() {
        // 31 digits after a backspace or a form feed, whose escapes end in a hex digit, and 28
        // after a \u escape.
        for name in [
            format!("\u{8}{}@{SPACE_COPY_DOMAIN}", "a".repeat(31)),
            format!("\u{c}{}@{SPACE_COPY_DOMAIN}", "a".repeat(31)),
            format!("\u{1}{}@{SPACE_COPY_DOMAIN}", "a".repeat(28)),
        ] {
            let json = serde_json::to_string(&vec![name.clone()]).expect("json");
            let out = filtered(true, &[&json]);
            let read: Vec<String> = serde_json::from_str(&out).expect("still JSON");
            assert_eq!(read, vec![name]);
        }
    }

    #[test]
    fn a_long_answer_is_given_out_as_it_arrives() {
        let mut filter = Filter::new(true);
        let first = filter
            .feed(b"[{\"name\":\"a long enough record\"},")
            .expect("given out before the answer has ended");
        assert!(first.starts_with(b"[{\"name\""), "{first:?}");
        assert!(filter.pending.len() <= ID_DIGITS + MOVING.len() + SPACE_COPY_DOMAIN.len() + 1);
    }
}

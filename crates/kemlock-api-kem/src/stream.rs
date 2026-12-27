//! A JSON answer written a few records at a time, so that a long list is never whole in memory.

use axum::body::{Body, Bytes};
use axum::http::{HeaderValue, header};
use axum::response::Response;
use futures_util::StreamExt;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

struct Walk<S, N> {
    /// `None` once the closing is written.
    state: Option<S>,
    next: N,
    opening: Option<String>,
    first: bool,
    closing: &'static str,
}

/// Answers `opening`, the elements `next` gives (each one a JSON value) with commas between them,
/// then `closing`. `next` is asked for the following ones with the state it gave back, until it
/// answers `None`. An error cuts the answer off, so the client sees that it is incomplete.
pub(crate) fn json_list<S, N, Fut>(
    opening: String,
    closing: &'static str,
    state: S,
    next: N,
) -> Response
where
    S: Send + 'static,
    N: FnMut(S) -> Fut + Send + 'static,
    Fut: Future<Output = Result<Option<(Vec<String>, S)>, String>> + Send + 'static,
{
    let start = Walk {
        state: Some(state),
        next,
        opening: Some(opening),
        first: true,
        closing,
    };
    let pieces = futures_util::stream::unfold(start, |mut walk| async move {
        if let Some(opening) = walk.opening.take() {
            return Some((Ok::<_, std::io::Error>(Bytes::from(opening)), walk));
        }
        let mut state = walk.state.take()?;
        loop {
            match (walk.next)(state).await {
                Ok(Some((elements, following))) => {
                    state = following;
                    let mut piece = String::new();
                    for element in elements {
                        if !walk.first {
                            piece.push(',');
                        }
                        walk.first = false;
                        piece.push_str(&element);
                    }
                    if !piece.is_empty() {
                        walk.state = Some(state);
                        return Some((Ok(Bytes::from(piece)), walk));
                    }
                }
                Ok(None) => return Some((Ok(Bytes::from(walk.closing)), walk)),
                Err(why) => {
                    tracing::error!(error = %why, "a long answer was cut off");
                    return Some((Err(std::io::Error::other(why)), walk));
                }
            }
        }
    });
    let mut response = Response::new(Body::from_stream(pieces));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    response
}

/// Cuts `response` off when its reader takes nothing for `idle`, and lets go of what its body
/// holds, so that a client that stops reading doesn't keep it for as long as the connection lasts.
pub(crate) fn cut_when_idle(response: Response, idle: Duration) -> Response {
    let (parts, body) = response.into_parts();
    let (send, receive) = tokio::sync::mpsc::channel(1);
    let cut = Arc::new(AtomicBool::new(false));
    let was_cut = cut.clone();
    tokio::spawn(async move {
        let mut pieces = body.into_data_stream();
        while let Some(piece) = pieces.next().await {
            let piece = piece.map_err(std::io::Error::other);
            if send.send_timeout(piece, idle).await.is_err() {
                was_cut.store(true, Ordering::Release);
                break;
            }
        }
    });
    let pieces = futures_util::stream::unfold(Some((receive, cut)), |state| async move {
        let (mut receive, cut) = state?;
        match receive.recv().await {
            Some(piece) => Some((piece, Some((receive, cut)))),
            // An error, so that the client doesn't take the answer for a whole one.
            None if cut.load(Ordering::Acquire) => Some((
                Err(std::io::Error::other("the answer was not read in time")),
                None,
            )),
            None => None,
        }
    });
    Response::from_parts(parts, Body::from_stream(pieces))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn counted(held: Arc<()>) -> Response {
        json_list("[".to_owned(), "]", (0_u32, held), |(n, held)| async move {
            Ok::<_, String>((n < 100).then(|| (vec![n.to_string()], (n + 1, held))))
        })
    }

    #[tokio::test]
    async fn an_answer_nobody_reads_is_cut_off_and_lets_go_of_what_it_holds() {
        let held = Arc::new(());
        let response = cut_when_idle(counted(held.clone()), Duration::from_millis(20));
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(Arc::strong_count(&held), 1);
        assert!(
            axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn an_answer_that_is_read_is_whole() {
        let response = cut_when_idle(counted(Arc::new(())), Duration::from_secs(30));
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("read");
        assert!(bytes.ends_with(b"99]"));
    }
}

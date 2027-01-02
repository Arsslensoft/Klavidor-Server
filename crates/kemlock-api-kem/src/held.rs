//! Caps on the answers a signed-in account may have unread, and on the local files downloads
//! hold open, so one client that takes nothing cannot pin memory or the open-file limit.

use crate::problem::Problem;
use axum::body::Body;
use axum::response::Response;
use futures_util::StreamExt;
use kemlock_domain::UserId;
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};

/// How many file, Send-list and chain answers one account may have unread at once.
const PER_ACCOUNT: usize = 16;

struct Held {
    per_account: Mutex<HashMap<UserId, usize>>,
    files: AtomicUsize,
    max_files: usize,
}

impl Held {
    fn new() -> Self {
        Held {
            per_account: Mutex::new(HashMap::new()),
            files: AtomicUsize::new(0),
            max_files: file_cap(),
        }
    }

    fn accounts(&self) -> MutexGuard<'_, HashMap<UserId, usize>> {
        self.per_account
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

fn held() -> &'static Held {
    static HELD: OnceLock<Held> = OnceLock::new();
    HELD.get_or_init(Held::new)
}

/// A part of the open-file limit, leaving the rest for connections, the database and the like.
fn file_cap() -> usize {
    let limit = std::fs::read_to_string("/proc/self/limits")
        .ok()
        .and_then(|text| {
            text.lines()
                .find(|line| line.starts_with("Max open files"))
                .and_then(|line| line.split_whitespace().nth(3)?.parse::<u64>().ok())
        });
    match limit {
        Some(n) => usize::try_from((n / 8).max(16)).unwrap_or(16),
        None => 128,
    }
}

/// One counted answer or open file; it ends when this is dropped.
pub(crate) struct Guard {
    account: Option<UserId>,
    file: bool,
}

impl Drop for Guard {
    fn drop(&mut self) {
        if let Some(account) = self.account {
            let mut counts = held().accounts();
            if let Some(count) = counts.get_mut(&account) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    counts.remove(&account);
                }
            }
        }
        if self.file {
            held().files.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

/// Counts one more unread answer of `account`, or 429 when it already has as many as it may.
pub(crate) fn account(account: UserId) -> Result<Guard, Problem> {
    let mut counts = held().accounts();
    let count = counts.entry(account).or_insert(0);
    if *count >= PER_ACCOUNT {
        return Err(crate::problem::rate_limited(1));
    }
    *count += 1;
    Ok(Guard {
        account: Some(account),
        file: false,
    })
}

/// Counts one more local file held open for a download, or 503 when the process has as many as
/// it may.
pub(crate) fn file() -> Result<Guard, Problem> {
    let files = &held().files;
    loop {
        let now = files.load(Ordering::Relaxed);
        if now >= held().max_files {
            return Err(Problem::overloaded());
        }
        if files
            .compare_exchange(now, now + 1, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
        {
            return Ok(Guard {
                account: None,
                file: true,
            });
        }
    }
}

/// Both caps for a signed-in file download.
pub(crate) fn account_file(account: UserId) -> Result<(Guard, Guard), Problem> {
    Ok((self::account(account)?, file()?))
}

/// Holds `guards` until `response`'s body has been handed over or dropped.
pub(crate) fn hold(response: Response, guards: impl Send + 'static) -> Response {
    let (parts, body) = response.into_parts();
    let pieces = body.into_data_stream();
    let stream =
        futures_util::stream::unfold((pieces, guards), |(mut pieces, guards)| async move {
            pieces.next().await.map(|piece| (piece, (pieces, guards)))
        });
    Response::from_parts(parts, Body::from_stream(stream))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_account_may_have_only_so_many_answers_unread() {
        let user = UserId::random();
        let mut held = Vec::new();
        for _ in 0..PER_ACCOUNT {
            held.push(account(user).expect("room"));
        }
        assert!(account(user).is_err());
        drop(held);
        assert!(account(user).is_ok());
    }
}

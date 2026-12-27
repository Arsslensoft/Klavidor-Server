//! Waiting out a write to an account's keys or sign-in.
//!
//! Such a write runs to its end once it began, however long that takes, also when whoever sent it
//! has lost the answer. They learn what became of it by signing in, or by reading the account's
//! keys: what those answer has to hold, so they wait for a write of the account that is still
//! running. Only the account's own writes are marked, so nobody else can make its sign-ins wait.

use crate::error::AppError;
use crate::ports::UserRepo;
use kemlock_domain::UserId;
use std::time::Duration;
use tokio::time::Instant;

/// How long an ask waits for a write before it is answered that the account is busy: under the
/// time limit of a request.
pub const KEY_WRITE_WAIT: Duration = Duration::from_secs(10);
/// How long before the second look, and the longest between two looks.
const FIRST_LOOK: Duration = Duration::from_millis(50);
const LOOK_EVERY: Duration = Duration::from_millis(500);

/// Returns once no write to the account's keys or sign-in is running: `true` when it had to wait,
/// so that what the caller read before may be what the write replaced. After
/// [`KEY_WRITE_WAIT`], [`AppError::AccountBusy`].
pub async fn settled<U: UserRepo + ?Sized>(users: &U, user: UserId) -> Result<bool, AppError> {
    let until = Instant::now() + KEY_WRITE_WAIT;
    let mut pause = FIRST_LOOK;
    let mut waited = false;
    while users.key_write_running(user).await? {
        if Instant::now() >= until {
            return Err(AppError::AccountBusy);
        }
        waited = true;
        tokio::time::sleep(pause).await;
        pause = (pause * 2).min(LOOK_EVERY);
    }
    Ok(waited)
}

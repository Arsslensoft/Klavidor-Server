//! Who may append to a chain now. An append reads a space's whole state and may copy it, so one
//! runs at a time for an account and a few on the server. It takes its place before it reads any
//! state, and the place is held by whatever still works on the state, which a request that is given
//! up doesn't stop. The places are the server's own: one set for the process.

use super::chain_append::AppendError;
use kemlock_domain::UserId;
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use tokio::sync::{OwnedMutexGuard, OwnedSemaphorePermit, Semaphore};

/// How many appends are applied at once on this server.
const APPENDING: usize = 4;
/// The most appends of one account that wait behind its running one.
const WAITING_OF_ACCOUNT: usize = 8;
/// The most appends that wait for one of the [`APPENDING`] places.
const WAITING_FOR_SLOT: usize = 64;

static GATE: LazyLock<AppendGate> =
    LazyLock::new(|| AppendGate::new(APPENDING, WAITING_OF_ACCOUNT, WAITING_FOR_SLOT));

/// Waits for `account`'s turn and a place on the server. Past a small number of waiters the append
/// is refused ([`AppendError::Busy`]) instead.
pub async fn admit(account: UserId) -> Result<Admission, AppendError> {
    GATE.admit(account).await
}

struct AppendGate {
    slots: Arc<Semaphore>,
    /// The appends waiting for a slot now.
    queued: AtomicUsize,
    /// The accounts with an append running or waiting, and the lock each one's next waits on.
    turns: Mutex<HashMap<UserId, Arc<tokio::sync::Mutex<()>>>>,
    of_account: usize,
    for_slot: usize,
}

impl AppendGate {
    fn new(slots: usize, of_account: usize, for_slot: usize) -> AppendGate {
        AppendGate {
            slots: Arc::new(Semaphore::new(slots)),
            queued: AtomicUsize::new(0),
            turns: Mutex::default(),
            of_account,
            for_slot,
        }
    }

    async fn admit(&self, account: UserId) -> Result<Admission, AppendError> {
        let turn = {
            let mut turns = self.turns.lock().unwrap_or_else(PoisonError::into_inner);
            turns.retain(|_, turn| Arc::strong_count(turn) > 1);
            let turn = turns.entry(account).or_default();
            // The map's own, the one running and those behind it.
            if Arc::strong_count(turn) > self.of_account + 1 {
                return Err(AppendError::Busy);
            }
            Arc::clone(turn)
        };
        let turn = turn.lock_owned().await;
        let slot = match Arc::clone(&self.slots).try_acquire_owned() {
            Ok(slot) => slot,
            Err(_) => {
                let _place = Queued::join(&self.queued, self.for_slot)?;
                Arc::clone(&self.slots)
                    .acquire_owned()
                    .await
                    .map_err(|e| AppendError::Store(e.to_string()))?
            }
        };
        Ok(Admission(Arc::new((turn, slot))))
    }
}

/// One place among those waiting for a slot, given back when the wait ends or is given up.
struct Queued<'a>(&'a AtomicUsize);

impl<'a> Queued<'a> {
    fn join(queued: &'a AtomicUsize, most: usize) -> Result<Queued<'a>, AppendError> {
        if queued.fetch_add(1, Ordering::SeqCst) >= most {
            queued.fetch_sub(1, Ordering::SeqCst);
            return Err(AppendError::Busy);
        }
        Ok(Queued(queued))
    }
}

impl Drop for Queued<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// An account's turn and a place on the server, free again when the append has returned and no
/// work started through [`run`](Self::run) goes on.
#[derive(Debug)]
pub struct Admission(Arc<(OwnedMutexGuard<()>, OwnedSemaphorePermit)>);

impl Admission {
    /// Runs `work` on a blocking thread, which keeps the place: a caller who stops waiting doesn't
    /// stop the work.
    pub(super) async fn run<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, AppendError> {
        let place = Arc::clone(&self.0);
        tokio::task::spawn_blocking(move || {
            let _place = place;
            work()
        })
        .await
        .map_err(|e| AppendError::Store(format!("working on a chain's state: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Duration;

    const WAIT: Duration = Duration::from_millis(50);

    async fn waits(gate: &AppendGate, account: UserId) -> bool {
        tokio::time::timeout(WAIT, gate.admit(account))
            .await
            .is_err()
    }

    #[tokio::test]
    async fn one_account_appends_one_request_at_a_time() {
        let gate = AppendGate::new(2, 8, 8);
        let account = UserId::random();
        let first = gate.admit(account).await.expect("admitted");
        assert!(waits(&gate, account).await);
        let other = gate.admit(UserId::random()).await.expect("another account");
        drop(first);
        gate.admit(account).await.expect("its turn again");
        drop(other);
    }

    #[tokio::test]
    async fn work_a_caller_gave_up_on_keeps_the_place_until_it_ends() {
        let gate = AppendGate::new(1, 8, 8);
        let account = UserId::random();
        let admission = gate.admit(account).await.expect("admitted");
        let (started, has_started) = mpsc::channel();
        let (end, ended) = mpsc::channel::<()>();
        let request = tokio::spawn(async move {
            admission
                .run(move || {
                    started.send(()).expect("the test listens");
                    ended.recv().expect("the test ends the work");
                })
                .await
        });
        tokio::task::spawn_blocking(move || has_started.recv())
            .await
            .expect("joins")
            .expect("the work started");
        // The request is given up: the future that held the admission is dropped.
        request.abort();
        assert!(request.await.is_err());
        assert!(waits(&gate, account).await, "the account's turn");
        assert!(waits(&gate, UserId::random()).await, "the server's slot");
        end.send(()).expect("the work listens");
        gate.admit(account).await.expect("free once the work ended");
    }

    #[tokio::test]
    async fn past_the_waiters_it_takes_an_append_is_refused() {
        let gate = Arc::new(AppendGate::new(1, 1, 1));
        let account = UserId::random();
        let running = gate.admit(account).await.expect("admitted");
        let wait_for = |account: UserId| {
            let gate = Arc::clone(&gate);
            tokio::spawn(async move { gate.admit(account).await })
        };
        let behind = wait_for(account);
        let slot = wait_for(UserId::random());
        tokio::time::sleep(WAIT).await;
        assert!(matches!(gate.admit(account).await, Err(AppendError::Busy)));
        assert!(matches!(
            gate.admit(UserId::random()).await,
            Err(AppendError::Busy)
        ));
        // A waiter that is given up leaves its place.
        slot.abort();
        assert!(slot.await.is_err());
        assert!(waits(&gate, UserId::random()).await);
        drop(running);
        behind.await.expect("joins").expect("admitted in its turn");
    }
}

//! Marking the writes to accounts' keys and sign-ins while they run, and waiting them out
//! ([`kemlock_app::key_writes`]).

use crate::problem::Problem;
use crate::state::{Api, Crypto, Store};
use kemlock_app::AppError;
use kemlock_app::ports::{TokenSigner, UserRepo};
use kemlock_domain::{Email, UserId};
use std::future::Future;
use std::time::Duration;
use tokio::task::JoinHandle;
use uuid::Uuid;

/// How often a running write's mark is kept.
const KEEP_EVERY: Duration = Duration::from_secs(15);

/// A write's mark, kept until [`Marked::done`]. Dropped without it (the write panicked, or the
/// server stopped waiting), it is forgotten here and lapses for other processes.
struct Marked<S: Store> {
    store: S,
    user: UserId,
    write: String,
    keeping: Option<JoinHandle<()>>,
}

impl<S: Store> Marked<S> {
    async fn new(store: S, user: UserId) -> Result<Self, AppError> {
        let mut write = Uuid::new_v4().simple().to_string();
        write.truncate(16);
        // Held before the first await, so that whatever ends this also forgets the mark.
        let mut marked = Marked {
            store,
            user,
            write,
            keeping: None,
        };
        marked.store.mark_key_write(user, &marked.write).await?;
        let (store, write) = (marked.store.clone(), marked.write.clone());
        marked.keeping = Some(tokio::spawn(async move {
            loop {
                tokio::time::sleep(KEEP_EVERY).await;
                if let Err(error) = store.keep_key_write(user, &write).await {
                    tracing::warn!(%error, "couldn't keep the mark of a running write");
                }
            }
        }));
        Ok(marked)
    }

    async fn done(mut self) {
        if let Some(keeping) = self.keeping.take() {
            keeping.abort();
            // So that it isn't half way through keeping the mark that is taken back next.
            let _ = keeping.await;
        }
        if let Err(error) = self.store.unmark_key_write(self.user, &self.write).await {
            tracing::warn!(%error, "couldn't take back the mark of a write: it lapses by itself");
        }
    }
}

impl<S: Store> Drop for Marked<S> {
    fn drop(&mut self) {
        if let Some(keeping) = &self.keeping {
            keeping.abort();
        }
        self.store.forget_key_write(self.user, &self.write);
    }
}

impl<S, P, K> Api<S, P, K>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    /// [`Api::to_its_end`] for a write to the keys or the sign-in of `user`: it is marked while it
    /// runs, so that the account's sign-ins and reads of its keys wait for it.
    pub(crate) async fn writing_keys<T: Send + 'static>(
        &self,
        user: UserId,
        name: &'static str,
        work: impl Future<Output = Result<T, Problem>> + Send + 'static,
    ) -> Result<T, Problem> {
        let store = self.store.clone();
        self.to_its_end(name, async move {
            let marked = Marked::new(store, user).await?;
            let answer = work.await;
            marked.done().await;
            answer
        })
        .await
    }

    /// Returns once no write to the account's keys or sign-in is running
    /// ([`kemlock_app::key_writes::settled`]): `true` when it had to wait.
    pub(crate) async fn settled(&self, user: UserId) -> Result<bool, Problem> {
        Ok(kemlock_app::key_writes::settled(&self.store, user).await?)
    }

    /// [`Api::settled`] for the account of `email`. An email no account has is asked about too,
    /// so that the time taken doesn't tell the two apart.
    pub(crate) async fn settled_email(&self, email: &str) -> Result<(), Problem> {
        let Ok(email) = Email::parse(email) else {
            return Ok(());
        };
        let user = UserRepo::by_email(&self.store, &email)
            .await
            .map_err(AppError::from)?;
        // A new id each time for an unknown email: no account's writes are waited for.
        self.settled(user.map_or_else(UserId::random, |user| user.id))
            .await?;
        Ok(())
    }
}

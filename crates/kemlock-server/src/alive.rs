//! A running server says so in the database, so that nothing that has to have every server
//! stopped (a server key rotation) goes ahead beside it.
//!
//! A server that was not counted for a while (suspended, or cut off from the database) looks
//! whether the key was replaced meanwhile, and stops if it was: what it sealed with the old one
//! could not be opened.

use kemlock_app::ports::{StoreError, Zeroizing};
use kemlock_crypto::rand;
use kemlock_store_sql::SqlStore;
use std::future::Future;
use std::time::Duration;
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// How often a server says it runs.
const SAY_EVERY: Duration = Duration::from_secs(30);
/// How long one saying counts: a server that was killed is taken for running this long.
pub(crate) const COUNTS_FOR: time::Duration = time::Duration::minutes(3);

/// This process's word that it runs, renewed until it is stopped or dropped.
#[derive(Debug)]
pub struct Alive {
    store: SqlStore,
    process: String,
    task: JoinHandle<()>,
    lost: watch::Receiver<bool>,
}

impl Alive {
    /// `key` is the server key this process works with.
    pub async fn start(store: &SqlStore, key: Zeroizing<[u8; 32]>) -> Result<Alive, StoreError> {
        store.forget_stopped().await?;
        let process = crate::rotate::hex(&rand::bytes::<16>());
        let holder = format!("kemlock-server {}", env!("CARGO_PKG_VERSION"));
        store.say_running(&process, &holder, COUNTS_FOR).await?;
        let (tell, lost) = watch::channel(false);
        let task = tokio::spawn({
            let (store, process) = (store.clone(), process.clone());
            async move {
                let mut tick = tokio::time::interval(SAY_EVERY);
                // Set until a look after a gap has succeeded.
                let mut in_doubt = false;
                loop {
                    tick.tick().await;
                    match store.say_running(&process, &holder, COUNTS_FOR).await {
                        Ok(true) => {}
                        Ok(false) => in_doubt = true,
                        Err(error) => {
                            tracing::warn!(%error, "couldn't record that this server is running");
                        }
                    }
                    if !in_doubt {
                        continue;
                    }
                    match replaced(&store, &key).await {
                        Ok(None) => in_doubt = false,
                        Ok(Some(why)) => {
                            tracing::error!("{why}: this server stops");
                            let _ = tell.send(true);
                            break;
                        }
                        Err(error) => {
                            tracing::warn!(%error, "couldn't check the server key");
                        }
                    }
                }
            }
        });
        Ok(Alive {
            store: store.clone(),
            process,
            task,
            lost,
        })
    }

    /// This process's name in the database.
    pub(crate) fn process(&self) -> &str {
        &self.process
    }

    /// Resolves when this server has to stop because the server key was replaced beside it.
    pub fn lost(&self) -> impl Future<Output = ()> + Send + use<> {
        let mut lost = self.lost.clone();
        async move {
            let closed = lost.wait_for(|lost| *lost).await.is_err();
            if closed {
                std::future::pending::<()>().await;
            }
        }
    }

    pub fn is_lost(&self) -> bool {
        *self.lost.borrow()
    }

    /// Takes the word back, for a server that stops.
    pub async fn stop(&self) {
        self.task.abort();
        if let Err(error) = self.store.say_stopped(&self.process).await {
            tracing::warn!(%error, "couldn't record that this server stopped");
        }
    }
}

impl Drop for Alive {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Why a server with `key` that was not counted for a while may not go on.
async fn replaced(store: &SqlStore, key: &[u8; 32]) -> Result<Option<&'static str>, String> {
    let claim = store.rotation_claim().await.map_err(|e| e.to_string())?;
    if claim.is_some_and(|holder| holder != crate::rotate::claim_of(key)) {
        return Ok(Some("a server key rotation is under way on this database"));
    }
    let opens = crate::backups::key_opens_store(store, key).await?;
    Ok((!opens).then_some("the server key no longer opens what the database holds"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use kemlock_crypto::seal::ServerSeal;

    #[tokio::test]
    async fn a_server_stops_after_a_gap_only_when_the_key_was_replaced() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let url = format!(
            "sqlite://{}?mode=rwc",
            dir.path()
                .join("db.sqlite3")
                .to_string_lossy()
                .replace('\\', "/")
        );
        let store = SqlStore::connect(&url).await.expect("a store");
        let key = [1; 32];
        store
            .put_shared_file(
                crate::keys::OPAQUE_SETUP_FILE,
                &ServerSeal::new(&key).seal(crate::keys::PURPOSE_OPAQUE_SETUP, b"setup"),
            )
            .await
            .expect("stored");
        assert_eq!(replaced(&store, &key).await.expect("looked"), None);
        assert!(replaced(&store, &[2; 32]).await.expect("looked").is_some());
        let hour = time::Duration::hours(1);
        assert!(
            store
                .claim_rotation("a rotation", hour, false)
                .await
                .expect("claimed")
        );
        assert!(replaced(&store, &key).await.expect("looked").is_some());

        // Its own word lapses, or is taken away, and it is told so once.
        assert!(
            !store
                .say_running("one", "a", COUNTS_FOR)
                .await
                .expect("said")
        );
        assert!(
            store
                .say_running("one", "a", COUNTS_FOR)
                .await
                .expect("said")
        );
        store.say_stopped("one").await.expect("removed");
        assert!(
            !store
                .say_running("one", "a", COUNTS_FOR)
                .await
                .expect("said")
        );
        let gone = time::Duration::seconds(-1);
        assert!(store.say_running("one", "a", gone).await.expect("said"));
        assert!(
            !store
                .say_running("one", "a", COUNTS_FOR)
                .await
                .expect("said")
        );
        store.close().await.expect("closed");
    }
}

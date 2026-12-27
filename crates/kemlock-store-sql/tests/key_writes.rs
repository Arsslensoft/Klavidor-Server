//! The marks of running writes to accounts' keys (`job_leases`), on every backend that is
//! available, and between two processes on one database.

mod common;

use common::{external, file, file_url, memory};
use kemlock_app::ports::{KeyWriteMarks, UserRepo};
use kemlock_domain::UserId;
use kemlock_store_sql::SqlStore;
use sea_orm::ConnectionTrait;
use uuid::Uuid;

async fn running(store: &SqlStore, user: UserId) -> bool {
    store.key_write_running(user).await.expect("read")
}

async fn scenario(store: &SqlStore) {
    let (account, other) = (UserId(Uuid::new_v4()), UserId(Uuid::new_v4()));
    assert!(!running(store, account).await);

    store.mark_key_write(account, "one").await.expect("marked");
    store.mark_key_write(account, "two").await.expect("marked");
    store.keep_key_write(account, "one").await.expect("kept");
    assert!(running(store, account).await);
    assert!(!running(store, other).await, "nobody else's sign-in waits");

    store
        .unmark_key_write(account, "one")
        .await
        .expect("unmarked");
    assert!(running(store, account).await, "the second write still runs");
    store
        .unmark_key_write(account, "two")
        .await
        .expect("unmarked");
    assert!(!running(store, account).await);

    store
        .keep_key_write(account, "one")
        .await
        .expect("nothing to keep");
    assert!(
        !running(store, account).await,
        "a mark taken back stays gone"
    );
}

#[tokio::test]
async fn running_writes_are_marked_on_every_backend() {
    scenario(&memory().await).await;
    let (store, _dir) = file().await;
    scenario(&store).await;
    for var in ["KEMLOCK_TEST_POSTGRES_URL", "KEMLOCK_TEST_MYSQL_URL"] {
        if let Some(store) = external(var).await {
            scenario(&store).await;
        }
    }
}

#[tokio::test]
async fn another_process_sees_a_mark_until_it_is_taken_back_or_lapses() {
    let (store, dir) = file().await;
    let url = file_url(&dir.path().join("kemlock.db"));
    let other = SqlStore::connect(&url).await.expect("connects");
    let account = UserId(Uuid::new_v4());

    store.mark_key_write(account, "one").await.expect("marked");
    assert!(running(&other, account).await);
    // What a write that ended without a word leaves: forgotten here, seen there until it lapses.
    store.forget_key_write(account, "one");
    assert!(running(&store, account).await);
    assert!(running(&other, account).await);

    let db = sea_orm::Database::connect(url).await.expect("connects");
    db.execute_unprepared(
        "UPDATE job_leases SET expires_at = datetime('now', '-1 day') WHERE name LIKE 'keys/%'",
    )
    .await
    .expect("lapsed");
    assert!(!running(&store, account).await);
    assert!(!running(&other, account).await);

    store.mark_key_write(account, "two").await.expect("marked");
    store
        .unmark_key_write(account, "two")
        .await
        .expect("unmarked");
    assert!(!running(&other, account).await);
}

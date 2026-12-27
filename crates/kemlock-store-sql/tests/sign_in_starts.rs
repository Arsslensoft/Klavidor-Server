//! The count of unfinished password sign-ins (`sign_in_starts`), on every backend that is
//! available.

mod common;

use common::{external, file, memory, unique_email, user};
use kemlock_app::ports::UserRepo;
use kemlock_app::second_step_guard::SecondStepGuard;
use kemlock_store_sql::SqlStore;
use uuid::Uuid;

const NOW: i64 = 1_900_000_000;
const DAY: i64 = 86_400;

async fn scenario(store: &SqlStore) {
    let account = user(&unique_email("starts"));
    UserRepo::insert(store, &account)
        .await
        .expect("insert user");
    let subject = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());

    for expected in 1..=3 {
        let count = store
            .count_start(&subject, Some(account.id), NOW, DAY)
            .await
            .expect("counted");
        assert_eq!(count, expected);
    }
    store.finish_start(&subject).await.expect("finished");
    assert_eq!(
        store
            .count_start(&subject, Some(account.id), NOW + 1, DAY)
            .await
            .expect("counted"),
        3
    );

    let told = store
        .take_start_alerts(2, NOW + 2, DAY)
        .await
        .expect("read");
    assert!(told.contains(&account.id));
    let again = store
        .take_start_alerts(2, NOW + 3, DAY)
        .await
        .expect("read");
    assert!(!again.contains(&account.id), "once a day");

    // A day later the window starts again.
    assert_eq!(
        store
            .count_start(&subject, Some(account.id), NOW + DAY, DAY)
            .await
            .expect("counted"),
        1
    );
}

#[tokio::test]
async fn unfinished_starts_are_counted_on_every_backend() {
    scenario(&memory().await).await;
    let (store, _dir) = file().await;
    scenario(&store).await;
    for var in ["KEMLOCK_TEST_POSTGRES_URL", "KEMLOCK_TEST_MYSQL_URL"] {
        if let Some(store) = external(var).await {
            scenario(&store).await;
        }
    }
}

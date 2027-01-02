//! `SendSync` on a real `SqlStore`: the Sends federation lists and copies, the rows a replica adds
//! and updates, and the marker that tells a copy from a Send made on the server.
//!
//! Each scenario runs on every backend that is available: in-memory SQLite, and PostgreSQL and
//! MySQL when `KEMLOCK_TEST_POSTGRES_URL` / `KEMLOCK_TEST_MYSQL_URL` are set.

mod common;

use common::{external, memory, unique_email, user};
use kemlock_app::ports::{StoreError, UserRepo};
use kemlock_app::sends::SendRepo;
use kemlock_domain::sends::{SendFile, SendFileFormat, SendId, SendKind, SendRecord};
use kemlock_domain::{BlobId, Owner, ServerId, UserId};
use kemlock_federation::ports::VaultRepo;
use kemlock_federation::sendsync::{SendApply, SendSync, is_removal};
use kemlock_store_sql::SqlStore;
use time::macros::datetime;
use time::{Duration, OffsetDateTime};

const MADE: OffsetDateTime = datetime!(2026-06-01 12:00:00 UTC);

async fn owner(store: &SqlStore) -> UserId {
    let account = user(&unique_email("send-copy"));
    UserRepo::insert(store, &account).await.expect("account");
    account.id
}

fn note(owner: UserId) -> SendRecord {
    SendRecord {
        id: SendId::random(),
        owner,
        kind: SendKind::Text,
        meta: vec![1; 40],
        sealed_key: vec![2; 64],
        payload: vec![3; 60],
        file: None,
        password: None,
        max_access: None,
        access_count: 0,
        hide_email: false,
        disabled: false,
        expires_at: None,
        deletion_at: MADE + Duration::days(7),
        created_at: MADE,
        revised_at: MADE,
    }
}

fn file_send(owner: UserId, ready: bool) -> SendRecord {
    SendRecord {
        kind: SendKind::File,
        file: Some(SendFile {
            blob: BlobId::random(),
            size: 65_680,
            format: SendFileFormat::Kma1,
            ready,
        }),
        ..note(owner)
    }
}

async fn only_what_is_open_to_a_peer_is_listed_in_id_order(store: &SqlStore) {
    let user = owner(store).await;
    let other = owner(store).await;
    let first = note(user);
    let ready = file_send(user, true);
    let waiting = file_send(user, false);
    let theirs = note(other);
    for send in [&first, &ready, &waiting, &theirs] {
        SendRepo::add_send(store, send).await.expect("add");
    }
    let listed = store
        .sends_after(
            Owner::User(user),
            SendId(uuid::Uuid::nil()),
            10,
            ServerId::random(),
        )
        .await
        .expect("list");
    let mut want = vec![first.id, ready.id];
    want.sort();
    let got: Vec<SendId> = listed.iter().map(|s| s.id).collect();
    assert_eq!(
        got, want,
        "the file whose bytes haven't arrived is not listed"
    );

    // A page after the first id has the other one only.
    let page = store
        .sends_after(Owner::User(user), want[0], 10, ServerId::random())
        .await
        .expect("page");
    assert_eq!(page.iter().map(|s| s.id).collect::<Vec<_>>(), vec![want[1]]);
    let one = store
        .sends_after(
            Owner::User(user),
            SendId(uuid::Uuid::nil()),
            1,
            ServerId::random(),
        )
        .await
        .expect("limited");
    assert_eq!(one.len(), 1);

    // A space has none, and a file Send is found by its blob.
    assert!(
        store
            .sends_after(
                Owner::Space(kemlock_domain::SpaceId::random()),
                SendId(uuid::Uuid::nil()),
                10,
                ServerId::random()
            )
            .await
            .expect("space")
            .is_empty()
    );
    let blob = ready.file.expect("file").blob;
    assert_eq!(store.send_of_blob(blob).await, Ok(Some(ready)));
    assert_eq!(store.send_of_blob(BlobId::random()).await, Ok(None));
}

async fn a_copy_is_not_handed_back_to_the_server_it_came_from(store: &SqlStore) {
    let user = owner(store).await;
    let (home, third) = (ServerId::random(), ServerId::random());
    store
        .put_vault(&kemlock_federation::home::VaultFederation::federated(
            Owner::User(user),
            home,
            vec![third],
        ))
        .await
        .expect("settings");
    let copied = note(user);
    let own = note(user);
    SendRepo::add_send(store, &own).await.expect("own");
    assert_eq!(
        store.apply_replicated_send(home, &copied).await,
        Ok(SendApply::Added)
    );
    let nil = SendId(uuid::Uuid::nil());
    let ids = |sends: Vec<SendRecord>| {
        let mut ids: Vec<SendId> = sends.iter().map(|s| s.id).collect();
        ids.sort();
        ids
    };
    // The home gets only what was made here; any other server gets both.
    let to_home = store
        .sends_after(Owner::User(user), nil, 10, home)
        .await
        .expect("to home");
    assert_eq!(ids(to_home), vec![own.id]);
    let to_third = store
        .sends_after(Owner::User(user), nil, 10, third)
        .await
        .expect("to third");
    let mut both = vec![own.id, copied.id];
    both.sort();
    assert_eq!(ids(to_third), both);
}

async fn a_copy_is_added_updated_and_dropped_but_a_local_send_is_not(store: &SqlStore) {
    let user = owner(store).await;
    let vault = Owner::User(user);
    let home = ServerId::random();
    store
        .put_vault(&kemlock_federation::home::VaultFederation::federated(
            vault,
            home,
            vec![ServerId::random()],
        ))
        .await
        .expect("settings");

    let copied = file_send(user, true);
    assert_eq!(
        store.apply_replicated_send(home, &copied).await,
        Ok(SendApply::Added)
    );
    assert_eq!(store.send_row(copied.id).await, Ok(Some(copied.clone())));
    assert_eq!(store.is_replicated_send(copied.id).await, Ok(true));
    assert_eq!(store.is_replicated_send(SendId::random()).await, Ok(false));
    assert_eq!(
        store.apply_replicated_send(home, &copied).await,
        Ok(SendApply::Unchanged)
    );

    // A newer revision takes the options, and a higher view count.
    let mut at_home = copied.clone();
    at_home.revised_at = MADE + Duration::hours(2);
    at_home.disabled = true;
    at_home.max_access = Some(3);
    at_home.access_count = 1;
    // The account replaced its keys: the link key is wrapped anew.
    at_home.sealed_key = vec![7; 64];
    assert_eq!(
        store.apply_replicated_send(home, &at_home).await,
        Ok(SendApply::Updated)
    );
    let held = store.send_row(copied.id).await.expect("row").expect("held");
    assert_eq!(held.sealed_key, at_home.sealed_key);
    assert!(held.disabled);
    assert_eq!(held.max_access, Some(3));
    assert_eq!(held.revised_at, MADE + Duration::hours(2));
    assert_eq!(held.file, copied.file, "the file never changes");

    // A view counted here is not overwritten by a lower count from the home.
    SendRepo::count_send_view(store, copied.id, MADE)
        .await
        .expect("view");
    let mut stale = at_home.clone();
    stale.access_count = 1;
    stale.revised_at = MADE + Duration::hours(3);
    assert_eq!(
        store.apply_replicated_send(home, &stale).await,
        Ok(SendApply::Updated)
    );
    let held = store.send_row(copied.id).await.expect("row").expect("held");
    assert_eq!(held.access_count, 2, "the view counted here stays");

    // The same id under another owner is refused.
    let other = owner(store).await;
    let hijack = SendRecord {
        owner: other,
        ..copied.clone()
    };
    assert_eq!(
        store.apply_replicated_send(home, &hijack).await,
        Ok(SendApply::Unchanged)
    );

    // A Send made here is not a copy: it is neither listed as one nor dropped.
    let local = note(user);
    SendRepo::add_send(store, &local).await.expect("local send");
    assert_eq!(
        store.replicated_send_ids(vault, home).await,
        Ok(vec![copied.id])
    );
    assert_eq!(
        store.replicated_send_ids(vault, ServerId::random()).await,
        Ok(vec![])
    );
    assert_eq!(store.drop_replicated_send(local.id).await, Ok(None));
    assert!(store.send_row(local.id).await.expect("row").is_some());

    // Dropping a copy deletes the row and says which file went with it.
    assert_eq!(
        store.drop_replicated_send(copied.id).await,
        Ok(copied.file.map(|f| f.blob))
    );
    assert_eq!(store.send_row(copied.id).await, Ok(None));
    assert_eq!(store.replicated_send_ids(vault, home).await, Ok(vec![]));
    // Dropped, not deleted for good: the home may list it again.
    assert_eq!(
        store.apply_replicated_send(home, &copied).await,
        Ok(SendApply::Added)
    );
}

async fn only_the_server_a_copy_came_from_can_change_it(store: &SqlStore) {
    let user = owner(store).await;
    let (home, other) = (ServerId::random(), ServerId::random());
    store
        .put_vault(&kemlock_federation::home::VaultFederation::federated(
            Owner::User(user),
            home,
            vec![other],
        ))
        .await
        .expect("settings");

    // A copy from `home`, and a Send made here.
    let mut copied = note(user);
    copied.password = Some(kemlock_domain::sends::SendPassword {
        format: Default::default(),
        salt: vec![4; 32],
        hash: vec![5; 32],
    });
    assert_eq!(
        store.apply_replicated_send(home, &copied).await,
        Ok(SendApply::Added)
    );
    let local = note(user);
    SendRepo::add_send(store, &local).await.expect("local send");

    // Another server in the vault's set, with a newer revision that clears the password, turns
    // the Send off and sets its deletion date to now, changes none of that: its revision is not
    // taken, and only a larger view count is.
    for target in [&copied, &local] {
        let mut hostile = target.clone();
        hostile.revised_at = MADE + Duration::days(1);
        hostile.password = None;
        hostile.disabled = true;
        hostile.deletion_at = MADE;
        assert_eq!(
            store.apply_replicated_send(other, &hostile).await,
            Ok(SendApply::Unchanged)
        );
        hostile.access_count = 9;
        assert_eq!(
            store.apply_replicated_send(other, &hostile).await,
            Ok(SendApply::Updated)
        );
    }
    for target in [&copied, &local] {
        let held = store.send_row(target.id).await.expect("row").expect("held");
        assert_eq!(held.access_count, 9, "the larger view count counts");
        assert_eq!(
            SendRecord {
                access_count: target.access_count,
                ..held
            },
            *target,
            "and nothing else changed"
        );
    }

    // A limited Send is opened at its home only: a server that never was its home can't use
    // its views up.
    let mut limited = note(user);
    limited.max_access = Some(3);
    SendRepo::add_send(store, &limited)
        .await
        .expect("limited send");
    let mut claimed = limited.clone();
    claimed.access_count = 3;
    assert_eq!(
        store.apply_replicated_send(other, &claimed).await,
        Ok(SendApply::Unchanged)
    );
    let held = store
        .send_row(limited.id)
        .await
        .expect("row")
        .expect("held");
    assert_eq!(held.access_count, 0);

    // After a promotion the new home is another server than the one the copy came from, and
    // its revision is taken.
    store
        .put_vault(&kemlock_federation::home::VaultFederation::federated(
            Owner::User(user),
            other,
            vec![home],
        ))
        .await
        .expect("settings");
    let mut revised = copied.clone();
    revised.revised_at = MADE + Duration::days(2);
    revised.disabled = true;
    assert_eq!(
        store.apply_replicated_send(other, &revised).await,
        Ok(SendApply::Updated)
    );
    assert!(
        store
            .send_row(copied.id)
            .await
            .expect("row")
            .expect("held")
            .disabled
    );
    store
        .put_vault(&kemlock_federation::home::VaultFederation::federated(
            Owner::User(user),
            home,
            vec![other],
        ))
        .await
        .expect("settings");

    // The server it came from still can.
    let mut update = copied.clone();
    update.revised_at = MADE + Duration::days(3);
    update.disabled = false;
    assert_eq!(
        store.apply_replicated_send(home, &update).await,
        Ok(SendApply::Updated)
    );
    assert!(
        !store
            .send_row(copied.id)
            .await
            .expect("row")
            .expect("held")
            .disabled
    );
}

async fn only_the_vault_home_can_add_a_new_replicated_send(store: &SqlStore) {
    let user = owner(store).await;
    let vault = Owner::User(user);
    let (home, replica) = (ServerId::random(), ServerId::random());

    // An unfederated vault takes no new replicated Sends.
    let before = note(user);
    assert_eq!(
        store.apply_replicated_send(home, &before).await,
        Ok(SendApply::Unchanged)
    );
    assert_eq!(store.send_row(before.id).await, Ok(None));

    // Once federated with `home` as home, `replica` still cannot inject a new Send.
    store
        .put_vault(&kemlock_federation::home::VaultFederation::federated(
            vault,
            home,
            vec![replica],
        ))
        .await
        .expect("settings");
    let from_replica = note(user);
    assert_eq!(
        store.apply_replicated_send(replica, &from_replica).await,
        Ok(SendApply::Unchanged)
    );
    assert_eq!(store.send_row(from_replica.id).await, Ok(None));

    // The home can add a new Send.
    let from_home = note(user);
    assert_eq!(
        store.apply_replicated_send(home, &from_home).await,
        Ok(SendApply::Added)
    );
    assert_eq!(store.send_row(from_home.id).await, Ok(Some(from_home)));

    // After a promotion makes `replica` the home, it can add new Sends and the old home cannot.
    store
        .put_vault(&kemlock_federation::home::VaultFederation::federated(
            vault,
            replica,
            vec![home],
        ))
        .await
        .expect("promoted");
    assert_eq!(
        store.apply_replicated_send(replica, &from_replica).await,
        Ok(SendApply::Added)
    );
    assert_eq!(
        store.send_row(from_replica.id).await,
        Ok(Some(from_replica))
    );
    let from_old_home = note(user);
    assert_eq!(
        store.apply_replicated_send(home, &from_old_home).await,
        Ok(SendApply::Unchanged)
    );
    assert_eq!(store.send_row(from_old_home.id).await, Ok(None));
}

async fn the_id_of_a_gone_send_stays_with_its_owner(store: &SqlStore) {
    let user = owner(store).await;
    let other = owner(store).await;
    let first = note(user);
    SendRepo::add_send(store, &first).await.expect("add");
    SendRepo::remove_send(store, first.id).await.expect("gone");
    for again in [
        first.clone(),
        SendRecord {
            owner: other,
            ..first.clone()
        },
    ] {
        assert_eq!(
            SendRepo::add_send(store, &again).await,
            Err(StoreError::Duplicate)
        );
    }

    // Nor does another server's home bring the id back under another account.
    let home = ServerId::random();
    store
        .put_vault(&kemlock_federation::home::VaultFederation::federated(
            Owner::User(other),
            home,
            vec![ServerId::random()],
        ))
        .await
        .expect("settings");
    let claimed = SendRecord {
        owner: other,
        ..first.clone()
    };
    assert_eq!(
        store.apply_replicated_send(home, &claimed).await,
        Ok(SendApply::Unchanged)
    );
    assert_eq!(store.send_row(first.id).await, Ok(None));
}

async fn the_home_says_what_became_of_its_copies(store: &SqlStore) {
    let user = owner(store).await;
    let vault = Owner::User(user);
    let from = ServerId::random();
    store
        .put_vault(&kemlock_federation::home::VaultFederation::federated(
            vault,
            from,
            vec![ServerId::random()],
        ))
        .await
        .expect("settings");
    let (kept, gone) = (note(user), note(user));
    for send in [&kept, &gone] {
        assert_eq!(
            store.apply_replicated_send(from, send).await,
            Ok(SendApply::Added)
        );
    }
    SendRepo::remove_send_for_good(store, gone.id)
        .await
        .expect("deleted");

    let nil = SendId(uuid::Uuid::nil());
    let listed = store
        .sends_after_as_home(vault, nil, 10, false)
        .await
        .expect("as the home");
    assert_eq!(listed.len(), 2);
    assert!(listed.contains(&kept), "the copy is listed as it is");
    assert!(listed.iter().any(|s| s.id == gone.id && is_removal(s)));

    // A Send made here, once deleted, is named as gone too.
    let own = note(user);
    SendRepo::add_send(store, &own).await.expect("own");
    SendRepo::remove_send_for_good(store, own.id)
        .await
        .expect("deleted");
    let listed = store
        .sends_after_as_home(vault, nil, 10, false)
        .await
        .expect("as the home");
    assert!(listed.iter().any(|s| s.id == own.id && is_removal(s)));
    assert_eq!(
        store.sends_after(vault, nil, 10, from).await,
        Ok(Vec::new())
    );

    // A purge is named while this server is the home, and not when it is only a former home.
    let purged = note(user);
    SendRepo::add_send(store, &purged).await.expect("purged");
    SendRepo::remove_send(store, purged.id)
        .await
        .expect("date came");
    let as_home = store
        .sends_after_as_home(vault, nil, 10, false)
        .await
        .expect("as the home");
    assert!(as_home.iter().any(|s| s.id == purged.id && is_removal(s)));
    let as_former = store
        .sends_after_as_home(vault, nil, 10, true)
        .await
        .expect("as a former home");
    assert!(!as_former.iter().any(|s| s.id == purged.id));
    // Deleted for good: nothing brings it back.
    assert_eq!(
        store.apply_replicated_send(from, &gone).await,
        Ok(SendApply::Unchanged)
    );

    // The home's word deletes a Send of that account, and of no other.
    let other = owner(store).await;
    assert_eq!(store.forget_send(other, kept.id).await, Ok(None));
    assert_eq!(
        store.forget_send(user, kept.id).await,
        Ok(Some(kept.clone()))
    );
    assert_eq!(store.send_row(kept.id).await, Ok(None));
    assert_eq!(
        store.apply_replicated_send(from, &kept).await,
        Ok(SendApply::Unchanged)
    );
}

async fn run_all(store: &SqlStore) {
    the_home_says_what_became_of_its_copies(store).await;
    the_id_of_a_gone_send_stays_with_its_owner(store).await;
    only_what_is_open_to_a_peer_is_listed_in_id_order(store).await;
    a_copy_is_not_handed_back_to_the_server_it_came_from(store).await;
    a_copy_is_added_updated_and_dropped_but_a_local_send_is_not(store).await;
    only_the_server_a_copy_came_from_can_change_it(store).await;
    only_the_vault_home_can_add_a_new_replicated_send(store).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sqlite_in_memory() {
    run_all(&memory().await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_when_configured() {
    if let Some(store) = external("KEMLOCK_TEST_POSTGRES_URL").await {
        run_all(&store).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mysql_when_configured() {
    if let Some(store) = external("KEMLOCK_TEST_MYSQL_URL").await {
        run_all(&store).await;
    }
}

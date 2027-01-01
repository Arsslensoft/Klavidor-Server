//! Moving an account to `opaque2`: `AccountMoveRepo`'s one-transaction commit.
//!
//! Runs on every backend that is available, as `rotation.rs` does: in-memory SQLite, SQLite in a
//! file, and PostgreSQL and MySQL when `KEMLOCK_TEST_POSTGRES_URL` / `KEMLOCK_TEST_MYSQL_URL` are
//! set.

mod common;

use common::{external, file, memory, unique_email, user};
use kemlock_app::admin::AdminUserRepo;
use kemlock_app::ports::{ServerInfo, UserRepo};
use kemlock_app::privacy::AccountEraser;
use kemlock_app::profile::ProfileRepo;
use kemlock_app::sealed::account_mark;
use kemlock_app::{AccountMoveRepo, MoveCommit, MoveOutcome};
use kemlock_domain::{CopyChange, Email, EmailChange, Owner, User, UserId, UserResilience};
use kemlock_federation::extra::{MemberApply, MemberStore};
use kemlock_federation::home::VaultFederation;
use kemlock_federation::ports::VaultRepo;
use kemlock_store_sql::SqlStore;
use time::macros::datetime;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

const T0: OffsetDateTime = datetime!(2026-12-31 10:00:00 UTC);

async fn account(store: &SqlStore) -> User {
    let account = user(&unique_email("move"));
    UserRepo::insert(store, &account)
        .await
        .expect("insert user");
    account
}

async fn kept(store: &SqlStore, id: UserId) -> User {
    UserRepo::by_id(store, id)
        .await
        .expect("read")
        .expect("the account")
}

/// The commit a move of `account` to `epoch` makes.
fn commit_of(account: &User, epoch: u32) -> MoveCommit {
    MoveCommit {
        user: account.id,
        account_mark: account_mark(account),
        key_version: account.key_version,
        epoch,
        active_epoch: epoch,
        record: vec![u8::try_from(epoch).expect("a small epoch"); 1854],
        wrapped_root_key: vec![7; 92],
        now: T0,
    }
}

async fn commit(store: &SqlStore, commit: &MoveCommit) -> MoveOutcome {
    store.commit_move(commit).await.expect("the commit")
}

async fn protocol_of(store: &SqlStore, id: UserId) -> (u8, u32) {
    let held = UserRepo::resilience(store, id).await.expect("read");
    (held.auth_protocol_version, held.opaque_epoch)
}

/// Refused, with the row as it was.
async fn refused(store: &SqlStore, attempt: &MoveCommit) {
    let before = kept(store, attempt.user).await;
    let held = protocol_of(store, attempt.user).await;
    assert_eq!(commit(store, attempt).await, MoveOutcome::Refused);
    assert_eq!(kept(store, attempt.user).await, before);
    assert_eq!(protocol_of(store, attempt.user).await, held);
}

async fn moves_once(store: &SqlStore) {
    let sam = account(store).await;
    let first = commit_of(&sam, 1);
    assert_eq!(commit(store, &first).await, MoveOutcome::Written);
    let moved = kept(store, sam.id).await;
    assert_eq!(
        moved,
        User {
            opaque_record: Some(first.record.clone()),
            wrapped_root_key: first.wrapped_root_key.clone(),
            updated_at: T0,
            ..sam.clone()
        }
    );
    assert_eq!(protocol_of(store, sam.id).await, (2, 1));
    // The same commit again, as after an answer that was lost.
    assert_eq!(commit(store, &first).await, MoveOutcome::AlreadyDone);

    // A renewal of the server's keys moves it on, and never back.
    let renewed = commit_of(&moved, 2);
    assert_eq!(commit(store, &renewed).await, MoveOutcome::Written);
    assert_eq!(protocol_of(store, sam.id).await, (2, 2));
    refused(store, &commit_of(&kept(store, sam.id).await, 1)).await;
}

async fn needs_the_account_it_was_made_for(store: &SqlStore) {
    let sam = account(store).await;
    let good = commit_of(&sam, 1);
    for stale in [
        MoveCommit {
            account_mark: [9; 32],
            ..good.clone()
        },
        MoveCommit {
            key_version: sam.key_version + 1,
            ..good.clone()
        },
        MoveCommit {
            active_epoch: 2,
            ..good.clone()
        },
    ] {
        refused(store, &stale).await;
    }

    // A change of address that waits for its link; not one whose link has expired.
    let change = EmailChange {
        user: sam.id,
        email: Email::parse(&unique_email("new")).expect("an address"),
        token_hash: [9; 32],
        opaque_record: vec![1; 192],
        kdf: sam.kdf.clone(),
        wrapped_root_key: sam.wrapped_root_key.clone(),
        key_version: sam.key_version,
        opaque_epoch: Some(1),
        auth_protocol_version: Some(1),
        secret_key_version: Some(0),
        sealed_secret_key: None,
        requested_at: T0,
        expires_at: T0 + Duration::hours(1),
    };
    ProfileRepo::put_email_change(store, &change)
        .await
        .expect("a waiting change");
    assert!(store.email_change_waits(sam.id, T0).await.expect("read"));
    refused(store, &good).await;
    let later = MoveCommit {
        now: T0 + Duration::hours(2),
        ..good
    };
    assert_eq!(commit(store, &later).await, MoveOutcome::Written);
}

async fn not_a_disabled_or_deleted_one(store: &SqlStore) {
    let disabled = account(store).await;
    AdminUserRepo::set_disabled(store, disabled.id, Some((T0, UserId::random())))
        .await
        .expect("disabled");
    refused(store, &commit_of(&disabled, 1)).await;

    let leaving = account(store).await;
    AccountEraser::schedule_erasure(store, leaving.id, T0, T0 + Duration::days(7))
        .await
        .expect("scheduled");
    refused(store, &commit_of(&leaving, 1)).await;
}

/// Two commits at the same time: one writes, and the record and the wrap are the same commit's.
async fn two_commits_at_once(store: &SqlStore) {
    for _ in 0..4 {
        let sam = account(store).await;
        let first = commit_of(&sam, 1);
        let second = MoveCommit {
            record: vec![8; 1854],
            wrapped_root_key: vec![9; 92],
            ..first.clone()
        };
        let (a, b) = tokio::join!(commit(store, &first), commit(store, &second));
        let written = match (a, b) {
            (MoveOutcome::Written, MoveOutcome::Refused) => &first,
            (MoveOutcome::Refused, MoveOutcome::Written) => &second,
            outcomes => panic!("one of the two writes: {outcomes:?}"),
        };
        let after = kept(store, sam.id).await;
        assert_eq!(after.opaque_record.as_ref(), Some(&written.record));
        assert_eq!(after.wrapped_root_key, written.wrapped_root_key);

        // The same commit twice over, as a client that gave up on the first answer sends it.
        let sam = account(store).await;
        let same = commit_of(&sam, 1);
        let (a, b) = tokio::join!(commit(store, &same), commit(store, &same));
        assert!(
            matches!(
                (a, b),
                (MoveOutcome::Written, MoveOutcome::AlreadyDone)
                    | (MoveOutcome::AlreadyDone, MoveOutcome::Written)
            ),
            "{a:?} {b:?}"
        );
    }
}

/// A move and a password change at the same time: exactly one of them lands, whole.
async fn a_move_against_a_password_change(store: &SqlStore) {
    for _ in 0..4 {
        let sam = account(store).await;
        let moving = commit_of(&sam, 1);
        let changed = User {
            opaque_record: Some(vec![5; 192]),
            wrapped_root_key: vec![6; 92],
            security_stamp: Uuid::new_v4(),
            updated_at: T0 + Duration::seconds(1),
            ..sam.clone()
        };
        let (moved, change) = tokio::join!(
            commit(store, &moving),
            ProfileRepo::replace_credentials_and_resilience(
                store,
                &sam,
                &changed,
                UserResilience::default(),
                &CopyChange::Keep,
            ),
        );
        let after = kept(store, sam.id).await;
        let held = (after.opaque_record, after.wrapped_root_key);
        match (moved, change.expect("the change")) {
            (MoveOutcome::Written, false) => {
                assert_eq!(held, (Some(moving.record), moving.wrapped_root_key));
                assert_eq!(protocol_of(store, sam.id).await, (2, 1));
            }
            (MoveOutcome::Refused, true) => {
                assert_eq!(held, (changed.opaque_record, changed.wrapped_root_key));
                assert_eq!(protocol_of(store, sam.id).await, (1, 1));
            }
            outcomes => panic!("one of the two lands: {outcomes:?}"),
        }
    }
}

/// The server an account began on holds its old password record. Once the home has moved the
/// account, that server takes the new wrap and keeps no password record at all.
async fn a_replica_gets_the_new_wrap_and_keeps_no_password_record(
    home: &SqlStore,
    replica: &SqlStore,
) {
    let sam = account(home).await;
    UserRepo::insert(replica, &sam).await.expect("the copy");
    let (home_id, me) = (ServerInfo::server_id(home), ServerInfo::server_id(replica));
    let vault = Owner::User(sam.id);
    let mut handed = VaultFederation::federated(vault, home_id, vec![me]);
    handed.epoch = 2;
    handed.home_history = vec![(1, me)];
    replica.put_vault(&handed).await.expect("handed over");
    assert!(!replica.account_homed_here(sam.id).await.expect("read"));
    assert!(home.account_homed_here(sam.id).await.expect("read"));
    // Only the home moves it.
    refused(replica, &commit_of(&sam, 1)).await;

    let moved = MoveCommit {
        now: sam.updated_at + Duration::hours(1),
        ..commit_of(&sam, 1)
    };
    assert_eq!(commit(home, &moved).await, MoveOutcome::Written);
    let record = home
        .member_account(sam.id)
        .await
        .expect("read")
        .expect("the record the home sends");
    assert_eq!(
        replica.apply_member_account(vault, home_id, &record).await,
        Ok(MemberApply::Applied)
    );
    let copy = kept(replica, sam.id).await;
    assert_eq!(copy.opaque_record, None);
    assert_eq!(copy.wrapped_root_key, moved.wrapped_root_key);
}

async fn all(home: &SqlStore, replica: &SqlStore) {
    moves_once(home).await;
    needs_the_account_it_was_made_for(home).await;
    not_a_disabled_or_deleted_one(home).await;
    two_commits_at_once(home).await;
    a_move_against_a_password_change(home).await;
    a_replica_gets_the_new_wrap_and_keeps_no_password_record(home, replica).await;
}

#[tokio::test]
async fn sqlite_in_memory() {
    all(&memory().await, &memory().await).await;
}

#[tokio::test]
async fn sqlite_in_a_file() {
    let (home, _dir) = file().await;
    all(&home, &memory().await).await;
}

#[tokio::test]
async fn postgres_when_configured() {
    if let Some(store) = external("KEMLOCK_TEST_POSTGRES_URL").await {
        all(&store, &memory().await).await;
    }
}

#[tokio::test]
async fn mysql_when_configured() {
    if let Some(store) = external("KEMLOCK_TEST_MYSQL_URL").await {
        all(&store, &memory().await).await;
    }
}

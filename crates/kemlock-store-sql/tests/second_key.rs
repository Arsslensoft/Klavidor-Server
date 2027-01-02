//! The second device key in `devices`: what writes its hash, what never does, and what a copied
//! account's record does with it (`docs/crypto.md`, "Device proofs: DPoP and the second device
//! key"; `docs/federation.md`, "A device's second key").
//!
//! Runs on every backend that is available, as `device_features.rs` does: in-memory SQLite, SQLite
//! in a file, and PostgreSQL and MySQL when `KEMLOCK_TEST_POSTGRES_URL` /
//! `KEMLOCK_TEST_MYSQL_URL` are set.

mod common;

use common::{MADE_AT, device, external, file, memory, unique_email, user};
use kemlock_app::ports::{DeviceRepo, ServerInfo, UserRepo};
use kemlock_domain::{Device, DeviceId, DeviceKind, Owner, ServerId, UserId};
use kemlock_federation::extra::{MemberApply, MemberStore};
use kemlock_federation::home::VaultFederation;
use kemlock_federation::members::{MemberAccount, MemberDevice};
use kemlock_federation::ports::VaultRepo;
use kemlock_store_sql::SqlStore;
use time::Duration;

const A: [u8; 32] = [0xA1; 32];
const B: [u8; 32] = [0xB2; 32];
/// The thumbprint [`device`] registers.
const JKT: &str = "thumbprint";

async fn account(store: &SqlStore) -> UserId {
    let account = user(&unique_email("second-key"));
    UserRepo::insert(store, &account)
        .await
        .expect("insert user");
    account.id
}

async fn held(store: &SqlStore, id: DeviceId) -> Option<[u8; 32]> {
    DeviceRepo::second_key(store, id).await.expect("read")
}

/// The write of a renewal, `minute` minutes after the device was made: a later time each call, so
/// that a database that counts changed rows counts this one.
async fn renew(
    store: &SqlStore,
    of: &Device,
    jkt: &str,
    second_key: Option<[u8; 32]>,
    minute: i64,
) -> bool {
    let at = MADE_AT + Duration::minutes(minute);
    DeviceRepo::touch_seen_with_second_key(store, of.id, of.user, jkt, second_key, at)
        .await
        .expect("written")
}

async fn the_stored_key_never_changes_without_a_new_sign_in(store: &SqlStore) {
    let owner = account(store).await;
    let phone = device(owner, "Phone", MADE_AT);
    DeviceRepo::register(store, &phone).await.expect("register");
    assert_eq!(held(store, phone.id).await, None);

    // No key yet: a renewal without a proof writes, one for another thumbprint or account not.
    assert!(renew(store, &phone, JKT, None, 1).await);
    assert!(!renew(store, &phone, "another", Some(A), 2).await);
    let not_theirs = Device {
        user: account(store).await,
        ..phone.clone()
    };
    assert!(!renew(store, &not_theirs, JKT, Some(A), 3).await);
    assert_eq!(held(store, phone.id).await, None);

    // The first proof enrols, the same one confirms, and no renewal changes it after that.
    assert!(renew(store, &phone, JKT, Some(A), 4).await);
    assert_eq!(held(store, phone.id).await, Some(A));
    assert!(renew(store, &phone, JKT, Some(A), 5).await);
    assert!(!renew(store, &phone, JKT, Some(B), 6).await);
    assert!(!renew(store, &phone, JKT, None, 7).await);
    assert_eq!(held(store, phone.id).await, Some(A));

    // Neither does another write of the device.
    DeviceRepo::upsert(store, &phone).await.expect("upsert");
    DeviceRepo::set_client_features(store, phone.id, JKT, Some(&[]))
        .await
        .expect("written");
    assert_eq!(held(store, phone.id).await, Some(A));

    // A full sign-in does: with the key it proved, or with none.
    DeviceRepo::register_with_second_key(store, &phone, Some(B))
        .await
        .expect("register");
    assert_eq!(held(store, phone.id).await, Some(B));
    DeviceRepo::register(store, &phone).await.expect("register");
    assert_eq!(held(store, phone.id).await, None);

    // A hash counts for the thumbprint it was written with, and no other.
    DeviceRepo::register_with_second_key(store, &phone, Some(A))
        .await
        .expect("register");
    let rekeyed = Device {
        dpop_jkt: Some("new thumbprint".to_owned()),
        ..phone.clone()
    };
    DeviceRepo::upsert(store, &rekeyed).await.expect("upsert");
    assert_eq!(held(store, phone.id).await, None);
    assert!(renew(store, &rekeyed, "new thumbprint", Some(B), 8).await);
    assert_eq!(held(store, phone.id).await, Some(B));
}

/// Two renewals that both found no key and write at once: one key is kept, and only its owner's
/// write goes through. The same key twice goes through twice.
async fn two_enrolments_at_once_keep_one_key(store: &SqlStore) {
    let owner = account(store).await;
    for _ in 0..8 {
        let phone = device(owner, "Phone", MADE_AT);
        DeviceRepo::register(store, &phone).await.expect("register");
        let (first, other) = tokio::join!(
            renew(store, &phone, JKT, Some(A), 1),
            renew(store, &phone, JKT, Some(B), 2),
        );
        assert_ne!(first, other, "one of the two");
        assert_eq!(held(store, phone.id).await, Some(if first { A } else { B }));

        let tablet = device(owner, "Tablet", MADE_AT);
        DeviceRepo::register(store, &tablet)
            .await
            .expect("register");
        let (first, other) = tokio::join!(
            renew(store, &tablet, JKT, Some(A), 1),
            renew(store, &tablet, JKT, Some(A), 2),
        );
        assert!(first && other, "the same key");
        assert_eq!(held(store, tablet.id).await, Some(A));
    }
}

async fn a_replica_never_enrols(store: &SqlStore) {
    let owner = account(store).await;
    let phone = device(owner, "Phone", MADE_AT);
    DeviceRepo::register(store, &phone).await.expect("register");
    let me = ServerInfo::server_id(store);
    let home = ServerId::random();
    store
        .put_vault(&VaultFederation::federated(
            Owner::User(owner),
            home,
            vec![me],
        ))
        .await
        .expect("settings");

    // The renewal goes on, and nothing is stored.
    assert!(renew(store, &phone, JKT, Some(A), 1).await);
    assert_eq!(held(store, phone.id).await, None);
}

fn copy_of(id: UserId) -> MemberAccount {
    let template = user(&unique_email("second-key-copy"));
    MemberAccount {
        id,
        email: template.email.as_str().to_owned(),
        name: template.name.clone(),
        kdf: template.kdf.clone(),
        wrapped_root_key: template.wrapped_root_key.clone(),
        public_bundle: template.public_bundle.clone(),
        bundle_signature: template.bundle_signature.clone(),
        sealed_private_keys: template.sealed_private_keys.clone(),
        key_version: template.key_version,
        created_at: MADE_AT.unix_timestamp(),
        updated_at: MADE_AT.unix_timestamp(),
        past_bundles: Vec::new(),
        home: None,
        devices: Vec::new(),
    }
}

fn listed(id: DeviceId, jkt: &str, second_key: Option<[u8; 32]>) -> MemberDevice {
    MemberDevice {
        id,
        name: "A device".to_owned(),
        kind: DeviceKind::KemlockAndroid,
        dpop_jkt: Some(jkt.to_owned()),
        second_key,
        created_at: MADE_AT.unix_timestamp(),
    }
}

/// Every row of the table of what a replica holds after a record.
async fn a_record_is_applied_by_the_table(store: &SqlStore) {
    let id = UserId::random();
    let (vault, home) = (Owner::User(id), ServerId::random());
    let phone = DeviceId::random();
    let mut copy = copy_of(id);
    let mut apply = async |jkt: &str, said: Option<[u8; 32]>| {
        copy.devices = vec![listed(phone, jkt, said)];
        let applied = store
            .apply_member_account(vault, home, &copy)
            .await
            .expect("applied");
        assert_ne!(applied, MemberApply::Refused);
        held(store, phone).await
    };

    // Nothing held, a hash: that hash (the second key is copied to replicas).
    assert_eq!(apply("one", Some(A)).await, Some(A));
    // The same thumbprint and a hash, another hash: the record's.
    assert_eq!(apply("one", Some(B)).await, Some(B));
    // The same thumbprint and a hash, absent: a hash never becomes none for one registration.
    assert_eq!(apply("one", None).await, Some(B));
    // Another thumbprint, a hash: that hash.
    assert_eq!(apply("two", Some(A)).await, Some(A));
    // Another thumbprint, absent: a device that registered again starts afresh.
    assert_eq!(apply("three", None).await, None);
    // The same thumbprint and no hash, absent: none.
    assert_eq!(apply("three", None).await, None);
    // The same thumbprint and no hash, a hash: that hash.
    assert_eq!(apply("three", Some(B)).await, Some(B));

    // Nothing held, absent: none.
    let tablet = DeviceId::random();
    copy.devices.push(listed(tablet, "tablet", None));
    store
        .apply_member_account(vault, home, &copy)
        .await
        .expect("applied");
    assert_eq!(held(store, tablet).await, None);
}

/// An account that began here and has another home now: a record only adds a check.
async fn a_record_never_replaces_a_hash_where_the_account_began(store: &SqlStore) {
    let id = account(store).await;
    let vault = Owner::User(id);
    let me = ServerInfo::server_id(store);
    let home = ServerId::random();
    let enrolled = device(id, "Enrolled", MADE_AT);
    DeviceRepo::register_with_second_key(store, &enrolled, Some(A))
        .await
        .expect("register");
    let plain = device(id, "Plain", MADE_AT);
    DeviceRepo::register(store, &plain).await.expect("register");
    let added = DeviceId::random();

    let mut moved = VaultFederation::federated(vault, home, vec![me]);
    moved.epoch = 2;
    moved.home_history = vec![(1, me)];
    store.put_vault(&moved).await.expect("settings");
    let mut copy = copy_of(id);
    copy.devices = vec![
        listed(enrolled.id, JKT, Some(B)),
        listed(plain.id, JKT, Some(B)),
        listed(added, "added", Some(B)),
    ];
    store
        .apply_member_account(vault, home, &copy)
        .await
        .expect("applied");

    assert_eq!(held(store, enrolled.id).await, Some(A));
    assert_eq!(held(store, plain.id).await, Some(B));
    assert_eq!(held(store, added).await, Some(B));
}

async fn a_home_publishes_the_hash_it_holds(store: &SqlStore) {
    let id = account(store).await;
    let phone = device(id, "Phone", MADE_AT);
    DeviceRepo::register_with_second_key(store, &phone, Some(A))
        .await
        .expect("register");
    let record = store
        .member_account(id)
        .await
        .expect("read")
        .expect("the record");
    assert_eq!(record.devices[0].second_key, Some(A));
}

async fn run_all(store: &SqlStore) {
    the_stored_key_never_changes_without_a_new_sign_in(store).await;
    two_enrolments_at_once_keep_one_key(store).await;
    a_replica_never_enrols(store).await;
    a_record_is_applied_by_the_table(store).await;
    a_record_never_replaces_a_hash_where_the_account_began(store).await;
    a_home_publishes_the_hash_it_holds(store).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sqlite_in_memory() {
    run_all(&memory().await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sqlite_in_a_file() {
    let (store, _dir) = file().await;
    run_all(&store).await;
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

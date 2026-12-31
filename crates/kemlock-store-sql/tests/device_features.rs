//! What a device says it supports, in `devices` and in the approval request that precedes a
//! registration.
//!
//! Runs on every backend that is available, as `accounts.rs` does: in-memory SQLite, SQLite in a
//! file, and PostgreSQL and MySQL when `KEMLOCK_TEST_POSTGRES_URL` / `KEMLOCK_TEST_MYSQL_URL` are
//! set.

mod common;

use common::{device, external, file, memory, unique_email, user};
use kemlock_app::devices::ApprovalRepo;
use kemlock_app::ports::{DeviceRepo, UserRepo};
use kemlock_domain::unlock::{ApprovalId, ApprovalState, AuthRequest};
use kemlock_domain::{Device, DeviceId, DeviceKind, UserId};
use kemlock_store_sql::SqlStore;
use time::macros::datetime;
use time::{Duration, OffsetDateTime};

const T0: OffsetDateTime = datetime!(2026-11-22 10:00:00 UTC);

fn names(features: &[&str]) -> Option<Vec<String>> {
    Some(features.iter().map(|name| (*name).to_owned()).collect())
}

async fn account(store: &SqlStore) -> UserId {
    let account = user(&unique_email("features"));
    UserRepo::insert(store, &account)
        .await
        .expect("insert user");
    account.id
}

async fn kept(store: &SqlStore, id: DeviceId) -> Device {
    DeviceRepo::get(store, id)
        .await
        .expect("read")
        .expect("the device")
}

async fn all_on_opaque2(store: &SqlStore, user: UserId, seen_since: OffsetDateTime) -> bool {
    DeviceRepo::all_support(store, user, "opaque2", seen_since)
        .await
        .expect("read")
}

async fn devices(store: &SqlStore) {
    let owner = account(store).await;
    let mut phone = device(owner, "Phone", T0);
    phone.registered_here = true;
    DeviceRepo::register(store, &phone).await.expect("register");
    assert_eq!(kept(store, phone.id).await.client_features, None);
    assert!(!all_on_opaque2(store, owner, T0).await);

    phone.client_features = names(&["opaque2"]);
    DeviceRepo::register(store, &phone).await.expect("register");
    assert_eq!(kept(store, phone.id).await, phone);
    assert!(all_on_opaque2(store, owner, T0).await);

    // Reporting an empty list is not the same as not saying.
    DeviceRepo::set_client_features(store, phone.id, "thumbprint", Some(&[]))
        .await
        .expect("written");
    assert_eq!(kept(store, phone.id).await.client_features, names(&[]));

    // The write is this column's alone, and only under the device's key.
    let report = vec!["opaque2".to_owned()];
    DeviceRepo::set_client_features(store, phone.id, "another key", Some(&report))
        .await
        .expect("nothing to write");
    assert_eq!(kept(store, phone.id).await.client_features, names(&[]));
    DeviceRepo::set_client_features(store, phone.id, "thumbprint", Some(&report))
        .await
        .expect("written");
    assert_eq!(kept(store, phone.id).await, phone);

    // A row written from a list keeps what the device reported under the same key, and drops it
    // under another.
    let listed = Device {
        name: "Renamed".to_owned(),
        client_features: None,
        ..phone.clone()
    };
    DeviceRepo::upsert(store, &listed).await.expect("upsert");
    assert_eq!(
        kept(store, phone.id).await.client_features,
        names(&["opaque2"])
    );
    let rekeyed = Device {
        dpop_jkt: Some("another key".to_owned()),
        ..listed
    };
    DeviceRepo::upsert(store, &rekeyed).await.expect("upsert");
    assert_eq!(kept(store, phone.id).await.client_features, None);

    // A device that signs out keeps its report, which nothing writes any more, and one bound to a
    // key another server lists starts with none.
    DeviceRepo::register(store, &phone).await.expect("register");
    DeviceRepo::clear_key(store, phone.id, "thumbprint")
        .await
        .expect("cleared");
    assert_eq!(
        kept(store, phone.id).await.client_features,
        names(&["opaque2"])
    );
    DeviceRepo::set_client_features(store, phone.id, "thumbprint", None)
        .await
        .expect("nothing to write");
    assert_eq!(
        kept(store, phone.id).await.client_features,
        names(&["opaque2"])
    );
    DeviceRepo::upsert(store, &rekeyed).await.expect("upsert");
    assert_eq!(kept(store, phone.id).await.client_features, None);

    // The longest report fits.
    phone.client_features = Some((0..16).map(|n| format!("{n:0>32}")).collect());
    DeviceRepo::register(store, &phone).await.expect("register");
    assert_eq!(kept(store, phone.id).await, phone);

    DeviceRepo::set_client_features(store, phone.id, "thumbprint", None)
        .await
        .expect("cleared");
    assert_eq!(kept(store, phone.id).await.client_features, None);

    // A desktop vault that never said counts however long ago it was seen; a phone doesn't.
    phone.client_features = names(&["opaque2"]);
    DeviceRepo::register(store, &phone).await.expect("register");
    let long_ago = T0 - Duration::days(400);
    let mut old = device(owner, "Old phone", long_ago);
    DeviceRepo::register(store, &old).await.expect("register");
    assert!(all_on_opaque2(store, owner, T0).await);
    old.kind = DeviceKind::Amethystora;
    DeviceRepo::register(store, &old).await.expect("register");
    assert!(!all_on_opaque2(store, owner, T0).await);
}

/// What another server's record of an account brings: a device made long ago, never seen here,
/// which may be in daily use there.
async fn a_copied_device(store: &SqlStore) {
    let owner = account(store).await;
    let now = T0 + Duration::days(100);
    let since = now - Device::FEATURE_WINDOW;
    let mut phone = device(owner, "Phone", now);
    phone.client_features = names(&["opaque2"]);
    DeviceRepo::register(store, &phone).await.expect("register");
    let copied = device(owner, "Laptop", T0);
    DeviceRepo::upsert(store, &copied).await.expect("upsert");
    assert!(!all_on_opaque2(store, owner, since).await);

    // It refreshes here, and says what it supports.
    assert!(
        DeviceRepo::touch_seen(store, copied.id, "thumbprint", now)
            .await
            .expect("seen")
    );
    assert!(!all_on_opaque2(store, owner, since).await);
    DeviceRepo::set_client_features(
        store,
        copied.id,
        "thumbprint",
        Some(&["opaque2".to_owned()]),
    )
    .await
    .expect("written");
    assert!(all_on_opaque2(store, owner, since).await);
}

async fn approval_requests(store: &SqlStore) {
    let owner = account(store).await;
    for features in [None, names(&[]), names(&["opaque2", "passkey-mldsa"])] {
        let request = AuthRequest {
            id: ApprovalId::random(),
            user: owner,
            device: DeviceId::random(),
            device_name: "Firefox on Linux".to_owned(),
            device_kind: DeviceKind::KemlockWeb,
            client_features: features,
            public_key: vec![7; 1600],
            jkt: "new-device-jkt".to_owned(),
            ip: "203.0.113.0/24".to_owned(),
            state: ApprovalState::Pending,
            sealed_key: None,
            answered_at: None,
            approver_auth_time: None,
            approver_device: None,
            approver_stamp: None,
            created_at: T0,
            expires_at: T0 + Duration::minutes(15),
        };
        ApprovalRepo::insert_request(store, &request)
            .await
            .expect("insert");
        assert_eq!(
            ApprovalRepo::request(store, request.id)
                .await
                .expect("read"),
            Some(request)
        );
    }
}

async fn run_all(store: &SqlStore) {
    devices(store).await;
    a_copied_device(store).await;
    approval_requests(store).await;
}

#[tokio::test]
async fn sqlite_in_memory() {
    run_all(&memory().await).await;
}

#[tokio::test]
async fn sqlite_in_a_file() {
    let (store, _dir) = file().await;
    run_all(&store).await;
}

#[tokio::test]
async fn postgres_when_configured() {
    if let Some(store) = external("KEMLOCK_TEST_POSTGRES_URL").await {
        run_all(&store).await;
    }
}

#[tokio::test]
async fn mysql_when_configured() {
    if let Some(store) = external("KEMLOCK_TEST_MYSQL_URL").await {
        run_all(&store).await;
    }
}

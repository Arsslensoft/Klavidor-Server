//! `klavidor-cli opaque-epoch`, run as a program: a sign-in asks about at most 8 epochs, so
//! `rotate` adds no ninth and says which accounts keep the oldest one in use.

use kemlock_app::ports::{OpaqueEpochRepo, UserRepo};
use kemlock_crypto::opaque::OpaqueServer;
use kemlock_crypto::seal::ServerSeal;
use kemlock_domain::{Email, KdfParams, OpaqueEpoch, OpaqueEpochStatus, Role, User, UserId};
use kemlock_server::adapters::seal_opaque_epoch;
use kemlock_store_sql::SqlStore;
use std::path::Path;
use std::process::Command;
use time::macros::datetime;
use uuid::Uuid;

/// 32 bytes as 64 hex characters, the form `KEMLOCK_SERVER_KEY` takes.
const SERVER_KEY: &str = "0707070707070707070707070707070707070707070707070707070707070707";

fn url(data: &Path) -> String {
    format!(
        "sqlite://{}?mode=rwc",
        data.join("kemlock.db").to_string_lossy().replace('\\', "/")
    )
}

/// An account with a password, on epoch 1 as every new row is.
fn account(email: &str) -> User {
    let at = datetime!(2026-06-01 12:00:00 UTC);
    User {
        id: UserId::random(),
        email: Email::parse(email).expect("an email"),
        name: None,
        role: Role::User,
        kdf: KdfParams::new_account([3; 16]),
        opaque_record: Some(vec![1; 192]),
        wrapped_root_key: vec![2; 100],
        public_bundle: vec![3; 5000],
        bundle_signature: vec![4; 3400],
        sealed_private_keys: vec![5; 8000],
        key_version: 1,
        security_stamp: Uuid::new_v4(),
        created_at: at,
        updated_at: at,
    }
}

#[tokio::test]
async fn the_tool_refuses_a_ninth_epoch() {
    let data = tempfile::tempdir().expect("a temp folder");
    let store = SqlStore::connect(&url(data.path())).await.expect("opens");
    let seal = ServerSeal::new(&[7; 32]);
    for epoch in 1..=8 {
        let meta = OpaqueEpoch {
            epoch,
            status: if epoch == 8 {
                OpaqueEpochStatus::Active
            } else {
                OpaqueEpochStatus::Retiring
            },
            created_at: datetime!(2026-06-01 12:00:00 UTC),
            retired_at: None,
        };
        let sealed = seal_opaque_epoch(&seal, epoch, &OpaqueServer::generate());
        store.put_opaque_epoch(&meta, &sealed).await.expect("put");
    }
    let held = account("held@example.org");
    UserRepo::insert(&store, &held).await.expect("insert");
    store.close().await.expect("closes");

    let refused = Command::new(env!("CARGO_BIN_EXE_klavidor-cli"))
        .args(["opaque-epoch", "rotate"])
        .env("KEMLOCK_DATABASE_URL", url(data.path()))
        .env("KEMLOCK_DATA_FOLDER", data.path())
        .env("KEMLOCK_SERVER_KEY", SERVER_KEY)
        .output()
        .expect("the program starts");

    let said = String::from_utf8_lossy(&refused.stderr);
    assert_eq!(refused.status.code(), Some(1), "{said}");
    assert!(said.contains("Epoch 1 is the oldest"), "{said}");
    assert!(said.contains("held@example.org"), "{said}");
    let store = SqlStore::connect(&url(data.path())).await.expect("opens");
    assert_eq!(store.list_opaque_epochs().await.expect("list").len(), 8);
}

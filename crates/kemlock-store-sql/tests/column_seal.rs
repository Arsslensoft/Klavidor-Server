//! The password records and wrapped keys sealed under `server.key`: rows written before are read
//! as they are and sealed by the start-up pass, and rows written after are sealed from the start.

mod common;

use common::{external, file_url, memory, unique_email, user};
use kemlock_app::admin::SettingsRepo;
use kemlock_app::b64url;
use kemlock_app::ports::UserRepo;
use kemlock_crypto::seal::ServerSeal;
use kemlock_federation::extra::MemberStore;
use kemlock_store_sql::{ResealPurposes, SqlStore};
use sea_orm::{ConnectionTrait, DbBackend, Statement};

/// What the users table holds, not what the store answers.
async fn stored(url: &str, column: &str) -> Vec<u8> {
    let db = sea_orm::Database::connect(url).await.expect("connects");
    let row = db
        .query_one_raw(Statement::from_string(
            DbBackend::Sqlite,
            format!("SELECT {column} FROM users"),
        ))
        .await
        .expect("read")
        .expect("one row");
    let value: Vec<u8> = row.try_get("", column).expect("bytes");
    db.close().await.expect("closed");
    value
}

#[tokio::test]
async fn rows_from_before_are_sealed_once_and_read_the_same() {
    let dir = tempfile::tempdir().expect("a temp dir");
    let url = file_url(&dir.path().join("kemlock.db"));
    let account = user(&unique_email("sealed"));
    {
        let store = SqlStore::connect(&url).await.expect("connects");
        UserRepo::insert(&store, &account).await.expect("insert");
        store.close().await.expect("closed");
    }
    assert_eq!(
        stored(&url, "wrapped_root_key").await,
        account.wrapped_root_key
    );

    let store = SqlStore::connect(&url).await.expect("connects");
    store.set_column_seal(ServerSeal::new(&[1; 32]));
    // Plain rows are read before the pass has run.
    let read = store.by_id(account.id).await.expect("read").expect("there");
    assert_eq!(read, account);

    assert_eq!(store.seal_columns().await.expect("sealed"), 2);
    assert_eq!(store.seal_columns().await.expect("again"), 0);
    assert_ne!(
        stored(&url, "wrapped_root_key").await,
        account.wrapped_root_key
    );
    assert_ne!(
        Some(stored(&url, "opaque_record").await),
        account.opaque_record
    );
    let read = store.by_id(account.id).await.expect("read").expect("there");
    assert_eq!(read, account);

    // Another server.key opens nothing and damages nothing: the value comes back as stored.
    let sealed = stored(&url, "wrapped_root_key").await;
    let sealed_record = stored(&url, "opaque_record").await;
    let other = SqlStore::connect(&url).await.expect("connects");
    other.set_column_seal(ServerSeal::new(&[2; 32]));
    let read = other.by_id(account.id).await.expect("read").expect("there");
    assert_eq!(read.wrapped_root_key, sealed);
    // What is still sealed under this server's key is said to no other server.
    assert_eq!(other.member_account(account.id).await, Ok(None));
    let said = store.member_account(account.id).await.expect("read");
    assert_eq!(
        said.map(|said| said.wrapped_root_key),
        Some(account.wrapped_root_key.clone())
    );
    other.update(&read).await.expect("written back");
    assert_eq!(stored(&url, "wrapped_root_key").await, sealed);
    assert_eq!(stored(&url, "opaque_record").await, sealed_record);
}

/// The pass and the reads on a server database of the kind `var` names, where one is set.
async fn seals_on(var: &str) {
    let Some(store) = external(var).await else {
        return;
    };
    let account = user(&unique_email("sealed"));
    UserRepo::insert(&store, &account).await.expect("insert");
    store.set_column_seal(ServerSeal::new(&[1; 32]));
    assert_eq!(store.seal_columns().await.expect("sealed"), 2);
    assert_eq!(store.seal_columns().await.expect("again"), 0);
    let read = store.by_id(account.id).await.expect("read").expect("there");
    assert_eq!(read.wrapped_root_key, account.wrapped_root_key);
    assert_eq!(read.opaque_record, account.opaque_record);
}

#[tokio::test]
async fn postgres_seals_the_same() {
    seals_on("KEMLOCK_TEST_POSTGRES_URL").await;
}

#[tokio::test]
async fn mysql_seals_the_same() {
    seals_on("KEMLOCK_TEST_MYSQL_URL").await;
}

fn purposes(renewed: Vec<(String, Vec<u8>)>) -> ResealPurposes {
    ResealPurposes {
        files: vec![(
            "token-signing-key.sealed".to_owned(),
            "token-signing-key".to_owned(),
        )],
        opaque_epoch: |epoch| format!("opaque-setup-v2:{epoch}"),
        opaque2_epoch: |epoch| format!("opaque2-setup-v1:{epoch}"),
        settings: Vec::new(),
        renewed,
    }
}

#[tokio::test]
async fn resealing_moves_everything_to_the_new_key_or_nothing() {
    let (old, new) = (ServerSeal::new(&[1; 32]), ServerSeal::new(&[2; 32]));
    let store = memory().await;
    store.set_column_seal(old.clone());
    let account = user(&unique_email("reseal"));
    UserRepo::insert(&store, &account).await.expect("insert");
    let secret = b64url::encode(&old.seal("setting:smtp_password", b"pw"));
    SettingsRepo::put_setting(&store, "setting.smtp_password", &secret)
        .await
        .expect("saved");
    store
        .add_shared_file(
            "token-signing-key.sealed",
            &old.seal("token-signing-key", &[3; 32]),
        )
        .await
        .expect("kept");

    // A dry run reports and keeps nothing.
    let planned = store
        .reseal(&old, &new, &purposes(Vec::new()), true)
        .await
        .expect("a dry run");
    assert_eq!((planned.resealed, planned.already), (4, 0));
    assert!(planned.unreadable.is_empty());
    let read = store.by_id(account.id).await.expect("read").expect("there");
    assert_eq!(read, account);

    let renewed = new.seal("token-signing-key", &[4; 32]);
    let renewed = vec![("token-signing-key.sealed".to_owned(), renewed)];
    let done = store
        .reseal(&old, &new, &purposes(renewed), false)
        .await
        .expect("resealed");
    assert_eq!(done.resealed, 4);
    let copy = store
        .shared_file("token-signing-key.sealed")
        .await
        .expect("read")
        .expect("there");
    let seed = new.open("token-signing-key", &copy).expect("opens");
    assert_eq!(seed.as_slice(), [4; 32].as_slice());
    let again = store
        .reseal(&old, &new, &purposes(Vec::new()), false)
        .await
        .expect("again");
    assert_eq!((again.resealed, again.already), (0, 4));

    // A key that opens none of the key files changes nothing at all.
    let wrong = ServerSeal::new(&[7; 32]);
    assert!(
        store
            .reseal(&wrong, &old, &purposes(Vec::new()), false)
            .await
            .is_err()
    );
    let copy = store
        .shared_file("token-signing-key.sealed")
        .await
        .expect("read")
        .expect("there");
    assert!(new.open("token-signing-key", &copy).is_ok());
}

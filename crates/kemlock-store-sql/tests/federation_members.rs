//! The copies of space members' accounts on a real `SqlStore`: an account a new space home
//! publishes in a former home's place, the sign-outs it carries on, and an account erased here,
//! with the ways a copy can and cannot come back.
//!
//! Each scenario runs on every backend that is available: in-memory SQLite, and PostgreSQL and
//! MySQL when `KEMLOCK_TEST_POSTGRES_URL` / `KEMLOCK_TEST_MYSQL_URL` are set.

mod common;

use common::{MADE_AT, draft, external, memory, put, unique_email, user};
use kemlock_app::admin::{AdminEventRepo, AdminUserRepo, EventFilter};
use kemlock_app::emergency::EmergencyRepo;
use kemlock_app::ports::{DeviceRepo, FirstCopy, ServerInfo, StoreError, UserRepo};
use kemlock_app::privacy::AccountEraser;
use kemlock_app::recovery_kit::RecoveryKitRepo;
use kemlock_domain::unlock::{
    EmergencyGrant, EmergencyKind, EmergencyState, GrantId, SEALED_BOX_OVERHEAD,
};
use kemlock_domain::{
    Device, DeviceId, DeviceKind, Email, ItemId, Owner, RecoveryKit, SecretKeyCopy, ServerId,
    SpaceId, User, UserId,
};
use kemlock_federation::extra::{
    AccountStanding, FedAdminRepo, MemberApply, MemberStore, OfferWrite, StoredOffer, VaultErasure,
};
use kemlock_federation::forget::Forgetting;
use kemlock_federation::home::{Policy, VaultFederation};
use kemlock_federation::members::{MemberAccount, MemberDevice, SignedOutDevice};
use kemlock_federation::message::OfferState;
use kemlock_federation::ports::VaultRepo;
use kemlock_store_sql::SqlStore;

fn copy_of(id: UserId, email: &str) -> MemberAccount {
    let template = user(email);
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
        devices: Vec::new(),
    }
}

fn registration(id: DeviceId) -> MemberDevice {
    MemberDevice {
        id,
        name: "A device".to_owned(),
        kind: DeviceKind::KemlockAndroid,
        dpop_jkt: Some(format!("jkt-{}", id.0)),
        second_key: None,
        created_at: MADE_AT.unix_timestamp(),
    }
}

/// The sign-out of the registration [`registration`] makes.
fn named(id: DeviceId) -> SignedOutDevice {
    SignedOutDevice {
        id,
        registered_at: MADE_AT.unix_timestamp(),
        jkt: Some(format!("jkt-{}", id.0)),
    }
}

/// A device of `user` as this server itself registers it.
fn device(user: UserId, id: DeviceId) -> Device {
    Device {
        id,
        user,
        name: "A device".to_owned(),
        kind: DeviceKind::KemlockAndroid,
        dpop_jkt: Some(format!("jkt-{}", id.0)),
        created_at: MADE_AT,
        last_seen_at: MADE_AT,
        client_features: None,
        registered_here: true,
    }
}

fn a_space() -> Owner {
    Owner::Space(SpaceId::random())
}

async fn held(store: &SqlStore, id: UserId) -> Vec<DeviceId> {
    let mut ids: Vec<DeviceId> = DeviceRepo::list(store, id)
        .await
        .expect("devices")
        .into_iter()
        .map(|d| d.id)
        .collect();
    ids.sort();
    ids
}

async fn signed_out(store: &SqlStore, id: UserId) -> Vec<SignedOutDevice> {
    store.signed_out_devices(id, 1024).await.expect("sign-outs")
}

async fn found(store: &SqlStore, id: UserId) -> Option<User> {
    UserRepo::by_id(store, id).await.expect("a read")
}

async fn an_inherited_account_makes_a_copy_that_its_own_server_can_take_back(store: &SqlStore) {
    let (old_home, new_home) = (ServerId::random(), ServerId::random());
    let space = a_space();
    let id = UserId::random();
    let mut copy = copy_of(id, &unique_email("heir"));

    assert_eq!(
        store
            .apply_inherited_account(space, new_home, old_home, &copy)
            .await,
        Ok(MemberApply::Applied)
    );
    assert_eq!(
        store.account_standing(id).await,
        Ok(AccountStanding::Copy(new_home))
    );

    // The server the account came from speaks again, and the copy follows it from then on.
    copy.name = Some("Ada L".to_owned());
    assert_eq!(
        store.apply_member_account(space, old_home, &copy).await,
        Ok(MemberApply::Applied)
    );
    assert_eq!(
        store.account_standing(id).await,
        Ok(AccountStanding::Copy(old_home))
    );
    copy.name = Some("Someone else".to_owned());
    assert_eq!(
        store
            .apply_inherited_account(space, new_home, old_home, &copy)
            .await,
        Ok(MemberApply::Unchanged)
    );
    assert_eq!(
        store.apply_member_account(space, new_home, &copy).await,
        Ok(MemberApply::Refused)
    );
    let name = found(store, id).await.expect("the copy").name;
    assert_eq!(name.as_deref(), Some("Ada L"));

    // An account that began here is never a copy.
    let local = user(&unique_email("native"));
    UserRepo::insert(store, &local).await.expect("account");
    let claim = copy_of(local.id, &unique_email("claim"));
    assert_eq!(
        store
            .apply_inherited_account(space, new_home, old_home, &claim)
            .await,
        Ok(MemberApply::Unchanged)
    );
    assert_eq!(store.is_replica_account(local.id).await, Ok(false));
}

/// A space's home may publish an account in another server's place, with keys of its own choosing.
/// When that server speaks for the account, its keys stand, whatever version the others claimed.
async fn a_copy_taken_back_keeps_none_of_the_keys_another_server_said(store: &SqlStore) {
    let (own, heir) = (ServerId::random(), ServerId::random());
    let id = UserId::random();
    let real = copy_of(id, &unique_email("planted"));
    let mut planted = real.clone();
    planted.key_version = u32::MAX;
    planted.public_bundle = vec![9; 5000];
    planted.wrapped_root_key = vec![9; 100];

    assert_eq!(
        store
            .apply_inherited_account(a_space(), heir, own, &planted)
            .await,
        Ok(MemberApply::Applied)
    );
    assert_eq!(
        store.apply_member_account(a_space(), own, &real).await,
        Ok(MemberApply::Applied)
    );
    let held = found(store, id).await.expect("the copy");
    assert_eq!(held.key_version, real.key_version);
    assert_eq!(held.public_bundle, real.public_bundle);
    assert_eq!(held.wrapped_root_key, real.wrapped_root_key);
    let bundles = UserRepo::bundles_of(store, id).await.expect("bundles");
    assert!(bundles.iter().all(|b| b.key_version == real.key_version));
}

async fn only_a_real_removal_is_recorded_as_a_sign_out(store: &SqlStore) {
    let home = ServerId::random();
    let space = a_space();
    let id = UserId::random();
    let (phone, laptop) = (DeviceId::random(), DeviceId::random());
    let mut copy = copy_of(id, &unique_email("out"));
    copy.devices = vec![registration(phone), registration(laptop)];
    store
        .apply_member_account(space, home, &copy)
        .await
        .expect("the copy");

    // A device that is merely gone from the account's list is removed, and never named.
    copy.devices = vec![registration(phone)];
    store
        .apply_member_account(space, home, &copy)
        .await
        .expect("the newer list");
    assert_eq!(held(store, id).await, [phone]);
    assert!(signed_out(store, id).await.is_empty());

    DeviceRepo::remove_signed_out(store, phone)
        .await
        .expect("signed out");
    assert_eq!(signed_out(store, id).await, [named(phone)]);

    // Signing in here again with the same device takes it off the list.
    DeviceRepo::register(
        store,
        &Device {
            id: phone,
            user: id,
            name: "A device".to_owned(),
            kind: DeviceKind::KemlockAndroid,
            dpop_jkt: Some("another".to_owned()),
            created_at: MADE_AT,
            last_seen_at: MADE_AT,
            client_features: None,
            registered_here: true,
        },
    )
    .await
    .expect("registered");
    assert!(signed_out(store, id).await.is_empty());
}

async fn a_space_home_takes_devices_only_on_the_word_of_the_copys_server(store: &SqlStore) {
    let (old_home, new_home) = (ServerId::random(), ServerId::random());
    let me = ServerInfo::server_id(store);
    let id = UserId::random();
    let phone = DeviceId::random();
    let mut copy = copy_of(id, &unique_email("vouch"));
    copy.devices = vec![registration(phone)];
    store
        .apply_member_account(a_space(), old_home, &copy)
        .await
        .expect("the copy");

    // A space that has no word of the server the copy follows: nothing.
    assert_eq!(
        store
            .sign_out_copied_devices(new_home, id, &[new_home], &[named(phone)])
            .await,
        Ok(0)
    );
    // A personal vault federated here: nothing, whoever vouches or signs.
    let owner = UserId::random();
    let tablet = DeviceId::random();
    let mut theirs = copy_of(owner, &unique_email("personal"));
    theirs.devices = vec![registration(tablet)];
    let personal = Owner::User(owner);
    store
        .put_vault(&VaultFederation::federated(personal, old_home, vec![me]))
        .await
        .expect("settings");
    store
        .apply_member_account(personal, old_home, &theirs)
        .await
        .expect("the copy");
    for signer in [new_home, old_home] {
        assert_eq!(
            store
                .sign_out_copied_devices(signer, owner, &[old_home], &[named(tablet)])
                .await,
            Ok(0)
        );
    }
    // An account that began here: nothing.
    let local = user(&unique_email("native"));
    UserRepo::insert(store, &local).await.expect("account");
    let own = device(local.id, DeviceId::random());
    DeviceRepo::upsert(store, &own).await.expect("a device");
    assert_eq!(
        store
            .sign_out_copied_devices(new_home, local.id, &[old_home], &[named(own.id)])
            .await,
        Ok(0)
    );
    // Another account's device named under this one stays.
    assert_eq!(
        store
            .sign_out_copied_devices(new_home, id, &[old_home], &[named(tablet), named(own.id)])
            .await,
        Ok(0)
    );
    assert_eq!(held(store, owner).await, [tablet]);
    assert_eq!(held(store, local.id).await, [own.id]);

    // With that server's word the device goes, and the sign-out is carried on.
    assert_eq!(
        store
            .sign_out_copied_devices(new_home, id, &[old_home], &[named(phone)])
            .await,
        Ok(1)
    );
    assert!(held(store, id).await.is_empty());
    assert_eq!(signed_out(store, id).await, [named(phone)]);
}

async fn an_account_erased_here_is_never_made_again(store: &SqlStore) {
    let (old_home, new_home) = (ServerId::random(), ServerId::random());
    let space = a_space();

    // A copy, one that began here, and one erased through the store's narrow erase.
    let copied = copy_of(UserId::random(), &unique_email("erased-copy"));
    store
        .apply_member_account(space, old_home, &copied)
        .await
        .expect("the copy");
    let local = user(&unique_email("erased-local"));
    UserRepo::insert(store, &local).await.expect("account");
    let narrow = user(&unique_email("erased-narrow"));
    UserRepo::insert(store, &narrow).await.expect("account");
    for id in [copied.id, local.id] {
        let account = found(store, id).await.expect("an account");
        AccountEraser::erase_user(store, &account)
            .await
            .expect("erased");
    }
    AdminUserRepo::erase_user(store, narrow.id)
        .await
        .expect("erased");

    let gone = [
        copied,
        copy_of(local.id, &unique_email("again")),
        copy_of(narrow.id, &unique_email("again")),
    ];
    for account in &gone {
        for vault in [space, Owner::User(account.id)] {
            assert_eq!(
                store.apply_member_account(vault, old_home, account).await,
                Ok(MemberApply::Unchanged)
            );
        }
        assert_eq!(
            store
                .apply_inherited_account(space, new_home, old_home, account)
                .await,
            Ok(MemberApply::Unchanged)
        );
        assert!(found(store, account.id).await.is_none());
    }
}

/// A copy that went because its server was unpaired was not erased by anyone: it may come back.
async fn the_copy_of_an_unpaired_server_may_come_back(store: &SqlStore) {
    let peer = ServerId::random();
    let me = ServerInfo::server_id(store);
    let id = UserId::random();
    let vault = Owner::User(id);
    let copy = copy_of(id, &unique_email("unpaired"));
    store
        .put_vault(&VaultFederation::federated(vault, peer, vec![me]))
        .await
        .expect("settings");
    store
        .apply_member_account(vault, peer, &copy)
        .await
        .expect("the copy");
    store.forget_peer(peer).await.expect("forgotten");
    assert!(found(store, id).await.is_none());

    assert_eq!(
        store.apply_member_account(a_space(), peer, &copy).await,
        Ok(MemberApply::Applied)
    );
}

async fn the_mark_of_the_replayed_records_is_kept(store: &SqlStore) {
    assert_eq!(store.member_records_replayed().await, Ok(false));
    store.mark_member_records_replayed().await.expect("marked");
    store.mark_member_records_replayed().await.expect("again");
    assert_eq!(store.member_records_replayed().await, Ok(true));
}

/// A sign-out names one registration. A device registered again since, or holding another key,
/// signed in again: no older list takes it away.
async fn a_device_that_signed_in_again_is_not_taken_away(store: &SqlStore) {
    let (old_home, new_home) = (ServerId::random(), ServerId::random());
    let id = UserId::random();
    let phone = DeviceId::random();
    let mut copy = copy_of(id, &unique_email("again"));
    copy.devices = vec![registration(phone)];
    store
        .apply_member_account(a_space(), old_home, &copy)
        .await
        .expect("the copy");

    let first = device(id, phone);
    let registered_later = Device {
        created_at: MADE_AT + time::Duration::hours(1),
        ..first.clone()
    };
    let with_another_key = Device {
        dpop_jkt: Some("another".to_owned()),
        ..first.clone()
    };
    for now in [registered_later, with_another_key] {
        DeviceRepo::upsert(store, &now).await.expect("signed in");
        assert_eq!(
            store
                .sign_out_copied_devices(new_home, id, &[old_home], &[named(phone)])
                .await,
            Ok(0)
        );
        assert_eq!(held(store, id).await, [phone]);
    }
    DeviceRepo::upsert(store, &first).await.expect("as listed");
    assert_eq!(
        store
            .sign_out_copied_devices(new_home, id, &[old_home], &[named(phone)])
            .await,
        Ok(1)
    );
}

/// Ending an account's sessions clears its devices' keys. A device signed out after that is named
/// without one, and a replica that still holds its key takes it away, but not a later
/// registration of it.
async fn a_device_whose_key_was_cleared_is_signed_out_everywhere(store: &SqlStore) {
    let (old_home, new_home) = (ServerId::random(), ServerId::random());
    let id = UserId::random();
    let phone = DeviceId::random();
    let mut copy = copy_of(id, &unique_email("cleared"));
    copy.devices = vec![registration(phone)];
    let replica = memory().await;
    for server in [store, &replica] {
        server
            .apply_member_account(a_space(), old_home, &copy)
            .await
            .expect("the copy");
    }

    DeviceRepo::clear_key(store, phone, &format!("jkt-{}", phone.0))
        .await
        .expect("sessions ended");
    DeviceRepo::remove_signed_out(store, phone)
        .await
        .expect("signed out");
    let gone = signed_out(store, id).await;
    assert_eq!(
        gone,
        [SignedOutDevice {
            jkt: None,
            ..named(phone)
        }]
    );

    let later = Device {
        created_at: MADE_AT + time::Duration::hours(1),
        ..device(id, phone)
    };
    DeviceRepo::upsert(&replica, &later)
        .await
        .expect("signed in again");
    assert_eq!(
        replica
            .sign_out_copied_devices(new_home, id, &[old_home], &gone)
            .await,
        Ok(0)
    );
    DeviceRepo::upsert(&replica, &device(id, phone))
        .await
        .expect("as first registered");
    assert_eq!(
        replica
            .sign_out_copied_devices(new_home, id, &[old_home], &gone)
            .await,
        Ok(1)
    );
    assert!(held(&replica, id).await.is_empty());
}

/// Two sign-outs of one device at once both succeed.
async fn one_device_signed_out_twice_at_once_is_no_error(store: &SqlStore) {
    let id = UserId::random();
    let phone = DeviceId::random();
    let mut copy = copy_of(id, &unique_email("twice"));
    copy.devices = vec![registration(phone)];
    store
        .apply_member_account(a_space(), ServerId::random(), &copy)
        .await
        .expect("the copy");

    let (one, other) = tokio::join!(
        DeviceRepo::remove_signed_out(store, phone),
        DeviceRepo::remove_signed_out(store, phone),
    );
    one.expect("signed out");
    other.expect("signed out");
    assert_eq!(signed_out(store, id).await, [named(phone)]);
}

/// Sign-outs are kept only where another server could ever have to hear of them.
async fn a_server_that_federates_nothing_of_an_account_keeps_no_sign_outs(store: &SqlStore) {
    let local = user(&unique_email("alone"));
    UserRepo::insert(store, &local).await.expect("account");
    let phone = DeviceId::random();
    DeviceRepo::upsert(store, &device(local.id, phone))
        .await
        .expect("a device");
    DeviceRepo::remove_signed_out(store, phone)
        .await
        .expect("signed out");
    assert!(signed_out(store, local.id).await.is_empty());

    let me = ServerInfo::server_id(store);
    store
        .put_vault(&VaultFederation::federated(
            Owner::User(local.id),
            me,
            vec![ServerId::random()],
        ))
        .await
        .expect("federated");
    DeviceRepo::upsert(store, &device(local.id, phone))
        .await
        .expect("a device");
    DeviceRepo::remove_signed_out(store, phone)
        .await
        .expect("signed out");
    assert_eq!(signed_out(store, local.id).await, [named(phone)]);
}

/// Past the limit a record can carry, the sign-outs made last are the ones kept.
async fn the_latest_sign_outs_are_the_ones_passed_on(store: &SqlStore) {
    let id = UserId::random();
    let (phone, laptop) = (DeviceId::random(), DeviceId::random());
    let mut copy = copy_of(id, &unique_email("latest"));
    copy.devices = vec![registration(phone), registration(laptop)];
    store
        .apply_member_account(a_space(), ServerId::random(), &copy)
        .await
        .expect("the copy");

    for (earlier, later) in [(phone, laptop), (laptop, phone)] {
        for id_of_device in [earlier, later] {
            DeviceRepo::upsert(store, &device(id, id_of_device))
                .await
                .expect("a device");
            DeviceRepo::remove_signed_out(store, id_of_device)
                .await
                .expect("signed out");
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(
            store.signed_out_devices(id, 1).await,
            Ok(vec![named(later)])
        );
    }
}

/// The server a copy was said to come from has no claim on it once the copy moves elsewhere,
/// whether its own vault's home moved or the server it followed was unpaired.
async fn a_copy_that_moves_forgets_the_origin_said_for_it(store: &SqlStore) {
    let me = ServerInfo::server_id(store);
    for unpair in [false, true] {
        let (origin, heir, then) = (ServerId::random(), ServerId::random(), ServerId::random());
        let space = a_space();
        let id = UserId::random();
        let copy = copy_of(id, &unique_email("moved"));
        assert_eq!(
            store
                .apply_inherited_account(space, heir, origin, &copy)
                .await,
            Ok(MemberApply::Applied)
        );
        let mut own = VaultFederation::federated(Owner::User(id), then, vec![me]);
        if !unpair {
            store.put_vault(&own).await.expect("its own vault");
        }
        own.policy = Policy::Local;
        store.put_vault(&own).await.expect("its own vault");
        if unpair {
            store.forget_peer(heir).await.expect("unpaired");
        }
        // Its own vault moved, so it follows that vault. Unpaired with that vault no longer
        // federated, nothing says who speaks for it: this server keeps it.
        let standing = if unpair {
            AccountStanding::Local
        } else {
            AccountStanding::Copy(then)
        };
        assert_eq!(store.account_standing(id).await, Ok(standing));
        assert_eq!(
            store.apply_member_account(space, origin, &copy).await,
            Ok(MemberApply::Refused)
        );
    }
}

/// The admin here accepts the offer of `vault` from `home`.
async fn accept(store: &SqlStore, vault: Owner, home: ServerId) {
    let me = ServerInfo::server_id(store);
    let offer = StoredOffer {
        vault,
        home,
        epoch: 1,
        replicas: vec![me],
        state: OfferState::Pending,
        received_at: 1,
    };
    store.put_offer(&offer).await.expect("an offer");
    let accepted = StoredOffer {
        state: OfferState::Accepted,
        ..offer.clone()
    };
    let settings = VaultFederation::federated(vault, home, vec![me]);
    assert_eq!(
        store
            .accept_stored_offer(&offer, &accepted, &settings)
            .await,
        Ok(OfferWrite::Written)
    );
}

async fn a_copy_an_admin_erased_comes_back_with_its_own_vault(store: &SqlStore) {
    let home = ServerId::random();

    // Whether the account was a copy, and whether an admin here erased it.
    for (copied, by_admin) in [(true, true), (true, false), (false, true)] {
        let id = UserId::random();
        let account = copy_of(id, &unique_email("back"));
        if copied {
            store
                .apply_member_account(a_space(), home, &account)
                .await
                .expect("the copy");
        } else {
            let mut local = user(&account.email);
            local.id = id;
            UserRepo::insert(store, &local).await.expect("account");
        }
        let here = found(store, id).await.expect("an account");
        let rows = AccountEraser::erase_user(store, &here)
            .await
            .expect("erased");
        if by_admin {
            store
                .erased_by_admin(id, rows.vault_held)
                .await
                .expect("noted");
        }
        assert_eq!(
            store.apply_member_account(a_space(), home, &account).await,
            Ok(MemberApply::Unchanged)
        );

        accept(store, Owner::User(id), home).await;
        let applied = store
            .apply_member_account(Owner::User(id), home, &account)
            .await;
        if copied && by_admin {
            assert_eq!(applied, Ok(MemberApply::Applied));
            assert!(found(store, id).await.is_some());
        } else {
            assert_eq!(applied, Ok(MemberApply::Unchanged));
            assert!(found(store, id).await.is_none());
        }
    }

    // Erased at its own server: it stays erased, whatever is accepted here afterwards.
    let id = UserId::random();
    let vault = Owner::User(id);
    let account = copy_of(id, &unique_email("at-home"));
    accept(store, vault, home).await;
    store
        .apply_member_account(vault, home, &account)
        .await
        .expect("the copy");
    // An admin here erased the copy first, and the vault was accepted again: its home's erasure
    // still ends it, with no account held here.
    let here = found(store, id).await.expect("an account");
    let rows = AccountEraser::erase_user(store, &here)
        .await
        .expect("erased");
    store
        .erased_by_admin(id, rows.vault_held)
        .await
        .expect("noted");
    accept(store, vault, home).await;
    store
        .erase_vault(vault, home)
        .await
        .expect("its home erased it")
        .expect("still its home");
    accept(store, vault, home).await;
    assert_eq!(
        store.apply_member_account(vault, home, &account).await,
        Ok(MemberApply::Unchanged)
    );
    assert!(found(store, id).await.is_none());
}

/// The owner erases at home a copy this server holds nothing of, an admin here having erased it:
/// it no longer comes back. Another server's word changes nothing, though it offered the vault.
async fn the_word_of_its_home_ends_a_copys_way_back(store: &SqlStore) {
    for from_home in [false, true] {
        let home = ServerId::random();
        let id = UserId::random();
        let account = copy_of(id, &unique_email("ended"));
        store
            .apply_member_account(a_space(), home, &account)
            .await
            .expect("the copy");
        let here = found(store, id).await.expect("an account");
        let rows = AccountEraser::erase_user(store, &here)
            .await
            .expect("erased");
        store
            .erased_by_admin(id, rows.vault_held)
            .await
            .expect("noted");

        let said_by = if from_home { home } else { ServerId::random() };
        store
            .put_offer(&StoredOffer {
                vault: Owner::User(id),
                home: said_by,
                epoch: 1,
                replicas: vec![ServerInfo::server_id(store)],
                state: OfferState::Pending,
                received_at: 1,
            })
            .await
            .expect("an offer");
        store
            .keep_erased(Owner::User(id), said_by)
            .await
            .expect("noted");

        accept(store, Owner::User(id), home).await;
        assert_eq!(
            store
                .apply_member_account(Owner::User(id), home, &account)
                .await,
            Ok(if from_home {
                MemberApply::Unchanged
            } else {
                MemberApply::Applied
            })
        );
    }
}

/// A copy follows an account to newer keys, drops what this server kept that opens the old
/// ones, and takes no older keys back from a server that has not got the new ones.
async fn a_copy_never_goes_back_to_replaced_keys(store: &SqlStore) {
    let home = ServerId::random();
    let behind = ServerId::random();
    let id = UserId::random();
    let vault = Owner::User(id);
    let me = ServerInfo::server_id(store);
    store
        .put_vault(&VaultFederation::federated(vault, home, vec![me, behind]))
        .await
        .expect("settings");
    let old = copy_of(id, &unique_email("rotated"));
    store
        .apply_member_account(vault, home, &old)
        .await
        .expect("the copy");
    let kit = RecoveryKit {
        kit_id: "AAAAAAAA".to_owned(),
        wrapped_key: vec![1; 92],
        key_version: 1,
        created_at: MADE_AT,
    };
    store.insert_recovery_kit(id, &kit).await.expect("a kit");
    let secret_key = SecretKeyCopy {
        sealed: vec![5; 60],
        key_version: 1,
    };
    assert_eq!(
        store.set_first_sealed_secret_key(id, &secret_key).await,
        Ok(FirstCopy::Stored)
    );
    // An account of this server made it its emergency contact.
    let grantor = user(&unique_email("grantor"));
    UserRepo::insert(store, &grantor)
        .await
        .expect("insert user");
    let mut grant = EmergencyGrant::invite(
        GrantId::random(),
        grantor.id,
        Email::parse(&old.email).expect("an address"),
        EmergencyKind::View,
        7,
        MADE_AT,
    )
    .expect("a grant");
    grant.accept(id, MADE_AT).expect("accepted");
    grant
        .confirm(vec![3; SEALED_BOX_OVERHEAD + 64], MADE_AT)
        .expect("confirmed");
    EmergencyRepo::insert_grant(store, &grant)
        .await
        .expect("grant");

    let before = found(store, id).await.expect("the account").security_stamp;
    let mut new = old.clone();
    new.key_version = 2;
    new.public_bundle = vec![6; 5000];
    new.wrapped_root_key = vec![8; 100];
    new.updated_at += 1;
    assert_eq!(
        store.apply_member_account(vault, home, &new).await,
        Ok(MemberApply::Applied)
    );
    assert_eq!(store.recovery_kit(id).await, Ok(None));
    assert_eq!(store.sealed_secret_key(id).await, Ok(None));
    // Every session here is over too.
    let after = found(store, id).await.expect("the account").security_stamp;
    assert_ne!(after, before);
    // The box sealed to the old keys is gone, and the grant waits to be confirmed again.
    let reset = EmergencyRepo::grant(store, grant.id)
        .await
        .expect("read")
        .expect("the grant");
    assert_eq!(reset.state, EmergencyState::Accepted);
    assert_eq!(reset.sealed_key, None);
    assert!(reset.updated_at > grant.updated_at);

    // The other server is made the home before it got them.
    let mut promoted = VaultFederation::federated(vault, behind, vec![me]);
    promoted.epoch = 2;
    promoted.home_history = vec![(1, home)];
    store.put_vault(&promoted).await.expect("settings");
    let mut stale = old.clone();
    stale.updated_at += 2;
    store
        .apply_member_account(vault, behind, &stale)
        .await
        .expect("applied for the rest of it");
    let held = found(store, id).await.expect("the account");
    assert_eq!(held.key_version, 2);
    assert_eq!(held.wrapped_root_key, vec![8; 100]);

    // It replaces the keys itself, without having seen the others: the ones held stay until a
    // higher version arrives, and nothing made for them goes.
    let kit = RecoveryKit {
        key_version: 2,
        ..kit
    };
    store.insert_recovery_kit(id, &kit).await.expect("a kit");
    let mut fork = new.clone();
    fork.public_bundle = vec![7; 5000];
    fork.wrapped_root_key = vec![7; 100];
    fork.updated_at += 3;
    store
        .apply_member_account(vault, behind, &fork)
        .await
        .expect("applied for the rest of it");
    let held = found(store, id).await.expect("the account");
    assert_eq!(held.public_bundle, vec![6; 5000]);
    assert_eq!(held.wrapped_root_key, vec![8; 100]);
    assert_eq!(store.recovery_kit(id).await, Ok(Some(kit)));

    fork.key_version = 3;
    fork.updated_at += 1;
    assert_eq!(
        store.apply_member_account(vault, behind, &fork).await,
        Ok(MemberApply::Applied)
    );
    let held = found(store, id).await.expect("the account");
    assert_eq!(held.wrapped_root_key, vec![7; 100]);
    assert_eq!(store.recovery_kit(id).await, Ok(None));
}

/// What a space's home says an account's keys are is not held against the account's own home.
async fn the_accounts_own_home_replaces_a_space_copy(store: &SqlStore) {
    let space_home = ServerId::random();
    let its_home = ServerId::random();
    let id = UserId::random();
    let vault = Owner::User(id);
    let mut said = copy_of(id, &unique_email("said"));
    said.public_bundle = vec![9; 5000];
    said.wrapped_root_key = vec![9; 100];
    said.key_version = 9;
    store
        .apply_member_account(a_space(), space_home, &said)
        .await
        .expect("the copy");
    let kit = RecoveryKit {
        kit_id: "BBBBBBBB".to_owned(),
        wrapped_key: vec![1; 92],
        key_version: 9,
        created_at: MADE_AT,
    };
    store.insert_recovery_kit(id, &kit).await.expect("a kit");

    accept(store, vault, its_home).await;
    let real = copy_of(id, &unique_email("real"));
    assert_eq!(
        store.apply_member_account(vault, its_home, &real).await,
        Ok(MemberApply::Applied)
    );
    let held = found(store, id).await.expect("the account");
    assert_eq!(held.key_version, real.key_version);
    assert_eq!(held.public_bundle, real.public_bundle);
    assert_eq!(held.wrapped_root_key, real.wrapped_root_key);
    assert_eq!(held.email.as_str(), real.email);
    assert_eq!(store.recovery_kit(id).await, Ok(None));
    assert_eq!(UserRepo::bundle_at(store, id, 9).await, Ok(None));
}

/// A space's copy, a home that never spoke, this server taking over and another after it: what was
/// held against no home while the first had not spoken stands against the last one.
async fn a_server_that_was_the_home_keeps_its_keys_from_a_later_one(store: &SqlStore) {
    let space_home = ServerId::random();
    let silent = ServerId::random();
    let next = ServerId::random();
    let id = UserId::random();
    let vault = Owner::User(id);
    let me = ServerInfo::server_id(store);
    let old = copy_of(id, &unique_email("round"));
    store
        .apply_member_account(a_space(), space_home, &old)
        .await
        .expect("the copy");
    accept(store, vault, silent).await;

    let mut promoted = VaultFederation::federated(vault, me, Vec::new());
    promoted.epoch = 2;
    promoted.home_history = vec![(1, silent)];
    store.put_vault(&promoted).await.expect("settings");
    let mut changed = found(store, id).await.expect("the account");
    changed.key_version = 2;
    changed.public_bundle = vec![6; 5000];
    changed.wrapped_root_key = vec![8; 100];
    UserRepo::update(store, &changed).await.expect("new keys");

    let mut moved = VaultFederation::federated(vault, next, vec![me]);
    moved.epoch = 3;
    moved.home_history = vec![(1, silent), (2, me)];
    store.put_vault(&moved).await.expect("settings");
    let mut stale = old.clone();
    stale.updated_at += 1;
    store
        .apply_member_account(vault, next, &stale)
        .await
        .expect("applied for the rest of it");
    let held = found(store, id).await.expect("the account");
    assert_eq!(held.key_version, 2);
    assert_eq!(held.public_bundle, vec![6; 5000]);
    assert_eq!(held.wrapped_root_key, vec![8; 100]);
}

async fn a_copy_made_through_a_space_holds_no_address(store: &SqlStore) {
    let home = ServerId::random();
    let email = unique_email("claimed");
    let taker = copy_of(UserId::random(), &email);
    assert_eq!(
        store.apply_member_account(a_space(), home, &taker).await,
        Ok(MemberApply::Applied)
    );
    let address = Email::parse(&email).expect("an address");
    assert_eq!(UserRepo::by_email(store, &address).await, Ok(None));
    let aside = found(store, taker.id).await.expect("the copy").email;
    assert!(aside.is_reserved());
    // Claiming another account's set-aside address takes nothing from it.
    let later = UserId::random();
    let claim = copy_of(
        UserId::random(),
        &format!("{}@shared-space-copy.invalid", later.0.simple()),
    );
    store
        .apply_member_account(a_space(), home, &claim)
        .await
        .expect("the copy");
    let real = copy_of(later, &unique_email("later"));
    assert_eq!(
        store.apply_member_account(a_space(), home, &real).await,
        Ok(MemberApply::Applied)
    );
    // And no account of this server is given one.
    let mut squatter = user(&unique_email("squatter"));
    squatter.email = Email::parse(&format!(
        "{}@shared-space-copy.invalid",
        UserId::random().0.simple()
    ))
    .expect("an address");
    assert_eq!(
        UserRepo::insert(store, &squatter).await,
        Err(StoreError::Duplicate)
    );

    // The person the address belongs to signs up here.
    let local = user(&email);
    UserRepo::insert(store, &local).await.expect("account");
    let holder = UserRepo::by_email(store, &address).await.expect("read");
    assert_eq!(holder.map(|u| u.id), Some(local.id));
    // The copy still arrives whole, whatever address it claims.
    let second = copy_of(UserId::random(), &email);
    assert_eq!(
        store.apply_member_account(a_space(), home, &second).await,
        Ok(MemberApply::Applied)
    );

    // An account's own server takes its address back from a copy a space brought.
    let own = unique_email("own");
    let squatter = copy_of(UserId::random(), &own);
    store
        .apply_member_account(a_space(), home, &squatter)
        .await
        .expect("the copy");
    let real = copy_of(UserId::random(), &own);
    let its_home = ServerId::random();
    accept(store, Owner::User(real.id), its_home).await;
    assert_eq!(
        store
            .apply_member_account(Owner::User(real.id), its_home, &real)
            .await,
        Ok(MemberApply::Applied)
    );
    let own = Email::parse(&own).expect("an address");
    let holder = UserRepo::by_email(store, &own).await.expect("read");
    assert_eq!(holder.map(|u| u.id), Some(real.id));
}

/// What 0.5.2 stored for copies made through a space: the addresses their home claimed, real ones
/// and another account's set-aside one.
async fn addresses_an_older_version_stored_are_set_aside_at_start(store: &SqlStore) {
    let home = ServerId::random();
    let ids = [UserId::random(), UserId::random(), UserId::random()];
    for id in ids {
        let copy = copy_of(id, &unique_email("older"));
        store
            .apply_member_account(a_space(), home, &copy)
            .await
            .expect("the copy");
    }
    // A copy of an account's own vault, which holds the address its server gave it.
    let own = copy_of(UserId::random(), &unique_email("replica"));
    let its_home = ServerId::random();
    accept(store, Owner::User(own.id), its_home).await;
    store
        .apply_member_account(Owner::User(own.id), its_home, &own)
        .await
        .expect("the replica");
    let victim = unique_email("claimed-then");
    let claimed = [
        victim.clone(),
        format!("{}@shared-space-copy.invalid", ids[2].0.simple()),
        format!("{}@shared-space-copy.invalid", ids[1].0.simple()),
    ];
    // The second and third hold each other's: the third is written out of the way first.
    let mut third = found(store, ids[2]).await.expect("the copy");
    third.email = Email::parse(&unique_email("aside")).expect("an address");
    UserRepo::update(store, &third).await.expect("as it was");
    for (id, address) in ids.iter().zip(&claimed) {
        let mut held = found(store, *id).await.expect("the copy");
        held.email = Email::parse(address).expect("an address");
        UserRepo::update(store, &held).await.expect("as it was");
    }

    store
        .set_aside_space_copy_addresses()
        .await
        .expect("set aside");
    for id in ids {
        let email = found(store, id).await.expect("the copy").email;
        assert_eq!(
            email.as_str(),
            format!("{}@shared-space-copy.invalid", id.0.simple())
        );
    }
    let replica = found(store, own.id).await.expect("the replica");
    assert_eq!(replica.email.as_str(), own.email);
    // The person the address belongs to signs up here.
    UserRepo::insert(store, &user(&victim))
        .await
        .expect("account");
    // Run again, it changes nothing.
    assert_eq!(store.set_aside_space_copy_addresses().await, Ok(0));
}

async fn a_space_copy_set_aside_is_still_followed(store: &SqlStore) {
    let home = ServerId::random();
    let space = a_space();
    let email = unique_email("followed");
    let mut copy = copy_of(UserId::random(), &email);
    store
        .apply_member_account(space, home, &copy)
        .await
        .expect("the copy");
    UserRepo::insert(store, &user(&email))
        .await
        .expect("account");
    copy.name = Some("Renamed".to_owned());
    assert_eq!(
        store.apply_member_account(space, home, &copy).await,
        Ok(MemberApply::Applied)
    );
    let held = found(store, copy.id).await.expect("the copy");
    assert_eq!(held.name.as_deref(), Some("Renamed"));
    assert_ne!(held.email.as_str(), email);
    // Its own server can't take the address from an account here either: it stays set aside.
    let its_home = ServerId::random();
    accept(store, Owner::User(copy.id), its_home).await;
    copy.name = Some("Renamed at home".to_owned());
    assert_eq!(
        store
            .apply_member_account(Owner::User(copy.id), its_home, &copy)
            .await,
        Ok(MemberApply::Applied)
    );
    let held = found(store, copy.id).await.expect("the copy");
    assert_eq!(held.name.as_deref(), Some("Renamed at home"));
    assert!(held.email.is_reserved());
}

async fn other_keys_at_one_version_are_noted_once(store: &SqlStore) {
    let home = ServerId::random();
    let id = UserId::random();
    let vault = Owner::User(id);
    accept(store, vault, home).await;
    let mut copy = copy_of(id, &unique_email("forked"));
    store
        .apply_member_account(vault, home, &copy)
        .await
        .expect("the copy");

    copy.public_bundle = vec![7; copy.public_bundle.len()];
    copy.updated_at += 1;
    for _ in 0..3 {
        store
            .apply_member_account(vault, home, &copy)
            .await
            .expect("said again");
    }
    let filter = EventFilter {
        action: Some("federation.account_keys_differ".to_owned()),
        target: Some(id.0.to_string()),
        ..EventFilter::default()
    };
    let notes = AdminEventRepo::query_events(store, &filter, None, 10)
        .await
        .expect("events");
    assert_eq!(notes.events.len(), 1);
}

/// What an account's new home says is applied over the account as it is once the lock is held,
/// not as it was read before: a write that lands between the two stays.
async fn a_followed_home_keeps_a_write_it_did_not_see(store: &SqlStore) {
    let sam = user(&unique_email("followed-home"));
    UserRepo::insert(store, &sam).await.expect("the account");
    let (home, me) = (ServerId::random(), ServerInfo::server_id(store));
    let vault = Owner::User(sam.id);
    let mut handed = VaultFederation::federated(vault, home, vec![me]);
    handed.epoch = 2;
    handed.home_history = vec![(1, me)];
    store.put_vault(&handed).await.expect("handed over");
    let mut record = copy_of(sam.id, sam.email.as_str());
    record.wrapped_root_key = vec![9; 100];
    record.updated_at = sam.updated_at.unix_timestamp() + 3600;

    let stamp = uuid::Uuid::new_v4();
    let hold = kemlock_store_sql::AccountHold::take(store, sam.id, sam.key_version)
        .await
        .expect("the lock");
    hold.restamp(sam.id, stamp).await.expect("a new stamp");
    let (applied, ()) = tokio::join!(store.apply_member_account(vault, home, &record), async {
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        hold.commit().await.expect("commits");
    });
    assert_eq!(applied, Ok(MemberApply::Applied));
    let kept = found(store, sam.id).await.expect("the account");
    assert_eq!(kept.security_stamp, stamp);
    assert_eq!(kept.wrapped_root_key, record.wrapped_root_key);
}

async fn run_all(store: &SqlStore) {
    a_followed_home_keeps_a_write_it_did_not_see(store).await;
    other_keys_at_one_version_are_noted_once(store).await;
    a_copy_made_through_a_space_holds_no_address(store).await;
    a_space_copy_set_aside_is_still_followed(store).await;
    addresses_an_older_version_stored_are_set_aside_at_start(store).await;
    an_inherited_account_makes_a_copy_that_its_own_server_can_take_back(store).await;
    a_copy_taken_back_keeps_none_of_the_keys_another_server_said(store).await;
    only_a_real_removal_is_recorded_as_a_sign_out(store).await;
    a_space_home_takes_devices_only_on_the_word_of_the_copys_server(store).await;
    an_account_erased_here_is_never_made_again(store).await;
    the_copy_of_an_unpaired_server_may_come_back(store).await;
    a_device_that_signed_in_again_is_not_taken_away(store).await;
    a_device_whose_key_was_cleared_is_signed_out_everywhere(store).await;
    one_device_signed_out_twice_at_once_is_no_error(store).await;
    a_server_that_federates_nothing_of_an_account_keeps_no_sign_outs(store).await;
    the_latest_sign_outs_are_the_ones_passed_on(store).await;
    a_copy_that_moves_forgets_the_origin_said_for_it(store).await;
    a_copy_an_admin_erased_comes_back_with_its_own_vault(store).await;
    the_word_of_its_home_ends_a_copys_way_back(store).await;
    the_mark_of_the_replayed_records_is_kept(store).await;
    a_copy_never_goes_back_to_replaced_keys(store).await;
    the_accounts_own_home_replaces_a_space_copy(store).await;
    a_server_that_was_the_home_keeps_its_keys_from_a_later_one(store).await;
    a_kept_copy_is_still_another_servers_account(store).await;
}

/// An account kept after its server was unpaired still has the address that server chose, until
/// an admin allows it. It is another server's account for a claim made by address alone.
async fn a_kept_copy_is_still_another_servers_account(store: &SqlStore) {
    let peer = ServerId::random();
    let me = ServerInfo::server_id(store);
    let id = UserId::random();
    let vault = Owner::User(id);
    store
        .put_vault(&VaultFederation::federated(vault, peer, vec![me]))
        .await
        .expect("settings");
    store
        .apply_member_account(vault, peer, &copy_of(id, &unique_email("kept")))
        .await
        .expect("the copy");
    assert_eq!(UserRepo::copy_of_another_server(store, id).await, Ok(true));
    put(store, draft(ItemId::random(), vault, None, 1)).await;
    store.forget_peer(peer).await.expect("forgotten");
    assert_eq!(UserRepo::awaits_admin(store, id).await, Ok(true));
    assert_eq!(UserRepo::copy_of_another_server(store, id).await, Ok(true));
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

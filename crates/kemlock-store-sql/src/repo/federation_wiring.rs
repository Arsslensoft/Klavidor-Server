//! `FedAdminRepo`, `MemberStore`, `BlobSync`, `ErasureOutbox`, `VaultErasure` and `Leases` on
//! `SqlStore`: consent to a vault, the member accounts a replica keeps (copies without an OPAQUE
//! record), attachments as federation moves them, the erasures a home owes its replicas and a
//! replica's deletion of its copy, and the lease a replication job runs under.

use super::devices::KeyWrite;
use super::federation::{lock_meta, replace_peer_in, write_vault};
use super::privacy::{erase_replica_vault, withdraw_replica_vault};
use super::unkept::settle_unkept;
use super::users::{insert_account, is_space_copy, release_address, set_aside_address, update_in};
use crate::convert::{corrupt, from_i64};
use crate::error::{StoreResult, is_unique_violation, map_db};
use crate::owner_lock::lock_account;
use crate::store::SqlStore;
use crate::tables::attachment_origins;
use crate::tables::attachments::{self, READY};
use crate::tables::devices;
use crate::tables::events;
use crate::tables::federation::{item_siblings, peers, vault_federation};
use crate::tables::federation_keys::peer_trusted_addresses;
use crate::tables::federation_wiring::{
    erased_accounts, federation_erasures, peer_acknowledgements, peer_blob_cursors,
    replicated_accounts, signed_out_devices, vault_offers,
};
use crate::tables::items::{self, owner_from, owner_parts};
use crate::tables::passkeys;
use crate::tables::settings;
use crate::tables::signed_files;
use crate::tables::space_chain::records as chain_records;
use crate::tables::space_tables::spaces as space_row;
use crate::tables::sso::identities;
use crate::tables::users;
use crate::tables::{
    account_bundles, auth_requests, device_key_copies, email_changes, emergency_access,
    recovery_kits, refresh_tokens, rotation_previous_keys, rotation_staged_items, space_recovery,
};
use kemlock_app::federation_view::sibling_set_fits_an_answer;
use kemlock_app::manifests::{ManifestRepo, space_manifest_writer};
use kemlock_app::ports::{DeviceRepo, Event, StoreError, UserRepo};
use kemlock_app::spaces::SpaceRepo;
use kemlock_app::sso::{SignInMethods, SsoSettingsRepo};
use kemlock_domain::manifest::SignedManifest;
use kemlock_domain::spaces::{CollectionId, Member, MemberState, SpaceState};
use kemlock_domain::unlock::EmergencyState;
use kemlock_domain::{
    Attachment, AttachmentId, BlobId, Device, DeviceId, Email, Item, ItemId, Owner, Role, ServerId,
    User, UserId, VersionVector,
};
use kemlock_federation::extra::{
    AccountStanding, Acknowledgement, BlobSync, ErasureOutbox, FedAdminRepo, Leases, MemberApply,
    MemberStore, OfferWrite, PendingErasure, PromotionMode, StoredOffer, VaultErased, VaultErasure,
    Withdrawal,
};
use kemlock_federation::home::{Policy, VaultFederation};
use kemlock_federation::insight::{MismatchRecord, PeerSecurityRecord, VaultInfo};
use kemlock_federation::members::{self, MemberAccount, MemberDevice, SignedOutDevice};
use kemlock_federation::ports::{Peer, ReplicaStore, VaultRepo};
use kemlock_federation::siblings;
use sea_orm::ActiveValue::{NotSet, Set};
use sea_orm::sea_query::{Expr, OnConflict};
use sea_orm::{
    ColumnTrait, Condition, ConnectionTrait, DatabaseTransaction, DbBackend, EntityTrait,
    PaginatorTrait, QueryFilter, QueryOrder, QuerySelect, TransactionTrait,
};
use std::collections::{HashMap, HashSet};
use time::OffsetDateTime;
use uuid::Uuid;

/// The setting `federation_promotion` as the console saves it, and the variable that overrides it.
const PROMOTION_SETTING: &str = "setting.federation_promotion";
/// Set once the stored member records of the kinds added since have been applied.
const RECORDS_REPLAYED_SETTING: &str = "federation_member_records_replayed";
const PROMOTION_ENV: &str = "KEMLOCK_FEDERATION_PROMOTION";

/// The most ciphertext of versions beside heads read for one answer, well above what an answer
/// holds (the sync route lists 2 MiB of them); the first item is read whatever its size.
const SIBLING_READ_BYTES: u64 = 16 * 1024 * 1024;
/// The most such versions read for one answer.
const SIBLING_READ_VERSIONS: usize = 4096;
/// How many items' versions one query asks for.
const SIBLING_ITEMS_AT_ONCE: usize = 500;

fn now_secs() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

fn from_secs(secs: i64, what: &str) -> Result<OffsetDateTime, StoreError> {
    OffsetDateTime::from_unix_timestamp(secs).map_err(|_| corrupt(what))
}

impl SqlStore {
    /// The server that speaks for the account `user`, when it is a copy kept here: the home of
    /// its federated personal vault (a promotion moves it, to this server too), and where there is
    /// none the server the copy came from. `None` for an account that began here.
    pub(super) async fn copy_home(&self, user: UserId) -> Result<Option<ServerId>, StoreError> {
        let Some(copy) = replicated_accounts::Entity::find_by_id(user.0)
            .one(self.writer())
            .await
            .store()?
        else {
            return Ok(None);
        };
        Ok(Some(
            match VaultRepo::get_vault(self, Owner::User(user)).await? {
                Some(vault) if vault.policy == Policy::Federated => vault.home,
                _ => ServerId(copy.home),
            },
        ))
    }

    /// Whether `user` is a copy another server speaks for. A copy this server became the home of
    /// is one of its own accounts.
    pub(super) async fn is_foreign_copy(&self, user: UserId) -> Result<bool, StoreError> {
        let me = ReplicaStore::server_id(self);
        Ok(self.copy_home(user).await?.is_some_and(|home| home != me))
    }

    /// Whether `held`, the server a copy of `user` last came from, speaks as `from` does, the
    /// home of the account's own vault: it is that server, or was the vault's home.
    async fn same_authority(
        &self,
        user: UserId,
        held: ServerId,
        from: ServerId,
    ) -> Result<bool, StoreError> {
        Ok(held == from
            || VaultRepo::get_vault(self, Owner::User(user))
                .await?
                .is_some_and(|v| {
                    v.home == held || v.home_history.iter().any(|(_, was)| *was == held)
                }))
    }

    /// Whether this server's admin handed the personal vault of `user`, an account that began
    /// here, to `home`: the vault's row says `home` is its home and this server was one before.
    async fn handed_over(&self, user: UserId, home: ServerId) -> Result<bool, StoreError> {
        let me = ReplicaStore::server_id(self);
        Ok(home != me
            && VaultRepo::get_vault(self, Owner::User(user))
                .await?
                .is_some_and(|vault| {
                    vault.policy == Policy::Federated
                        && vault.home == home
                        && vault.home_history.iter().any(|(_, was)| *was == me)
                }))
    }

    /// Takes what the new home of its vault says of an account that began here. The account stays
    /// this server's: its role, email and second step are its own, and nothing the home sends can
    /// sign anyone in here. A password record is kept only while the password it was made for is
    /// unchanged, and none is added. A device the home no longer lists goes, with its sessions. One
    /// it adds has not registered here, so it never signs in here by its key, this server home
    /// again or not ([`MemberStore::may_sign_in_by_key`]). An admin's account only ever loses
    /// devices, so that no other server can become an admin here.
    ///
    /// `None`, with nothing written, when the account is no longer `current` once the lock is
    /// held.
    async fn follow_home(
        &self,
        current: User,
        account: &MemberAccount,
    ) -> Result<Option<MemberApply>, StoreError> {
        let admin = current.is_admin();
        let mut changed = false;
        // What this server changed since the home last saw it stays. Keys the account has
        // replaced are followed whatever changed here since, and older ones are never taken back.
        let forked = other_keys_at_one_version(&current, account);
        let replaced = account.key_version > current.key_version;
        if !admin && (replaced || account.updated_at >= current.updated_at.unix_timestamp()) {
            let mut next = current.clone();
            next.name.clone_from(&account.name);
            next.kdf.clone_from(&account.kdf);
            next.wrapped_root_key.clone_from(&account.wrapped_root_key);
            next.public_bundle.clone_from(&account.public_bundle);
            next.bundle_signature.clone_from(&account.bundle_signature);
            next.sealed_private_keys
                .clone_from(&account.sealed_private_keys);
            next.key_version = account.key_version;
            next.updated_at = from_secs(account.updated_at, "a copied account's update time")?;
            keep_held_keys(&mut next, &current);
            if next.kdf != current.kdf
                || next.wrapped_root_key != current.wrapped_root_key
                || next.key_version != current.key_version
            {
                next.opaque_record = None;
            }
            if next != current {
                let txn = self.writer().begin().await.store()?;
                lock_meta(&txn).await?;
                // Read before the lock: a password changed or a sign-in moved since must not
                // be written over. The row's own lock holds off the writes that take no other.
                lock_account(&txn, current.id).await?;
                let held = users::Entity::find_by_id(current.id.0)
                    .one(&txn)
                    .await
                    .store()?
                    .map(|row| row.into_domain(self.columns()))
                    .transpose()?;
                if held.as_ref() != Some(&current) {
                    // Nothing was written: end it, and decide again from what is there now.
                    txn.commit().await.store()?;
                    return Ok(None);
                }
                update_in(&txn, &next, self.columns()).await?;
                if replaced {
                    keys_were_replaced(&txn, ReplicaStore::server_id(self), &next).await?;
                }
                txn.commit().await.store()?;
                changed = true;
            }
        }
        if forked && !admin {
            note_other_keys(self.writer(), &current).await?;
        }
        let held = DeviceRepo::list(self, account.id).await?;
        let wanted: HashSet<DeviceId> = account.devices.iter().map(|d| d.id).collect();
        for device in &held {
            if !wanted.contains(&device.id) {
                DeviceRepo::remove(self, device.id).await?;
                changed = true;
            }
        }
        for registration in account.devices.iter().filter(|_| !admin) {
            if DeviceRepo::get(self, registration.id).await?.is_some() {
                // The home may fill in a second key where none is held for the thumbprint it
                // names, and never replaces one held here.
                if let (Some(jkt), Some(hash)) = (&registration.dpop_jkt, registration.second_key)
                    && self
                        .fill_second_key(registration.id, account.id, jkt, hash)
                        .await?
                {
                    changed = true;
                }
                continue;
            }
            let created_at = from_secs(registration.created_at, "a copied device's creation time")?;
            self.upsert_listed(
                &Device {
                    id: registration.id,
                    user: account.id,
                    name: registration.name.clone(),
                    kind: registration.kind,
                    dpop_jkt: registration.dpop_jkt.clone(),
                    created_at,
                    last_seen_at: created_at,
                    client_features: None,
                    registered_here: false,
                },
                KeyWrite::Set(registration.second_key),
            )
            .await?;
            changed = true;
        }
        Ok(Some(if changed {
            MemberApply::Applied
        } else {
            MemberApply::Unchanged
        }))
    }
}

/// Whether `account` carries other keys than `held` under the same version: two servers each
/// replaced them without hearing of the other.
fn other_keys_at_one_version(held: &User, account: &MemberAccount) -> bool {
    account.key_version == held.key_version
        && !held.public_bundle.is_empty()
        && account.public_bundle != held.public_bundle
}

impl SqlStore {
    /// The items among the versions `which` selects whose versions an answer has use for: the
    /// account's own vault's first, then each space's, by item, until the budget is spent. Only
    /// lengths are read, so nothing is loaded that won't be answered with.
    async fn sibling_sets_to_read(
        &self,
        which: Condition,
        exclude_kinds: &[String],
    ) -> Result<Vec<Uuid>, StoreError> {
        // PostgreSQL's LENGTH is a 32-bit integer and MySQL casts to SIGNED, not BIGINT.
        let size = match self.reader().get_database_backend() {
            DbBackend::MySql => "CAST(COALESCE(LENGTH(ciphertext), 0) AS SIGNED)",
            _ => "CAST(COALESCE(LENGTH(ciphertext), 0) AS BIGINT)",
        };
        let mut query = item_siblings::Entity::find().filter(which);
        if !exclude_kinds.is_empty() {
            query = query.filter(item_siblings::Column::Kind.is_not_in(exclude_kinds.to_vec()));
        }
        let rows: Vec<(i16, Uuid, i64)> = query
            .select_only()
            .column(item_siblings::Column::OwnerType)
            .column(item_siblings::Column::ItemId)
            .column_as(Expr::cust(size), "bytes")
            // A vault of an account sorts before every space, as the answer lists them.
            .order_by_asc(item_siblings::Column::OwnerType)
            .order_by_asc(item_siblings::Column::OwnerId)
            .order_by_asc(item_siblings::Column::ItemId)
            .into_tuple()
            .all(self.reader())
            .await
            .store()?;
        let mut sets: Vec<(Uuid, usize, u64)> = Vec::new();
        for (_, item, bytes) in rows {
            let bytes = u64::try_from(bytes).unwrap_or(0);
            match sets.last_mut() {
                Some((last, count, total)) if *last == item => {
                    *count += 1;
                    *total = total.saturating_add(bytes);
                }
                _ => sets.push((item, 1, bytes)),
            }
        }
        let (mut read, mut versions, mut total) = (Vec::new(), 0usize, 0u64);
        for (item, count, bytes) in sets {
            // The answer lists no set of more versions than that.
            if count > siblings::MAX_SIBLINGS {
                continue;
            }
            // A set no answer can hold is passed over, and spends none of the budget.
            if !sibling_set_fits_an_answer(bytes) {
                continue;
            }
            if !read.is_empty()
                && (versions + count > SIBLING_READ_VERSIONS
                    || total.saturating_add(bytes) > SIBLING_READ_BYTES)
            {
                continue;
            }
            versions += count;
            total = total.saturating_add(bytes);
            read.push(item);
        }
        Ok(read)
    }
}

/// Whether `member` could edit in `collection` when they made a change at `made_secs`.
pub(super) fn may_edit(
    state: &SpaceState,
    member: &Member,
    collection: CollectionId,
    made_secs: u64,
) -> bool {
    let edits = || {
        state
            .access(member.user, collection)
            .is_some_and(|a| a.edit)
    };
    match member.state {
        MemberState::Confirmed => edits(),
        // Taken out since: what they signed before is theirs, and only where they could edit
        // (their grants stay with the row) and only up to when they were taken out.
        MemberState::Revoked => {
            member.revoked_at.is_some_and(|at| {
                let until = u64::try_from(at.unix_timestamp())
                    .unwrap_or(0)
                    .saturating_add(kemlock_federation::extra::WRITE_SKEW_SECS);
                made_secs <= until
            }) && edits()
        }
        _ => false,
    }
}

/// Puts the keys of `held` back into `next` when `next` carries an older key version, or other
/// keys at the same one: what an account's key version names changes only with a higher one.
fn keep_held_keys(next: &mut User, held: &User) {
    let same_keys = held.public_bundle.is_empty() || next.public_bundle == held.public_bundle;
    if next.key_version > held.key_version || (next.key_version == held.key_version && same_keys) {
        return;
    }
    next.kdf.clone_from(&held.kdf);
    next.opaque_record.clone_from(&held.opaque_record);
    next.wrapped_root_key.clone_from(&held.wrapped_root_key);
    next.public_bundle.clone_from(&held.public_bundle);
    next.bundle_signature.clone_from(&held.bundle_signature);
    next.sealed_private_keys
        .clone_from(&held.sealed_private_keys);
    next.key_version = held.key_version;
}

/// Notes for the admin that the home of `user`'s vault holds other keys than this server under
/// the same version, so the ones held here stay until a higher version arrives. Once for each
/// version held, however often the home says it.
/// Records `action` about `target` for the admin, unless it was recorded before.
pub(super) async fn note_once(
    db: &impl ConnectionTrait,
    action: &'static str,
    target: String,
) -> Result<(), StoreError> {
    let noted = events::Entity::find()
        .filter(events::Column::Action.eq(action))
        .filter(events::Column::Target.eq(target.as_str()))
        .count(db)
        .await
        .store()?;
    if noted > 0 {
        return Ok(());
    }
    events::Entity::insert(events::active_with_ip(
        Event {
            actor: None,
            device: None,
            action,
            target: Some(target),
            at: OffsetDateTime::now_utc(),
        },
        None,
    ))
    .exec(db)
    .await
    .store()?;
    Ok(())
}

async fn note_other_keys(db: &impl ConnectionTrait, user: &User) -> Result<(), StoreError> {
    const ACTION: &str = "federation.account_keys_differ";
    let target = user.id.0.to_string();
    let began = account_bundles::Entity::find_by_id((user.id.0, i64::from(user.key_version)))
        .one(db)
        .await
        .store()?
        .map(|row| row.recorded_at);
    let noted = events::Entity::find()
        .filter(events::Column::Action.eq(ACTION))
        .filter(events::Column::Target.eq(target.as_str()))
        .filter(events::Column::At.gte(began.unwrap_or(OffsetDateTime::UNIX_EPOCH)))
        .count(db)
        .await
        .store()?;
    if noted > 0 {
        return Ok(());
    }
    tracing::warn!(user = %user.id.0, "a copied account has other keys under the version held here");
    events::Entity::insert(events::active_with_ip(
        Event {
            actor: None,
            device: None,
            action: ACTION,
            target: Some(target),
            at: OffsetDateTime::now_utc(),
        },
        None,
    ))
    .exec(db)
    .await
    .store()?;
    Ok(())
}

/// What follows here once the keys of `user`, as stored now, were replaced at another server.
async fn keys_were_replaced(
    txn: &DatabaseTransaction,
    me: ServerId,
    user: &User,
) -> Result<(), StoreError> {
    drop_replaced_access(txn, user.id).await?;
    // When the keys held began here, should the record not say: what is under older ones has a
    // time to go from.
    account_bundles::record(
        txn,
        user.id.0,
        i64::from(user.key_version),
        &user.public_bundle,
        &user.bundle_signature,
        OffsetDateTime::now_utc(),
    )
    .await?;
    settle_unkept(txn, me, user.id, user.key_version).await
}

/// Deletes what this server kept that opens the root key `user` has just replaced on another
/// server: its own wraps of it (passkeys, Recovery Kit, device copies, emergency and recovery
/// boxes, a pending change of address, an answered approval) and what an unfinished rotation left
/// here. Ends every session of the account here too: whoever held one signs in again. A
/// rotation's own server does the same in the install.
async fn drop_replaced_access(db: &impl ConnectionTrait, user: UserId) -> Result<(), StoreError> {
    refresh_tokens::Entity::delete_many()
        .filter(refresh_tokens::Column::UserId.eq(user.0))
        .exec(db)
        .await
        .store()?;
    users::Entity::update_many()
        .set(users::ActiveModel {
            security_stamp: Set(Uuid::new_v4()),
            // The Secret Key copy is sealed to the keys that were replaced.
            sealed_secret_key: Set(None),
            sealed_secret_key_version: Set(None),
            ..Default::default()
        })
        .filter(users::Column::Id.eq(user.0))
        .exec(db)
        .await
        .store()?;
    let device_ids: Vec<Uuid> = devices::Entity::find()
        .filter(devices::Column::UserId.eq(user.0))
        .select_only()
        .column(devices::Column::Id)
        .into_tuple()
        .all(db)
        .await
        .store()?;
    if !device_ids.is_empty() {
        device_key_copies::Entity::delete_many()
            .filter(device_key_copies::Column::DeviceId.is_in(device_ids))
            .exec(db)
            .await
            .store()?;
    }
    recovery_kits::Entity::delete_many()
        .filter(recovery_kits::Column::UserId.eq(user.0))
        .exec(db)
        .await
        .store()?;
    passkeys::Entity::update_many()
        .set(passkeys::ActiveModel {
            prf_wrapped_key: Set(None),
            prf_key_version: Set(None),
            prf_wrap_version: Set(None),
            ..Default::default()
        })
        .filter(passkeys::Column::UserId.eq(user.0))
        .exec(db)
        .await
        .store()?;
    // Grants the account made, and grants that name it as the contact: both hold a box the old
    // keys open, and both wait to be confirmed again.
    let held = Condition::all()
        .add(
            Condition::any()
                .add(emergency_access::Column::GrantorId.eq(user.0))
                .add(emergency_access::Column::GranteeId.eq(user.0)),
        )
        .add(emergency_access::Column::SealedKey.is_not_null());
    let grants: Vec<(Uuid, Uuid)> = emergency_access::Entity::find()
        .filter(held.clone())
        .select_only()
        .column(emergency_access::Column::Id)
        .column(emergency_access::Column::GrantorId)
        .into_tuple()
        .all(db)
        .await
        .store()?;
    let now = OffsetDateTime::now_utc();
    emergency_access::Entity::update_many()
        .set(emergency_access::ActiveModel {
            sealed_key: Set(None),
            state: Set(EmergencyState::Accepted.as_str().to_owned()),
            recovery_initiated_at: Set(None),
            updated_at: Set(crate::convert::utc(now)),
            ..Default::default()
        })
        .filter(held)
        .exec(db)
        .await
        .store()?;
    // Whoever made the grant is the one to confirm it again: their event log says so.
    for (grant, grantor) in grants {
        events::Entity::insert(events::active_with_ip(
            Event {
                actor: Some(UserId(grantor)),
                device: None,
                action: "emergency.confirm_again",
                target: Some(grant.to_string()),
                at: now,
            },
            None,
        ))
        .exec(db)
        .await
        .store()?;
    }
    space_recovery::Entity::delete_many()
        .filter(space_recovery::Column::UserId.eq(user.0))
        .exec(db)
        .await
        .store()?;
    email_changes::Entity::delete_many()
        .filter(email_changes::Column::UserId.eq(user.0))
        .exec(db)
        .await
        .store()?;
    auth_requests::Entity::delete_many()
        .filter(auth_requests::Column::UserId.eq(user.0))
        .filter(auth_requests::Column::SealedKey.is_not_null())
        .exec(db)
        .await
        .store()?;
    rotation_previous_keys::Entity::delete_many()
        .filter(rotation_previous_keys::Column::UserId.eq(user.0))
        .exec(db)
        .await
        .store()?;
    rotation_staged_items::Entity::delete_many()
        .filter(rotation_staged_items::Column::UserId.eq(user.0))
        .exec(db)
        .await
        .store()?;
    Ok(())
}

/// Adds `addresses` to the ones this server's admin trusts for `peer`.
pub(super) async fn trust_addresses_in(
    db: &impl ConnectionTrait,
    peer: ServerId,
    addresses: &[String],
) -> Result<(), StoreError> {
    for address in addresses {
        let address = address.trim();
        // The column is a key, so it has a length; a longer address is never trusted.
        if address.is_empty() || address.len() > 512 {
            continue;
        }
        let inserted =
            peer_trusted_addresses::Entity::insert(peer_trusted_addresses::ActiveModel {
                peer: Set(peer.0),
                address: Set(address.to_owned()),
            })
            // Already trusted: a failed insert would end a PostgreSQL transaction.
            .on_conflict(
                OnConflict::columns([
                    peer_trusted_addresses::Column::Peer,
                    peer_trusted_addresses::Column::Address,
                ])
                .do_nothing_on([
                    peer_trusted_addresses::Column::Peer,
                    peer_trusted_addresses::Column::Address,
                ])
                .to_owned(),
            )
            .exec(db)
            .await;
        match inserted {
            Ok(_) | Err(sea_orm::DbErr::RecordNotInserted) => {}
            Err(err) => return Err(map_db(err)),
        }
    }
    Ok(())
}

/// Replaces what a peer says of itself.
pub(super) async fn update_descriptor_in(
    db: &impl ConnectionTrait,
    peer: ServerId,
    operator: &str,
    addresses: &[String],
    suites: &[String],
) -> Result<(), StoreError> {
    peers::Entity::update_many()
        .col_expr(
            peers::Column::Operator,
            Expr::value(operator.chars().take(128).collect::<String>()),
        )
        .col_expr(peers::Column::Addresses, Expr::value(addresses.join("\n")))
        .col_expr(peers::Column::Suites, Expr::value(suites.join("\n")))
        .filter(peers::Column::Id.eq(peer.0))
        .exec(db)
        .await
        .store()?;
    Ok(())
}

/// Adds or replaces the offer of a vault.
async fn write_offer(db: &impl ConnectionTrait, offer: &StoredOffer) -> Result<(), StoreError> {
    let row = vault_offers::active(offer)?;
    let (owner_type, owner_id) = owner_parts(offer.vault);
    let exists = vault_offers::Entity::find_by_id((owner_type, owner_id))
        .one(db)
        .await
        .store()?
        .is_some();
    if exists {
        vault_offers::Entity::update_many()
            .set(vault_offers::ActiveModel {
                owner_type: NotSet,
                owner_id: NotSet,
                ..row
            })
            .filter(vault_offers::Column::OwnerType.eq(owner_type))
            .filter(vault_offers::Column::OwnerId.eq(owner_id))
            .exec(db)
            .await
            .store()?;
    } else {
        vault_offers::Entity::insert(row).exec(db).await.store()?;
    }
    Ok(())
}

impl FedAdminRepo for SqlStore {
    async fn no_way_in(&self, user: UserId) -> Result<bool, StoreError> {
        // An account that isn't here at all has no way in either.
        let Some(account) = UserRepo::by_id(self, user).await? else {
            return Ok(true);
        };
        if account.opaque_record.is_some() {
            return Ok(false);
        }
        let linked = identities::Entity::find()
            .filter(identities::Column::UserId.eq(user.0))
            .all(self.reader())
            .await
            .store()?;
        // A copy's devices sign in by their keys once it is promoted; an account that began here
        // admits only the ones that registered here, and none once single sign-on is linked
        // (`may_sign_in_by_key`).
        let copy = MemberStore::is_replica_account(self, user).await?;
        let device = devices::Entity::find()
            .filter(devices::Column::UserId.eq(user.0))
            .all(self.reader())
            .await
            .store()?
            .into_iter()
            .any(|row| {
                row.dpop_jkt.is_some()
                    && (copy || (linked.is_empty() && row.registered_jkt == row.dpop_jkt))
            });
        if device {
            return Ok(false);
        }
        let passkey = passkeys::Entity::find()
            .filter(passkeys::Column::UserId.eq(user.0))
            .one(self.reader())
            .await
            .store()?;
        if passkey.is_some() {
            return Ok(false);
        }
        // A link lets nobody in unless its provider is the one set up, and the sign-in page
        // offers it for this address.
        let Some(provider) = SsoSettingsRepo::sso_settings(self).await? else {
            return Ok(true);
        };
        if !linked.iter().any(|link| provider.is_issuer(&link.issuer)) {
            return Ok(true);
        }
        let offered = SignInMethods {
            repos: self.clone(),
        }
        .offers_sso(account.email.as_str())
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(!offered)
    }

    async fn trusted_addresses(&self, peer: ServerId) -> Result<Vec<String>, StoreError> {
        Ok(peer_trusted_addresses::Entity::find()
            .filter(peer_trusted_addresses::Column::Peer.eq(peer.0))
            .order_by_asc(peer_trusted_addresses::Column::Address)
            .all(self.reader())
            .await
            .store()?
            .into_iter()
            .map(|row| row.address)
            .collect())
    }

    async fn pin_pairing(
        &self,
        peer: &Peer,
        trusted: Option<&str>,
        acknowledgement: Option<&Acknowledgement>,
    ) -> Result<(), StoreError> {
        let txn = self.writer().begin().await.store()?;
        let outcome = async {
            replace_peer_in(&txn, peer).await?;
            // The column is a key, so it has a length; a longer address is never trusted.
            if let Some(address) = trusted
                .map(str::trim)
                .filter(|a| !a.is_empty() && a.len() <= 512)
            {
                let held = peer_trusted_addresses::Entity::find()
                    .filter(peer_trusted_addresses::Column::Peer.eq(peer.id.0))
                    .filter(peer_trusted_addresses::Column::Address.eq(address))
                    .one(&txn)
                    .await
                    .store()?;
                if held.is_none() {
                    peer_trusted_addresses::Entity::insert(peer_trusted_addresses::ActiveModel {
                        peer: Set(peer.id.0),
                        address: Set(address.to_owned()),
                    })
                    .exec(&txn)
                    .await
                    .store()?;
                }
            }
            if let Some(ack) = acknowledgement {
                peer_acknowledgements::Entity::insert(peer_acknowledgements::active(
                    peer.id.0, ack,
                )?)
                .exec(&txn)
                .await
                .store()?;
            }
            Ok::<(), StoreError>(())
        }
        .await;
        match outcome {
            Ok(()) => txn.commit().await.store(),
            Err(err) => {
                if let Err(rollback) = txn.rollback().await {
                    tracing::warn!(%rollback, "rollback after a failed pairing write failed");
                }
                Err(err)
            }
        }
    }

    async fn trust_addresses(
        &self,
        peer: ServerId,
        addresses: &[String],
    ) -> Result<(), StoreError> {
        trust_addresses_in(self.writer(), peer, addresses).await
    }

    async fn promotion_mode(&self) -> Result<PromotionMode, StoreError> {
        // The server's layered value (environment, `kemlock.toml`, saved) when it gave one.
        if let Some(value) = self.overlaid_setting("federation_promotion") {
            return Ok(PromotionMode::parse(&value));
        }
        // The environment, then what the console saved, then `hold`: anything but `auto` holds.
        if let Ok(value) = std::env::var(PROMOTION_ENV)
            && !value.trim().is_empty()
        {
            return Ok(PromotionMode::parse(&value));
        }
        let saved = settings::Entity::find_by_id(PROMOTION_SETTING.to_owned())
            .one(self.reader())
            .await
            .store()?;
        Ok(saved.map_or(PromotionMode::Hold, |row| PromotionMode::parse(&row.value)))
    }

    async fn update_peer_descriptor(
        &self,
        peer: ServerId,
        operator: &str,
        addresses: &[String],
        suites: &[String],
    ) -> Result<(), StoreError> {
        update_descriptor_in(self.writer(), peer, operator, addresses, suites).await
    }

    async fn put_acknowledgement(
        &self,
        peer: ServerId,
        ack: &Acknowledgement,
    ) -> Result<(), StoreError> {
        let conflict = OnConflict::column(peer_acknowledgements::Column::Peer)
            .update_columns([
                peer_acknowledgements::Column::Metadata,
                peer_acknowledgements::Column::Deletion,
                peer_acknowledgements::Column::CrossBorder,
                peer_acknowledgements::Column::AcknowledgedBy,
                peer_acknowledgements::Column::AcknowledgedAt,
            ])
            .to_owned();
        let inserted =
            peer_acknowledgements::Entity::insert(peer_acknowledgements::active(peer.0, ack)?)
                .on_conflict(conflict)
                .exec(self.writer())
                .await;
        match inserted {
            Ok(_) | Err(sea_orm::DbErr::RecordNotInserted) => Ok(()),
            Err(err) => Err(map_db(err)),
        }
    }

    async fn acknowledgement(&self, peer: ServerId) -> Result<Option<Acknowledgement>, StoreError> {
        peer_acknowledgements::Entity::find_by_id(peer.0)
            .one(self.reader())
            .await
            .store()?
            .map(peer_acknowledgements::Model::into_domain)
            .transpose()
    }

    async fn put_offer(&self, offer: &StoredOffer) -> Result<(), StoreError> {
        write_offer(self.writer(), offer).await
    }

    async fn accept_stored_offer(
        &self,
        read: &StoredOffer,
        accepted: &StoredOffer,
        vault: &VaultFederation,
    ) -> Result<OfferWrite, StoreError> {
        let txn = self.writer().begin().await.store()?;
        lock_meta(&txn).await?;
        // The row is held until the commit, so another offer can't slip in behind the check.
        let held = vault_offers::Entity::find_by_id(owner_parts(read.vault))
            .lock_exclusive()
            .one(&txn)
            .await
            .store()?
            .map(vault_offers::Model::into_domain)
            .transpose()?;
        if held.as_ref() != Some(read) {
            return Ok(OfferWrite::Changed);
        }
        let now = vault_federation::Entity::find_by_id(owner_parts(read.vault))
            .lock_exclusive()
            .one(&txn)
            .await
            .store()?
            .map(vault_federation::Model::into_domain)
            .transpose()?;
        if now.as_ref().is_some_and(|now| now.supersedes(vault)) {
            return Ok(OfferWrite::Changed);
        }
        // Asked again under the lock: a space with this id may have been made here since the offer
        // arrived, and accepting would pour the other server's space into it.
        if now.is_none()
            && let Owner::Space(space) = vault.owner
            && (space_row::Entity::find_by_id(space.0)
                .one(&txn)
                .await
                .store()?
                .is_some()
                || chain_records::Entity::find()
                    .filter(chain_records::Column::SpaceId.eq(space.0))
                    .one(&txn)
                    .await
                    .store()?
                    .is_some())
        {
            return Ok(OfferWrite::HeldHere);
        }
        // Read under the lock: the account may have been kept since the offer was read. Accepting
        // would hand an account this server speaks for to whoever offered it.
        if let Owner::User(user) = vault.owner
            && let Some(copy) = replicated_accounts::Entity::find_by_id(user.0)
                .one(&txn)
                .await
                .store()?
        {
            let speaks = match &now {
                Some(now) if now.policy == Policy::Federated => now.home,
                _ => ServerId(copy.home),
            };
            if speaks == ReplicaStore::server_id(self) {
                return Ok(OfferWrite::SpokenForHere);
            }
        }
        // A local account that took the id after the offer came in: accepting would put the
        // offered vault's items where this server serves that account. An account that began
        // here and moved away still has its federation row, and a copy has its replica row.
        if let Owner::User(user) = vault.owner
            && users::Entity::find_by_id(user.0)
                .one(&txn)
                .await
                .store()?
                .is_some()
            && replicated_accounts::Entity::find_by_id(user.0)
                .one(&txn)
                .await
                .store()?
                .is_none()
            && now.is_none()
        {
            return Ok(OfferWrite::SpokenForHere);
        }
        write_vault(&txn, vault).await?;
        write_offer(&txn, accepted).await?;
        // The admin accepting a person's own vault lets a copy they erased come back.
        if let Owner::User(user) = vault.owner {
            erased_accounts::Entity::delete_many()
                .filter(erased_accounts::Column::UserId.eq(user.0))
                .filter(erased_accounts::Column::Returnable.eq(true))
                .exec(&txn)
                .await
                .store()?;
        }
        txn.commit().await.store()?;
        Ok(OfferWrite::Written)
    }

    async fn offer(&self, vault: Owner) -> Result<Option<StoredOffer>, StoreError> {
        let (owner_type, owner_id) = owner_parts(vault);
        vault_offers::Entity::find_by_id((owner_type, owner_id))
            .one(self.reader())
            .await
            .store()?
            .map(vault_offers::Model::into_domain)
            .transpose()
    }

    async fn delete_offer(&self, vault: Owner) -> Result<(), StoreError> {
        vault_offers::Entity::delete_by_id(owner_parts(vault))
            .exec(self.writer())
            .await
            .store()?;
        Ok(())
    }

    async fn list_offers(&self) -> Result<Vec<StoredOffer>, StoreError> {
        vault_offers::Entity::find()
            .order_by_asc(vault_offers::Column::ReceivedAt)
            .order_by_asc(vault_offers::Column::OwnerId)
            .all(self.reader())
            .await
            .store()?
            .into_iter()
            .map(vault_offers::Model::into_domain)
            .collect()
    }

    async fn owns_vault(&self, vault: Owner) -> Result<bool, StoreError> {
        match vault {
            Owner::User(user) => {
                if UserRepo::by_id(self, user).await?.is_none() {
                    return Ok(false);
                }
                Ok(!self.is_foreign_copy(user).await?)
            }
            Owner::Space(space) => Ok(SpaceRepo::load(self, space).await?.is_some()),
        }
    }

    async fn siblings_of_owners(&self, owners: &[Owner]) -> Result<Vec<Item>, StoreError> {
        self.siblings_of_owners_except(owners, &[]).await
    }

    async fn siblings_of_owners_except(
        &self,
        owners: &[Owner],
        exclude_kinds: &[String],
    ) -> Result<Vec<Item>, StoreError> {
        if owners.is_empty() {
            return Ok(Vec::new());
        }
        let mut any = Condition::any();
        for owner in owners {
            let (owner_type, owner_id) = owner_parts(*owner);
            any = any.add(
                Condition::all()
                    .add(item_siblings::Column::OwnerType.eq(owner_type))
                    .add(item_siblings::Column::OwnerId.eq(owner_id)),
            );
        }
        let items = self
            .sibling_sets_to_read(any.clone(), exclude_kinds)
            .await?;
        let mut versions = Vec::new();
        for chunk in items.chunks(SIBLING_ITEMS_AT_ONCE) {
            let mut query = item_siblings::Entity::find()
                .filter(any.clone())
                .filter(item_siblings::Column::ItemId.is_in(chunk.iter().copied()));
            if !exclude_kinds.is_empty() {
                query = query.filter(item_siblings::Column::Kind.is_not_in(exclude_kinds.to_vec()));
            }
            let rows = query
                .order_by_asc(item_siblings::Column::ItemId)
                .order_by_asc(item_siblings::Column::Origin)
                .order_by_asc(item_siblings::Column::Seq)
                .all(self.reader())
                .await
                .store()?;
            for row in rows {
                versions.push(row.into_item()?);
            }
        }
        Ok(versions)
    }

    async fn items_with_siblings(&self, owner: Owner) -> Result<Vec<ItemId>, StoreError> {
        let (owner_type, owner_id) = owner_parts(owner);
        let ids: Vec<Uuid> = item_siblings::Entity::find()
            .select_only()
            .column(item_siblings::Column::ItemId)
            .filter(item_siblings::Column::OwnerType.eq(owner_type))
            .filter(item_siblings::Column::OwnerId.eq(owner_id))
            .group_by(item_siblings::Column::ItemId)
            .into_tuple::<Uuid>()
            .all(self.reader())
            .await
            .store()?;
        Ok(ids.into_iter().map(ItemId).collect())
    }

    async fn local_vaults(&self) -> Result<Vec<VaultInfo>, StoreError> {
        self.insight_local_vaults().await
    }

    async fn vault_info(&self, vault: Owner) -> Result<Option<VaultInfo>, StoreError> {
        self.insight_vault_info(vault).await
    }

    async fn newest_change_from(
        &self,
        vault: Owner,
        origin: ServerId,
    ) -> Result<Option<u64>, StoreError> {
        self.insight_newest_change(vault, origin).await
    }

    async fn put_peer_security(&self, record: &PeerSecurityRecord) -> Result<(), StoreError> {
        self.insight_put_security(record).await
    }

    async fn peer_security(
        &self,
        peer: ServerId,
    ) -> Result<Option<PeerSecurityRecord>, StoreError> {
        self.insight_security(peer).await
    }

    async fn put_mismatch(&self, record: &MismatchRecord) -> Result<(), StoreError> {
        self.insight_put_mismatch(record).await
    }

    async fn mismatch(&self, peer: ServerId) -> Result<Option<MismatchRecord>, StoreError> {
        self.insight_mismatch(peer).await
    }
}

/// When each past bundle of a copied account began, with when the current one did: a version began
/// when the one before it ended (the first, when the account was made).
fn past_bundle_starts(account: &MemberAccount) -> Result<Vec<OffsetDateTime>, StoreError> {
    let mut began = account.created_at;
    let mut starts = Vec::with_capacity(account.past_bundles.len() + 1);
    for past in &account.past_bundles {
        starts.push(from_secs(began, "a past bundle's start")?);
        began = past.superseded_at;
    }
    if !account.past_bundles.is_empty() {
        starts.push(from_secs(began, "a bundle's start")?);
    }
    Ok(starts)
}

/// What the account signed under its earlier keys is checked against these, and not after the home
/// says it replaced them: each is kept as of when it began (`starts`, from
/// [`past_bundle_starts`]), and the current one too.
async fn record_past_bundles<C: ConnectionTrait>(
    conn: &C,
    account: &MemberAccount,
    starts: Vec<OffsetDateTime>,
) -> Result<(), StoreError> {
    for (past, start) in account.past_bundles.iter().zip(&starts) {
        crate::tables::account_bundles::record(
            conn,
            account.id.0,
            i64::from(past.key_version),
            &past.public_bundle,
            &past.bundle_signature,
            *start,
        )
        .await?;
    }
    if let Some(start) = starts.get(account.past_bundles.len()) {
        crate::tables::account_bundles::set_recorded_at(
            conn,
            account.id.0,
            i64::from(account.key_version),
            *start,
        )
        .await?;
    }
    Ok(())
}

/// The user an account copy describes, given the account it replaces (if any).
fn user_of(account: &MemberAccount, existing: Option<&User>) -> Result<User, StoreError> {
    Ok(User {
        id: account.id,
        email: Email::parse(&account.email).map_err(|_| corrupt("a copied account's email"))?,
        name: account.name.clone(),
        // A copy is never an admin here: roles are this server's own.
        role: Role::User,
        kdf: account.kdf.clone(),
        // No password secret is shared: the copy signs in with its device keys.
        opaque_record: None,
        wrapped_root_key: account.wrapped_root_key.clone(),
        public_bundle: account.public_bundle.clone(),
        bundle_signature: account.bundle_signature.clone(),
        sealed_private_keys: account.sealed_private_keys.clone(),
        key_version: account.key_version,
        security_stamp: existing.map_or_else(Uuid::new_v4, |u| u.security_stamp),
        created_at: from_secs(account.created_at, "a copied account's creation time")?,
        updated_at: from_secs(account.updated_at, "a copied account's update time")?,
    })
}

async fn account_erased<C: sea_orm::ConnectionTrait>(
    db: &C,
    user: UserId,
) -> Result<Option<erased_accounts::Model>, StoreError> {
    erased_accounts::Entity::find_by_id(user.0)
        .one(db)
        .await
        .store()
}

/// Logs the first record dropped for an erased account, and no other, with nothing that says
/// whose it was.
async fn report_dropped(
    db: &sea_orm::DatabaseConnection,
    mark: &erased_accounts::Model,
) -> Result<(), StoreError> {
    if mark.reported {
        return Ok(());
    }
    let first = erased_accounts::Entity::update_many()
        .col_expr(erased_accounts::Column::Reported, Expr::value(true))
        .filter(erased_accounts::Column::UserId.eq(mark.user_id))
        .filter(erased_accounts::Column::Reported.eq(false))
        .exec(db)
        .await
        .store()?
        .rows_affected
        == 1;
    if first && mark.returnable {
        tracing::warn!(
            "a record of a copied account an admin erased here was dropped: accepting that person's own vault from their server again brings the copy back"
        );
    } else if first {
        tracing::warn!("a record of an account erased here was dropped");
    }
    Ok(())
}

impl SqlStore {
    /// Whether every server that now publishes a `member-account` of `user`, as the home of a
    /// vault held here that has the person in it, lists `device` with thumbprint `jkt`.
    ///
    /// One server's lists are joined over its vaults first. Two servers that both claim the
    /// account and do not list the same device are told to the admin once.
    pub async fn device_listed_by_every_home(
        &self,
        user: UserId,
        device: DeviceId,
        jkt: &str,
    ) -> Result<bool, StoreError> {
        use kemlock_federation::home::Policy;
        use kemlock_federation::members::{self, MemberAccount};
        use kemlock_federation::ports::{HomeStatus, VaultRepo};
        use kemlock_federation::spaces::{KIND_MEMBER, SpaceRecord};
        use std::collections::BTreeMap;

        let vaults = VaultRepo::list_vaults(self).await?;
        let mut by_home: BTreeMap<ServerId, Vec<members::MemberDevice>> = BTreeMap::new();
        for settings in vaults {
            if settings.policy != Policy::Federated {
                continue;
            }
            let records = VaultRepo::home_records(self, settings.owner, 0, u32::MAX).await?;
            let belongs = match settings.owner {
                Owner::User(owner) => owner == user,
                Owner::Space(space) => {
                    records.iter().rev().find_map(|stored| {
                        if stored.status != HomeStatus::Applied
                            || stored.record.signer != settings.home
                            || stored.record.kind != KIND_MEMBER
                        {
                            return None;
                        }
                        match SpaceRecord::from_record(
                            space,
                            &stored.record.kind,
                            &stored.record.payload,
                        ) {
                            Ok(Some(SpaceRecord::Member(m))) if m.user == user => {
                                Some(m.state == MemberState::Confirmed)
                            }
                            Ok(Some(SpaceRecord::MemberGone(id))) if id == user => Some(false),
                            _ => None,
                        }
                    }) == Some(true)
                }
            };
            if !belongs {
                continue;
            }
            let Some(stored) = records.iter().rev().find(|stored| {
                stored.status == HomeStatus::Applied
                    && stored.record.signer == settings.home
                    && stored.record.kind == members::KIND
                    && MemberAccount::from_payload(&stored.record.payload)
                        .ok()
                        .is_some_and(|account| account.id == user)
            }) else {
                continue;
            };
            let Ok(account) = MemberAccount::from_payload(&stored.record.payload) else {
                continue;
            };
            by_home
                .entry(settings.home)
                .or_default()
                .extend(account.devices);
        }
        if by_home.len() < 2 {
            return Ok(true);
        }
        let lists: Vec<(ServerId, bool)> = by_home
            .iter()
            .map(|(home, devices)| {
                let listed = devices
                    .iter()
                    .any(|d| d.id == device && d.dpop_jkt.as_deref() == Some(jkt));
                (*home, listed)
            })
            .collect();
        if lists.iter().all(|(_, listed)| *listed) {
            return Ok(true);
        }
        let names: Vec<String> = lists.iter().map(|(home, _)| home.0.to_string()).collect();
        note_once(
            self.writer(),
            "federation.account_homes_differ",
            format!("{}:{}", user.0, names.join(",")),
        )
        .await?;
        Ok(false)
    }
}

/// Whether the space's chain holds a bundle for `user`. A personal vault has no chain.
async fn chain_holds_member_bundle(
    store: &SqlStore,
    vault: Owner,
    user: UserId,
) -> Result<bool, StoreError> {
    let Owner::Space(space) = vault else {
        return Ok(false);
    };
    Ok(
        kemlock_app::spaces::SpaceChainRepo::chain_state(store, space)
            .await?
            .is_some_and(|(_, state)| {
                state
                    .members
                    .get(user.0.as_bytes())
                    .is_some_and(|m| m.bundle.is_some())
            }),
    )
}

/// The bundle the chain holds for `user` at `key_version`.
///
/// `None` when the space has no chain or the member has no bundle there, so the copy may still
/// answer. `Some(None)` when the chain holds the member and not that version: the copy is not
/// asked. `Some(Some(bytes))` is the chain's bundle, current or past.
async fn chain_bundle_at(
    store: &SqlStore,
    vault: Owner,
    user: UserId,
    key_version: u32,
) -> Result<Option<Option<Vec<u8>>>, StoreError> {
    let Owner::Space(space) = vault else {
        return Ok(None);
    };
    let Some((_, state)) = kemlock_app::spaces::SpaceChainRepo::chain_state(store, space).await?
    else {
        return Ok(None);
    };
    let Some(current) = state
        .members
        .get(user.0.as_bytes())
        .and_then(|m| m.bundle.as_ref())
    else {
        return Ok(None);
    };
    if current.key_version == key_version {
        return Ok(Some(Some(current.to_bytes())));
    }
    let want = *user.0.as_bytes();
    let records = kemlock_app::spaces::SpaceChainRepo::chain_records(store, space, 0).await?;
    let mut found = None;
    for row in records {
        let Ok(record) = kemlock_crypto::space_chain::Record::parse(&row.entry) else {
            continue;
        };
        let bytes = match &record.body {
            kemlock_crypto::space_chain::Body::Create { bundle, member, .. } if *member == want => {
                Some(bundle)
            }
            kemlock_crypto::space_chain::Body::Confirm { bundle, member, .. }
                if *member == want =>
            {
                Some(bundle)
            }
            kemlock_crypto::space_chain::Body::Rekey { bundle, .. } if record.by == want => {
                Some(bundle)
            }
            _ => None,
        };
        if let Some(bytes) = bytes
            && kemlock_crypto::bundle::Bundle::from_bytes(bytes)
                .ok()
                .is_some_and(|bundle| bundle.key_version == key_version)
        {
            found = Some(bytes.clone());
        }
    }
    Ok(Some(found))
}

/// When the chain replaced `user`'s bundle at `key_version`, Unix seconds. `None` when that
/// version is the chain's current one, or the chain never held it.
async fn chain_retired_at(
    store: &SqlStore,
    vault: Owner,
    user: UserId,
    key_version: u32,
) -> Result<Option<i64>, StoreError> {
    let Owner::Space(space) = vault else {
        return Ok(None);
    };
    if !chain_holds_member_bundle(store, vault, user).await? {
        return Ok(None);
    }
    let want = *user.0.as_bytes();
    let records = kemlock_app::spaces::SpaceChainRepo::chain_records(store, space, 0).await?;
    let mut held: Option<u32> = None;
    let mut retired = None;
    for row in records {
        let Ok(record) = kemlock_crypto::space_chain::Record::parse(&row.entry) else {
            continue;
        };
        let bytes = match &record.body {
            kemlock_crypto::space_chain::Body::Create { bundle, member, .. } if *member == want => {
                Some(bundle)
            }
            kemlock_crypto::space_chain::Body::Confirm { bundle, member, .. }
                if *member == want =>
            {
                Some(bundle)
            }
            kemlock_crypto::space_chain::Body::Rekey { bundle, .. } if record.by == want => {
                Some(bundle)
            }
            _ => None,
        };
        let Some(bytes) = bytes else {
            continue;
        };
        let Ok(bundle) = kemlock_crypto::bundle::Bundle::from_bytes(bytes) else {
            continue;
        };
        if held == Some(key_version) && bundle.key_version != key_version {
            retired = i64::try_from(record.at).ok();
        }
        held = Some(bundle.key_version);
    }
    if held == Some(key_version) {
        return Ok(None);
    }
    Ok(retired)
}

impl MemberStore for SqlStore {
    async fn latest_manifest(&self, vault: Owner) -> Result<Option<SignedManifest>, StoreError> {
        ManifestRepo::manifest(self, vault).await
    }

    async fn signer_bundle(&self, user: UserId) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(UserRepo::by_id(self, user)
            .await?
            .map(|account| account.public_bundle)
            .filter(|bundle| !bundle.is_empty()))
    }

    async fn keep_manifest(&self, manifest: &SignedManifest) -> Result<bool, StoreError> {
        ManifestRepo::put_manifest(self, manifest).await
    }

    async fn may_sign_manifest(&self, vault: Owner, user: UserId) -> Result<bool, StoreError> {
        match vault {
            Owner::User(owner) => Ok(owner == user && UserRepo::by_id(self, user).await?.is_some()),
            Owner::Space(space) => {
                let Some(state) = SpaceRepo::load(self, space).await? else {
                    return Ok(false);
                };
                let by_chain = SpaceRepo::chain_confirmed_members(self, space).await?;
                Ok(space_manifest_writer(&state, by_chain.as_ref(), user).is_ok())
            }
        }
    }

    async fn item_held_elsewhere(&self, vault: Owner, item: ItemId) -> Result<bool, StoreError> {
        let Some(row) = items::Entity::find_by_id(item.0)
            .one(self.reader())
            .await
            .store()?
        else {
            return Ok(false);
        };
        let held = items::owner_from(row.owner_type, row.owner_id)?;
        Ok(held != vault)
    }

    async fn item_revisions(&self, vault: Owner) -> Result<HashMap<ItemId, u64>, StoreError> {
        let (owner_type, owner_id) = owner_parts(vault);
        let heads: Vec<(Uuid, i64)> = items::Entity::find()
            .select_only()
            .column(items::Column::Id)
            .column(items::Column::Revision)
            .filter(items::Column::OwnerType.eq(owner_type))
            .filter(items::Column::OwnerId.eq(owner_id))
            .into_tuple()
            .all(self.reader())
            .await
            .store()?;
        let siblings: Vec<(Uuid, i64)> = item_siblings::Entity::find()
            .select_only()
            .column(item_siblings::Column::ItemId)
            .column(item_siblings::Column::Revision)
            .filter(item_siblings::Column::OwnerType.eq(owner_type))
            .filter(item_siblings::Column::OwnerId.eq(owner_id))
            .into_tuple()
            .all(self.reader())
            .await
            .store()?;
        let mut revisions: HashMap<ItemId, u64> = HashMap::new();
        for (id, revision) in heads.into_iter().chain(siblings) {
            let revision = from_i64(revision, "revision")?;
            let held = revisions.entry(ItemId(id)).or_default();
            *held = (*held).max(revision);
        }
        Ok(revisions)
    }

    async fn member_ids(&self, vault: Owner) -> Result<Vec<UserId>, StoreError> {
        match vault {
            Owner::User(user) => Ok(UserRepo::by_id(self, user)
                .await?
                .map(|u| vec![u.id])
                .unwrap_or_default()),
            Owner::Space(space) => Ok(SpaceRepo::load(self, space)
                .await?
                .map(|state| {
                    state
                        .members
                        .iter()
                        .filter(|m| m.state == MemberState::Confirmed)
                        .map(|m| m.user)
                        .collect()
                })
                .unwrap_or_default()),
        }
    }

    async fn writer_may_edit(
        &self,
        vault: Owner,
        user: UserId,
        collection: kemlock_domain::spaces::CollectionId,
        made_secs: u64,
    ) -> Result<Option<bool>, StoreError> {
        let Owner::Space(space) = vault else {
            return Ok(Some(false));
        };
        let Some(state) = SpaceRepo::load(self, space).await? else {
            return Ok(None);
        };
        if state.collection(collection).is_none() {
            return Ok(None);
        }
        let Some(member) = state.members.iter().find(|m| m.user == user) else {
            return Ok(Some(false));
        };
        Ok(Some(may_edit(&state, member, collection, made_secs)))
    }

    async fn space_has_collection(
        &self,
        vault: Owner,
        collection: kemlock_domain::spaces::CollectionId,
    ) -> Result<Option<bool>, StoreError> {
        let Owner::Space(space) = vault else {
            return Ok(Some(false));
        };
        let Some(state) = SpaceRepo::load(self, space).await? else {
            return Ok(None);
        };
        if state.collection(collection).is_some() {
            return Ok(Some(true));
        }
        // Another space's collection is a refusal; one nobody here holds yet may still arrive.
        let elsewhere = crate::tables::space_tables::collections::Entity::find_by_id(collection.0)
            .one(self.reader())
            .await
            .store()?
            .is_some();
        Ok(if elsewhere { Some(false) } else { None })
    }

    async fn writer_ids(&self, vault: Owner) -> Result<Vec<UserId>, StoreError> {
        match vault {
            Owner::User(_) => MemberStore::member_ids(self, vault).await,
            // A member who was taken out keeps their row, and what they wrote before is theirs.
            Owner::Space(space) => Ok(SpaceRepo::load(self, space)
                .await?
                .map(|state| {
                    state
                        .members
                        .iter()
                        .filter(|m| {
                            matches!(m.state, MemberState::Confirmed | MemberState::Revoked)
                        })
                        .map(|m| m.user)
                        .collect()
                })
                .unwrap_or_default()),
        }
    }

    async fn writer_bundle_retired_at(
        &self,
        user: UserId,
        key_version: u32,
    ) -> Result<Option<i64>, StoreError> {
        UserRepo::bundle_retired_at(self, user, key_version).await
    }

    async fn writer_bundle_retired_at_in(
        &self,
        vault: Owner,
        user: UserId,
        key_version: u32,
    ) -> Result<Option<i64>, StoreError> {
        if chain_holds_member_bundle(self, vault, user).await? {
            return chain_retired_at(self, vault, user, key_version).await;
        }
        MemberStore::writer_bundle_retired_at(self, user, key_version).await
    }

    async fn writer_bundle(
        &self,
        user: UserId,
        key_version: u32,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(UserRepo::bundle_at(self, user, key_version)
            .await?
            .map(|b| b.public_bundle))
    }

    async fn writer_bundle_in(
        &self,
        vault: Owner,
        user: UserId,
        key_version: u32,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        if let Some(bundle) = chain_bundle_at(self, vault, user, key_version).await? {
            return Ok(bundle);
        }
        MemberStore::writer_bundle(self, user, key_version).await
    }

    async fn member_account(&self, user: UserId) -> Result<Option<MemberAccount>, StoreError> {
        if self.is_foreign_copy(user).await? {
            return Ok(None);
        }
        self.account_as_published(user).await
    }

    async fn copied_account(
        &self,
        user: UserId,
    ) -> Result<Option<(ServerId, MemberAccount)>, StoreError> {
        let me = ReplicaStore::server_id(self);
        // The marker of a copy whose personal vault is federated here names that vault's home.
        let Some(copy) = self.copy_row(user).await?.filter(|copy| copy.home != me.0) else {
            return Ok(None);
        };
        Ok(self
            .account_as_published(user)
            .await?
            .map(|account| (ServerId(copy.home), account)))
    }

    async fn signed_out_devices(
        &self,
        user: UserId,
        limit: usize,
    ) -> Result<Vec<SignedOutDevice>, StoreError> {
        let held: HashSet<DeviceId> = DeviceRepo::list(self, user)
            .await?
            .into_iter()
            .map(|d| d.id)
            .collect();
        // The rows of devices registered again are left out, so that many more are read.
        let read = u64::try_from(limit.saturating_add(held.len())).unwrap_or(u64::MAX);
        Ok(signed_out_devices::Entity::find()
            .filter(signed_out_devices::Column::UserId.eq(user.0))
            .order_by_desc(signed_out_devices::Column::RemovedAt)
            .order_by_desc(signed_out_devices::Column::DeviceId)
            .limit(read)
            .all(self.reader())
            .await
            .store()?
            .into_iter()
            .map(|row| SignedOutDevice {
                id: DeviceId(row.device_id),
                registered_at: row.registered_at,
                jkt: row.jkt,
            })
            .filter(|d| !held.contains(&d.id))
            .take(limit)
            .collect())
    }

    async fn sign_out_copied_devices(
        &self,
        signer: ServerId,
        user: UserId,
        vouched: &[ServerId],
        devices: &[SignedOutDevice],
    ) -> Result<u64, StoreError> {
        let me = ReplicaStore::server_id(self);
        // Only a copy.
        let Some(copy) = self.copy_row(user).await? else {
            return Ok(0);
        };
        // Kept and still waiting for an admin: the server it was kept from may go on signing its
        // devices out, and nothing else. A device signed out there must not go on signing in here.
        if !(copy.home == me.0 && copy.origin == Some(signer.0)) {
            // Not one this server speaks for.
            if copy.home == me.0 {
                return Ok(0);
            }
            // A space's home has no say over an account whose personal vault is federated here.
            // Over any other, only when it speaks for the copy itself, or the space has the word
            // of the server that does.
            let personal = VaultRepo::get_vault(self, Owner::User(user)).await?;
            if personal.is_some_and(|v| v.policy == Policy::Federated)
                || (copy.home != signer.0 && !vouched.contains(&ServerId(copy.home)))
            {
                return Ok(0);
            }
        }
        let mut gone = 0;
        for signed_out in devices {
            // Only the registration named: one made since, or with another key, signed in again.
            // A signer that had already cleared the key (its sessions were ended, say) names none,
            // and that stands for whatever key is held here.
            if DeviceRepo::get(self, signed_out.id)
                .await?
                .is_some_and(|d| {
                    d.user == user
                        && d.created_at.unix_timestamp() == signed_out.registered_at
                        && (signed_out.jkt.is_none() || d.dpop_jkt == signed_out.jkt)
                })
            {
                DeviceRepo::remove_signed_out(self, signed_out.id).await?;
                gone += 1;
            }
        }
        Ok(gone)
    }

    async fn sign_out_unlisted_devices(
        &self,
        origin: ServerId,
        user: UserId,
        listed: &[MemberDevice],
    ) -> Result<u64, StoreError> {
        // Asked of the marker now: allowed or given back since, the account loses nothing here.
        if self.kept_from(user).await? != Some(origin) {
            return Ok(0);
        }
        let held = devices::Entity::find()
            .filter(devices::Column::UserId.eq(user.0))
            // A device that registered here is this server's to judge: `origin` never listed it.
            .filter(devices::Column::RegisteredJkt.is_null())
            .all(self.writer())
            .await
            .store()?;
        let mut gone = 0;
        for device in held {
            let still = listed.iter().any(|said| {
                said.id.0 == device.id
                    && said.created_at == device.created_at.unix_timestamp()
                    && (device.dpop_jkt.is_none() || said.dpop_jkt == device.dpop_jkt)
            });
            if !still {
                DeviceRepo::remove_signed_out(self, DeviceId(device.id)).await?;
                gone += 1;
            }
        }
        Ok(gone)
    }

    async fn member_records_replayed(&self) -> Result<bool, StoreError> {
        Ok(self.setting(RECORDS_REPLAYED_SETTING).await?.is_some())
    }

    async fn mark_member_records_replayed(&self) -> Result<(), StoreError> {
        self.put_setting(RECORDS_REPLAYED_SETTING, "1").await
    }

    async fn apply_member_account(
        &self,
        vault: Owner,
        home: ServerId,
        account: &MemberAccount,
    ) -> Result<MemberApply, StoreError> {
        self.apply_account(vault, home, None, account).await
    }

    async fn apply_inherited_account(
        &self,
        vault: Owner,
        home: ServerId,
        origin: ServerId,
        account: &MemberAccount,
    ) -> Result<MemberApply, StoreError> {
        self.apply_account(vault, home, Some(origin), account).await
    }

    async fn account_home(&self, user: UserId) -> Result<Option<ServerId>, StoreError> {
        self.copy_home(user).await
    }

    async fn kept_from(&self, user: UserId) -> Result<Option<ServerId>, StoreError> {
        let me = ReplicaStore::server_id(self);
        Ok(self
            .copy_row(user)
            .await?
            .filter(|copy| copy.home == me.0)
            .and_then(|copy| copy.origin)
            .map(ServerId))
    }

    async fn device_listed_by_every_home(
        &self,
        user: UserId,
        device: DeviceId,
        jkt: &str,
    ) -> Result<bool, StoreError> {
        SqlStore::device_listed_by_every_home(self, user, device, jkt).await
    }

    async fn is_replica_account(&self, user: UserId) -> Result<bool, StoreError> {
        Ok(replicated_accounts::Entity::find_by_id(user.0)
            .one(self.reader())
            .await
            .store()?
            .is_some())
    }

    async fn became_home(&self, user: UserId) -> Result<bool, StoreError> {
        if self.is_replica_account(user).await? {
            return Ok(self.account_standing(user).await? == AccountStanding::Local);
        }
        // An account that began here has no marker. While another server was its home, the
        // password it was given there left the record here dropped (`follow_home`), so once
        // this server is the home again it has to give one.
        let me = ReplicaStore::server_id(self);
        let Some(vault) = VaultRepo::get_vault(self, Owner::User(user)).await? else {
            return Ok(false);
        };
        if vault.home != me || vault.home_history.iter().all(|(_, was)| *was == me) {
            return Ok(false);
        }
        Ok(UserRepo::by_id(self, user)
            .await?
            .is_some_and(|account| account.opaque_record.is_none()))
    }

    async fn may_sign_in_by_key(
        &self,
        user: UserId,
        device: DeviceId,
        jkt: &str,
    ) -> Result<bool, StoreError> {
        let registered = devices::Entity::find_by_id(device.0)
            .one(self.writer())
            .await
            .store()?
            .is_some_and(|row| row.user_id == user.0 && row.registered_jkt.as_deref() == Some(jkt));
        Ok(registered
            && identities::Entity::find()
                .filter(identities::Column::UserId.eq(user.0))
                .one(self.writer())
                .await
                .store()?
                .is_none())
    }

    async fn account_standing(&self, user: UserId) -> Result<AccountStanding, StoreError> {
        let me = ReplicaStore::server_id(self);
        if let Some(home) = self.copy_home(user).await?
            && home != me
        {
            return Ok(AccountStanding::Copy(home));
        }
        Ok(if UserRepo::by_id(self, user).await?.is_some() {
            AccountStanding::Local
        } else {
            AccountStanding::Unknown
        })
    }
}

impl SqlStore {
    /// The marker of the copy `user`, `None` for an account that began here.
    async fn copy_row(
        &self,
        user: UserId,
    ) -> Result<Option<replicated_accounts::Model>, StoreError> {
        replicated_accounts::Entity::find_by_id(user.0)
            .one(self.writer())
            .await
            .store()
    }

    /// Stores the copy a record of `home` describes. `origin` is set for a record published in
    /// another server's place: it says nothing of an account that began here or of a copy that
    /// follows another server, and is no cause to warn where it doesn't apply.
    async fn apply_account(
        &self,
        vault: Owner,
        home: ServerId,
        origin: Option<ServerId>,
        account: &MemberAccount,
    ) -> Result<MemberApply, StoreError> {
        // Decided again whenever the account or its marker changed while it was being decided.
        for _ in 0..3 {
            if let Some(applied) = self
                .apply_account_as_read(vault, home, origin, account)
                .await?
            {
                return Ok(applied);
            }
        }
        Err(StoreError::Backend(
            "a copied account kept changing while its record was applied".to_owned(),
        ))
    }

    /// One try of [`apply_account`](Self::apply_account): `None`, with nothing written, when the
    /// account or its marker is no longer what the decision was made from once the lock is held.
    async fn apply_account_as_read(
        &self,
        vault: Owner,
        home: ServerId,
        origin: Option<ServerId>,
        account: &MemberAccount,
    ) -> Result<Option<MemberApply>, StoreError> {
        let refused = if origin.is_some() {
            MemberApply::Unchanged
        } else {
            MemberApply::Refused
        };
        // No account has the nil id: registration refuses it, and so does a copy.
        if account.id.0.is_nil() {
            return Ok(Some(refused));
        }
        // An account erased here is not made again, whoever sends it.
        if let Some(mark) = account_erased(self.writer(), account.id).await? {
            report_dropped(self.writer(), &mark).await?;
            return Ok(Some(MemberApply::Unchanged));
        }
        let existing = UserRepo::by_id(self, account.id).await?;
        let copy = replicated_accounts::Entity::find_by_id(account.id.0)
            .one(self.writer())
            .await
            .store()?;
        let replicated = copy.is_some();
        if let Some(current) = &existing
            && !replicated
        {
            // An account that began here: a copy never replaces it. Only the new home of its own
            // vault, once this server's admin handed it over, is followed.
            return match vault {
                Owner::User(owner)
                    if owner == account.id && self.handed_over(owner, home).await? =>
                {
                    self.follow_home(current.clone(), account).await
                }
                _ => Ok(Some(refused)),
            };
        }
        if copy
            .as_ref()
            .is_some_and(|c| c.home == ReplicaStore::server_id(self).0)
        {
            // This server became the account's home, or kept it: it is the one that speaks for it.
            return Ok(Some(refused));
        }
        match vault {
            // The home of the account's own personal vault is its authority, and replaces a copy
            // that came in some other way (through a space).
            Owner::User(_) => {}
            Owner::Space(_) => {
                // A space's home may not speak for an account whose personal vault this server
                // federates: that vault's home does. Where it doesn't, a copy follows the
                // server it came from, and no other: the home of one vault must not take over
                // the copy of an account that belongs to another. The one exception gives the
                // copy back: one published in a server's place takes that server's own record.
                let personal = VaultRepo::get_vault(self, Owner::User(account.id)).await?;
                if personal.is_some_and(|v| v.policy == Policy::Federated)
                    || copy.as_ref().is_some_and(|c| {
                        c.home != home.0 && (origin.is_some() || c.origin != Some(home.0))
                    })
                {
                    return Ok(Some(refused));
                }
            }
        }
        let mut user = user_of(account, existing.as_ref())?;
        // The home of the account's own vault speaks over a copy some other server made of it:
        // what that server said the keys were is not held against the home's.
        let overrules = match (vault, &copy) {
            // A copy another server made in a server's name, now that the named server speaks for
            // the account itself: what the other one said it held goes, keys and all.
            (_, Some(c)) if origin.is_none() && c.home != home.0 && c.origin == Some(home.0) => {
                true
            }
            (Owner::User(owner), Some(c)) if owner == account.id => {
                // `synced_at` is 0 where the marker moved here from a server that made the copy
                // and was never the vault's home (`write_vault`).
                c.synced_at == 0 || !self.same_authority(owner, ServerId(c.home), home).await?
            }
            _ => false,
        };
        let mut forked = false;
        let replaced = match &existing {
            Some(current) if overrules => {
                !current.public_bundle.is_empty() && current.public_bundle != account.public_bundle
            }
            Some(current) => {
                forked = other_keys_at_one_version(current, account);
                // A server that has not got the account's new keys, a promoted one too, does
                // not bring the old ones back.
                keep_held_keys(&mut user, current);
                account.key_version > current.key_version
            }
            None => false,
        };
        // A copy that was planted with other keys takes the bundle the space has on record,
        // at the held version or a higher one. An older bundle is a roll-back, even when a
        // stale confirmation still names it. A chained space is matched against the chain.
        if let (Owner::Space(space), Some(current)) = (vault, &existing)
            && account.key_version >= current.key_version
            && user.public_bundle != account.public_bundle
            && let Ok(bundle) = kemlock_crypto::bundle::Bundle::from_bytes(&account.public_bundle)
        {
            let fingerprint = bundle.fingerprint();
            let on_record = if let Some((_, state)) =
                kemlock_app::spaces::SpaceChainRepo::chain_state(self, space).await?
            {
                state
                    .members
                    .get(account.id.0.as_bytes())
                    .and_then(|member| member.bundle.as_ref())
                    .is_some_and(|held| held.fingerprint() == fingerprint)
            } else {
                crate::tables::space_tables::members::Entity::find_by_id((space.0, account.id.0))
                    .one(self.writer())
                    .await
                    .store()?
                    .is_some_and(|place| {
                        place.confirmed_fingerprint.as_deref() == Some(fingerprint.as_slice())
                    })
            };
            if on_record {
                user.kdf = account.kdf.clone();
                user.wrapped_root_key = account.wrapped_root_key.clone();
                user.public_bundle = account.public_bundle.clone();
                user.bundle_signature = account.bundle_signature.clone();
                user.sealed_private_keys = account.sealed_private_keys.clone();
                user.key_version = account.key_version;
            }
        }
        // The address. A space's record writes none: the account's own server does.
        if matches!(vault, Owner::Space(_)) || user.email.is_reserved() {
            user.email = Email::parse(&set_aside_address(user.id.0))
                .map_err(|_| corrupt("a set-aside address"))?;
        }
        // A copy that was set aside for an account here stays set aside.
        let holder = users::Entity::find()
            .filter(users::Column::Email.eq(user.email.as_str()))
            .one(self.writer())
            .await
            .store()?;
        if let Some(holder) = holder
            && holder.id != user.id.0
        {
            let own_home = matches!(vault, Owner::User(_));
            let me = ReplicaStore::server_id(self);
            if !(own_home && is_space_copy(self.writer(), me, holder.id).await?) {
                match &existing {
                    Some(current) if current.email.is_reserved() => {
                        user.email = current.email.clone();
                    }
                    _ => return Ok(Some(MemberApply::Refused)),
                }
            }
        }
        // Every time is read before anything is written: a record that can't be stored whole is
        // refused whole.
        let past = past_bundle_starts(account)?;
        for registration in &account.devices {
            from_secs(registration.created_at, "a copied device's creation time")?;
        }
        let said_origin = origin.filter(|o| *o != home).map(|o| o.0);
        let mut changed = false;
        // The account and the marker that says it is a copy are written together: an account left
        // without its marker would be taken for one of this server's own, and never updated again.
        let txn = self.writer().begin().await.store()?;
        // Asked again under the lock an erasure takes, so one can't land between the two.
        lock_meta(&txn).await?;
        if account_erased(&txn, account.id).await?.is_some() {
            txn.rollback().await.store()?;
            return Ok(Some(MemberApply::Unchanged));
        }
        // Read before the lock: a first password, or an account kept when its server was
        // unpaired, may have come in between, and this record must not be written over it.
        let held_user = users::Entity::find_by_id(account.id.0)
            .one(&txn)
            .await
            .store()?
            .map(|row| row.into_domain(self.columns()))
            .transpose()?;
        let held_copy = replicated_accounts::Entity::find_by_id(account.id.0)
            .one(&txn)
            .await
            .store()?;
        if held_user != existing || held_copy != copy {
            // Nothing was written: end it, and decide again from what is there now.
            txn.commit().await.store()?;
            return Ok(None);
        }
        if matches!(vault, Owner::User(_)) {
            release_address(&txn, ReplicaStore::server_id(self), &user.email, user.id).await?;
        }
        match &existing {
            None => {
                insert_account(&txn, &user, self.columns()).await?;
                changed = true;
            }
            Some(current) if *current != user => {
                update_in(&txn, &user, self.columns()).await?;
                changed = true;
            }
            Some(_) => {}
        }
        if overrules {
            // The bundles another server said the account had go with the rest it said.
            account_bundles::Entity::delete_many()
                .filter(account_bundles::Column::UserId.eq(account.id.0))
                .exec(&txn)
                .await
                .store()?;
            account_bundles::record(
                &txn,
                account.id.0,
                i64::from(user.key_version),
                &user.public_bundle,
                &user.bundle_signature,
                user.updated_at,
            )
            .await?;
        }
        // A bundle above the version held is one another server said, such as a space's home
        // before the account's own server spoke: it is no part of the account's history.
        account_bundles::Entity::delete_many()
            .filter(account_bundles::Column::UserId.eq(account.id.0))
            .filter(account_bundles::Column::KeyVersion.gt(i64::from(user.key_version)))
            .exec(&txn)
            .await
            .store()?;
        if replaced {
            keys_were_replaced(&txn, ReplicaStore::server_id(self), &user).await?;
        }
        if forked {
            note_other_keys(&txn, &user).await?;
        } else {
            record_past_bundles(&txn, account, past).await?;
        }
        if !replicated {
            replicated_accounts::Entity::insert(replicated_accounts::ActiveModel {
                user_id: Set(account.id.0),
                home: Set(home.0),
                synced_at: Set(now_secs()),
                origin: Set(said_origin),
            })
            .exec(&txn)
            .await
            .store()?;
        } else {
            replicated_accounts::Entity::update_many()
                .col_expr(replicated_accounts::Column::Home, Expr::value(home.0))
                .col_expr(
                    replicated_accounts::Column::Origin,
                    Expr::value(said_origin),
                )
                .col_expr(
                    replicated_accounts::Column::SyncedAt,
                    Expr::value(now_secs()),
                )
                .filter(replicated_accounts::Column::UserId.eq(account.id.0))
                .exec(&txn)
                .await
                .store()?;
        }
        txn.commit().await.store()?;

        // The registrations: the home's list is the list.
        let current = DeviceRepo::list(self, account.id).await?;
        let wanted: HashSet<DeviceId> = account.devices.iter().map(|d| d.id).collect();
        for device in &current {
            if !wanted.contains(&device.id) {
                DeviceRepo::remove(self, device.id).await?;
                changed = true;
            }
        }
        for registration in &account.devices {
            let created_at = from_secs(registration.created_at, "a copied device's creation time")?;
            let previous = current.iter().find(|d| d.id == registration.id);
            if previous.is_none()
                && let Some(other) = DeviceRepo::get(self, registration.id).await?
                && other.user != account.id
            {
                // A device id is global, and the upsert would move that device, with the key it
                // registered, to this account: a home can't take another account's device.
                tracing::warn!(user = %account.id, "a copied account listed a device of another account: skipped");
                continue;
            }
            let device = Device {
                id: registration.id,
                user: account.id,
                name: registration.name.clone(),
                kind: registration.kind,
                dpop_jkt: registration.dpop_jkt.clone(),
                created_at,
                last_seen_at: previous.map_or(created_at, |d| d.last_seen_at),
                // What this server heard from the device itself; no record carries it.
                client_features: previous.and_then(|d| d.client_features.clone()),
                registered_here: previous.is_some_and(|d| d.registered_here),
            };
            // For one registration (device id and thumbprint) a record never takes the second
            // key away; a new thumbprint starts with what the record says.
            let key = match previous {
                Some(previous) if previous.dpop_jkt == device.dpop_jkt => {
                    let held = DeviceRepo::second_key(self, device.id).await?;
                    match registration.second_key {
                        Some(said) if held != Some(said) => KeyWrite::Set(Some(said)),
                        _ => KeyWrite::Keep,
                    }
                }
                _ => KeyWrite::Set(registration.second_key),
            };
            if previous != Some(&device) || matches!(key, KeyWrite::Set(_)) {
                self.upsert_listed(&device, key).await?;
                changed = true;
            }
        }
        if let Owner::Space(space) = vault
            && !self.copy_acts_in_space(account.id, space).await?
        {
            self.note_place_withheld(account.id).await?;
        }
        Ok(Some(if changed {
            MemberApply::Applied
        } else {
            MemberApply::Unchanged
        }))
    }

    /// The account `user` as a member record carries it, whoever speaks for it.
    async fn account_as_published(
        &self,
        user: UserId,
    ) -> Result<Option<MemberAccount>, StoreError> {
        let Some(account) = UserRepo::by_id(self, user).await? else {
            return Ok(None);
        };
        // A wrap that didn't open is still sealed under this server's key: it means nothing
        // elsewhere, so nothing is said of the account. `open` has logged it.
        if crate::column_seal::is_sealed(&account.wrapped_root_key) {
            return Ok(None);
        }
        // A copy carries only so many, and a server may allow an account more: the ones used
        // last go.
        let mut registered = self.list_with_second_keys(user).await?;
        registered.sort_by_key(|(d, _)| std::cmp::Reverse((d.last_seen_at, d.id)));
        registered.truncate(members::MAX_DEVICES);
        let devices = registered
            .into_iter()
            .map(|(d, second_key)| MemberDevice {
                id: d.id,
                name: d.name,
                kind: d.kind,
                dpop_jkt: d.dpop_jkt,
                second_key,
                created_at: d.created_at.unix_timestamp(),
            })
            .collect();
        // The bundles before the current one go with the copy, so a replica can check a write the
        // account signed before it replaced its keys.
        let mut past_bundles = Vec::new();
        for b in UserRepo::bundles_of(self, user).await? {
            if b.key_version >= account.key_version {
                continue;
            }
            // When the account replaced it: what is signed under it after that isn't the account's.
            let superseded_at = UserRepo::bundle_retired_at(self, user, b.key_version)
                .await?
                .unwrap_or_else(|| account.updated_at.unix_timestamp());
            past_bundles.push(kemlock_federation::members::PastBundle {
                key_version: b.key_version,
                public_bundle: b.public_bundle,
                bundle_signature: b.bundle_signature,
                superseded_at,
            });
        }
        Ok(Some(MemberAccount {
            id: account.id,
            email: account.email.as_str().to_owned(),
            name: account.name,
            kdf: account.kdf,
            wrapped_root_key: account.wrapped_root_key,
            public_bundle: account.public_bundle,
            bundle_signature: account.bundle_signature,
            sealed_private_keys: account.sealed_private_keys,
            key_version: account.key_version,
            created_at: account.created_at.unix_timestamp(),
            updated_at: account.updated_at.unix_timestamp(),
            devices,
            past_bundles,
            home: Some(
                MemberStore::account_home(self, user)
                    .await?
                    .unwrap_or_else(|| self.server_id()),
            ),
        }))
    }
}

impl BlobSync for SqlStore {
    async fn blob_cursor(&self, peer: ServerId, vault: Owner) -> Result<[u8; 16], StoreError> {
        let (owner_type, owner_id) = owner_parts(vault);
        Ok(
            peer_blob_cursors::Entity::find_by_id((peer.0, owner_type, owner_id))
                .one(self.reader())
                .await
                .store()?
                .map_or([0; 16], |row| *row.after.as_bytes()),
        )
    }

    async fn set_blob_cursor(
        &self,
        peer: ServerId,
        vault: Owner,
        after: [u8; 16],
    ) -> Result<(), StoreError> {
        let (owner_type, owner_id) = owner_parts(vault);
        let conflict = OnConflict::columns([
            peer_blob_cursors::Column::Peer,
            peer_blob_cursors::Column::OwnerType,
            peer_blob_cursors::Column::OwnerId,
        ])
        .update_column(peer_blob_cursors::Column::After)
        .to_owned();
        let inserted = peer_blob_cursors::Entity::insert(peer_blob_cursors::ActiveModel {
            peer: Set(peer.0),
            owner_type: Set(owner_type),
            owner_id: Set(owner_id),
            after: Set(Uuid::from_bytes(after)),
        })
        .on_conflict(conflict)
        .exec(self.writer())
        .await;
        match inserted {
            Ok(_) | Err(sea_orm::DbErr::RecordNotInserted) => Ok(()),
            Err(err) => Err(map_db(err)),
        }
    }

    async fn attachments_after(
        &self,
        owner: Owner,
        after: AttachmentId,
        limit: u32,
    ) -> Result<Vec<Attachment>, StoreError> {
        let (owner_type, owner_id) = owner_parts(owner);
        attachments::Entity::find()
            .filter(attachments::Column::OwnerType.eq(owner_type))
            .filter(attachments::Column::OwnerId.eq(owner_id))
            .filter(attachments::Column::Status.eq(READY))
            .filter(attachments::Column::Id.gt(after.0))
            .order_by_asc(attachments::Column::Id)
            .limit(u64::from(limit))
            .all(self.reader())
            .await
            .store()?
            .into_iter()
            .map(attachments::Model::into_domain)
            .collect()
    }

    async fn attachment_of_blob(&self, blob: BlobId) -> Result<Option<Attachment>, StoreError> {
        attachments::Entity::find()
            .filter(attachments::Column::BlobId.eq(blob.to_uuid()))
            .one(self.reader())
            .await
            .store()?
            .map(attachments::Model::into_domain)
            .transpose()
    }

    async fn attachment(&self, id: AttachmentId) -> Result<Option<Attachment>, StoreError> {
        attachments::Entity::find_by_id(id.0)
            .one(self.reader())
            .await
            .store()?
            .map(attachments::Model::into_domain)
            .transpose()
    }

    async fn attachment_usage(&self, owner: Owner) -> Result<(u64, u64), StoreError> {
        let (kind, id) = owner_parts(owner);
        let sizes = attachments::Entity::find()
            .select_only()
            .column(attachments::Column::Size)
            .filter(attachments::Column::OwnerType.eq(kind))
            .filter(attachments::Column::OwnerId.eq(id))
            .into_tuple::<i64>()
            .all(self.reader())
            .await
            .store()?;
        Ok(sizes
            .iter()
            .fold((0, 0), |(rows, bytes): (u64, u64), size| {
                (
                    rows + 1,
                    bytes.saturating_add(u64::try_from(*size).unwrap_or(0)),
                )
            }))
    }

    async fn attachments_on_item(&self, item: ItemId) -> Result<u64, StoreError> {
        attachments::Entity::find()
            .filter(attachments::Column::ItemId.eq(item.0))
            .count(self.reader())
            .await
            .store()
    }

    async fn add_replicated_attachment(&self, attachment: &Attachment) -> Result<bool, StoreError> {
        let inserted = attachments::Entity::insert(attachments::active(attachment)?)
            .exec(self.writer())
            .await;
        match inserted {
            Ok(_) => Ok(true),
            Err(err) if is_unique_violation(&err) => Ok(false),
            Err(err) => Err(map_db(err)),
        }
    }

    async fn add_listed_attachment(
        &self,
        attachment: &Attachment,
        from: ServerId,
    ) -> Result<bool, StoreError> {
        let row = attachments::active(attachment)?;
        let (owner_type, owner_id) = owner_parts(attachment.owner);
        let txn = self.writer().begin().await.store()?;
        let outcome = async {
            match attachments::Entity::insert(row).exec(&txn).await {
                Ok(_) => {}
                Err(err) if is_unique_violation(&err) => return Ok(false),
                Err(err) => return Err(map_db(err)),
            }
            attachment_origins::Entity::delete_by_id(attachment.id.0)
                .exec(&txn)
                .await
                .store()?;
            attachment_origins::Entity::insert(attachment_origins::ActiveModel {
                attachment_id: Set(attachment.id.0),
                owner_type: Set(owner_type),
                owner_id: Set(owner_id),
                peer: Set(Some(from.0)),
                removed_at: Set(None),
            })
            .exec(&txn)
            .await
            .store()?;
            Ok(true)
        }
        .await;
        match outcome {
            Ok(true) => {
                txn.commit().await.store()?;
                Ok(true)
            }
            // A taken id aborts the transaction on PostgreSQL: nothing to keep either way.
            other => {
                txn.rollback().await.store()?;
                other
            }
        }
    }

    async fn attachment_source(&self, id: AttachmentId) -> Result<Option<ServerId>, StoreError> {
        Ok(attachment_origins::Entity::find_by_id(id.0)
            .one(self.reader())
            .await
            .store()?
            .filter(|origin| origin.removed_at.is_none())
            .and_then(|origin| origin.peer)
            .map(ServerId))
    }

    async fn attachment_origin_known(&self, id: AttachmentId) -> Result<bool, StoreError> {
        Ok(attachment_origins::Entity::find_by_id(id.0)
            .one(self.reader())
            .await
            .store()?
            .is_some_and(|origin| origin.removed_at.is_none()))
    }

    async fn drop_listed_attachment(&self, id: AttachmentId) -> Result<(), StoreError> {
        let origin = attachment_origins::Entity::find_by_id(id.0)
            .one(self.reader())
            .await
            .store()?;
        if let Some(origin) = &origin {
            // A local upload, or a file deleted here, is not a listed row.
            if origin.removed_at.is_some() || origin.peer.is_none() {
                return Ok(());
            }
        }
        // No origin row: copied before origins were kept, and may give way.
        let txn = self.writer().begin().await.store()?;
        let outcome = async {
            attachments::Entity::delete_by_id(id.0)
                .exec(&txn)
                .await
                .store()?;
            attachment_origins::Entity::delete_by_id(id.0)
                .exec(&txn)
                .await
                .store()?;
            signed_files::Entity::delete_by_id(id.0)
                .exec(&txn)
                .await
                .store()?;
            Ok::<(), StoreError>(())
        }
        .await;
        match outcome {
            Ok(()) => txn.commit().await.store(),
            Err(err) => {
                txn.rollback().await.store()?;
                Err(err)
            }
        }
    }

    async fn attachment_deleted(&self, id: AttachmentId) -> Result<bool, StoreError> {
        Ok(attachment_origins::Entity::find_by_id(id.0)
            .one(self.reader())
            .await
            .store()?
            .is_some_and(|origin| origin.removed_at.is_some()))
    }

    async fn signed_files_after(
        &self,
        owner: Owner,
        after: AttachmentId,
        limit: u32,
    ) -> Result<Vec<kemlock_federation::filesign::StoredFileSign>, StoreError> {
        let (owner_type, owner_id) = owner_parts(owner);
        signed_files::Entity::find()
            .filter(signed_files::Column::OwnerType.eq(owner_type))
            .filter(signed_files::Column::OwnerId.eq(owner_id))
            .filter(signed_files::Column::AttachmentId.gt(after.0))
            .order_by_asc(signed_files::Column::AttachmentId)
            .limit(u64::from(limit))
            .all(self.reader())
            .await
            .store()?
            .into_iter()
            .map(signed_file_from)
            .collect()
    }

    async fn put_signed_file(
        &self,
        owner: Owner,
        record: &kemlock_federation::filesign::StoredFileSign,
    ) -> Result<(), StoreError> {
        let (owner_type, owner_id) = owner_parts(owner);
        let conflict = OnConflict::column(signed_files::Column::AttachmentId)
            .update_columns([
                signed_files::Column::OwnerType,
                signed_files::Column::OwnerId,
                signed_files::Column::Digest,
                signed_files::Column::Signer,
                signed_files::Column::Envelope,
                signed_files::Column::Deleted,
            ])
            .to_owned();
        let inserted = signed_files::Entity::insert(signed_files::ActiveModel {
            attachment_id: Set(record.attachment.0),
            owner_type: Set(owner_type),
            owner_id: Set(owner_id),
            digest: Set(record.digest.to_vec()),
            signer: Set(record.signer.0),
            envelope: Set(record.envelope.clone()),
            deleted: Set(record.deleted),
        })
        .on_conflict(conflict)
        .exec(self.writer())
        .await;
        match inserted {
            Ok(_) | Err(sea_orm::DbErr::RecordNotInserted) => Ok(()),
            Err(err) => Err(map_db(err)),
        }
    }

    async fn signed_file(
        &self,
        attachment: AttachmentId,
    ) -> Result<Option<kemlock_federation::filesign::StoredFileSign>, StoreError> {
        signed_files::Entity::find_by_id(attachment.0)
            .one(self.reader())
            .await
            .store()?
            .map(signed_file_from)
            .transpose()
    }

    async fn take_deleted_attachment(&self, id: AttachmentId) -> Result<(), StoreError> {
        let txn = self.writer().begin().await.store()?;
        let outcome = async {
            if let Some(row) = attachments::Entity::find_by_id(id.0)
                .one(&txn)
                .await
                .store()?
            {
                attachment_origins::Entity::delete_by_id(row.id)
                    .exec(&txn)
                    .await
                    .store()?;
                attachment_origins::Entity::insert(attachment_origins::ActiveModel {
                    attachment_id: Set(row.id),
                    owner_type: Set(row.owner_type),
                    owner_id: Set(row.owner_id),
                    peer: Set(None),
                    removed_at: Set(Some(OffsetDateTime::now_utc().unix_timestamp())),
                })
                .exec(&txn)
                .await
                .store()?;
                attachments::Entity::delete_by_id(id.0)
                    .exec(&txn)
                    .await
                    .store()?;
            } else if attachment_origins::Entity::find_by_id(id.0)
                .one(&txn)
                .await
                .store()?
                .is_none()
            {
                // The row is already gone: keep the id as deleted when we know the vault from
                // a signed record.
                if let Some(signed) = signed_files::Entity::find_by_id(id.0)
                    .one(&txn)
                    .await
                    .store()?
                {
                    attachment_origins::Entity::insert(attachment_origins::ActiveModel {
                        attachment_id: Set(id.0),
                        owner_type: Set(signed.owner_type),
                        owner_id: Set(signed.owner_id),
                        peer: Set(None),
                        removed_at: Set(Some(OffsetDateTime::now_utc().unix_timestamp())),
                    })
                    .exec(&txn)
                    .await
                    .store()?;
                }
            }
            Ok::<(), StoreError>(())
        }
        .await;
        match outcome {
            Ok(()) => txn.commit().await.store(),
            Err(err) => {
                txn.rollback().await.store()?;
                Err(err)
            }
        }
    }
}

fn signed_file_from(
    row: signed_files::Model,
) -> Result<kemlock_federation::filesign::StoredFileSign, StoreError> {
    let digest: [u8; 32] = row
        .digest
        .try_into()
        .map_err(|_| corrupt("signed file digest"))?;
    Ok(kemlock_federation::filesign::StoredFileSign {
        attachment: AttachmentId(row.attachment_id),
        digest,
        signer: ServerId(row.signer),
        envelope: row.envelope,
        deleted: row.deleted,
    })
}

impl Leases for SqlStore {
    async fn acquire_lease(
        &self,
        name: &str,
        holder: &str,
        ttl_secs: u64,
    ) -> Result<bool, StoreError> {
        let ttl = time::Duration::seconds(i64::try_from(ttl_secs).unwrap_or(i64::MAX / 2));
        self.try_lease(name, holder, ttl).await
    }

    async fn drop_lease(&self, name: &str, holder: &str) -> Result<(), StoreError> {
        self.release_lease(name, holder).await
    }
}

impl ErasureOutbox for SqlStore {
    async fn pending_erasures(&self, peer: ServerId) -> Result<Vec<PendingErasure>, StoreError> {
        federation_erasures::Entity::find()
            .filter(federation_erasures::Column::Peer.eq(peer.0))
            .order_by_asc(federation_erasures::Column::QueuedAt)
            .all(self.reader())
            .await
            .store()?
            .into_iter()
            .map(|row| {
                Ok(PendingErasure {
                    peer: ServerId(row.peer),
                    vault: owner_from(row.owner_type, row.owner_id)?,
                    queued_at: u64::try_from(row.queued_at).map_err(|_| corrupt("erasure time"))?,
                })
            })
            .collect()
    }

    async fn drop_erasure(&self, peer: ServerId, vault: Owner) -> Result<(), StoreError> {
        let (owner_type, owner_id) = owner_parts(vault);
        federation_erasures::Entity::delete_by_id((peer.0, owner_type, owner_id))
            .exec(self.writer())
            .await
            .store()?;
        Ok(())
    }

    async fn complete_erasure(&self, peer: ServerId, vault: Owner) -> Result<(), StoreError> {
        let (owner_type, owner_id) = owner_parts(vault);
        let done = federation_erasures::Entity::delete_by_id((peer.0, owner_type, owner_id))
            .exec(self.writer())
            .await
            .store()?;
        if done.rows_affected > 0 {
            // For the operator's record: which peer was told, never whose vault.
            events::Entity::insert(events::active_with_ip(
                Event {
                    actor: None,
                    device: None,
                    action: "federation.erasure_forwarded",
                    target: Some(format!("peer:{peer}")),
                    at: OffsetDateTime::now_utc(),
                },
                None,
            ))
            .exec(self.writer())
            .await
            .store()?;
        }
        Ok(())
    }
}

impl VaultErasure for SqlStore {
    async fn keep_erased(&self, vault: Owner, home: ServerId) -> Result<(), StoreError> {
        let Owner::User(user) = vault else {
            return Ok(());
        };
        // Only the word of the server the copy followed, whose marker outlives the erasure. Any
        // paired server can offer any id, so an offer says nothing.
        if self.copy_home(user).await? == Some(home) {
            erased_accounts::Entity::update_many()
                .col_expr(erased_accounts::Column::Returnable, Expr::value(false))
                .filter(erased_accounts::Column::UserId.eq(user.0))
                .exec(self.writer())
                .await
                .store()?;
        }
        Ok(())
    }

    async fn withdraw_vault(
        &self,
        vault: Owner,
        home: ServerId,
        epoch: u64,
        has: &VersionVector,
    ) -> Result<Withdrawal, StoreError> {
        let txn = self.writer().begin().await.store()?;
        match withdraw_replica_vault(&txn, self.columns(), self.origin(), vault, home, epoch, has)
            .await
        {
            Ok(done) => {
                txn.commit().await.store()?;
                Ok(done)
            }
            Err(err) => {
                if let Err(rollback) = txn.rollback().await {
                    tracing::warn!(%rollback, "rollback after a failed withdrawal failed");
                }
                Err(err)
            }
        }
    }

    async fn erase_vault(
        &self,
        vault: Owner,
        home: ServerId,
    ) -> Result<Option<VaultErased>, StoreError> {
        let txn = self.writer().begin().await.store()?;
        match erase_replica_vault(&txn, self.columns(), self.origin(), vault, home).await {
            Ok(erased) => {
                txn.commit().await.store()?;
                Ok(erased)
            }
            Err(err) => {
                if let Err(rollback) = txn.rollback().await {
                    tracing::warn!(%rollback, "rollback after a failed vault erasure failed");
                }
                Err(err)
            }
        }
    }
}

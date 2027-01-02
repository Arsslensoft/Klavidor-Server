//! `DeviceRepo` on `devices`.

use super::items::lock_meta;
use crate::convert::utc;
use crate::error::{StoreResult, is_unique_violation, map_db};
use crate::store::SqlStore;
use crate::tables::federation::vault_federation;
use crate::tables::federation_wiring::{replicated_accounts, signed_out_devices};
use crate::tables::items::owner_parts;
use crate::tables::space_tables::members;
use crate::tables::sso::sessions as sso_sessions;
use crate::tables::{auth_requests, devices, refresh_tokens};
use kemlock_app::devices::{DeviceUseRepo, USE_GRANULARITY};
use kemlock_app::ports::{DeviceRepo, StoreError};
use kemlock_app::sso::SsoSession;
use kemlock_domain::{Device, DeviceId, Owner, ServerId, SpaceId, UserId};
use kemlock_federation::home::Policy;
use sea_orm::ActiveValue::{NotSet, Set};
use sea_orm::sea_query::Expr;
use sea_orm::{
    ColumnTrait, Condition, DatabaseTransaction, EntityTrait, QueryFilter, QueryOrder,
    TransactionTrait,
};
use time::OffsetDateTime;
use uuid::Uuid;

impl DeviceUseRepo for SqlStore {
    /// `UPDATE devices SET last_seen_at = ? WHERE id = ? AND last_seen_at < ?`, which is all an
    /// authenticated request costs once a minute has passed. When it changes nothing, either the
    /// device's last-seen time is recent or the device is gone; a read tells them apart.
    async fn record_use(&self, device: DeviceId, at: OffsetDateTime) -> Result<(), StoreError> {
        let at = utc(at);
        let moved = devices::Entity::update_many()
            .col_expr(devices::Column::LastSeenAt, Expr::value(at))
            .filter(devices::Column::Id.eq(device.0))
            .filter(devices::Column::LastSeenAt.lt(at - USE_GRANULARITY))
            .exec(self.writer())
            .await
            .store()?;
        if moved.rows_affected > 0 {
            return Ok(());
        }
        match devices::Entity::find_by_id(device.0)
            .one(self.writer())
            .await
            .store()?
        {
            Some(_) => Ok(()),
            None => Err(StoreError::NotFound),
        }
    }
}

/// What `devices.client_features` and `auth_requests.client_features` hold.
pub(crate) fn features_column(features: Option<&[String]>) -> Option<String> {
    features.map(Device::features_text)
}

impl SqlStore {
    /// [`DeviceRepo::upsert`] of the columns `row` sets for `device`.
    async fn write_device(
        &self,
        row: devices::ActiveModel,
        device: &Device,
    ) -> Result<(), StoreError> {
        // A few rounds, for a row that is deleted between the insert and the update.
        for _ in 0..3 {
            match devices::Entity::insert(row.clone())
                .exec(self.writer())
                .await
            {
                Ok(_) => return Ok(()),
                Err(err) if is_unique_violation(&err) => {}
                Err(err) => return Err(map_db(err)),
            }
            let updated = devices::Entity::update_many()
                .set(devices::ActiveModel {
                    id: NotSet,
                    user_id: NotSet,
                    ..row.clone()
                })
                .filter(devices::Column::Id.eq(device.id.0))
                .filter(devices::Column::UserId.eq(device.user.0))
                .exec(self.writer())
                .await
                .store()?;
            if updated.rows_affected > 0 {
                return Ok(());
            }
            // MySQL counts a row written with the values it had as not affected.
            match devices::Entity::find_by_id(device.id.0)
                .one(self.writer())
                .await
                .store()?
            {
                Some(row) if row.user_id == device.user.0 => return Ok(()),
                Some(_) => return Err(StoreError::Duplicate),
                None => {}
            }
        }
        Err(StoreError::Duplicate)
    }
}

/// What a write of a device from a home's record does with the second key's columns.
#[derive(Clone, Copy)]
pub(super) enum KeyWrite {
    /// Leaves them alone.
    Keep,
    /// Writes this hash for the thumbprint being written, or neither where there is none.
    Set(Option<[u8; 32]>),
}

/// Where no second key counts for `jkt`.
fn no_second_key(jkt: &str) -> Condition {
    Condition::any()
        .add(devices::Column::PqKeyHash.is_null())
        .add(devices::Column::PqKeyJkt.is_null())
        .add(devices::Column::PqKeyJkt.ne(jkt))
}

impl SqlStore {
    /// [`DeviceRepo::upsert`], writing the second key's columns too where `key` says to, in the
    /// statement that writes the thumbprint.
    pub(super) async fn upsert_listed(
        &self,
        device: &Device,
        key: KeyWrite,
    ) -> Result<(), StoreError> {
        // A key another server listed for the device takes the registration mark with it, and
        // what was reported under the old key. First, so that a failure between the writes leaves
        // neither rather than a wrong one.
        let another_key = match &device.dpop_jkt {
            Some(jkt) => Condition::any()
                .add(devices::Column::DpopJkt.ne(jkt.as_str()))
                .add(devices::Column::DpopJkt.is_null()),
            None => Condition::all().add(devices::Column::DpopJkt.is_not_null()),
        };
        devices::Entity::update_many()
            .col_expr(
                devices::Column::ClientFeatures,
                Expr::value(Option::<String>::None),
            )
            .filter(devices::Column::Id.eq(device.id.0))
            .filter(devices::Column::UserId.eq(device.user.0))
            .filter(another_key)
            .exec(self.writer())
            .await
            .store()?;
        if let Some(jkt) = &device.dpop_jkt {
            devices::Entity::update_many()
                .col_expr(
                    devices::Column::RegisteredJkt,
                    Expr::value(Option::<String>::None),
                )
                .filter(devices::Column::Id.eq(device.id.0))
                .filter(devices::Column::UserId.eq(device.user.0))
                .filter(devices::Column::RegisteredJkt.ne(jkt.as_str()))
                .exec(self.writer())
                .await
                .store()?;
        }
        let mut row = devices::active(device);
        if let KeyWrite::Set(hash) = key {
            row.pq_key_hash = Set(hash.map(|hash| hash.to_vec()));
            row.pq_key_jkt = Set(hash.and(device.dpop_jkt.clone()));
        }
        self.write_device(row, device).await
    }

    /// Stores `hash` for the device `id` of `user`, only while it has the DPoP key `jkt` and
    /// holds no second key for it. Whether it did.
    pub(super) async fn fill_second_key(
        &self,
        id: DeviceId,
        user: UserId,
        jkt: &str,
        hash: [u8; 32],
    ) -> Result<bool, StoreError> {
        let filled = devices::Entity::update_many()
            .col_expr(devices::Column::PqKeyHash, Expr::value(hash.to_vec()))
            .col_expr(devices::Column::PqKeyJkt, Expr::value(jkt))
            .filter(devices::Column::Id.eq(id.0))
            .filter(devices::Column::UserId.eq(user.0))
            .filter(devices::Column::DpopJkt.eq(jkt))
            .filter(no_second_key(jkt))
            .exec(self.writer())
            .await
            .store()?;
        Ok(filled.rows_affected > 0)
    }

    /// The account's devices, each with the second key it holds, both from the same rows: a
    /// sign-in between two reads could pair a device with another registration's key.
    pub(super) async fn list_with_second_keys(
        &self,
        user: UserId,
    ) -> Result<Vec<(Device, Option<[u8; 32]>)>, StoreError> {
        devices::Entity::find()
            .filter(devices::Column::UserId.eq(user.0))
            .all(self.reader())
            .await
            .store()?
            .into_iter()
            .map(|row| {
                let second_key = row.second_key()?;
                Ok((row.into_domain()?, second_key))
            })
            .collect()
    }
}

/// Whether this server speaks for the account `user`, as `txn` sees it: it is no copy of an
/// account of another server, and its personal vault, where federated, has this server as home.
async fn speaks_for(
    txn: &DatabaseTransaction,
    me: ServerId,
    user: UserId,
) -> Result<bool, StoreError> {
    let vault = vault_federation::Entity::find_by_id(owner_parts(Owner::User(user)))
        .one(txn)
        .await
        .store()?;
    if let Some(vault) = vault
        && vault.policy == Policy::Federated.as_str()
    {
        return Ok(vault.home == me.0);
    }
    Ok(replicated_accounts::Entity::find_by_id(user.0)
        .one(txn)
        .await
        .store()?
        .is_none_or(|copy| copy.home == me.0))
}

impl DeviceRepo for SqlStore {
    async fn get(&self, id: DeviceId) -> Result<Option<Device>, StoreError> {
        devices::Entity::find_by_id(id.0)
            .one(self.reader())
            .await
            .store()?
            .map(devices::Model::into_domain)
            .transpose()
    }

    /// Inserts the device, or updates it when the id is the same account's. An id that is another
    /// account's is `Duplicate`, however the two requests raced: the update names the account, so
    /// a device is never moved between accounts (the use case checks the owner first, but reads and
    /// writes are separate statements).
    async fn upsert(&self, device: &Device) -> Result<(), StoreError> {
        self.upsert_listed(device, KeyWrite::Keep).await
    }

    /// The registration mark is written only while this server speaks for the account, decided
    /// in the transaction that writes it, under the lock every change of a vault's home takes. At
    /// any other time the device keeps a mark it has for the same key, and loses one made for
    /// another.
    async fn register(&self, device: &Device) -> Result<(), StoreError> {
        self.register_with_second_key(device, None).await
    }

    async fn register_with_second_key(
        &self,
        device: &Device,
        second_key: Option<[u8; 32]>,
    ) -> Result<(), StoreError> {
        // A few rounds, for a row another writer puts in between the read and the insert.
        for _ in 0..3 {
            let txn = self.writer().begin().await.store()?;
            lock_meta(&txn).await?;
            let speaks = speaks_for(&txn, self.origin(), device.user).await?;
            let held = devices::Entity::find_by_id(device.id.0)
                .one(&txn)
                .await
                .store()?;
            if held
                .as_ref()
                .is_some_and(|row| row.user_id != device.user.0)
            {
                return Err(StoreError::Duplicate);
            }
            let mut row = devices::active(device);
            row.client_features = Set(features_column(device.client_features.as_deref()));
            row.pq_key_hash = Set(second_key.map(|hash| hash.to_vec()));
            row.pq_key_jkt = Set(second_key.and(device.dpop_jkt.clone()));
            row.registered_jkt = Set(if speaks {
                device.dpop_jkt.clone()
            } else {
                held.as_ref()
                    .and_then(|row| row.registered_jkt.clone())
                    .filter(|mark| device.dpop_jkt.as_ref() == Some(mark))
            });
            if held.is_some() {
                devices::Entity::update_many()
                    .set(devices::ActiveModel {
                        id: NotSet,
                        user_id: NotSet,
                        ..row
                    })
                    .filter(devices::Column::Id.eq(device.id.0))
                    .filter(devices::Column::UserId.eq(device.user.0))
                    .exec(&txn)
                    .await
                    .store()?;
            } else {
                let inserted = devices::Entity::insert(row).exec(&txn).await;
                match inserted {
                    Ok(_) => {}
                    Err(err) if is_unique_violation(&err) => {
                        txn.rollback().await.store()?;
                        continue;
                    }
                    Err(err) => return Err(map_db(err)),
                }
            }
            signed_out_devices::Entity::delete_by_id((device.user.0, device.id.0))
                .exec(&txn)
                .await
                .store()?;
            return txn.commit().await.store();
        }
        Err(StoreError::Duplicate)
    }

    /// One statement that names the key, and writes this column alone.
    async fn set_client_features(
        &self,
        id: DeviceId,
        jkt: &str,
        features: Option<&[String]>,
    ) -> Result<(), StoreError> {
        devices::Entity::update_many()
            .col_expr(
                devices::Column::ClientFeatures,
                Expr::value(features_column(features)),
            )
            .filter(devices::Column::Id.eq(id.0))
            .filter(devices::Column::DpopJkt.eq(jkt))
            .exec(self.writer())
            .await
            .store()?;
        Ok(())
    }

    async fn clear_key(&self, id: DeviceId, jkt: &str) -> Result<(), StoreError> {
        let txn = self.writer().begin().await.store()?;
        let cleared = devices::Entity::update_many()
            .col_expr(
                devices::Column::DpopJkt,
                Expr::value(Option::<String>::None),
            )
            .filter(devices::Column::Id.eq(id.0))
            .filter(devices::Column::DpopJkt.eq(jkt))
            .exec(&txn)
            .await
            .store()?;
        if cleared.rows_affected > 0 {
            auth_requests::Entity::delete_many()
                .filter(auth_requests::Column::ApproverDevice.eq(id.0))
                .exec(&txn)
                .await
                .store()?;
        }
        txn.commit().await.store()
    }

    async fn touch_seen(
        &self,
        id: DeviceId,
        jkt: &str,
        at: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        // One statement that names the key, so a key cleared a moment ago is not put back.
        let updated = devices::Entity::update_many()
            .col_expr(devices::Column::LastSeenAt, Expr::value(utc(at)))
            .filter(devices::Column::Id.eq(id.0))
            .filter(devices::Column::DpopJkt.eq(jkt))
            .exec(self.writer())
            .await
            .store()?;
        if updated.rows_affected == 1 {
            return Ok(true);
        }
        // MySQL counts a row written with the value it had as not affected.
        Ok(devices::Entity::find_by_id(id.0)
            .one(self.writer())
            .await
            .store()?
            .is_some_and(|row| row.dpop_jkt.as_deref() == Some(jkt)))
    }

    async fn registered_key(&self, id: DeviceId) -> Result<Option<String>, StoreError> {
        Ok(devices::Entity::find_by_id(id.0)
            .one(self.writer())
            .await
            .store()?
            .and_then(|row| row.registered_jkt))
    }

    async fn second_key(&self, id: DeviceId) -> Result<Option<[u8; 32]>, StoreError> {
        match devices::Entity::find_by_id(id.0)
            .one(self.writer())
            .await
            .store()?
        {
            Some(row) => row.second_key(),
            None => Ok(None),
        }
    }

    /// One conditional `UPDATE`. A key is stored only by a server that speaks for the account,
    /// decided in the transaction that writes it, under the lock every change of a vault's home
    /// takes. Confirming the key already held takes no lock.
    async fn touch_seen_with_second_key(
        &self,
        id: DeviceId,
        user: UserId,
        jkt: &str,
        second_key: Option<[u8; 32]>,
        at: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        let seen = || {
            devices::Entity::update_many()
                .col_expr(devices::Column::LastSeenAt, Expr::value(utc(at)))
                .filter(devices::Column::Id.eq(id.0))
                .filter(devices::Column::UserId.eq(user.0))
                .filter(devices::Column::DpopJkt.eq(jkt))
        };
        let Some(hash) = second_key else {
            let updated = seen()
                .filter(no_second_key(jkt))
                .exec(self.writer())
                .await
                .store()?;
            return Ok(updated.rows_affected == 1);
        };
        let confirmed = seen()
            .filter(devices::Column::PqKeyJkt.eq(jkt))
            .filter(devices::Column::PqKeyHash.eq(hash.to_vec()))
            .exec(self.writer())
            .await
            .store()?;
        if confirmed.rows_affected == 1 {
            return Ok(true);
        }
        let txn = self.writer().begin().await.store()?;
        lock_meta(&txn).await?;
        let mut enrol =
            seen().filter(no_second_key(jkt).add(devices::Column::PqKeyHash.eq(hash.to_vec())));
        if speaks_for(&txn, self.origin(), user).await? {
            enrol = enrol
                .col_expr(devices::Column::PqKeyHash, Expr::value(hash.to_vec()))
                .col_expr(devices::Column::PqKeyJkt, Expr::value(jkt));
        }
        let updated = enrol.exec(&txn).await.store()?;
        txn.commit().await.store()?;
        Ok(updated.rows_affected == 1)
    }

    async fn upsert_description(&self, device: &Device) -> Result<(), StoreError> {
        let updated = devices::Entity::update_many()
            .col_expr(devices::Column::Name, Expr::value(device.name.clone()))
            .col_expr(
                devices::Column::Kind,
                Expr::value(devices::kind_str(device.kind).to_owned()),
            )
            .col_expr(
                devices::Column::LastSeenAt,
                Expr::value(utc(device.last_seen_at)),
            )
            .filter(devices::Column::Id.eq(device.id.0))
            .filter(devices::Column::UserId.eq(device.user.0))
            .exec(self.writer())
            .await
            .store()?;
        if updated.rows_affected > 0 {
            return Ok(());
        }
        // Nothing changed: the device is new, or MySQL counted a row written with the same values.
        if devices::Entity::find_by_id(device.id.0)
            .one(self.writer())
            .await
            .store()?
            .is_some()
        {
            return Ok(());
        }
        self.upsert(device).await
    }

    async fn touch_last_seen(&self, id: DeviceId, at: OffsetDateTime) -> Result<(), StoreError> {
        devices::Entity::update_many()
            .col_expr(devices::Column::LastSeenAt, Expr::value(utc(at)))
            .filter(devices::Column::Id.eq(id.0))
            .exec(self.writer())
            .await
            .store()?;
        Ok(())
    }

    async fn list(&self, user: UserId) -> Result<Vec<Device>, StoreError> {
        devices::Entity::find()
            .filter(devices::Column::UserId.eq(user.0))
            .order_by_asc(devices::Column::CreatedAt)
            .order_by_asc(devices::Column::Id)
            .all(self.reader())
            .await
            .store()?
            .into_iter()
            .map(devices::Model::into_domain)
            .collect()
    }

    async fn record_sso_session(&self, session: &SsoSession) -> Result<(), StoreError> {
        self.put_sso_session(session).await
    }

    async fn touch_sso_identity(
        &self,
        issuer: &str,
        subject: &str,
        email: &str,
        at: OffsetDateTime,
    ) -> Result<(), StoreError> {
        match kemlock_app::sso::SsoIdentityRepo::touch_identity(self, issuer, subject, email, at)
            .await
        {
            Ok(()) | Err(StoreError::NotFound) => Ok(()),
            Err(e) => Err(e),
        }
    }

    async fn apply_sso_groups(
        &self,
        user: UserId,
        assignments: &[kemlock_app::sso::GroupAssignment],
        at: OffsetDateTime,
    ) -> Result<(), StoreError> {
        struct FixedClock(OffsetDateTime);
        impl kemlock_app::ports::Clock for FixedClock {
            fn now(&self) -> OffsetDateTime {
                self.0
            }
        }
        kemlock_app::spaces::ApplyGroupRules {
            spaces: self.clone(),
            events: self.clone(),
            clock: FixedClock(at),
        }
        .execute(user, assignments)
        .await
        .map(|_| ())
        .map_err(|e| StoreError::Backend(e.to_string()))
    }

    async fn sso_session_of(&self, id: DeviceId) -> Result<Option<SsoSession>, StoreError> {
        Ok(sso_sessions::Entity::find_by_id(id.0)
            .one(self.reader())
            .await
            .store()?
            .map(sso_sessions::Model::into_domain))
    }

    async fn forget_sso_session(&self, id: DeviceId) -> Result<(), StoreError> {
        sso_sessions::Entity::delete_by_id(id.0)
            .exec(self.writer())
            .await
            .store()?;
        Ok(())
    }

    async fn set_approved_by(
        &self,
        id: DeviceId,
        approver: Option<DeviceId>,
    ) -> Result<(), StoreError> {
        devices::Entity::update_many()
            .col_expr(
                devices::Column::ApprovedBy,
                Expr::value(approver.map(|approver| approver.0)),
            )
            .filter(devices::Column::Id.eq(id.0))
            .exec(self.writer())
            .await
            .store()?;
        Ok(())
    }

    async fn approvals_of(&self, user: UserId) -> Result<Vec<(DeviceId, DeviceId)>, StoreError> {
        Ok(devices::Entity::find()
            .filter(devices::Column::UserId.eq(user.0))
            .filter(devices::Column::ApprovedBy.is_not_null())
            .all(self.reader())
            .await
            .store()?
            .into_iter()
            .filter_map(|row| Some((DeviceId(row.id), DeviceId(row.approved_by?))))
            .collect())
    }

    async fn remove(&self, id: DeviceId) -> Result<(), StoreError> {
        self.delete_device(id, false).await
    }

    async fn remove_signed_out(&self, id: DeviceId) -> Result<(), StoreError> {
        self.delete_device(id, true).await
    }
}

/// Keeps the registration `id` has now as signed out, where that could ever have to be passed
/// on. Read before the device goes, in the same transaction.
async fn record_sign_out(txn: &DatabaseTransaction, id: DeviceId) -> Result<(), StoreError> {
    let Some(device) = devices::Entity::find_by_id(id.0).one(txn).await.store()? else {
        return Ok(());
    };
    if !passed_on(txn, device.user_id).await? {
        return Ok(());
    }
    let device = device.into_domain()?;
    // Out and in again: one row for each device, with its latest registration.
    signed_out_devices::Entity::delete_by_id((device.user.0, id.0))
        .exec(txn)
        .await
        .store()?;
    let now = OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000;
    signed_out_devices::Entity::insert(signed_out_devices::ActiveModel {
        user_id: Set(device.user.0),
        device_id: Set(id.0),
        removed_at: Set(i64::try_from(now).unwrap_or(i64::MAX)),
        registered_at: Set(device.created_at.unix_timestamp()),
        jkt: Set(device.dpop_jkt),
    })
    .exec(txn)
    .await
    .store()?;
    Ok(())
}

/// Whether a sign-out of `user` could ever have to be told to another server: the account is a
/// copy of one that began elsewhere, or its own vault or a space it is in is federated. A server
/// that federates none of them keeps no sign-outs.
async fn passed_on(txn: &DatabaseTransaction, user: Uuid) -> Result<bool, StoreError> {
    if replicated_accounts::Entity::find_by_id(user)
        .one(txn)
        .await
        .store()?
        .is_some()
    {
        return Ok(true);
    }
    let spaces: Vec<Uuid> = members::Entity::find()
        .filter(members::Column::UserId.eq(user))
        .all(txn)
        .await
        .store()?
        .into_iter()
        .map(|member| member.space_id)
        .collect();
    let vaults = std::iter::once(Owner::User(UserId(user)))
        .chain(spaces.into_iter().map(|id| Owner::Space(SpaceId(id))));
    for vault in vaults {
        let federated = vault_federation::Entity::find_by_id(owner_parts(vault))
            .one(txn)
            .await
            .store()?
            .is_some_and(|row| row.policy == Policy::Federated.as_str());
        if federated {
            return Ok(true);
        }
    }
    Ok(false)
}

impl SqlStore {
    /// Deletes the device and what hangs on it. `signed_out` also records that it was, in the
    /// same transaction.
    async fn delete_device(&self, id: DeviceId, signed_out: bool) -> Result<(), StoreError> {
        // The foreign key cascades too; deleting the tokens first keeps this right on a database
        // where it was created without the cascade.
        let txn = self.writer().begin().await.store()?;
        let outcome = async {
            if signed_out {
                // Two sign-outs of one device at once wait for each other: the second finds no
                // device and writes nothing.
                lock_meta(&txn).await?;
                record_sign_out(&txn, id).await?;
            }
            refresh_tokens::Entity::delete_many()
                .filter(refresh_tokens::Column::DeviceId.eq(id.0))
                .exec(&txn)
                .await
                .store()?;
            // What this device approved goes with it.
            auth_requests::Entity::delete_many()
                .filter(auth_requests::Column::ApproverDevice.eq(id.0))
                .exec(&txn)
                .await
                .store()?;
            sso_sessions::Entity::delete_by_id(id.0)
                .exec(&txn)
                .await
                .store()?;
            devices::Entity::delete_by_id(id.0)
                .exec(&txn)
                .await
                .store()?;
            Ok::<(), StoreError>(())
        }
        .await;
        match outcome {
            Ok(()) => txn.commit().await.store(),
            Err(err) => {
                if let Err(rollback) = txn.rollback().await {
                    tracing::warn!(%rollback, "rollback after a failed device removal failed");
                }
                Err(err)
            }
        }
    }
}

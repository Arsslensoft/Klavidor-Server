//! `AccountMoveRepo`: the transaction that writes an account's new password record and the wrap of
//! its root key together (docs/opaque2-pq-spec.md 4.10).

use super::items::lock_meta;
use crate::column_seal::Column as Sealed;
use crate::convert::utc;
use crate::error::StoreResult;
use crate::owner_lock::lock_account;
use crate::store::SqlStore;
use crate::tables::admin::user_state;
use crate::tables::federation::vault_federation;
use crate::tables::federation_wiring::replicated_accounts;
use crate::tables::items::owner_parts;
use crate::tables::{email_changes, pending_erasures, users};
use kemlock_app::ports::StoreError;
use kemlock_app::sealed::account_mark;
use kemlock_app::{AccountMoveRepo, MoveCommit, MoveOutcome};
use kemlock_domain::{Owner, UserId};
use kemlock_federation::home::Policy;
use sea_orm::ActiveValue::Set;
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseTransaction, EntityTrait, QueryFilter, TransactionTrait,
};
use time::OffsetDateTime;

/// Whether a change of the account's address waits for its link.
async fn change_waits<C: ConnectionTrait>(
    db: &C,
    user: UserId,
    now: OffsetDateTime,
) -> Result<bool, StoreError> {
    Ok(email_changes::Entity::find_by_id(user.0)
        .one(db)
        .await
        .store()?
        .is_some_and(|change| change.expires_at > now))
}

impl SqlStore {
    /// Whether this server speaks for the account: its own vault, when federated, has its home
    /// here, and an account that is a copy without such a vault came from here.
    async fn homed_here<C: ConnectionTrait>(
        &self,
        db: &C,
        user: UserId,
    ) -> Result<bool, StoreError> {
        let vault = vault_federation::Entity::find_by_id(owner_parts(Owner::User(user)))
            .one(db)
            .await
            .store()?
            .map(vault_federation::Model::into_domain)
            .transpose()?;
        if let Some(vault) = vault
            && vault.policy == Policy::Federated
        {
            return Ok(vault.home == self.origin());
        }
        Ok(replicated_accounts::Entity::find_by_id(user.0)
            .one(db)
            .await
            .store()?
            .is_none_or(|copy| copy.home == self.origin().0))
    }

    /// The body of the commit's transaction.
    async fn commit_move_in(
        &self,
        txn: &DatabaseTransaction,
        commit: &MoveCommit,
    ) -> Result<MoveOutcome, StoreError> {
        // The two locks the install of new account keys takes, in its order, before anything is
        // read: a write that began earlier has committed by then, and one that begins later waits.
        lock_meta(txn).await?;
        lock_account(txn, commit.user).await?;
        let user = commit.user;
        let Some(row) = users::Entity::find_by_id(user.0).one(txn).await.store()? else {
            return Ok(MoveOutcome::Refused);
        };
        let held = row.resilience()?;
        let (updated_at, stamp, key_version) =
            (row.updated_at, row.security_stamp, row.key_version);
        let before = row.into_domain(self.columns())?;
        if before.opaque_record.as_ref() == Some(&commit.record)
            && before.wrapped_root_key == commit.wrapped_root_key
            && held.auth_protocol_version == 2
            && held.opaque_epoch == commit.epoch
        {
            return Ok(MoveOutcome::AlreadyDone);
        }
        let goes_up = held.auth_protocol_version == 1 || held.opaque_epoch < commit.epoch;
        if account_mark(&before) != commit.account_mark
            || before.key_version != commit.key_version
            || commit.epoch != commit.active_epoch
            || !goes_up
            || change_waits(txn, user, commit.now).await?
            || !self.homed_here(txn, user).await?
            || user_state::Entity::find_by_id(user.0)
                .one(txn)
                .await
                .store()?
                .is_some()
            || pending_erasures::Entity::find_by_id(user.0)
                .one(txn)
                .await
                .store()?
                .is_some()
        {
            return Ok(MoveOutcome::Refused);
        }
        let record = self
            .columns()
            .seal(Sealed::Opaque2Record, user.0, commit.record.clone())?;
        let wrapped_root_key = self.columns().seal(
            Sealed::WrappedRootKey,
            user.0,
            commit.wrapped_root_key.clone(),
        )?;
        let change = users::ActiveModel {
            opaque_record: Set(None),
            opaque2_record: Set(Some(record)),
            wrapped_root_key: Set(wrapped_root_key),
            auth_protocol_version: Set(2),
            opaque_epoch: Set(i64::from(commit.epoch)),
            updated_at: Set(utc(commit.now)),
            ..Default::default()
        };
        let written = users::Entity::update_many()
            .set(change)
            .filter(users::Column::Id.eq(user.0))
            .filter(users::Column::UpdatedAt.eq(updated_at))
            .filter(users::Column::SecurityStamp.eq(stamp))
            .filter(users::Column::KeyVersion.eq(key_version))
            .exec(txn)
            .await
            .store()?;
        Ok(if written.rows_affected == 1 {
            MoveOutcome::Written
        } else {
            MoveOutcome::Refused
        })
    }
}

impl AccountMoveRepo for SqlStore {
    async fn email_change_waits(
        &self,
        user: UserId,
        now: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        change_waits(self.reader(), user, now).await
    }

    async fn account_homed_here(&self, user: UserId) -> Result<bool, StoreError> {
        self.homed_here(self.reader(), user).await
    }

    async fn commit_move(&self, commit: &MoveCommit) -> Result<MoveOutcome, StoreError> {
        let txn = self.writer().begin().await.store()?;
        // An error drops the transaction, which rolls it back.
        let outcome = self.commit_move_in(&txn, commit).await?;
        if outcome == MoveOutcome::Written {
            txn.commit().await.store()?;
        } else {
            txn.rollback().await.store()?;
        }
        Ok(outcome)
    }
}

//! `SendRepo` on `sends`.

use crate::convert::{from_i64, utc};
use crate::error::StoreResult;
use crate::owner_lock::{begin_locked, begin_locked_at};
use crate::store::SqlStore;
use crate::tables::federation_wiring::federation_replicated_sends as replicated;
use crate::tables::sends::{self, untouched, used};
use kemlock_app::ports::StoreError;
use kemlock_app::quota::{QuotaRefusal, check};
use kemlock_app::sends::SendRepo;
use kemlock_domain::{BlobId, UserId};
use kemlock_domain::sends::{MAX_ACCESS_COUNT, SendId, SendRecord};
use sea_orm::ActiveValue::Set;
use sea_orm::sea_query::Expr;
use sea_orm::{
    ColumnTrait, Condition, ConnectionTrait, EntityTrait, QueryFilter, QueryOrder, QuerySelect,
    TransactionTrait,
};
use std::collections::HashMap;
use time::OffsetDateTime;
use uuid::Uuid;

/// What the owner's file Sends announced, read as their sizes alone.
async fn file_send_total_in<C: ConnectionTrait>(
    conn: &C,
    owner: UserId,
) -> Result<u64, StoreError> {
    let sizes: Vec<Option<i64>> = sends::Entity::find()
        .select_only()
        .column(sends::Column::FileSize)
        .filter(sends::Column::OwnerId.eq(owner.0))
        .filter(sends::Column::FileSize.is_not_null())
        .into_tuple()
        .all(conn)
        .await
        .store()?;
    sizes
        .into_iter()
        .flatten()
        .try_fold(0u64, |total, size| -> Result<u64, StoreError> {
            Ok(total.saturating_add(from_i64(size, "send file size")?))
        })
}

/// Records that `send` has its id, before its row is added: `Duplicate` when the id was ever
/// stored here, also by a Send that is gone.
async fn take_id<C: ConnectionTrait>(conn: &C, send: &SendRecord) -> Result<(), StoreError> {
    used::Entity::insert(used::ActiveModel {
        send_id: Set(send.id.0),
        owner_id: Set(send.owner.0),
        removed_at: Set(None),
        deleted: Set(false),
    })
    .exec(conn)
    .await
    .store()?;
    Ok(())
}

/// Why a Send's row goes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Gone {
    /// Its date came, or it never got its file.
    Purged,
    /// Its owner deleted it here.
    ByOwner,
    /// The vault's home says it is gone.
    SaidByHome,
}

impl SqlStore {
    /// Takes a Send's row out, and says so on the record of its id: when a copy went (or one the
    /// home says is gone), so that this server, as the home, can say it, and whether it was
    /// deleted for good.
    pub(crate) async fn take_out_send(&self, id: SendId, why: Gone) -> Result<(), StoreError> {
        let txn = self.writer().begin().await.store()?;
        let Some(owner) = sends::Entity::find_by_id(id.0)
            .select_only()
            .column(sends::Column::OwnerId)
            .into_tuple::<Uuid>()
            .one(&txn)
            .await
            .store()?
        else {
            return Ok(());
        };
        sends::Entity::delete_by_id(id.0)
            .exec(&txn)
            .await
            .store()?;
        let copy = replicated::Entity::find_by_id(id.0)
            .one(&txn)
            .await
            .store()?
            .is_some();
        let removed_at =
            (copy || why == Gone::SaidByHome).then(|| utc(OffsetDateTime::now_utc()));
        let deleted = why != Gone::Purged;
        // A Send restored from a backup may have no record yet.
        let recorded = used::Entity::find_by_id(id.0).one(&txn).await.store()?;
        match recorded {
            None => {
                let record = used::ActiveModel {
                    send_id: Set(id.0),
                    owner_id: Set(owner),
                    removed_at: Set(removed_at),
                    deleted: Set(deleted),
                };
                used::Entity::insert(record).exec(&txn).await.store()?;
            }
            Some(recorded) => {
                let record = used::ActiveModel {
                    removed_at: Set(removed_at.or(recorded.removed_at)),
                    deleted: Set(deleted || recorded.deleted),
                    ..Default::default()
                };
                used::Entity::update_many()
                    .set(record)
                    .filter(used::Column::SendId.eq(id.0))
                    .exec(&txn)
                    .await
                    .store()?;
            }
        }
        txn.commit().await.store()?;
        Ok(())
    }
}

impl SendRepo for SqlStore {
    async fn add_send(&self, send: &SendRecord) -> Result<(), StoreError> {
        // A Send's sealed key is a wrap of the owner's root key: written under the owner's lock.
        let txn = begin_locked(self, send.owner).await?;
        take_id(&txn, send).await?;
        sends::Entity::insert(sends::active(send)?)
            .exec(&txn)
            .await
            .store()?;
        txn.commit().await.store()?;
        Ok(())
    }

    async fn add_send_within_quota(
        &self,
        send: &SendRecord,
        quota: Option<u64>,
    ) -> Result<Result<(), QuotaRefusal>, StoreError> {
        self.add_send_within_quota_at(send, quota, None).await
    }

    /// The sum and the insert in one transaction, under the store's quota gate, and the check of
    /// the key version the Send's sealed key is for, under the owner's lock.
    async fn add_send_within_quota_at(
        &self,
        send: &SendRecord,
        quota: Option<u64>,
        key_version: Option<u32>,
    ) -> Result<Result<(), QuotaRefusal>, StoreError> {
        let _gate = self.quota_gate().await;
        let txn = begin_locked_at(self, send.owner, key_version).await?;
        let outcome = async {
            if let (Some(_), Some(file)) = (quota, send.file) {
                let used = file_send_total_in(&txn, send.owner).await?;
                if let Err(refusal) = check(quota, used, file.size) {
                    return Ok(Err(refusal));
                }
            }
            take_id(&txn, send).await?;
            sends::Entity::insert(sends::active(send)?)
                .exec(&txn)
                .await
                .store()?;
            Ok::<_, StoreError>(Ok(()))
        }
        .await;
        match outcome {
            Ok(done) => {
                txn.commit().await.store()?;
                Ok(done)
            }
            Err(err) => {
                if let Err(rollback) = txn.rollback().await {
                    tracing::warn!(%rollback, "rollback after adding a Send failed");
                }
                Err(err)
            }
        }
    }

    async fn send_by_id(&self, id: SendId) -> Result<Option<SendRecord>, StoreError> {
        // The writer, not the reader: a Send was just made or its count just moved, and a recipient
        // must see the same count the next opener will be held to.
        sends::Entity::find_by_id(id.0)
            .one(self.writer())
            .await
            .store()?
            .map(sends::Model::into_domain)
            .transpose()
    }

    async fn sends_of(&self, owner: UserId) -> Result<Vec<SendRecord>, StoreError> {
        sends::Entity::find()
            .filter(sends::Column::OwnerId.eq(owner.0))
            .order_by_desc(sends::Column::CreatedAt)
            .order_by_asc(sends::Column::Id)
            .all(self.reader())
            .await
            .store()?
            .into_iter()
            .map(sends::Model::into_domain)
            .collect()
    }

    async fn file_send_total(&self, owner: UserId) -> Result<u64, StoreError> {
        file_send_total_in(self.reader(), owner).await
    }

    async fn send_ids_of(&self, owner: UserId) -> Result<Vec<SendId>, StoreError> {
        let ids: Vec<Uuid> = sends::Entity::find()
            .select_only()
            .column(sends::Column::Id)
            .filter(sends::Column::OwnerId.eq(owner.0))
            .order_by_desc(sends::Column::CreatedAt)
            .order_by_asc(sends::Column::Id)
            .into_tuple()
            .all(self.reader())
            .await
            .store()?;
        Ok(ids.into_iter().map(SendId).collect())
    }

    async fn send_ids_after(
        &self,
        owner: UserId,
        after: Option<SendId>,
        limit: u32,
    ) -> Result<Vec<SendId>, StoreError> {
        let mut query = sends::Entity::find()
            .select_only()
            .column(sends::Column::Id)
            .filter(sends::Column::OwnerId.eq(owner.0));
        if let Some(after) = after {
            query = query.filter(sends::Column::Id.gt(after.0));
        }
        let ids: Vec<Uuid> = query
            .order_by_asc(sends::Column::Id)
            .limit(u64::from(limit))
            .into_tuple()
            .all(self.reader())
            .await
            .store()?;
        Ok(ids.into_iter().map(SendId).collect())
    }

    async fn sends_by_ids(
        &self,
        owner: UserId,
        ids: &[SendId],
    ) -> Result<Vec<SendRecord>, StoreError> {
        let mut found: HashMap<Uuid, sends::Model> = sends::Entity::find()
            .filter(sends::Column::OwnerId.eq(owner.0))
            .filter(sends::Column::Id.is_in(ids.iter().map(|id| id.0)))
            .all(self.reader())
            .await
            .store()?
            .into_iter()
            .map(|row| (row.id, row))
            .collect();
        ids.iter()
            .filter_map(|id| found.remove(&id.0))
            .map(sends::Model::into_domain)
            .collect()
    }

    async fn update_send(&self, send: &SendRecord) -> Result<(), StoreError> {
        self.update_send_at(send, None).await
    }

    async fn update_send_at(
        &self,
        send: &SendRecord,
        key_version: Option<u32>,
    ) -> Result<(), StoreError> {
        // An edit writes the Send's `meta`, which is sealed under the key a rotation's install
        // replaces. Under the owner's lock like `add_send`, it either commits before the install
        // reads (and is re-sealed by it) or waits for the install and then writes the new meta.
        let txn = begin_locked_at(self, send.owner, key_version).await?;
        let row = sends::ActiveModel {
            meta: Set(send.meta.clone()),
            payload: Set(send.payload.clone()),
            password_salt: Set(send.password.as_ref().map(|p| p.salt.clone())),
            password_hash: Set(send.password.as_ref().map(|p| p.hash.clone())),
            password_format: Set(send.password.as_ref().map(|p| i64::from(p.format.number()))),
            max_access: Set(send.max_access.map(i64::from)),
            hide_email: Set(send.hide_email),
            disabled: Set(send.disabled),
            expires_at: Set(send.expires_at.map(utc)),
            deletion_at: Set(utc(send.deletion_at)),
            revised_at: Set(utc(send.revised_at)),
            ..untouched()
        };
        let result = sends::Entity::update_many()
            .set(row)
            .filter(sends::Column::Id.eq(send.id.0))
            .exec(&txn)
            .await
            .store()?;
        if result.rows_affected == 0 {
            // The transaction is dropped, which rolls it back.
            return Err(StoreError::NotFound);
        }
        txn.commit().await.store()?;
        Ok(())
    }

    /// One conditional update: of two uploads of one file finishing together, exactly one sees a
    /// row change.
    async fn mark_send_file_ready(&self, id: SendId, blob: BlobId) -> Result<bool, StoreError> {
        let row = sends::ActiveModel {
            file_ready: Set(true),
            ..untouched()
        };
        let result = sends::Entity::update_many()
            .set(row)
            .filter(sends::Column::Id.eq(id.0))
            .filter(sends::Column::FileBlobId.eq(blob.to_uuid()))
            .filter(sends::Column::FileReady.eq(false))
            .exec(self.writer())
            .await
            .store()?;
        Ok(result.rows_affected > 0)
    }

    /// One statement that counts only below the limit: two openers racing for the last view
    /// can't both win, and any number of openers of an unlimited Send all do.
    ///
    /// The revision time is left alone: it orders the owner's edits between servers, and a view
    /// must not make a replica's copy look newer than an edit made at the home.
    async fn count_send_view(&self, id: SendId, _at: OffsetDateTime) -> Result<bool, StoreError> {
        let (one_more, below_limit) = view_expressions();
        let result = sends::Entity::update_many()
            .col_expr(sends::Column::AccessCount, one_more)
            .filter(sends::Column::Id.eq(id.0))
            .filter(sends::Column::AccessCount.lt(i64::from(MAX_ACCESS_COUNT)))
            .filter(below_limit)
            .exec(self.writer())
            .await
            .store()?;
        if result.rows_affected == 1 {
            return Ok(true);
        }
        // At the most it holds the count stays, and a Send with no view limit still opens.
        let full = sends::Entity::find()
            .select_only()
            .column(sends::Column::Id)
            .filter(sends::Column::Id.eq(id.0))
            .filter(sends::Column::MaxAccess.is_null())
            .filter(sends::Column::AccessCount.gte(i64::from(MAX_ACCESS_COUNT)))
            .into_tuple::<Uuid>()
            .one(self.writer())
            .await
            .store()?;
        Ok(full.is_some())
    }

    async fn remove_send(&self, id: SendId) -> Result<(), StoreError> {
        self.take_out_send(id, Gone::Purged).await
    }

    async fn remove_send_for_good(&self, id: SendId) -> Result<(), StoreError> {
        self.take_out_send(id, Gone::ByOwner).await
    }

    async fn sends_to_delete(
        &self,
        now: OffsetDateTime,
        abandoned_before: OffsetDateTime,
        limit: u32,
    ) -> Result<Vec<SendRecord>, StoreError> {
        let abandoned = Condition::all()
            .add(sends::Column::FileBlobId.is_not_null())
            .add(sends::Column::FileReady.eq(false))
            .add(sends::Column::CreatedAt.lt(utc(abandoned_before)));
        let due = Condition::any()
            .add(sends::Column::DeletionAt.lte(utc(now)))
            .add(abandoned);
        let rows = sends::Entity::find()
            .filter(due)
            .order_by_asc(sends::Column::CreatedAt)
            .order_by_asc(sends::Column::Id)
            .limit(u64::from(limit))
            .all(self.reader())
            .await
            .store()?;
        // A row that can't be read is left where it is: it must not keep every other account's
        // Sends from being deleted.
        Ok(rows
            .into_iter()
            .filter_map(|row| {
                let id = row.id;
                row.into_domain()
                    .inspect_err(|e| tracing::warn!(send = %id, error = %e, "unreadable Send"))
                    .ok()
            })
            .collect())
    }
}

/// `access_count + 1`, and the condition that the count is still below the limit, when there is
/// one.
fn view_expressions() -> (Expr, Condition) {
    // Only here: with `ExprTrait` in scope, `Column::eq` would be ambiguous.
    use sea_orm::sea_query::ExprTrait;
    let below_limit = Condition::any()
        .add(Expr::col(sends::Column::MaxAccess).is_null())
        .add(Expr::col(sends::Column::AccessCount).lt(Expr::col(sends::Column::MaxAccess)));
    (Expr::col(sends::Column::AccessCount).add(1), below_limit)
}

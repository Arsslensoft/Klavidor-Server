//! `AttachmentRepo` on `attachments`.

use crate::convert::utc;
use crate::error::StoreResult;
use crate::owner_lock::lock_owner;
use crate::repo::items::lock_meta;
use crate::repo::spaces::finish;
use crate::repo::usage::total;
use crate::store::SqlStore;
use crate::tables::attachments::{self, PENDING, READY};
use crate::tables::space_tables::spaces;
use crate::tables::{attachment_origins, erased_owners, items, users};
use sea_orm::ActiveValue::Set;
use kemlock_app::files::AttachmentRepo;
use kemlock_app::ports::StoreError;
use kemlock_app::quota::{MAX_FILES_PER_ITEM, MAX_PENDING_UPLOADS, QuotaRefusal, check};
use kemlock_domain::{Attachment, AttachmentId, Owner};
use sea_orm::sea_query::{Expr, Query, SelectStatement};
use sea_orm::{
    ColumnTrait, Condition, ConnectionTrait, DatabaseTransaction, EntityTrait, PaginatorTrait,
    QueryFilter, QueryOrder, QuerySelect, Select, TransactionTrait,
};
use time::{Duration, OffsetDateTime};

/// Keeps that `attachment` was uploaded here: no peer, not removed.
async fn note_local(
    txn: &DatabaseTransaction,
    attachment: &Attachment,
) -> Result<(), StoreError> {
    let (owner_type, owner_id) = items::owner_parts(attachment.owner);
    attachment_origins::Entity::delete_by_id(attachment.id.0)
        .exec(txn)
        .await
        .store()?;
    attachment_origins::Entity::insert(attachment_origins::ActiveModel {
        attachment_id: Set(attachment.id.0),
        owner_type: Set(owner_type),
        owner_id: Set(owner_id),
        peer: Set(None),
        removed_at: Set(None),
    })
    .exec(txn)
    .await
    .store()?;
    Ok(())
}

/// Keeps that the file of `row` was deleted here (`BlobSync::attachment_deleted`).
async fn note_deleted(
    txn: &DatabaseTransaction,
    row: &attachments::Model,
) -> Result<(), StoreError> {
    attachment_origins::Entity::delete_by_id(row.id)
        .exec(txn)
        .await
        .store()?;
    attachment_origins::Entity::insert(attachment_origins::ActiveModel {
        attachment_id: Set(row.id),
        owner_type: Set(row.owner_type),
        owner_id: Set(row.owner_id),
        peer: Set(None),
        removed_at: Set(Some(OffsetDateTime::now_utc().unix_timestamp())),
    })
    .exec(txn)
    .await
    .store()?;
    Ok(())
}

/// Refuses (`NotFound`) a file for an account or a space that was erased while the announcement
/// waited, as item writes are refused: the row would stay behind, where no erasure looks again. An
/// owner whose row is there again takes files. The caller holds the `server_meta` lock.
async fn refuse_erased_owner(txn: &DatabaseTransaction, owner: Owner) -> Result<(), StoreError> {
    let erased = erased_owners::Entity::find_by_id(items::owner_parts(owner))
        .one(txn)
        .await
        .store()?;
    if erased.is_none() {
        return Ok(());
    }
    let there = match owner {
        Owner::User(user) => users::Entity::find_by_id(user.0)
            .one(txn)
            .await
            .store()?
            .is_some(),
        Owner::Space(space) => spaces::Entity::find_by_id(space.0)
            .one(txn)
            .await
            .store()?
            .is_some(),
    };
    if there {
        Ok(())
    } else {
        Err(StoreError::NotFound)
    }
}

/// `SELECT 1 FROM items WHERE items.id = attachments.item_id`, for an `EXISTS` over the item of
/// the attachment row at hand.
fn item_row() -> SelectStatement {
    // Only here: with `ExprTrait` in scope, `Column::eq` would be ambiguous.
    use sea_orm::sea_query::ExprTrait;
    Query::select()
        .expr(Expr::val(1))
        .from(items::Entity)
        .and_where(
            Expr::col((items::Entity, items::Column::Id))
                .equals((attachments::Entity, attachments::Column::ItemId)),
        )
        .take()
}

/// What the owner's attachments announced, pending ones included, on `db`. The database adds them
/// up: an owner may have any number of rows.
async fn bytes_of<C: ConnectionTrait>(db: &C, owner: Owner) -> Result<u64, StoreError> {
    total(db, of_owner(owner), "size").await
}

fn of_owner(owner: Owner) -> Select<attachments::Entity> {
    let (kind, id) = match owner {
        Owner::User(user) => (Owner::TYPE_USER, user.0),
        Owner::Space(space) => (Owner::TYPE_SPACE, space.0),
    };
    attachments::Entity::find()
        .filter(attachments::Column::OwnerType.eq(i16::from(kind)))
        .filter(attachments::Column::OwnerId.eq(id))
}

/// Drops the owner's pending rows older than an hour. An upload that is running is younger than
/// that: a body that stalls is broken off after two minutes.
async fn drop_stale_pending(txn: &DatabaseTransaction, owner: Owner) -> Result<(), StoreError> {
    let before = OffsetDateTime::now_utc() - Duration::hours(1);
    attachments::Entity::delete_many()
        .filter(attachments::Column::OwnerType.eq(i16::from(match owner {
            Owner::User(_) => Owner::TYPE_USER,
            Owner::Space(_) => Owner::TYPE_SPACE,
        })))
        .filter(attachments::Column::OwnerId.eq(match owner {
            Owner::User(user) => user.0,
            Owner::Space(space) => space.0,
        }))
        .filter(attachments::Column::Status.eq(PENDING))
        .filter(attachments::Column::CreatedAt.lt(utc(before)))
        .exec(txn)
        .await
        .store()?;
    Ok(())
}

/// Whether the owner of `attachment` has as many pending uploads, or its item as many files, as
/// are taken.
async fn too_many(txn: &DatabaseTransaction, attachment: &Attachment) -> Result<bool, StoreError> {
    let mut pending = of_owner(attachment.owner)
        .filter(attachments::Column::Status.eq(PENDING))
        .count(txn)
        .await
        .store()?;
    if pending >= MAX_PENDING_UPLOADS {
        drop_stale_pending(txn, attachment.owner).await?;
        pending = of_owner(attachment.owner)
            .filter(attachments::Column::Status.eq(PENDING))
            .count(txn)
            .await
            .store()?;
    }
    if pending >= MAX_PENDING_UPLOADS {
        return Ok(true);
    }
    let of_item = attachments::Entity::find()
        .filter(attachments::Column::ItemId.eq(attachment.item.0))
        .count(txn)
        .await
        .store()?;
    Ok(of_item >= MAX_FILES_PER_ITEM)
}

impl AttachmentRepo for SqlStore {
    async fn add(&self, attachment: &Attachment) -> Result<(), StoreError> {
        let txn = self.writer().begin().await.store()?;
        let outcome = async {
            lock_meta(&txn).await?;
            refuse_erased_owner(&txn, attachment.owner).await?;
            attachments::Entity::insert(attachments::active(attachment)?)
                .exec(&txn)
                .await
                .store()?;
            note_local(&txn, attachment).await?;
            Ok::<(), StoreError>(())
        }
        .await;
        finish(txn, outcome, "a failed attachment add").await
    }

    /// The sum and the insert in one transaction, under the store's quota gate.
    async fn add_within_quota(
        &self,
        attachment: &Attachment,
        limit: Option<u64>,
    ) -> Result<Result<(), QuotaRefusal>, StoreError> {
        let _gate = self.quota_gate().await;
        let txn = self.writer().begin().await.store()?;
        let outcome = async {
            // Erasures take this lock first too: none lands between the check and the row.
            lock_meta(&txn).await?;
            refuse_erased_owner(&txn, attachment.owner).await?;
            // Bytes alone don't bound the rows: a file may be one byte, and never sent.
            if too_many(&txn, attachment).await? {
                return Ok(Err(QuotaRefusal::TooMany));
            }
            if limit.is_some() {
                // The owner's row is the lock across replicas on PostgreSQL and MySQL (see
                // `owner_lock`); the gate above covers this process.
                lock_owner(&txn, attachment.owner).await?;
                let used = bytes_of(&txn, attachment.owner).await?;
                if let Err(refusal) = check(limit, used, attachment.size) {
                    return Ok(Err(refusal));
                }
            }
            attachments::Entity::insert(attachments::active(attachment)?)
                .exec(&txn)
                .await
                .store()?;
            note_local(&txn, attachment).await?;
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
                    tracing::warn!(%rollback, "rollback after adding an attachment failed");
                }
                Err(err)
            }
        }
    }

    async fn by_id(&self, id: AttachmentId) -> Result<Option<Attachment>, StoreError> {
        attachments::Entity::find_by_id(id.0)
            .one(self.reader())
            .await
            .store()?
            .map(attachments::Model::into_domain)
            .transpose()
    }

    async fn attachment_bytes(&self, owner: Owner) -> Result<u64, StoreError> {
        bytes_of(self.writer(), owner).await
    }

    /// One conditional update: of two uploads of one file finishing together, exactly one sees
    /// a row change.
    async fn mark_ready(&self, id: AttachmentId) -> Result<bool, StoreError> {
        let updated = attachments::Entity::update_many()
            .col_expr(attachments::Column::Status, Expr::val(READY))
            .filter(attachments::Column::Id.eq(id.0))
            .filter(attachments::Column::Status.eq(PENDING))
            .exec(self.writer())
            .await
            .store()?;
        Ok(updated.rows_affected > 0)
    }

    async fn remove(&self, id: AttachmentId) -> Result<(), StoreError> {
        let txn = self.writer().begin().await.store()?;
        let outcome = async {
            // Federation lists ready files, so another server may list this one for ever.
            if let Some(row) = attachments::Entity::find_by_id(id.0)
                .one(&txn)
                .await
                .store()?
                && row.status == READY
            {
                note_deleted(&txn, &row).await?;
            }
            attachments::Entity::delete_by_id(id.0)
                .exec(&txn)
                .await
                .store()?;
            Ok::<(), StoreError>(())
        }
        .await;
        finish(txn, outcome, "a failed file removal").await
    }

    async fn of_owner(&self, owner: Owner) -> Result<Vec<Attachment>, StoreError> {
        let (kind, id) = match owner {
            Owner::User(user) => (Owner::TYPE_USER, user.0),
            Owner::Space(space) => (Owner::TYPE_SPACE, space.0),
        };
        attachments::Entity::find()
            .filter(attachments::Column::OwnerType.eq(i16::from(kind)))
            .filter(attachments::Column::OwnerId.eq(id))
            .order_by_asc(attachments::Column::CreatedAt)
            .order_by_asc(attachments::Column::Id)
            .all(self.reader())
            .await
            .store()?
            .into_iter()
            .map(attachments::Model::into_domain)
            .collect()
    }

    /// Old rows that are still pending (an upload nobody finished) or whose item has no row: it
    /// never came, or the tombstone purge deleted it.
    async fn orphans(
        &self,
        before: OffsetDateTime,
        limit: u32,
    ) -> Result<Vec<Attachment>, StoreError> {
        let orphaned = Condition::any()
            .add(attachments::Column::Status.eq(PENDING))
            .add(Expr::not_exists(item_row()));
        attachments::Entity::find()
            .filter(attachments::Column::CreatedAt.lt(utc(before)))
            .filter(orphaned)
            .order_by_asc(attachments::Column::CreatedAt)
            .order_by_asc(attachments::Column::Id)
            .limit(u64::from(limit))
            .all(self.reader())
            .await
            .store()?
            .into_iter()
            .map(attachments::Model::into_domain)
            .collect()
    }
}

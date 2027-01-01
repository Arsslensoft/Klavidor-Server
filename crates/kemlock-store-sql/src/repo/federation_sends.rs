//! `SendSync` on `SqlStore`: the Sends federation copies to a replica, as rows of `sends` with the
//! file's bytes in blob storage, and the marker of which rows are copies.

use crate::convert::utc;
use crate::error::{StoreResult, is_unique_violation, map_db};
use crate::repo::sends::Gone;
use crate::store::SqlStore;
use crate::tables::federation_wiring::federation_replicated_sends as replicated;
use crate::tables::sends::{self, active, untouched, used};
use kemlock_app::ports::StoreError;
use kemlock_domain::sends::{SendId, SendRecord};
use kemlock_domain::{BlobId, Owner, ServerId, UserId};
use kemlock_federation::home::{Policy, former_home_still_counts};
use kemlock_federation::ports::VaultRepo;
use kemlock_federation::sendsync::{
    REMOVALS_KEPT, SendApply, SendSync, full_revision_until, revised, with_removals,
};
use sea_orm::ActiveValue::Set;
use sea_orm::{
    ColumnTrait, Condition, EntityTrait, QueryFilter, QueryOrder, QuerySelect, TransactionTrait,
};
use time::OffsetDateTime;

impl SendSync for SqlStore {
    async fn sends_after(
        &self,
        owner: Owner,
        after: SendId,
        limit: u32,
        not_from: ServerId,
    ) -> Result<Vec<SendRecord>, StoreError> {
        let Owner::User(user) = owner else {
            return Ok(Vec::new());
        };
        // The copies that came from the asker: it holds the originals.
        let theirs: Vec<uuid::Uuid> = replicated::Entity::find()
            .filter(replicated::Column::FromServer.eq(not_from.0))
            .all(self.reader())
            .await
            .store()?
            .into_iter()
            .map(|m| m.send_id)
            .collect();
        let mut query = sends::Entity::find()
            .filter(sends::Column::OwnerId.eq(user.0))
            .filter(sends::Column::Id.gt(after.0));
        if !theirs.is_empty() {
            query = query.filter(sends::Column::Id.is_not_in(theirs));
        }
        query
            // A note, or a file Send whose bytes have arrived.
            .filter(
                Condition::any()
                    .add(sends::Column::FileBlobId.is_null())
                    .add(sends::Column::FileReady.eq(true)),
            )
            .order_by_asc(sends::Column::Id)
            .limit(u64::from(limit))
            .all(self.reader())
            .await
            .store()?
            .into_iter()
            .map(sends::Model::into_domain)
            .collect()
    }

    async fn sends_after_as_home(
        &self,
        owner: Owner,
        after: SendId,
        limit: u32,
        deleted_only: bool,
    ) -> Result<Vec<SendRecord>, StoreError> {
        let Owner::User(user) = owner else {
            return Ok(Vec::new());
        };
        let rows = sends::Entity::find()
            .filter(sends::Column::OwnerId.eq(user.0))
            .filter(sends::Column::Id.gt(after.0))
            .filter(
                Condition::any()
                    .add(sends::Column::FileBlobId.is_null())
                    .add(sends::Column::FileReady.eq(true)),
            )
            .order_by_asc(sends::Column::Id)
            .limit(u64::from(limit))
            .all(self.reader())
            .await
            .store()?
            .into_iter()
            .map(sends::Model::into_domain)
            .collect::<Result<Vec<_>, _>>()?;
        let since = utc(OffsetDateTime::now_utc() - REMOVALS_KEPT);
        let mut gone = used::Entity::find()
            .filter(used::Column::OwnerId.eq(user.0))
            .filter(used::Column::SendId.gt(after.0))
            .filter(used::Column::RemovedAt.gte(since));
        if deleted_only {
            gone = gone.filter(used::Column::Deleted.eq(true));
        }
        let gone = gone
            .order_by_asc(used::Column::SendId)
            .limit(u64::from(limit))
            .all(self.reader())
            .await
            .store()?
            .into_iter()
            .filter_map(|record| Some((SendId(record.send_id), record.removed_at?)))
            .collect();
        Ok(with_removals(rows, user, gone, limit))
    }

    async fn send_of_blob(&self, blob: BlobId) -> Result<Option<SendRecord>, StoreError> {
        sends::Entity::find()
            .filter(sends::Column::FileBlobId.eq(blob.to_uuid()))
            .one(self.reader())
            .await
            .store()?
            .map(sends::Model::into_domain)
            .transpose()
    }

    async fn send_row(&self, id: SendId) -> Result<Option<SendRecord>, StoreError> {
        sends::Entity::find_by_id(id.0)
            .one(self.writer())
            .await
            .store()?
            .map(sends::Model::into_domain)
            .transpose()
    }

    async fn refuses_new_send(&self, send: &SendRecord) -> Result<bool, StoreError> {
        Ok(used::Entity::find_by_id(send.id.0)
            .one(self.writer())
            .await
            .store()?
            .is_some_and(|taken| taken.deleted || taken.owner_id != send.owner.0))
    }

    async fn apply_replicated_send(
        &self,
        from: ServerId,
        send: &SendRecord,
    ) -> Result<SendApply, StoreError> {
        let vault = VaultRepo::get_vault(self, Owner::User(send.owner))
            .await?
            .filter(|v| v.policy == Policy::Federated);
        let from_home = vault.as_ref().is_some_and(|v| v.home == from);
        // A server that was the home counted views then, which a promotion's new home lacks
        // until the move has settled.
        let now = OffsetDateTime::now_utc()
            .unix_timestamp()
            .max(0)
            .unsigned_abs();
        let was_home = vault
            .as_ref()
            .is_some_and(|v| former_home_still_counts(v, from, now));
        let held = sends::Entity::find_by_id(send.id.0)
            .one(self.writer())
            .await
            .store()?
            .map(sends::Model::into_domain)
            .transpose()?;
        let Some(held) = held else {
            // Only the vault's home may add a new Send for its account: a non-home replica in the
            // set may only sync higher view counts onto Sends already held here.
            if !from_home || self.refuses_new_send(send).await? {
                return Ok(SendApply::Unchanged);
            }
            // The row, the id and the mark go in together: a stop between them would leave a
            // copy that looks as if it had been made here.
            let txn = self.writer().begin().await.store()?;
            match sends::Entity::insert(active(send)?).exec(&txn).await {
                Ok(_) => {}
                // Another visit added it first.
                Err(err) if is_unique_violation(&err) => {
                    let _ = txn.rollback().await;
                    return Ok(SendApply::Unchanged);
                }
                Err(err) => return Err(map_db(err)),
            }
            let taken = used::Entity::find_by_id(send.id.0)
                .one(&txn)
                .await
                .store()?;
            match taken {
                None => {
                    used::Entity::insert(used::ActiveModel {
                        send_id: Set(send.id.0),
                        owner_id: Set(send.owner.0),
                        removed_at: Set(None),
                        deleted: Set(false),
                    })
                    .exec(&txn)
                    .await
                    .store()?;
                }
                // Dropped here before and held again: it is not gone.
                Some(_) => {
                    let back = used::ActiveModel {
                        removed_at: Set(None),
                        ..Default::default()
                    };
                    used::Entity::update_many()
                        .set(back)
                        .filter(used::Column::SendId.eq(send.id.0))
                        .exec(&txn)
                        .await
                        .store()?;
                }
            }
            let marked = replicated::Entity::find_by_id(send.id.0)
                .one(&txn)
                .await
                .store()?;
            if marked.is_none() {
                replicated::Entity::insert(replicated::ActiveModel {
                    send_id: Set(send.id.0),
                    from_server: Set(from.0),
                })
                .exec(&txn)
                .await
                .store()?;
            }
            txn.commit().await.store()?;
            return Ok(SendApply::Added);
        };
        if held.owner != send.owner {
            return Ok(SendApply::Unchanged);
        }
        // The revision (its password, view limit, expiry, deletion date) may only be changed by
        // the server a copy came from, or by the vault's home, which a promotion can move: a Send
        // made here has no mark, and a copy from one peer isn't for another peer to rewrite. The
        // view count is the larger one, so a limit used up at one server stays used up at the
        // others. A Send with a view limit is opened at its home only, so of such a Send only a
        // server that is or was the home has views to report: any other can't use them up.
        let copied_from = replicated::Entity::find_by_id(send.id.0)
            .one(self.writer())
            .await
            .store()?
            .map(|mark| mark.from_server);
        let may_revise = copied_from == Some(from.0) || from_home;
        let revision = revised(
            &held,
            send,
            from,
            from_home,
            copied_from.map(ServerId),
            was_home,
            match vault.as_ref() {
                Some(vault) => {
                    let earlier = self
                        .earlier_promotions(vault.owner)
                        .await
                        .unwrap_or_default();
                    full_revision_until(vault, &earlier, from)
                }
                None => None,
            },
            OffsetDateTime::now_utc(),
        );
        let mut more_views = send.access_count > held.access_count;
        if more_views && !may_revise && !was_home && held.max_access.is_some() {
            tracing::warn!(%from, send = ?send.id, "a server that opens no limited Send reports more views of one: not taken");
            more_views = false;
        }
        if revision.is_none() && !more_views {
            return Ok(SendApply::Unchanged);
        }
        let mut wrote = false;
        if let Some(next) = revision {
            // The wrap of the link key is replaced when the account replaces its keys.
            let row = sends::ActiveModel {
                sealed_key: Set(next.sealed_key.clone()),
                meta: Set(next.meta.clone()),
                payload: Set(next.payload.clone()),
                password_salt: Set(next.password.as_ref().map(|p| p.salt.clone())),
                password_hash: Set(next.password.as_ref().map(|p| p.hash.clone())),
                password_format: Set(next.password.as_ref().map(|p| i64::from(p.format.number()))),
                max_access: Set(next.max_access.map(i64::from)),
                hide_email: Set(next.hide_email),
                disabled: Set(next.disabled),
                expires_at: Set(next.expires_at.map(utc)),
                deletion_at: Set(utc(next.deletion_at)),
                revised_at: Set(utc(next.revised_at)),
                ..untouched()
            };
            // Only where the row is still the one that was read: an edit or a view in between
            // is left to the next visit.
            let written = sends::Entity::update_many()
                .set(row)
                .filter(sends::Column::Id.eq(send.id.0))
                .filter(sends::Column::RevisedAt.eq(utc(held.revised_at)))
                .exec(self.writer())
                .await
                .store()?;
            wrote |= written.rows_affected > 0;
        }
        if more_views {
            let row = sends::ActiveModel {
                access_count: Set(i64::from(send.access_count)),
                ..untouched()
            };
            let written = sends::Entity::update_many()
                .set(row)
                .filter(sends::Column::Id.eq(send.id.0))
                .filter(sends::Column::AccessCount.lt(i64::from(send.access_count)))
                .exec(self.writer())
                .await
                .store()?;
            wrote |= written.rows_affected > 0;
        }
        Ok(if wrote {
            SendApply::Updated
        } else {
            SendApply::Unchanged
        })
    }

    async fn replicated_send_ids(
        &self,
        owner: Owner,
        from: ServerId,
    ) -> Result<Vec<SendId>, StoreError> {
        let Owner::User(user) = owner else {
            return Ok(Vec::new());
        };
        let marked: Vec<uuid::Uuid> = replicated::Entity::find()
            .filter(replicated::Column::FromServer.eq(from.0))
            .all(self.reader())
            .await
            .store()?
            .into_iter()
            .map(|m| m.send_id)
            .collect();
        if marked.is_empty() {
            return Ok(Vec::new());
        }
        Ok(sends::Entity::find()
            .filter(sends::Column::OwnerId.eq(user.0))
            .filter(sends::Column::Id.is_in(marked))
            .all(self.reader())
            .await
            .store()?
            .into_iter()
            .map(|row| SendId(row.id))
            .collect())
    }

    async fn is_replicated_send(&self, id: SendId) -> Result<bool, StoreError> {
        Ok(replicated::Entity::find_by_id(id.0)
            .one(self.writer())
            .await
            .store()?
            .is_some())
    }

    async fn forget_send(
        &self,
        owner: UserId,
        id: SendId,
    ) -> Result<Option<SendRecord>, StoreError> {
        let held = sends::Entity::find_by_id(id.0)
            .filter(sends::Column::OwnerId.eq(owner.0))
            .one(self.writer())
            .await
            .store()?
            .map(sends::Model::into_domain)
            .transpose()?;
        if held.is_some() {
            self.take_out_send(id, Gone::SaidByHome).await?;
        }
        Ok(held)
    }

    async fn drop_replicated_send(&self, id: SendId) -> Result<Option<BlobId>, StoreError> {
        let txn = self.writer().begin().await.store()?;
        let marked = replicated::Entity::delete_by_id(id.0)
            .exec(&txn)
            .await
            .store()?;
        if marked.rows_affected == 0 {
            // Not a copy: a Send made here is not ours to delete on a peer's say.
            return Ok(None);
        }
        let row = sends::Entity::find_by_id(id.0).one(&txn).await.store()?;
        sends::Entity::delete_by_id(id.0).exec(&txn).await.store()?;
        // The copy is gone here, but not deleted for good: the home may still list it.
        if let Some(row) = &row {
            let removed_at = Some(utc(OffsetDateTime::now_utc()));
            let recorded = used::Entity::find_by_id(id.0).one(&txn).await.store()?;
            match recorded {
                None => {
                    used::Entity::insert(used::ActiveModel {
                        send_id: Set(id.0),
                        owner_id: Set(row.owner_id),
                        removed_at: Set(removed_at),
                        deleted: Set(false),
                    })
                    .exec(&txn)
                    .await
                    .store()?;
                }
                Some(recorded) => {
                    let record = used::ActiveModel {
                        removed_at: Set(removed_at.or(recorded.removed_at)),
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
        }
        txn.commit().await.store()?;
        Ok(row.and_then(|r| r.file_blob_id).map(BlobId::from_uuid))
    }
}

//! `ReportMetaRepo` on `space_report_meta`.
//!
//! A write replaces the row only if it still holds the revision the writer saw: an insert for a
//! first write (a lost race is a unique violation), a conditional update for the next ones.

use super::spaces::{finish, lock_live_space};
use crate::convert::to_i64;
use crate::error::{StoreResult, is_unique_violation, map_db};
use crate::store::SqlStore;
use crate::tables::space_report_meta as rows;
use kemlock_app::ports::StoreError;
use kemlock_app::spaces::{ReportMeta, ReportMetaRepo};
use kemlock_domain::SpaceId;
use sea_orm::ActiveValue::Set;
use sea_orm::sea_query::Expr;
use sea_orm::{ColumnTrait, DatabaseTransaction, EntityTrait, QueryFilter, TransactionTrait};

impl ReportMetaRepo for SqlStore {
    async fn report_meta(&self, space: SpaceId) -> Result<Option<ReportMeta>, StoreError> {
        rows::Entity::find_by_id(space.0)
            .one(self.writer())
            .await
            .store()?
            .map(rows::Model::into_domain)
            .transpose()
    }

    /// `NotFound` when the space is gone.
    async fn put_report_meta(&self, meta: ReportMeta, expected: u64) -> Result<bool, StoreError> {
        let txn = self.writer().begin().await.store()?;
        let outcome = async {
            lock_live_space(&txn, meta.space).await?;
            write_report_meta(&txn, meta, expected).await
        }
        .await;
        finish(txn, outcome, "a failed report meta write").await
    }
}

/// The write of [`ReportMetaRepo::put_report_meta`], inside its transaction.
async fn write_report_meta(
    txn: &DatabaseTransaction,
    meta: ReportMeta,
    expected: u64,
) -> Result<bool, StoreError> {
    let revision = to_i64(meta.revision, "report meta revision")?;
    let key_version = i64::from(meta.key_version);
    let updated_at = meta.updated_at.unix_timestamp();
    if expected == 0 {
        let inserted = rows::Entity::insert(rows::ActiveModel {
            space_id: Set(meta.space.0),
            sealed: Set(meta.sealed),
            key_version: Set(key_version),
            revision: Set(revision),
            updated_at: Set(updated_at),
        })
        .exec(txn)
        .await;
        return match inserted {
            Ok(_) => Ok(true),
            Err(err) if is_unique_violation(&err) => Ok(false),
            Err(err) => Err(map_db(err)),
        };
    }
    let moved = rows::Entity::update_many()
        .col_expr(rows::Column::Sealed, Expr::value(meta.sealed))
        .col_expr(rows::Column::KeyVersion, Expr::value(key_version))
        .col_expr(rows::Column::Revision, Expr::value(revision))
        .col_expr(rows::Column::UpdatedAt, Expr::value(updated_at))
        .filter(rows::Column::SpaceId.eq(meta.space.0))
        .filter(rows::Column::Revision.eq(to_i64(expected, "report meta revision")?))
        .exec(txn)
        .await
        .store()?;
    Ok(moved.rows_affected == 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use kemlock_app::spaces::{SpaceChanges, SpaceRepo};
    use kemlock_domain::spaces::Space;
    use time::OffsetDateTime;
    use time::macros::datetime;

    const AT: OffsetDateTime = datetime!(2026-12-05 10:00:00 UTC);

    async fn store() -> SqlStore {
        SqlStore::connect("sqlite::memory:")
            .await
            .expect("an in-memory store")
    }

    /// A space row: what the blob hangs on.
    async fn a_space(store: &SqlStore) -> SpaceId {
        let id = SpaceId::random();
        let mut changes = SpaceChanges::new(id);
        changes.space = Some(Space {
            id,
            name: vec![1; 40],
            key_version: 1,
            keys_pending_since: None,
            created_at: AT,
            updated_at: AT,
        });
        SpaceRepo::create(store, changes).await.expect("a space");
        id
    }

    fn meta(space: SpaceId, fill: u8, revision: u64) -> ReportMeta {
        ReportMeta {
            space,
            sealed: vec![fill; 40],
            key_version: 3,
            revision,
            updated_at: AT,
        }
    }

    #[tokio::test]
    async fn a_space_has_none_until_it_is_written() {
        let store = store().await;
        assert_eq!(store.report_meta(SpaceId::random()).await, Ok(None));
    }

    #[tokio::test]
    async fn a_write_replaces_the_row_only_over_the_revision_it_names() {
        let store = store().await;
        let space = a_space(&store).await;
        assert!(
            store
                .put_report_meta(meta(space, 1, 1), 0)
                .await
                .expect("a first write")
        );
        assert_eq!(
            store.report_meta(space).await.expect("a read"),
            Some(meta(space, 1, 1))
        );
        // A second first-write loses.
        assert!(
            !store
                .put_report_meta(meta(space, 2, 1), 0)
                .await
                .expect("a lost race")
        );
        // A write over a revision that isn't the stored one loses.
        assert!(
            !store
                .put_report_meta(meta(space, 2, 4), 3)
                .await
                .expect("a stale write")
        );
        // The right one wins.
        assert!(
            store
                .put_report_meta(meta(space, 2, 2), 1)
                .await
                .expect("a replacement")
        );
        assert_eq!(
            store.report_meta(space).await.expect("a read"),
            Some(meta(space, 2, 2))
        );
        // Another space is another row.
        assert_eq!(store.report_meta(SpaceId::random()).await, Ok(None));
    }

    #[tokio::test]
    async fn a_write_for_a_space_that_is_gone_leaves_nothing() {
        let store = store().await;
        let space = SpaceId::random();
        assert_eq!(
            store.put_report_meta(meta(space, 1, 1), 0).await,
            Err(StoreError::NotFound)
        );
        assert_eq!(store.report_meta(space).await, Ok(None));
    }

    #[tokio::test]
    async fn a_blob_of_64_kib_is_kept_whole() {
        let store = store().await;
        let space = a_space(&store).await;
        let mut big = meta(space, 7, 1);
        big.sealed = vec![7; 64 * 1024];
        assert!(
            store
                .put_report_meta(big.clone(), 0)
                .await
                .expect("a write")
        );
        assert_eq!(store.report_meta(space).await.expect("a read"), Some(big));
    }
}

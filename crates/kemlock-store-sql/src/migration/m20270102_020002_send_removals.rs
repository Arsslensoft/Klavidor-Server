//! What `used_send_ids` must say about a Send that is gone, for the servers of a vault: when a
//! copy was removed here, and whether the Send was deleted for good.

use super::cols::time_col;
use sea_orm_migration::prelude::*;
use sea_orm_migration::schema as c;

const TABLE: &str = "used_send_ids";

#[derive(DeriveMigrationName)]
pub(crate) struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let backend = manager.get_database_backend();
        // One column a statement: SQLite adds no more.
        let columns = [
            ("removed_at", time_col(backend, "removed_at", true)),
            ("deleted", c::boolean("deleted").default(false).take()),
        ];
        for (name, column) in columns {
            if !manager.has_column(TABLE, name).await? {
                manager
                    .alter_table(Table::alter().table(TABLE).add_column(column).to_owned())
                    .await?;
            }
        }
        manager
            .create_index(
                Index::create()
                    .name("idx_used_send_ids_owner")
                    .table(TABLE)
                    .col("owner_id")
                    .if_not_exists()
                    .to_owned(),
            )
            .await
    }
}

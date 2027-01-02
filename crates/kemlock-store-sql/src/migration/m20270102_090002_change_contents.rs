//! `change_contents`: a digest of each logged change's signed content, so a record that
//! sends that content again under another change id replaces nothing by its lineage.
//! Rows written before hold none; the versions still held are compared from the items.

use sea_orm_migration::prelude::*;
use sea_orm_migration::schema as c;

#[derive(DeriveMigrationName)]
pub(crate) struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table("change_contents")
                    .if_not_exists()
                    .col(c::uuid("origin"))
                    .col(c::big_integer("seq"))
                    .col(c::uuid("item_id"))
                    .col(c::binary_len("digest", 32))
                    .primary_key(Index::create().col("origin").col("seq"))
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("idx_change_contents_item")
                    .table("change_contents")
                    .col("item_id")
                    .if_not_exists()
                    .to_owned(),
            )
            .await
    }
}

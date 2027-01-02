//! `attachment_origins`: what federation has to remember of an attachment row beside the row
//! itself. `peer` is the server whose listing the row was made from, so the home's listing can
//! replace it. `removed_at` marks a file deleted here, so a server that still lists it doesn't
//! bring it back. Rows written before hold neither.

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
                    .table("attachment_origins")
                    .if_not_exists()
                    .col(c::uuid("attachment_id").primary_key().take())
                    .col(c::small_integer("owner_type"))
                    .col(c::uuid("owner_id"))
                    .col(c::uuid_null("peer"))
                    .col(c::big_integer_null("removed_at"))
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("idx_attachment_origins_owner")
                    .table("attachment_origins")
                    .col("owner_type")
                    .col("owner_id")
                    .if_not_exists()
                    .to_owned(),
            )
            .await
    }
}

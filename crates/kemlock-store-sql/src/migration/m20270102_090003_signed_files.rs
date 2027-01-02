//! `signed_files`: the digest and signed envelope of an attachment, uploads and deletions.
//! Rows written before hold none; a file is signed the next time a peer asks for signed files.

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
                    .table("signed_files")
                    .if_not_exists()
                    .col(c::uuid("attachment_id").primary_key().take())
                    .col(c::small_integer("owner_type"))
                    .col(c::uuid("owner_id"))
                    .col(c::binary_len("digest", 32))
                    .col(c::uuid("signer"))
                    .col(c::blob("envelope"))
                    .col(c::boolean("deleted"))
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("idx_signed_files_owner")
                    .table("signed_files")
                    .col("owner_type")
                    .col("owner_id")
                    .if_not_exists()
                    .to_owned(),
            )
            .await
    }
}

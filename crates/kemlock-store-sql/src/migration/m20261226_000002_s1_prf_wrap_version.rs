//! The version of a passkey's wrap of the root key; null is version 1.

use sea_orm_migration::prelude::*;
use sea_orm_migration::schema as c;

#[derive(DeriveMigrationName)]
pub(crate) struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        if !manager.has_column("passkeys", "prf_wrap_version").await? {
            manager
                .alter_table(
                    Table::alter()
                        .table("passkeys")
                        .add_column(c::big_integer_null("prf_wrap_version"))
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }
}

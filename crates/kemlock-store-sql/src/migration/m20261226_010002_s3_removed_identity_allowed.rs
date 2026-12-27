//! When a removed single sign-on identity was allowed again; null is still removed. The row stays,
//! so that allowing one identity of a provider allows no other that was removed.

use super::cols::time_col;
use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub(crate) struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        if !manager
            .has_column("sso_removed_identities", "allowed_at")
            .await?
        {
            manager
                .alter_table(
                    Table::alter()
                        .table("sso_removed_identities")
                        .add_column(time_col(manager.get_database_backend(), "allowed_at", true))
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }
}

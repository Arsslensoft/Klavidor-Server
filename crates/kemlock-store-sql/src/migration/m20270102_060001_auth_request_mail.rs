//! `auth_requests.mail`: the mail a request sent the account's owner, so that the hour's mails are
//! counted and such a request isn't the one removed to make room for another. NULL when it sent
//! none, as rows written before read.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub(crate) struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        if !manager.has_column("auth_requests", "mail").await? {
            manager
                .alter_table(
                    Table::alter()
                        .table("auth_requests")
                        .add_column(ColumnDef::new("mail").string_len(16).null().take())
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }
}

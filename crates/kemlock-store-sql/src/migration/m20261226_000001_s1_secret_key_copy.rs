//! `users.sealed_secret_key` and `users.sealed_secret_key_version`: the client's sealed copy of
//! the account's Secret Key for the person's other devices, and the key version it was sealed for.
//! `email_changes.sealed_secret_key` holds the copy that goes with a pending change of address.

use sea_orm_migration::prelude::*;
use sea_orm_migration::schema as c;

#[derive(DeriveMigrationName)]
pub(crate) struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        // Idempotent: a half-applied migration (MySQL commits DDL) must be able to run again.
        if !manager.has_column("users", "sealed_secret_key").await? {
            manager
                .alter_table(
                    Table::alter()
                        .table("users")
                        .add_column(c::blob_null("sealed_secret_key"))
                        .to_owned(),
                )
                .await?;
        }
        if !manager
            .has_column("users", "sealed_secret_key_version")
            .await?
        {
            manager
                .alter_table(
                    Table::alter()
                        .table("users")
                        .add_column(c::big_integer_null("sealed_secret_key_version"))
                        .to_owned(),
                )
                .await?;
        }
        if !manager
            .has_column("email_changes", "sealed_secret_key")
            .await?
        {
            manager
                .alter_table(
                    Table::alter()
                        .table("email_changes")
                        .add_column(c::blob_null("sealed_secret_key"))
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }
}

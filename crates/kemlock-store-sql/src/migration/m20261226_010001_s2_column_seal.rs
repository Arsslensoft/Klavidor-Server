//! `users.sealed_secret_key` and `email_changes.sealed_secret_key`, and the point from which the
//! password records and wrapped keys of accounts are sealed under `server.key`
//! ([`crate::column_seal`]). The values themselves are sealed by the server at start-up, which
//! holds the key; a migration doesn't.
//!
//! A release without this migration doesn't start on the database, which keeps one that can't
//! open sealed values from serving them as they are stored.

use sea_orm_migration::prelude::*;
use sea_orm_migration::schema as c;

#[derive(DeriveMigrationName)]
pub(crate) struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for table in ["users", "email_changes"] {
            if !manager.has_column(table, "sealed_secret_key").await? {
                manager
                    .alter_table(
                        Table::alter()
                            .table(table)
                            .add_column(c::blob_null("sealed_secret_key"))
                            .to_owned(),
                    )
                    .await?;
            }
        }
        Ok(())
    }
}

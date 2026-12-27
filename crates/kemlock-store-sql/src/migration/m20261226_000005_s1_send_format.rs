//! The format of a Send with a password; null is format 1.

use sea_orm_migration::prelude::*;
use sea_orm_migration::schema as c;

#[derive(DeriveMigrationName)]
pub(crate) struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        if !manager.has_column("sends", "password_format").await? {
            manager
                .alter_table(
                    Table::alter()
                        .table("sends")
                        .add_column(c::big_integer_null("password_format"))
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }
}

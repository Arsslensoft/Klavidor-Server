//! `sign_in_starts`: the password sign-ins begun and not finished, per address asked for.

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
                    .table("sign_in_starts")
                    .if_not_exists()
                    .col(
                        ColumnDef::new("subject")
                            .string_len(64)
                            .not_null()
                            .primary_key(),
                    )
                    .col(c::uuid_null("user_id"))
                    .col(c::big_integer("window_start"))
                    .col(c::big_integer("count"))
                    .col(c::big_integer_null("alerted_at"))
                    .to_owned(),
            )
            .await
    }
}

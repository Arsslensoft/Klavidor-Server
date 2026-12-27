//! `sso_removed_identities`: the single sign-on identities an account removed, which aren't linked
//! to it again until it allows them.

use super::cols::time_col;
use sea_orm_migration::prelude::*;
use sea_orm_migration::schema as c;

#[derive(DeriveMigrationName)]
pub(crate) struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let backend = manager.get_database_backend();
        // The key fits MySQL's index limit, as `sso_identities`'s does.
        manager
            .create_table(
                Table::create()
                    .table("sso_removed_identities")
                    .if_not_exists()
                    .col(c::uuid("user_id"))
                    .col(c::string_len("issuer", 255))
                    .col(c::string_len("subject", 255))
                    .col(c::string_len("email", 254))
                    .col(time_col(backend, "removed_at", false))
                    .col(time_col(backend, "told_at", true))
                    .primary_key(Index::create().col("user_id").col("issuer").col("subject"))
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_sso_removed_identities_user_id")
                            .from("sso_removed_identities", "user_id")
                            .to("users", "id")
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await
    }
}

//! What each device says it supports (`clientFeatures`), so the server can tell when every device
//! of an account has a newer way before the account moves to it. `auth_requests` keeps what a new
//! device sent for the registration that follows its approval. Both NULL until a client says, so
//! rows written before read as saying nothing.

use sea_orm_migration::prelude::*;

/// Sixteen names of 32 characters and the commas between them
/// (`kemlock_domain::Device::MAX_FEATURES_TEXT_LEN`).
const LENGTH: u32 = 527;

#[derive(DeriveMigrationName)]
pub(crate) struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for table in ["devices", "auth_requests"] {
            if !manager.has_column(table, "client_features").await? {
                manager
                    .alter_table(
                        Table::alter()
                            .table(table)
                            .add_column(
                                ColumnDef::new("client_features")
                                    .string_len(LENGTH)
                                    .null()
                                    .take(),
                            )
                            .to_owned(),
                    )
                    .await?;
            }
        }
        Ok(())
    }
}

//! The second device key (`docs/crypto.md`, "Device proofs"): the hash of its public key on a
//! device, with the DPoP thumbprint it counts for, and on an agent runner. NULL until a sign-in or
//! a renewal proves one, so rows written before hold none.

use sea_orm_migration::prelude::*;

/// SHA3-256.
const HASH_LENGTH: u32 = 32;
/// As `devices.dpop_jkt`.
const JKT_LENGTH: u32 = 128;

#[derive(DeriveMigrationName)]
pub(crate) struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let hash = || {
            ColumnDef::new("pq_key_hash")
                .binary_len(HASH_LENGTH)
                .null()
                .take()
        };
        let jkt = || {
            ColumnDef::new("pq_key_jkt")
                .string_len(JKT_LENGTH)
                .null()
                .take()
        };
        for (table, name, column) in [
            ("devices", "pq_key_hash", hash()),
            ("devices", "pq_key_jkt", jkt()),
            ("agent_runners", "pq_key_hash", hash()),
        ] {
            if !manager.has_column(table, name).await? {
                manager
                    .alter_table(Table::alter().table(table).add_column(column).to_owned())
                    .await?;
            }
        }
        Ok(())
    }
}

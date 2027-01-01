//! The DPoP thumbprint an Agent Access approver's key signed for, on the approver and on an
//! enrolment that waits for another approver. A session with another key does not have the role.
//!
//! Approvers already enrolled keep the key their device has now. A row left NULL has no role until
//! the approver signs for a session again.

use sea_orm_migration::prelude::*;

/// As `devices.dpop_jkt`.
const JKT_LENGTH: u32 = 128;

#[derive(DeriveMigrationName)]
pub(crate) struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        // Idempotent: a half-applied migration (MySQL commits DDL) must be able to run again.
        for table in ["agent_approvers", "agent_enroll_slots"] {
            if !manager.has_column(table, "dpop_jkt").await? {
                manager
                    .alter_table(
                        Table::alter()
                            .table(table)
                            .add_column(
                                ColumnDef::new("dpop_jkt")
                                    .string_len(JKT_LENGTH)
                                    .null()
                                    .take(),
                            )
                            .to_owned(),
                    )
                    .await?;
            }
        }
        manager
            .get_connection()
            .execute_unprepared(
                "UPDATE agent_approvers SET dpop_jkt = \
                 (SELECT devices.dpop_jkt FROM devices \
                  WHERE devices.id = agent_approvers.device_id \
                  AND devices.user_id = agent_approvers.user_id) \
                 WHERE dpop_jkt IS NULL",
            )
            .await?;
        Ok(())
    }
}

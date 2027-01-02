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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migration::Migrator;
    use sea_orm_migration::sea_orm::{ConnectionTrait, Database};
    use time::macros::datetime;
    use uuid::Uuid;

    fn id(n: u8) -> Uuid {
        Uuid::from_bytes([n; 16])
    }

    #[tokio::test]
    async fn an_approver_keeps_the_key_of_the_device_it_was_enrolled_on() {
        let mut options = sea_orm_migration::sea_orm::ConnectOptions::new("sqlite::memory:");
        options
            .max_connections(1)
            .min_connections(1)
            .sqlx_logging(false);
        let db = Database::connect(options).await.expect("a database");
        let me = MigrationName::name(&Migration);
        loop {
            let pending = Migrator::get_pending_migrations(&db)
                .await
                .expect("pending");
            let next = pending.first().expect("this migration is pending");
            if next.name() == me {
                break;
            }
            Migrator::up(&db, Some(1))
                .await
                .expect("an earlier migration");
        }

        let now = datetime!(2026-12-27 12:00:00 UTC);
        let manager = SchemaManager::new(&db);
        manager
            .exec_stmt(
                Query::insert()
                    .into_table(Alias::new("users"))
                    .columns([
                        Alias::new("id"),
                        Alias::new("email"),
                        Alias::new("role"),
                        Alias::new("kdf_memory_kib"),
                        Alias::new("kdf_iterations"),
                        Alias::new("kdf_parallelism"),
                        Alias::new("kdf_salt"),
                        Alias::new("wrapped_root_key"),
                        Alias::new("public_bundle"),
                        Alias::new("bundle_signature"),
                        Alias::new("sealed_private_keys"),
                        Alias::new("key_version"),
                        Alias::new("security_stamp"),
                        Alias::new("created_at"),
                        Alias::new("updated_at"),
                    ])
                    .values_panic([
                        id(1).into(),
                        "backfill@example.org".into(),
                        "user".into(),
                        1i64.into(),
                        1i64.into(),
                        1i64.into(),
                        vec![1u8; 16].into(),
                        vec![2u8; 32].into(),
                        vec![3u8; 32].into(),
                        vec![4u8; 32].into(),
                        vec![5u8; 32].into(),
                        1i64.into(),
                        id(2).into(),
                        now.into(),
                        now.into(),
                    ])
                    .to_owned(),
            )
            .await
            .expect("a user");
        manager
            .exec_stmt(
                Query::insert()
                    .into_table(Alias::new("devices"))
                    .columns([
                        Alias::new("id"),
                        Alias::new("user_id"),
                        Alias::new("name"),
                        Alias::new("kind"),
                        Alias::new("dpop_jkt"),
                        Alias::new("created_at"),
                        Alias::new("last_seen_at"),
                    ])
                    .values_panic([
                        id(3).into(),
                        id(1).into(),
                        "phone".into(),
                        "kemlock-ios".into(),
                        "jkt-phone".into(),
                        now.into(),
                        now.into(),
                    ])
                    .to_owned(),
            )
            .await
            .expect("a device");
        let approver = |approver: u8, device: u8| {
            Query::insert()
                .into_table(Alias::new("agent_approvers"))
                .columns([
                    Alias::new("user_id"),
                    Alias::new("approver_id"),
                    Alias::new("device_id"),
                    Alias::new("sig_suite"),
                    Alias::new("approver_sig_pk"),
                    Alias::new("active"),
                    Alias::new("enrolled_at"),
                ])
                .values_panic([
                    id(1).into(),
                    id(approver).into(),
                    id(device).into(),
                    2i16.into(),
                    vec![0xABu8; 32].into(),
                    true.into(),
                    now.into(),
                ])
                .to_owned()
        };
        manager
            .exec_stmt(approver(4, 3))
            .await
            .expect("an approver with a device");
        manager
            .exec_stmt(approver(5, 6))
            .await
            .expect("an approver without a device");

        Migrator::up(&db, Some(1)).await.expect("this migration");

        let key = |approver: u8| {
            let db = db.clone();
            async move {
                db.query_one(
                    &Query::select()
                        .column(Alias::new("dpop_jkt"))
                        .from(Alias::new("agent_approvers"))
                        .and_where(Expr::col(Alias::new("approver_id")).eq(id(approver)))
                        .to_owned(),
                )
                .await
                .expect("the row")
                .expect("an approver")
                .try_get::<Option<String>>("", "dpop_jkt")
                .expect("the key")
            }
        };
        assert_eq!(key(4).await.as_deref(), Some("jkt-phone"));
        assert_eq!(key(5).await, None);
    }
}

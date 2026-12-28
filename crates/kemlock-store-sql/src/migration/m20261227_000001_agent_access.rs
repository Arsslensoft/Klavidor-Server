//! Klavidor Agent Access tables (`docs/agent-access.md` v2):
//! `agent_accounts`, `agent_approvers`, `agent_runners`, `agent_enroll_slots`,
//! `agent_pairing_slots`, `agent_sas_slots`, `agent_requests`, `agent_notices`,
//! `agent_runner_controls`, `agent_runner_approver_boxes`, and `agent_runner_manifests`.

use super::cols::{big_blob, time_col};
use sea_orm_migration::prelude::*;
use sea_orm_migration::schema as c;

#[derive(DeriveMigrationName)]
pub(crate) struct Migration;

fn binary_len_null(name: &'static str, len: u32) -> ColumnDef {
    ColumnDef::new(name).binary_len(len).null().take()
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let backend = manager.get_database_backend();

        // 1. Account-level Agent Access opt-in & current ApproverSet.
        manager
            .create_table(
                Table::create()
                    .table("agent_accounts")
                    .if_not_exists()
                    .col(c::uuid("user_id").primary_key().take())
                    .col(c::boolean("enabled"))
                    .col(c::big_integer("current_approver_epoch"))
                    .col(c::binary_len("approver_set_hash", 32))
                    .col(big_blob(backend, "approver_set_signed", false))
                    .col(time_col(backend, "updated_at", false))
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_agent_accounts_user_id")
                            .from("agent_accounts", "user_id")
                            .to("users", "id")
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await?;

        // 2. Enrolled approver_id <-> authenticated mobile device_id bindings.
        manager
            .create_table(
                Table::create()
                    .table("agent_approvers")
                    .if_not_exists()
                    .col(c::uuid("user_id"))
                    .col(c::uuid("approver_id"))
                    .col(c::uuid("device_id"))
                    .col(c::small_integer("sig_suite"))
                    .col(big_blob(backend, "approver_sig_pk", false))
                    .col(c::boolean("active"))
                    .col(time_col(backend, "enrolled_at", false))
                    .primary_key(Index::create().col("user_id").col("approver_id"))
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_agent_approvers_user_id")
                            .from("agent_approvers", "user_id")
                            .to("users", "id")
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("idx_agent_approvers_user_device")
                    .table("agent_approvers")
                    .col("user_id")
                    .col("device_id")
                    .if_not_exists()
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("idx_agent_approvers_user_active")
                    .table("agent_approvers")
                    .col("user_id")
                    .col("active")
                    .if_not_exists()
                    .to_owned(),
            )
            .await?;

        // 3. Paired runners and permanent revocation tombstones.
        manager
            .create_table(
                Table::create()
                    .table("agent_runners")
                    .if_not_exists()
                    .col(c::uuid("runner_id").primary_key().take())
                    .col(c::uuid("user_id"))
                    .col(c::string_len("dpop_jkt", 128))
                    .col(c::binary_len("access_token_hash", 32))
                    .col(c::binary_len("refresh_token_hash", 32))
                    .col(time_col(backend, "access_expires_at", false))
                    .col(c::boolean("revoked"))
                    .col(time_col(backend, "created_at", false))
                    .col(time_col(backend, "revoked_at", true))
                    .col(binary_len_null("prev_refresh_hash", 32))
                    .col(binary_len_null("refresh_salt", 32))
                    .col(time_col(backend, "refresh_rotated_at", true))
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_agent_runners_user_id")
                            .from("agent_runners", "user_id")
                            .to("users", "id")
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await?;
        for (name, col) in [
            ("idx_agent_runners_user_id", "user_id"),
            ("idx_agent_runners_access_hash", "access_token_hash"),
            ("idx_agent_runners_refresh_hash", "refresh_token_hash"),
            ("idx_agent_runners_prev_refresh_hash", "prev_refresh_hash"),
        ] {
            manager
                .create_index(
                    Index::create()
                        .name(name)
                        .table("agent_runners")
                        .col(col)
                        .if_not_exists()
                        .to_owned(),
                )
                .await?;
        }

        // 4. Ephemeral phone-to-phone enrollment candidate slots (180s TTL).
        manager
            .create_table(
                Table::create()
                    .table("agent_enroll_slots")
                    .if_not_exists()
                    .col(c::binary_len("enroll_id", 32).primary_key().take())
                    .col(c::uuid("user_id"))
                    .col(c::uuid("candidate_device_id"))
                    .col(c::uuid("candidate_approver_id"))
                    .col(big_blob(backend, "entry_bytes", false))
                    .col(big_blob(backend, "sig", false))
                    .col(c::binary_len("mac", 32))
                    .col(time_col(backend, "created_at", false))
                    .col(time_col(backend, "expires_at", false))
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("idx_agent_enroll_slots_user_id")
                    .table("agent_enroll_slots")
                    .col("user_id")
                    .if_not_exists()
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("idx_agent_enroll_slots_expires_at")
                    .table("agent_enroll_slots")
                    .col("expires_at")
                    .if_not_exists()
                    .to_owned(),
            )
            .await?;

        // 5. Ephemeral QR pairing slots (180s/+120s two-phase TTL).
        manager
            .create_table(
                Table::create()
                    .table("agent_pairing_slots")
                    .if_not_exists()
                    .col(c::binary_len("pairing_id", 32).primary_key().take())
                    .col(c::uuid("user_id"))
                    .col(c::uuid("enrolling_approver_id"))
                    .col(c::binary_len("poll_verifier", 32))
                    .col(big_blob(backend, "phone_init_body", false))
                    .col(big_blob(backend, "phone_sig", false))
                    .col(c::binary_len("phone_mac", 32))
                    .col(big_blob(backend, "runner_commit_body", true))
                    .col(big_blob(backend, "runner_sig", true))
                    .col(binary_len_null("runner_mac", 32))
                    .col(c::uuid_null("runner_id"))
                    .col(c::string_len_null("runner_dpop_jkt", 128))
                    .col(c::boolean("activated"))
                    .col(big_blob(backend, "staged_access_token", true))
                    .col(big_blob(backend, "staged_refresh_token", true))
                    .col(c::big_integer_null("staged_expires_in"))
                    .col(time_col(backend, "created_at", false))
                    .col(time_col(backend, "expires_at", false))
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("idx_agent_pairing_slots_user_id")
                    .table("agent_pairing_slots")
                    .col("user_id")
                    .if_not_exists()
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("idx_agent_pairing_slots_expires_at")
                    .table("agent_pairing_slots")
                    .col("expires_at")
                    .if_not_exists()
                    .to_owned(),
            )
            .await?;

        // 6. Ephemeral sequential Vaudenay 7-word SAS pairing slots (300s TTL).
        manager
            .create_table(
                Table::create()
                    .table("agent_sas_slots")
                    .if_not_exists()
                    .col(c::binary_len("sas_id", 32).primary_key().take())
                    .col(c::binary_len("poll_verifier", 32))
                    .col(c::uuid_null("user_id"))
                    .col(c::uuid_null("enrolling_approver_id"))
                    .col(binary_len_null("c_phone", 32))
                    .col(c::boolean("c_phone_locked"))
                    .col(big_blob(backend, "runner_commit_body", true))
                    .col(big_blob(backend, "runner_sig", true))
                    .col(binary_len_null("r_runner", 32))
                    .col(c::uuid_null("runner_id"))
                    .col(c::string_len_null("runner_dpop_jkt", 128))
                    .col(big_blob(backend, "phone_init_body", true))
                    .col(big_blob(backend, "phone_sig", true))
                    .col(binary_len_null("r_phone", 32))
                    .col(c::boolean("activated"))
                    .col(big_blob(backend, "staged_access_token", true))
                    .col(big_blob(backend, "staged_refresh_token", true))
                    .col(c::big_integer_null("staged_expires_in"))
                    .col(time_col(backend, "created_at", false))
                    .col(time_col(backend, "expires_at", false))
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("idx_agent_sas_slots_user_id")
                    .table("agent_sas_slots")
                    .col("user_id")
                    .if_not_exists()
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("idx_agent_sas_slots_expires_at")
                    .table("agent_sas_slots")
                    .col("expires_at")
                    .if_not_exists()
                    .to_owned(),
            )
            .await?;

        // 7. Ephemeral pending requests and atomic first-writer-wins releases.
        manager
            .create_table(
                Table::create()
                    .table("agent_requests")
                    .if_not_exists()
                    .col(c::uuid("request_id").primary_key().take())
                    .col(c::uuid("user_id"))
                    .col(c::uuid("runner_id"))
                    .col(big_blob(backend, "body_ct", false))
                    .col(big_blob(backend, "key_boxes", false))
                    .col(big_blob(backend, "release_box", true))
                    .col(c::uuid_null("released_by"))
                    .col(time_col(backend, "released_at", true))
                    .col(time_col(backend, "created_at", false))
                    .col(time_col(backend, "expires_at", false))
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("idx_agent_requests_user_expires_created")
                    .table("agent_requests")
                    .col("user_id")
                    .col("expires_at")
                    .col("created_at")
                    .if_not_exists()
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("idx_agent_requests_runner_expires")
                    .table("agent_requests")
                    .col("runner_id")
                    .col("expires_at")
                    .if_not_exists()
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("idx_agent_requests_expires_at")
                    .table("agent_requests")
                    .col("expires_at")
                    .if_not_exists()
                    .to_owned(),
            )
            .await?;

        // 8. Bounded runner-to-phone notice inbox (max 200 items / 4 MiB per runner, FIFO).
        manager
            .create_table(
                Table::create()
                    .table("agent_notices")
                    .if_not_exists()
                    .col(c::uuid("notice_id").primary_key().take())
                    .col(c::uuid("user_id"))
                    .col(c::uuid("runner_id"))
                    .col(c::uuid("request_id"))
                    .col(c::string_len("kind", 16))
                    .col(big_blob(backend, "body_ct", false))
                    .col(big_blob(backend, "key_boxes", false))
                    .col(c::big_integer("byte_size"))
                    .col(time_col(backend, "created_at", false))
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_agent_notices_user_id")
                            .from("agent_notices", "user_id")
                            .to("users", "id")
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("idx_agent_notices_user_created")
                    .table("agent_notices")
                    .col("user_id")
                    .col("created_at")
                    .col("notice_id")
                    .if_not_exists()
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("idx_agent_notices_runner_created")
                    .table("agent_notices")
                    .col("runner_id")
                    .col("created_at")
                    .col("notice_id")
                    .if_not_exists()
                    .to_owned(),
            )
            .await?;

        // 9. Phone-to-runner control inbox (exact 9,821 B control_box).
        manager
            .create_table(
                Table::create()
                    .table("agent_runner_controls")
                    .if_not_exists()
                    .col(c::uuid("runner_id"))
                    .col(c::uuid("control_id"))
                    .col(c::uuid("user_id"))
                    .col(big_blob(backend, "control_box", false))
                    .col(time_col(backend, "created_at", false))
                    .primary_key(Index::create().col("runner_id").col("control_id"))
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_agent_runner_controls_user_id")
                            .from("agent_runner_controls", "user_id")
                            .to("users", "id")
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_agent_runner_controls_runner_id")
                            .from("agent_runner_controls", "runner_id")
                            .to("agent_runners", "runner_id")
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("idx_agent_runner_controls_runner_created")
                    .table("agent_runner_controls")
                    .col("runner_id")
                    .col("created_at")
                    .if_not_exists()
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("idx_agent_runner_controls_user_id")
                    .table("agent_runner_controls")
                    .col("user_id")
                    .if_not_exists()
                    .to_owned(),
            )
            .await?;

        // 10. Phone-to-runner ordered ApproverSetBox chain inbox.
        manager
            .create_table(
                Table::create()
                    .table("agent_runner_approver_boxes")
                    .if_not_exists()
                    .col(c::uuid("runner_id"))
                    .col(c::big_integer("approver_epoch"))
                    .col(c::uuid("user_id"))
                    .col(big_blob(backend, "box_bytes", false))
                    .col(time_col(backend, "created_at", false))
                    .primary_key(Index::create().col("runner_id").col("approver_epoch"))
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_agent_runner_approver_boxes_user_id")
                            .from("agent_runner_approver_boxes", "user_id")
                            .to("users", "id")
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_agent_runner_approver_boxes_runner_id")
                            .from("agent_runner_approver_boxes", "runner_id")
                            .to("agent_runners", "runner_id")
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("idx_agent_runner_approver_boxes_user_id")
                    .table("agent_runner_approver_boxes")
                    .col("user_id")
                    .if_not_exists()
                    .to_owned(),
            )
            .await?;

        // 11. Phone-to-runner latest CapabilityManifestBox.
        manager
            .create_table(
                Table::create()
                    .table("agent_runner_manifests")
                    .if_not_exists()
                    .col(c::uuid("runner_id").primary_key().take())
                    .col(c::uuid("user_id"))
                    .col(c::big_integer("manifest_seq"))
                    .col(big_blob(backend, "box_bytes", false))
                    .col(time_col(backend, "updated_at", false))
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_agent_runner_manifests_user_id")
                            .from("agent_runner_manifests", "user_id")
                            .to("users", "id")
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_agent_runner_manifests_runner_id")
                            .from("agent_runner_manifests", "runner_id")
                            .to("agent_runners", "runner_id")
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("idx_agent_runner_manifests_user_id")
                    .table("agent_runner_manifests")
                    .col("user_id")
                    .if_not_exists()
                    .to_owned(),
            )
            .await
    }
}

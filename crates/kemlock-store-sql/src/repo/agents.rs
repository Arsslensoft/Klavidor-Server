//! `AgentRepo` implementation on `SqlStore`, plus atomic transaction helpers shared with
//! `/kem/v1/account/rotation` and account erasure.

use crate::column_seal::Columns;
use crate::convert::{corrupt, utc};
use crate::error::{StoreResult, is_unique_violation, map_db};
use crate::store::SqlStore;
use crate::tables::agents::{
    accounts, approver_boxes, approvers, array32, controls, encode_key_boxes, enroll_slots,
    find_key_box, i64_to_u64, manifests, notices, pairing_slots, requests, runners, sas_slots,
    u64_to_i64,
};
use kemlock_app::agents::{AgentError, AgentRepo, ReleaseFetchOutcome, SpentRunnerRefresh};
use kemlock_app::ports::StoreError;
use kemlock_domain::agents::{
    AgentAccountState, AgentNoticeItem, AgentNoticeKind, ApproverBinding, ApproverNotice,
    ApproverPendingRequest, CONTROL_TTL_SECS, DELIVERED_REQUEST_RETENTION_SECS, EnrollPhoneSlot,
    MAX_APPROVER_UPDATES_PER_RUNNER, MAX_CONTROLS_PER_RUNNER, MAX_GLOBAL_SAS_SLOTS,
    MAX_NOTICE_BYTES_PER_RUNNER, MAX_NOTICES_PAGE_LIMIT, MAX_NOTICES_PER_RUNNER,
    MAX_OPEN_AGENT_SLOTS_PER_USER, MAX_OPEN_REQUESTS_PER_RUNNER, MAX_PENDING_REQUESTS_PAGE_LIMIT,
    MAX_RUNNERS_PER_USER, PairedRunner, PairingSlot, PendingAgentRequest,
    RELEASE_TRANSIT_GRACE_SECS, RunnerApproverUpdate, RunnerControlItem, RunnerInbox,
    RunnerManifest, SasPairingSlot, StagedRunnerTokens,
};
use kemlock_domain::{AgentRequestId, ApproverId, ControlId, DeviceId, NoticeId, RunnerId, UserId};
use sea_orm::ActiveValue::Set;
use sea_orm::sea_query::{Expr, OnConflict};
use sea_orm::{
    ColumnTrait, Condition, ConnectionTrait, DatabaseTransaction, DbBackend, EntityTrait,
    PaginatorTrait, QueryFilter, QueryOrder, QuerySelect, TransactionTrait,
};
use std::collections::HashSet;
use std::fmt::Write as _;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

fn db_agent<T>(res: Result<T, sea_orm::DbErr>) -> Result<T, AgentError> {
    res.map_err(|e| AgentError::Store(map_db(e)))
}

async fn finish_agent<T>(
    txn: DatabaseTransaction,
    outcome: Result<T, AgentError>,
) -> Result<T, AgentError> {
    match outcome {
        Ok(value) => {
            txn.commit()
                .await
                .map_err(|e| AgentError::Store(map_db(e)))?;
            Ok(value)
        }
        Err(err) => {
            if let Err(rollback) = txn.rollback().await {
                tracing::warn!(%rollback, "rollback after failed agent transaction failed");
            }
            Err(err)
        }
    }
}

async fn finish_store<T>(
    txn: DatabaseTransaction,
    outcome: Result<T, StoreError>,
) -> Result<T, StoreError> {
    match outcome {
        Ok(value) => {
            txn.commit().await.store()?;
            Ok(value)
        }
        Err(err) => {
            if let Err(rollback) = txn.rollback().await {
                tracing::warn!(%rollback, "rollback after failed agent store transaction failed");
            }
            Err(err)
        }
    }
}

fn token_purpose(table: &str, column: &str, slot_id: &[u8; 32]) -> String {
    let mut hex = String::with_capacity(64);
    for b in slot_id {
        let _ = write!(hex, "{b:02x}");
    }
    format!("agent:{table}.{column}:{hex}")
}

fn seal_staged_tokens(
    columns: &Columns,
    table: &str,
    slot_id: &[u8; 32],
    staged: &StagedRunnerTokens,
) -> Result<(Vec<u8>, Vec<u8>), StoreError> {
    let access = columns.seal_secret(
        &token_purpose(table, "staged_access_token", slot_id),
        staged.access_token.as_bytes().to_vec(),
    )?;
    let refresh = columns.seal_secret(
        &token_purpose(table, "staged_refresh_token", slot_id),
        staged.refresh_token.as_bytes().to_vec(),
    )?;
    Ok((access, refresh))
}

fn open_staged_tokens(
    columns: &Columns,
    table: &str,
    slot_id: &[u8; 32],
    runner_id: Option<Uuid>,
    access_token: Option<Vec<u8>>,
    refresh_token: Option<Vec<u8>>,
    expires_in: Option<i64>,
) -> Result<Option<StagedRunnerTokens>, StoreError> {
    let (Some(runner_id), Some(access_raw), Some(refresh_raw), Some(expires_in)) =
        (runner_id, access_token, refresh_token, expires_in)
    else {
        return Ok(None);
    };
    let access_bytes = columns.open_secret(
        &token_purpose(table, "staged_access_token", slot_id),
        &access_raw,
    )?;
    let refresh_bytes = columns.open_secret(
        &token_purpose(table, "staged_refresh_token", slot_id),
        &refresh_raw,
    )?;
    let access_token =
        String::from_utf8(access_bytes).map_err(|_| corrupt("staged access token"))?;
    let refresh_token =
        String::from_utf8(refresh_bytes).map_err(|_| corrupt("staged refresh token"))?;
    Ok(Some(StagedRunnerTokens {
        runner_id: RunnerId(runner_id),
        access_token,
        refresh_token,
        expires_in,
    }))
}

fn account_from_model(m: accounts::Model) -> Result<AgentAccountState, StoreError> {
    Ok(AgentAccountState {
        user: UserId(m.user_id),
        enabled: m.enabled,
        current_approver_epoch: i64_to_u64(m.current_approver_epoch, "approver epoch")?,
        approver_set_hash: array32(&m.approver_set_hash, "approver set hash")?,
        approver_set_signed: m.approver_set_signed,
        updated_at: m.updated_at,
    })
}

fn approver_from_model(m: approvers::Model) -> Result<ApproverBinding, StoreError> {
    let sig_suite = u8::try_from(m.sig_suite).map_err(|_| corrupt("approver sig suite"))?;
    Ok(ApproverBinding {
        user: UserId(m.user_id),
        approver_id: ApproverId(m.approver_id),
        device_id: DeviceId(m.device_id),
        sig_suite,
        approver_sig_pk: m.approver_sig_pk,
        active: m.active,
        enrolled_at: m.enrolled_at,
        dpop_jkt: m.dpop_jkt,
    })
}

fn runner_from_model(m: runners::Model) -> Result<PairedRunner, StoreError> {
    Ok(PairedRunner {
        runner_id: RunnerId(m.runner_id),
        user: UserId(m.user_id),
        dpop_jkt: m.dpop_jkt,
        access_token_hash: array32(&m.access_token_hash, "runner access token hash")?,
        refresh_token_hash: array32(&m.refresh_token_hash, "runner refresh token hash")?,
        access_expires_at: m.access_expires_at,
        revoked: m.revoked,
        created_at: m.created_at,
        revoked_at: m.revoked_at,
    })
}

fn enroll_slot_from_model(m: enroll_slots::Model) -> Result<EnrollPhoneSlot, StoreError> {
    Ok(EnrollPhoneSlot {
        enroll_id: array32(&m.enroll_id, "enroll id")?,
        user: UserId(m.user_id),
        candidate_device_id: DeviceId(m.candidate_device_id),
        candidate_approver_id: ApproverId(m.candidate_approver_id),
        entry_bytes: m.entry_bytes,
        sig: m.sig,
        mac: array32(&m.mac, "enroll mac")?,
        created_at: m.created_at,
        expires_at: m.expires_at,
        dpop_jkt: m.dpop_jkt,
    })
}

fn pairing_slot_from_model(
    columns: &Columns,
    m: pairing_slots::Model,
) -> Result<PairingSlot, StoreError> {
    let pairing_id = array32(&m.pairing_id, "pairing id")?;
    let runner_mac = m
        .runner_mac
        .as_deref()
        .map(|b| array32(b, "runner mac"))
        .transpose()?;
    let staged_tokens = open_staged_tokens(
        columns,
        "pairing_slots",
        &pairing_id,
        m.runner_id,
        m.staged_access_token,
        m.staged_refresh_token,
        m.staged_expires_in,
    )?;
    Ok(PairingSlot {
        pairing_id,
        user: UserId(m.user_id),
        enrolling_approver_id: ApproverId(m.enrolling_approver_id),
        poll_verifier: array32(&m.poll_verifier, "poll verifier")?,
        phone_init_body: m.phone_init_body,
        phone_sig: m.phone_sig,
        phone_mac: array32(&m.phone_mac, "phone mac")?,
        runner_commit_body: m.runner_commit_body,
        runner_sig: m.runner_sig,
        runner_mac,
        runner_id: m.runner_id.map(RunnerId),
        runner_dpop_jkt: m.runner_dpop_jkt,
        activated: m.activated,
        staged_tokens,
        created_at: m.created_at,
        expires_at: m.expires_at,
    })
}

fn sas_slot_from_model(
    columns: &Columns,
    m: sas_slots::Model,
) -> Result<SasPairingSlot, StoreError> {
    let sas_id = array32(&m.sas_id, "sas id")?;
    let c_phone = m
        .c_phone
        .as_deref()
        .map(|b| array32(b, "sas c_phone"))
        .transpose()?;
    let r_runner = m
        .r_runner
        .as_deref()
        .map(|b| array32(b, "sas r_runner"))
        .transpose()?;
    let r_phone = m
        .r_phone
        .as_deref()
        .map(|b| array32(b, "sas r_phone"))
        .transpose()?;
    let staged_tokens = open_staged_tokens(
        columns,
        "sas_slots",
        &sas_id,
        m.runner_id,
        m.staged_access_token,
        m.staged_refresh_token,
        m.staged_expires_in,
    )?;
    Ok(SasPairingSlot {
        sas_id,
        poll_verifier: array32(&m.poll_verifier, "sas poll verifier")?,
        user: m.user_id.map(UserId),
        enrolling_approver_id: m.enrolling_approver_id.map(ApproverId),
        c_phone,
        c_phone_locked: m.c_phone_locked,
        runner_commit_body: m.runner_commit_body,
        runner_sig: m.runner_sig,
        r_runner,
        runner_id: m.runner_id.map(RunnerId),
        runner_dpop_jkt: m.runner_dpop_jkt,
        phone_init_body: m.phone_init_body,
        phone_sig: m.phone_sig,
        r_phone,
        activated: m.activated,
        staged_tokens,
        created_at: m.created_at,
        expires_at: m.expires_at,
    })
}

/// Locks the `agent_runners` row (via `SELECT ... FOR UPDATE` on PostgreSQL/MySQL) inside `txn`
/// and verifies it belongs to `user_id` and has not been revoked.
async fn lock_active_runner_in(
    txn: &DatabaseTransaction,
    runner_id: RunnerId,
    user_id: UserId,
) -> Result<(), AgentError> {
    let mut query = runners::Entity::find_by_id(runner_id.0)
        .select_only()
        .column(runners::Column::UserId)
        .column(runners::Column::Revoked);
    if !matches!(txn.get_database_backend(), DbBackend::Sqlite) {
        query = query.lock_exclusive();
    }
    let row: Option<(Uuid, bool)> = db_agent(query.into_tuple().one(txn).await)?;
    if row.is_some_and(|(uid, revoked)| uid == user_id.0 && !revoked) {
        Ok(())
    } else {
        Err(AgentError::NotFound)
    }
}

/// Locks the `agent_runners` row (on PostgreSQL/MySQL) to serialize per-runner notice appends and
/// bounded FIFO eviction without fetching token/JKT columns.
async fn lock_runner_row_in(
    txn: &DatabaseTransaction,
    runner_id: RunnerId,
) -> Result<(), StoreError> {
    if !matches!(txn.get_database_backend(), DbBackend::Sqlite) {
        let _ = runners::Entity::find_by_id(runner_id.0)
            .select_only()
            .column(runners::Column::RunnerId)
            .lock_exclusive()
            .into_tuple::<Uuid>()
            .one(txn)
            .await
            .store()?;
    }
    Ok(())
}

/// Locks the account's `agent_accounts` row (on PostgreSQL/MySQL) inside `txn` and reads whether
/// Agent Access is on and which signed approver set is current. Activation, disabling and key
/// rotation all take it first, so none of them runs between another's check and its writes.
async fn lock_account_in(
    txn: &DatabaseTransaction,
    user: UserId,
) -> Result<Option<(bool, Vec<u8>)>, StoreError> {
    let mut query = accounts::Entity::find_by_id(user.0)
        .select_only()
        .column(accounts::Column::Enabled)
        .column(accounts::Column::ApproverSetSigned);
    if !matches!(txn.get_database_backend(), DbBackend::Sqlite) {
        query = query.lock_exclusive();
    }
    query.into_tuple::<(bool, Vec<u8>)>().one(txn).await.store()
}

/// Locks the account and checks that Agent Access is on and `approver_set_signed` is still its
/// current set.
async fn require_approver_set_in(
    txn: &DatabaseTransaction,
    user: UserId,
    approver_set_signed: &[u8],
) -> Result<(), AgentError> {
    match lock_account_in(txn, user).await? {
        Some((true, current)) if current == approver_set_signed => Ok(()),
        _ => Err(AgentError::Conflict(
            "agent access or its approver set changed since pairing started",
        )),
    }
}

/// How many full batches of one table one purge run deletes before it stops, so a flood of
/// expired rows cannot hold the lease without end.
const PURGE_PASSES: u32 = 32;

/// Which open slots of an account are counted.
#[derive(Clone, Copy)]
enum SlotKind {
    Enroll,
    Pair,
}

/// Refuses a new pairing, SAS or enrolment slot past [`MAX_OPEN_AGENT_SLOTS_PER_USER`]. Called
/// with the account's row locked, so two creates can't both take the last place.
async fn require_slot_room_in(
    txn: &DatabaseTransaction,
    user: UserId,
    now: OffsetDateTime,
    kind: SlotKind,
) -> Result<(), AgentError> {
    match lock_account_in(txn, user).await? {
        Some(_) => {}
        None => return Err(AgentError::NotEnabled),
    }
    let held = match kind {
        SlotKind::Enroll => db_agent(
            enroll_slots::Entity::find()
                .filter(enroll_slots::Column::UserId.eq(user.0))
                .filter(enroll_slots::Column::ExpiresAt.gt(utc(now)))
                .count(txn)
                .await,
        )?,
        SlotKind::Pair => db_agent(
            pairing_slots::Entity::find()
                .filter(pairing_slots::Column::UserId.eq(user.0))
                .filter(pairing_slots::Column::ExpiresAt.gt(utc(now)))
                .count(txn)
                .await,
        )?,
    };
    if held >= MAX_OPEN_AGENT_SLOTS_PER_USER as u64 {
        return Err(AgentError::TooManySlots);
    }
    Ok(())
}

/// Refuses a runner past [`MAX_RUNNERS_PER_USER`]. Called with the account's row locked, so two
/// activations can't both take the last place.
async fn require_runner_room_in(txn: &DatabaseTransaction, user: UserId) -> Result<(), AgentError> {
    let paired = db_agent(
        runners::Entity::find()
            .filter(runners::Column::UserId.eq(user.0))
            .filter(runners::Column::Revoked.eq(false))
            .count(txn)
            .await,
    )?;
    if paired >= MAX_RUNNERS_PER_USER as u64 {
        return Err(AgentError::TooManyRunners);
    }
    Ok(())
}

/// Requests that still await an answer or a fetch. A row whose release was fetched is only kept so
/// that the runner's results for it can be matched.
fn undelivered() -> Condition {
    Condition::any()
        .add(requests::Column::ReleasedAt.is_null())
        .add(requests::Column::ReleaseBox.is_not_null())
}

/// Atomically revokes all paired runners (preserving permanent tombstones), disables Agent Access,
/// and purges all slots, open requests, releases, notices, controls, approver boxes, and manifests
/// for `user` inside an existing database transaction.
///
/// Called both by `POST /kem/v1/agents/disable` AND inside `SqlStore::install_in` during
/// `POST /kem/v1/account/rotation`.
pub(crate) async fn revoke_account_in(
    txn: &DatabaseTransaction,
    user: UserId,
    now: OffsetDateTime,
) -> Result<Vec<RunnerId>, StoreError> {
    // Before any runner: an activation in progress finishes first or finds access turned off.
    lock_account_in(txn, user).await?;

    let active_runners: Vec<Uuid> = runners::Entity::find()
        .filter(runners::Column::UserId.eq(user.0))
        .filter(runners::Column::Revoked.eq(false))
        .select_only()
        .column(runners::Column::RunnerId)
        .into_tuple()
        .all(txn)
        .await
        .store()?;

    if !active_runners.is_empty() {
        let zero_hash = vec![0u8; 32];
        runners::Entity::update_many()
            .set(runners::ActiveModel {
                revoked: Set(true),
                revoked_at: Set(Some(utc(now))),
                access_token_hash: Set(zero_hash.clone()),
                refresh_token_hash: Set(zero_hash),
                prev_refresh_hash: Set(None),
                refresh_salt: Set(None),
                refresh_rotated_at: Set(None),
                ..Default::default()
            })
            .filter(runners::Column::UserId.eq(user.0))
            .filter(runners::Column::Revoked.eq(false))
            .exec(txn)
            .await
            .store()?;
    }

    accounts::Entity::update_many()
        .set(accounts::ActiveModel {
            enabled: Set(false),
            approver_set_signed: Set(Vec::new()),
            updated_at: Set(utc(now)),
            ..Default::default()
        })
        .filter(accounts::Column::UserId.eq(user.0))
        .exec(txn)
        .await
        .store()?;

    approvers::Entity::update_many()
        .set(approvers::ActiveModel {
            active: Set(false),
            ..Default::default()
        })
        .filter(approvers::Column::UserId.eq(user.0))
        .exec(txn)
        .await
        .store()?;

    enroll_slots::Entity::delete_many()
        .filter(enroll_slots::Column::UserId.eq(user.0))
        .exec(txn)
        .await
        .store()?;
    pairing_slots::Entity::delete_many()
        .filter(pairing_slots::Column::UserId.eq(user.0))
        .exec(txn)
        .await
        .store()?;
    sas_slots::Entity::delete_many()
        .filter(sas_slots::Column::UserId.eq(user.0))
        .exec(txn)
        .await
        .store()?;
    requests::Entity::delete_many()
        .filter(requests::Column::UserId.eq(user.0))
        .exec(txn)
        .await
        .store()?;
    notices::Entity::delete_many()
        .filter(notices::Column::UserId.eq(user.0))
        .exec(txn)
        .await
        .store()?;
    controls::Entity::delete_many()
        .filter(controls::Column::UserId.eq(user.0))
        .exec(txn)
        .await
        .store()?;
    approver_boxes::Entity::delete_many()
        .filter(approver_boxes::Column::UserId.eq(user.0))
        .exec(txn)
        .await
        .store()?;
    manifests::Entity::delete_many()
        .filter(manifests::Column::UserId.eq(user.0))
        .exec(txn)
        .await
        .store()?;

    Ok(active_runners.into_iter().map(RunnerId).collect())
}

/// Hard-deletes all Agent Access rows for `user` during permanent account erasure.
pub(crate) async fn erase_account_in(
    txn: &DatabaseTransaction,
    user: UserId,
) -> Result<(), StoreError> {
    enroll_slots::Entity::delete_many()
        .filter(enroll_slots::Column::UserId.eq(user.0))
        .exec(txn)
        .await
        .store()?;
    pairing_slots::Entity::delete_many()
        .filter(pairing_slots::Column::UserId.eq(user.0))
        .exec(txn)
        .await
        .store()?;
    sas_slots::Entity::delete_many()
        .filter(sas_slots::Column::UserId.eq(user.0))
        .exec(txn)
        .await
        .store()?;
    requests::Entity::delete_many()
        .filter(requests::Column::UserId.eq(user.0))
        .exec(txn)
        .await
        .store()?;
    notices::Entity::delete_many()
        .filter(notices::Column::UserId.eq(user.0))
        .exec(txn)
        .await
        .store()?;
    controls::Entity::delete_many()
        .filter(controls::Column::UserId.eq(user.0))
        .exec(txn)
        .await
        .store()?;
    approver_boxes::Entity::delete_many()
        .filter(approver_boxes::Column::UserId.eq(user.0))
        .exec(txn)
        .await
        .store()?;
    manifests::Entity::delete_many()
        .filter(manifests::Column::UserId.eq(user.0))
        .exec(txn)
        .await
        .store()?;
    runners::Entity::delete_many()
        .filter(runners::Column::UserId.eq(user.0))
        .exec(txn)
        .await
        .store()?;
    approvers::Entity::delete_many()
        .filter(approvers::Column::UserId.eq(user.0))
        .exec(txn)
        .await
        .store()?;
    accounts::Entity::delete_many()
        .filter(accounts::Column::UserId.eq(user.0))
        .exec(txn)
        .await
        .store()?;
    Ok(())
}

async fn append_notice_in(
    txn: &DatabaseTransaction,
    notice: AgentNoticeItem,
) -> Result<(), StoreError> {
    // The lock also serializes the cap below. A runner revoked meanwhile keeps no notice.
    match lock_active_runner_in(txn, notice.runner_id, notice.user).await {
        Ok(()) => {}
        Err(AgentError::Store(e)) => return Err(e),
        Err(_) => return Ok(()),
    }
    let encoded_boxes = encode_key_boxes(&notice.key_boxes)?;
    let byte_size = i64::try_from(notice.byte_size()).map_err(|_| corrupt("notice size"))?;
    let runner_id = notice.runner_id.0;
    notices::Entity::insert(notices::ActiveModel {
        notice_id: Set(notice.notice_id.0),
        user_id: Set(notice.user.0),
        runner_id: Set(runner_id),
        request_id: Set(notice.request_id.0),
        kind: Set(notice.kind.as_str().to_owned()),
        body_ct: Set(notice.body_ct),
        key_boxes: Set(encoded_boxes),
        byte_size: Set(byte_size),
        created_at: Set(utc(notice.created_at)),
    })
    .exec(txn)
    .await
    .store()?;

    // Enforce bounded FIFO cap: max 200 items and max 4 MiB total per runner.
    // Select ONLY `(notice_id, byte_size)` (zero BLOB fetch!) using `idx_agent_notices_runner_created`.
    let rows: Vec<(Uuid, i64)> = notices::Entity::find()
        .filter(notices::Column::RunnerId.eq(runner_id))
        .order_by_asc(notices::Column::CreatedAt)
        .order_by_asc(notices::Column::NoticeId)
        .select_only()
        .column(notices::Column::NoticeId)
        .column(notices::Column::ByteSize)
        .into_tuple()
        .all(txn)
        .await
        .store()?;
    let mut count = rows.len();
    let mut total_bytes: usize = rows
        .iter()
        .map(|(_, sz)| usize::try_from(*sz).unwrap_or(0))
        .sum();
    let mut evict_ids = Vec::new();
    for (nid, sz) in &rows {
        if count <= MAX_NOTICES_PER_RUNNER
            && (count <= 1 || total_bytes <= MAX_NOTICE_BYTES_PER_RUNNER)
        {
            break;
        }
        evict_ids.push(*nid);
        count = count.saturating_sub(1);
        total_bytes = total_bytes.saturating_sub(usize::try_from(*sz).unwrap_or(0));
    }
    if !evict_ids.is_empty() {
        notices::Entity::delete_many()
            .filter(notices::Column::NoticeId.is_in(evict_ids))
            .exec(txn)
            .await
            .store()?;
    }
    Ok(())
}

async fn runner_tombstone_exists<C: ConnectionTrait>(
    db: &C,
    runner_id: RunnerId,
) -> Result<bool, StoreError> {
    Ok(runners::Entity::find_by_id(runner_id.0)
        .select_only()
        .column(runners::Column::RunnerId)
        .into_tuple::<Uuid>()
        .one(db)
        .await
        .store()?
        .is_some())
}

impl AgentRepo for SqlStore {
    async fn is_account_enabled(&self, user: UserId) -> Result<bool, StoreError> {
        Ok(accounts::Entity::find_by_id(user.0)
            .select_only()
            .column(accounts::Column::Enabled)
            .into_tuple::<bool>()
            .one(self.reader())
            .await
            .store()?
            .unwrap_or(false))
    }

    async fn account_state(&self, user: UserId) -> Result<Option<AgentAccountState>, StoreError> {
        accounts::Entity::find_by_id(user.0)
            .one(self.reader())
            .await
            .store()?
            .map(account_from_model)
            .transpose()
    }

    async fn enable_account(
        &self,
        state: &AgentAccountState,
        bindings: &[ApproverBinding],
    ) -> Result<(), AgentError> {
        let txn = db_agent(self.writer().begin().await)?;
        let outcome = async {
            let epoch = u64_to_i64(state.current_approver_epoch, "approver epoch")?;
            // Atomic CAS: re-enable a previously disabled row only while `enabled = false`.
            let updated = db_agent(
                accounts::Entity::update_many()
                    .set(accounts::ActiveModel {
                        enabled: Set(state.enabled),
                        current_approver_epoch: Set(epoch),
                        approver_set_hash: Set(state.approver_set_hash.to_vec()),
                        approver_set_signed: Set(state.approver_set_signed.clone()),
                        updated_at: Set(utc(state.updated_at)),
                        ..Default::default()
                    })
                    .filter(accounts::Column::UserId.eq(state.user.0))
                    .filter(accounts::Column::Enabled.eq(false))
                    .exec(&txn)
                    .await,
            )?;
            if updated.rows_affected == 0 {
                // Either no row exists yet (first enable) or row already has `enabled = true`.
                let model = accounts::ActiveModel {
                    user_id: Set(state.user.0),
                    enabled: Set(state.enabled),
                    current_approver_epoch: Set(epoch),
                    approver_set_hash: Set(state.approver_set_hash.to_vec()),
                    approver_set_signed: Set(state.approver_set_signed.clone()),
                    updated_at: Set(utc(state.updated_at)),
                };
                match accounts::Entity::insert(model).exec(&txn).await {
                    Ok(_) => {}
                    Err(e) if is_unique_violation(&e) => return Err(AgentError::AlreadyEnabled),
                    Err(e) => return Err(AgentError::Store(map_db(e))),
                }
            }
            db_agent(
                approvers::Entity::delete_many()
                    .filter(approvers::Column::UserId.eq(state.user.0))
                    .exec(&txn)
                    .await,
            )?;
            if !bindings.is_empty() {
                let models: Vec<approvers::ActiveModel> = bindings
                    .iter()
                    .map(|b| approvers::ActiveModel {
                        user_id: Set(b.user.0),
                        approver_id: Set(b.approver_id.0),
                        device_id: Set(b.device_id.0),
                        sig_suite: Set(i16::from(b.sig_suite)),
                        approver_sig_pk: Set(b.approver_sig_pk.clone()),
                        active: Set(b.active),
                        enrolled_at: Set(utc(b.enrolled_at)),
                        dpop_jkt: Set(b.dpop_jkt.clone()),
                    })
                    .collect();
                db_agent(approvers::Entity::insert_many(models).exec(&txn).await)?;
            }
            Ok(())
        }
        .await;
        finish_agent(txn, outcome).await
    }

    async fn disable_account(
        &self,
        user: UserId,
        now: OffsetDateTime,
    ) -> Result<Vec<RunnerId>, StoreError> {
        let txn = self.writer().begin().await.store()?;
        let outcome = revoke_account_in(&txn, user, now).await;
        finish_store(txn, outcome).await
    }

    async fn bind_approver_session(
        &self,
        user: UserId,
        approver_id: ApproverId,
        device_id: DeviceId,
        dpop_jkt: &str,
    ) -> Result<bool, StoreError> {
        let updated = approvers::Entity::update_many()
            .set(approvers::ActiveModel {
                dpop_jkt: Set(Some(dpop_jkt.to_owned())),
                ..Default::default()
            })
            .filter(approvers::Column::UserId.eq(user.0))
            .filter(approvers::Column::ApproverId.eq(approver_id.0))
            .filter(approvers::Column::DeviceId.eq(device_id.0))
            .filter(approvers::Column::Active.eq(true))
            .exec(self.writer())
            .await
            .store()?;
        Ok(updated.rows_affected > 0)
    }

    async fn active_approver_for_device(
        &self,
        user: UserId,
        device_id: DeviceId,
    ) -> Result<Option<ApproverBinding>, StoreError> {
        if !self.is_account_enabled(user).await? {
            return Ok(None);
        }
        approvers::Entity::find()
            .filter(approvers::Column::UserId.eq(user.0))
            .filter(approvers::Column::DeviceId.eq(device_id.0))
            .filter(approvers::Column::Active.eq(true))
            .one(self.reader())
            .await
            .store()?
            .map(approver_from_model)
            .transpose()
    }

    async fn active_approver_devices(&self, user: UserId) -> Result<Vec<DeviceId>, StoreError> {
        let rows: Vec<Uuid> = approvers::Entity::find()
            .filter(approvers::Column::UserId.eq(user.0))
            .filter(approvers::Column::Active.eq(true))
            .select_only()
            .column(approvers::Column::DeviceId)
            .into_tuple()
            .all(self.reader())
            .await
            .store()?;
        Ok(rows.into_iter().map(DeviceId).collect())
    }

    async fn update_approver_set(
        &self,
        user: UserId,
        expected_epoch: u64,
        next_state: &AgentAccountState,
        next_approvers: &[ApproverBinding],
        runner_boxes: &[RunnerApproverUpdate],
    ) -> Result<(), AgentError> {
        let txn = db_agent(self.writer().begin().await)?;
        let outcome = async {
            let expected_i64 = u64_to_i64(expected_epoch, "expected epoch")?;
            let next_i64 = u64_to_i64(next_state.current_approver_epoch, "next epoch")?;
            let updated = db_agent(
                accounts::Entity::update_many()
                    .set(accounts::ActiveModel {
                        current_approver_epoch: Set(next_i64),
                        approver_set_hash: Set(next_state.approver_set_hash.to_vec()),
                        approver_set_signed: Set(next_state.approver_set_signed.clone()),
                        updated_at: Set(utc(next_state.updated_at)),
                        ..Default::default()
                    })
                    .filter(accounts::Column::UserId.eq(user.0))
                    .filter(accounts::Column::Enabled.eq(true))
                    .filter(accounts::Column::CurrentApproverEpoch.eq(expected_i64))
                    .exec(&txn)
                    .await,
            )?;
            if updated.rows_affected != 1 {
                let enabled: Option<bool> = db_agent(
                    accounts::Entity::find_by_id(user.0)
                        .select_only()
                        .column(accounts::Column::Enabled)
                        .into_tuple()
                        .one(&txn)
                        .await,
                )?;
                return match enabled {
                    Some(true) => Err(AgentError::Conflict(
                        "approver_epoch does not match current_approver_epoch",
                    )),
                    _ => Err(AgentError::NotEnabled),
                };
            }

            // Every target runner must be an active runner of the user, and every active runner
            // must be a target: one left without its box would trust the old set for good.
            let mut runner_query = runners::Entity::find()
                .filter(runners::Column::UserId.eq(user.0))
                .filter(runners::Column::Revoked.eq(false))
                .order_by_asc(runners::Column::RunnerId)
                .select_only()
                .column(runners::Column::RunnerId);
            if !matches!(txn.get_database_backend(), DbBackend::Sqlite) {
                runner_query = runner_query.lock_exclusive();
            }
            let active: Vec<Uuid> = db_agent(runner_query.into_tuple().all(&txn).await)?;
            let targets: HashSet<Uuid> = runner_boxes.iter().map(|rb| rb.runner_id.0).collect();
            if targets.iter().any(|id| !active.contains(id)) {
                return Err(AgentError::NotFound);
            }
            let missing: Vec<RunnerId> = active
                .iter()
                .filter(|id| !targets.contains(id))
                .map(|id| RunnerId(*id))
                .collect();
            if !missing.is_empty() {
                return Err(AgentError::MissingRunnerBoxes(missing));
            }

            // A runner that doesn't take its boxes in doesn't get more stored for it.
            for rb in runner_boxes {
                let epoch_i64 = u64_to_i64(rb.approver_epoch, "approver box epoch")?;
                let waiting = db_agent(
                    approver_boxes::Entity::find()
                        .filter(approver_boxes::Column::RunnerId.eq(rb.runner_id.0))
                        .filter(approver_boxes::Column::ApproverEpoch.ne(epoch_i64))
                        .count(&txn)
                        .await,
                )?;
                if waiting >= MAX_APPROVER_UPDATES_PER_RUNNER as u64 {
                    return Err(AgentError::RunnerBacklog(rb.runner_id));
                }
            }

            // Slots opened with the old set can't be activated any more.
            db_agent(
                pairing_slots::Entity::delete_many()
                    .filter(pairing_slots::Column::UserId.eq(user.0))
                    .filter(pairing_slots::Column::Activated.eq(false))
                    .exec(&txn)
                    .await,
            )?;
            db_agent(
                sas_slots::Entity::delete_many()
                    .filter(sas_slots::Column::UserId.eq(user.0))
                    .filter(sas_slots::Column::Activated.eq(false))
                    .exec(&txn)
                    .await,
            )?;

            // Mark all prior bindings inactive, then batch-upsert the new active set.
            db_agent(
                approvers::Entity::update_many()
                    .set(approvers::ActiveModel {
                        active: Set(false),
                        ..Default::default()
                    })
                    .filter(approvers::Column::UserId.eq(user.0))
                    .exec(&txn)
                    .await,
            )?;
            // A binding that names no key keeps the stored one, so the two kinds are written
            // apart.
            for keyed in [true, false] {
                let models: Vec<approvers::ActiveModel> = next_approvers
                    .iter()
                    .filter(|b| b.dpop_jkt.is_some() == keyed)
                    .map(|b| approvers::ActiveModel {
                        user_id: Set(b.user.0),
                        approver_id: Set(b.approver_id.0),
                        device_id: Set(b.device_id.0),
                        sig_suite: Set(i16::from(b.sig_suite)),
                        approver_sig_pk: Set(b.approver_sig_pk.clone()),
                        active: Set(b.active),
                        enrolled_at: Set(utc(b.enrolled_at)),
                        dpop_jkt: Set(b.dpop_jkt.clone()),
                    })
                    .collect();
                if models.is_empty() {
                    continue;
                }
                let mut updated = vec![
                    approvers::Column::DeviceId,
                    approvers::Column::SigSuite,
                    approvers::Column::ApproverSigPk,
                    approvers::Column::Active,
                    approvers::Column::EnrolledAt,
                ];
                if keyed {
                    updated.push(approvers::Column::DpopJkt);
                }
                let conflict =
                    OnConflict::columns([approvers::Column::UserId, approvers::Column::ApproverId])
                        .update_columns(updated)
                        .to_owned();
                match approvers::Entity::insert_many(models)
                    .on_conflict(conflict)
                    .exec(&txn)
                    .await
                {
                    Ok(_) | Err(sea_orm::DbErr::RecordNotInserted) => {}
                    Err(e) => return Err(AgentError::Store(map_db(e))),
                }
            }

            // Batch-enqueue ApproverSetBoxes for each runner.
            if !runner_boxes.is_empty() {
                let mut models = Vec::with_capacity(runner_boxes.len());
                for rb in runner_boxes {
                    let epoch_i64 = u64_to_i64(rb.approver_epoch, "approver box epoch")?;
                    models.push(approver_boxes::ActiveModel {
                        runner_id: Set(rb.runner_id.0),
                        approver_epoch: Set(epoch_i64),
                        user_id: Set(rb.user.0),
                        box_bytes: Set(rb.box_bytes.clone()),
                        created_at: Set(utc(rb.created_at)),
                    });
                }
                let conflict = OnConflict::columns([
                    approver_boxes::Column::RunnerId,
                    approver_boxes::Column::ApproverEpoch,
                ])
                .update_columns([
                    approver_boxes::Column::BoxBytes,
                    approver_boxes::Column::CreatedAt,
                ])
                .to_owned();
                match approver_boxes::Entity::insert_many(models)
                    .on_conflict(conflict)
                    .exec(&txn)
                    .await
                {
                    Ok(_) | Err(sea_orm::DbErr::RecordNotInserted) => {}
                    Err(e) => return Err(AgentError::Store(map_db(e))),
                }
            }
            Ok(())
        }
        .await;
        finish_agent(txn, outcome).await
    }

    async fn create_enroll_slot(
        &self,
        slot: &EnrollPhoneSlot,
        now: OffsetDateTime,
    ) -> Result<(), AgentError> {
        let txn = db_agent(self.writer().begin().await)?;
        let outcome = async {
            require_slot_room_in(&txn, slot.user, now, SlotKind::Enroll).await?;
            let model = enroll_slots::ActiveModel {
                enroll_id: Set(slot.enroll_id.to_vec()),
                user_id: Set(slot.user.0),
                candidate_device_id: Set(slot.candidate_device_id.0),
                candidate_approver_id: Set(slot.candidate_approver_id.0),
                entry_bytes: Set(slot.entry_bytes.clone()),
                sig: Set(slot.sig.clone()),
                mac: Set(slot.mac.to_vec()),
                created_at: Set(utc(slot.created_at)),
                expires_at: Set(utc(slot.expires_at)),
                dpop_jkt: Set(slot.dpop_jkt.clone()),
            };
            match enroll_slots::Entity::insert(model).exec(&txn).await {
                Ok(_) => Ok(()),
                Err(e) if is_unique_violation(&e) => {
                    Err(AgentError::Conflict("enrollment slot already exists"))
                }
                Err(e) => Err(AgentError::Store(map_db(e))),
            }
        }
        .await;
        finish_agent(txn, outcome).await
    }

    async fn get_enroll_slot(
        &self,
        user: UserId,
        enroll_id: [u8; 32],
        now: OffsetDateTime,
    ) -> Result<Option<EnrollPhoneSlot>, StoreError> {
        enroll_slots::Entity::find_by_id(enroll_id.to_vec())
            .filter(enroll_slots::Column::UserId.eq(user.0))
            .filter(enroll_slots::Column::ExpiresAt.gt(utc(now)))
            .one(self.reader())
            .await
            .store()?
            .map(enroll_slot_from_model)
            .transpose()
    }

    async fn delete_enroll_slot(
        &self,
        user: UserId,
        enroll_id: [u8; 32],
    ) -> Result<(), StoreError> {
        enroll_slots::Entity::delete_many()
            .filter(enroll_slots::Column::EnrollId.eq(enroll_id.to_vec()))
            .filter(enroll_slots::Column::UserId.eq(user.0))
            .exec(self.writer())
            .await
            .store()?;
        Ok(())
    }

    async fn create_pairing_slot(
        &self,
        slot: &PairingSlot,
        now: OffsetDateTime,
    ) -> Result<(), AgentError> {
        let txn = db_agent(self.writer().begin().await)?;
        let outcome = async {
            require_slot_room_in(&txn, slot.user, now, SlotKind::Pair).await?;
            let model = pairing_slots::ActiveModel {
                pairing_id: Set(slot.pairing_id.to_vec()),
                user_id: Set(slot.user.0),
                enrolling_approver_id: Set(slot.enrolling_approver_id.0),
                poll_verifier: Set(slot.poll_verifier.to_vec()),
                phone_init_body: Set(slot.phone_init_body.clone()),
                phone_sig: Set(slot.phone_sig.clone()),
                phone_mac: Set(slot.phone_mac.to_vec()),
                runner_commit_body: Set(None),
                runner_sig: Set(None),
                runner_mac: Set(None),
                runner_id: Set(None),
                runner_dpop_jkt: Set(None),
                activated: Set(false),
                staged_access_token: Set(None),
                staged_refresh_token: Set(None),
                staged_expires_in: Set(None),
                created_at: Set(utc(slot.created_at)),
                expires_at: Set(utc(slot.expires_at)),
            };
            match pairing_slots::Entity::insert(model).exec(&txn).await {
                Ok(_) => Ok(()),
                Err(e) if is_unique_violation(&e) => {
                    Err(AgentError::Conflict("pairing slot already exists"))
                }
                Err(e) => Err(AgentError::Store(map_db(e))),
            }
        }
        .await;
        finish_agent(txn, outcome).await
    }

    async fn get_pairing_slot(
        &self,
        pairing_id: [u8; 32],
        now: OffsetDateTime,
    ) -> Result<Option<PairingSlot>, StoreError> {
        let columns = self.columns();
        pairing_slots::Entity::find_by_id(pairing_id.to_vec())
            .filter(pairing_slots::Column::ExpiresAt.gt(utc(now)))
            .one(self.reader())
            .await
            .store()?
            .map(|m| pairing_slot_from_model(columns, m))
            .transpose()
    }

    async fn commit_pairing_slot(
        &self,
        pairing_id: [u8; 32],
        runner_id: RunnerId,
        dpop_jkt: &str,
        commit_body: Vec<u8>,
        runner_sig: Vec<u8>,
        runner_mac: [u8; 32],
        now: OffsetDateTime,
    ) -> Result<PairingSlot, AgentError> {
        let txn = db_agent(self.writer().begin().await)?;
        let columns = self.columns();
        let outcome = async {
            if runner_tombstone_exists(&txn, runner_id).await? {
                return Err(AgentError::Conflict(
                    "runner_id is already registered or permanently revoked",
                ));
            }
            let updated = db_agent(
                pairing_slots::Entity::update_many()
                    .set(pairing_slots::ActiveModel {
                        runner_id: Set(Some(runner_id.0)),
                        runner_dpop_jkt: Set(Some(dpop_jkt.to_owned())),
                        runner_commit_body: Set(Some(commit_body)),
                        runner_sig: Set(Some(runner_sig)),
                        runner_mac: Set(Some(runner_mac.to_vec())),
                        ..Default::default()
                    })
                    .filter(pairing_slots::Column::PairingId.eq(pairing_id.to_vec()))
                    .filter(pairing_slots::Column::ExpiresAt.gt(utc(now)))
                    .filter(pairing_slots::Column::RunnerCommitBody.is_null())
                    .filter(pairing_slots::Column::Activated.eq(false))
                    .exec(&txn)
                    .await,
            )?;
            if updated.rows_affected != 1 {
                let exists: Option<Vec<u8>> = db_agent(
                    pairing_slots::Entity::find_by_id(pairing_id.to_vec())
                        .filter(pairing_slots::Column::ExpiresAt.gt(utc(now)))
                        .select_only()
                        .column(pairing_slots::Column::PairingId)
                        .into_tuple()
                        .one(&txn)
                        .await,
                )?;
                return if exists.is_some() {
                    Err(AgentError::Conflict("pairing slot already committed"))
                } else {
                    Err(AgentError::NotFound)
                };
            }
            let model = db_agent(
                pairing_slots::Entity::find_by_id(pairing_id.to_vec())
                    .one(&txn)
                    .await,
            )?
            .ok_or(AgentError::NotFound)?;
            Ok(pairing_slot_from_model(columns, model)?)
        }
        .await;
        finish_agent(txn, outcome).await
    }

    async fn activate_pairing_slot(
        &self,
        user: UserId,
        pairing_id: [u8; 32],
        approver_set_signed: &[u8],
        runner: &PairedRunner,
        staged: &StagedRunnerTokens,
        now: OffsetDateTime,
    ) -> Result<(), AgentError> {
        let (sealed_access, sealed_refresh) =
            seal_staged_tokens(self.columns(), "pairing_slots", &pairing_id, staged)?;
        let txn = db_agent(self.writer().begin().await)?;
        let outcome = async {
            require_approver_set_in(&txn, user, approver_set_signed).await?;
            require_runner_room_in(&txn, user).await?;
            if runner_tombstone_exists(&txn, runner.runner_id).await? {
                return Err(AgentError::Conflict(
                    "runner_id is already registered or permanently revoked",
                ));
            }
            let updated = db_agent(
                pairing_slots::Entity::update_many()
                    .set(pairing_slots::ActiveModel {
                        activated: Set(true),
                        staged_access_token: Set(Some(sealed_access)),
                        staged_refresh_token: Set(Some(sealed_refresh)),
                        staged_expires_in: Set(Some(staged.expires_in)),
                        ..Default::default()
                    })
                    .filter(pairing_slots::Column::PairingId.eq(pairing_id.to_vec()))
                    .filter(pairing_slots::Column::UserId.eq(user.0))
                    .filter(pairing_slots::Column::ExpiresAt.gt(utc(now)))
                    .filter(pairing_slots::Column::RunnerCommitBody.is_not_null())
                    .filter(pairing_slots::Column::Activated.eq(false))
                    .exec(&txn)
                    .await,
            )?;
            if updated.rows_affected != 1 {
                let exists: Option<bool> = db_agent(
                    pairing_slots::Entity::find_by_id(pairing_id.to_vec())
                        .filter(pairing_slots::Column::UserId.eq(user.0))
                        .filter(pairing_slots::Column::ExpiresAt.gt(utc(now)))
                        .select_only()
                        .column(pairing_slots::Column::Activated)
                        .into_tuple()
                        .one(&txn)
                        .await,
                )?;
                return match exists {
                    Some(true) => Err(AgentError::Conflict("pairing slot already activated")),
                    Some(false) => Err(AgentError::Conflict("runner has not committed yet")),
                    None => Err(AgentError::NotFound),
                };
            }
            let runner_model = runners::ActiveModel {
                runner_id: Set(runner.runner_id.0),
                user_id: Set(runner.user.0),
                dpop_jkt: Set(runner.dpop_jkt.clone()),
                access_token_hash: Set(runner.access_token_hash.to_vec()),
                refresh_token_hash: Set(runner.refresh_token_hash.to_vec()),
                access_expires_at: Set(utc(runner.access_expires_at)),
                revoked: Set(false),
                created_at: Set(utc(runner.created_at)),
                revoked_at: Set(None),
                prev_refresh_hash: Set(None),
                refresh_salt: Set(None),
                refresh_rotated_at: Set(None),
                pq_key_hash: Set(None),
            };
            match runners::Entity::insert(runner_model).exec(&txn).await {
                Ok(_) => Ok(()),
                Err(e) if is_unique_violation(&e) => Err(AgentError::Conflict(
                    "runner_id is already registered or permanently revoked",
                )),
                Err(e) => Err(AgentError::Store(map_db(e))),
            }
        }
        .await;
        finish_agent(txn, outcome).await
    }

    async fn claim_pairing_slot(
        &self,
        pairing_id: [u8; 32],
        dpop_jkt: &str,
        now: OffsetDateTime,
    ) -> Result<StagedRunnerTokens, AgentError> {
        let columns = self.columns();
        let txn = db_agent(self.writer().begin().await)?;
        let outcome = async {
            let model = db_agent(
                pairing_slots::Entity::find_by_id(pairing_id.to_vec())
                    .filter(pairing_slots::Column::ExpiresAt.gt(utc(now)))
                    .one(&txn)
                    .await,
            )?
            .ok_or(AgentError::NotFound)?;
            if !model.activated {
                return Err(AgentError::Conflict("pairing slot not yet activated"));
            }
            if model.runner_dpop_jkt.as_deref() != Some(dpop_jkt) {
                return Err(AgentError::Invalid(
                    "DPoP key does not match committed runner",
                ));
            }
            let deleted = db_agent(
                pairing_slots::Entity::delete_many()
                    .filter(pairing_slots::Column::PairingId.eq(pairing_id.to_vec()))
                    .exec(&txn)
                    .await,
            )?;
            if deleted.rows_affected != 1 {
                return Err(AgentError::NotFound);
            }
            open_staged_tokens(
                columns,
                "pairing_slots",
                &pairing_id,
                model.runner_id,
                model.staged_access_token,
                model.staged_refresh_token,
                model.staged_expires_in,
            )?
            .ok_or(AgentError::NotFound)
        }
        .await;
        finish_agent(txn, outcome).await
    }

    async fn create_sas_slot(
        &self,
        slot: &SasPairingSlot,
        now: OffsetDateTime,
    ) -> Result<(), AgentError> {
        let txn = db_agent(self.writer().begin().await)?;
        let outcome = async {
            let active_count = db_agent(
                sas_slots::Entity::find()
                    .filter(sas_slots::Column::ExpiresAt.gt(utc(now)))
                    .count(&txn)
                    .await,
            )?;
            if active_count >= MAX_GLOBAL_SAS_SLOTS as u64 {
                return Err(AgentError::Overloaded);
            }
            let model = sas_slots::ActiveModel {
                sas_id: Set(slot.sas_id.to_vec()),
                poll_verifier: Set(slot.poll_verifier.to_vec()),
                user_id: Set(slot.user.map(|u| u.0)),
                enrolling_approver_id: Set(slot.enrolling_approver_id.map(|a| a.0)),
                c_phone: Set(slot.c_phone.map(|c| c.to_vec())),
                c_phone_locked: Set(slot.c_phone_locked),
                runner_commit_body: Set(slot.runner_commit_body.clone()),
                runner_sig: Set(slot.runner_sig.clone()),
                r_runner: Set(slot.r_runner.map(|r| r.to_vec())),
                runner_id: Set(slot.runner_id.map(|r| r.0)),
                runner_dpop_jkt: Set(slot.runner_dpop_jkt.clone()),
                phone_init_body: Set(slot.phone_init_body.clone()),
                phone_sig: Set(slot.phone_sig.clone()),
                r_phone: Set(slot.r_phone.map(|r| r.to_vec())),
                activated: Set(slot.activated),
                staged_access_token: Set(None),
                staged_refresh_token: Set(None),
                staged_expires_in: Set(None),
                created_at: Set(utc(slot.created_at)),
                expires_at: Set(utc(slot.expires_at)),
            };
            match sas_slots::Entity::insert(model).exec(&txn).await {
                Ok(_) => Ok(()),
                Err(e) if is_unique_violation(&e) => {
                    Err(AgentError::Conflict("SAS slot already exists"))
                }
                Err(e) => Err(AgentError::Store(map_db(e))),
            }
        }
        .await;
        finish_agent(txn, outcome).await
    }

    async fn get_sas_slot(
        &self,
        sas_id: [u8; 32],
        now: OffsetDateTime,
    ) -> Result<Option<SasPairingSlot>, StoreError> {
        let columns = self.columns();
        sas_slots::Entity::find_by_id(sas_id.to_vec())
            .filter(sas_slots::Column::ExpiresAt.gt(utc(now)))
            .one(self.reader())
            .await
            .store()?
            .map(|m| sas_slot_from_model(columns, m))
            .transpose()
    }

    async fn set_sas_phone_commit(
        &self,
        sas_id: [u8; 32],
        user: UserId,
        enrolling_approver_id: ApproverId,
        c_phone: [u8; 32],
        now: OffsetDateTime,
    ) -> Result<SasPairingSlot, AgentError> {
        let columns = self.columns();
        let txn = db_agent(self.writer().begin().await)?;
        let outcome = async {
            match lock_account_in(&txn, user).await? {
                Some(_) => {}
                None => return Err(AgentError::NotEnabled),
            }
            let held = db_agent(
                sas_slots::Entity::find()
                    .filter(sas_slots::Column::UserId.eq(user.0))
                    .filter(sas_slots::Column::ExpiresAt.gt(utc(now)))
                    .filter(sas_slots::Column::SasId.ne(sas_id.to_vec()))
                    .count(&txn)
                    .await,
            )?;
            if held >= MAX_OPEN_AGENT_SLOTS_PER_USER as u64 {
                return Err(AgentError::TooManySlots);
            }
            let updated = db_agent(
                sas_slots::Entity::update_many()
                    .set(sas_slots::ActiveModel {
                        user_id: Set(Some(user.0)),
                        enrolling_approver_id: Set(Some(enrolling_approver_id.0)),
                        c_phone: Set(Some(c_phone.to_vec())),
                        ..Default::default()
                    })
                    .filter(sas_slots::Column::SasId.eq(sas_id.to_vec()))
                    .filter(sas_slots::Column::ExpiresAt.gt(utc(now)))
                    .filter(sas_slots::Column::CPhone.is_null())
                    .filter(sas_slots::Column::CPhoneLocked.eq(false))
                    .exec(&txn)
                    .await,
            )?;
            if updated.rows_affected != 1 {
                let exists: Option<Vec<u8>> = db_agent(
                    sas_slots::Entity::find_by_id(sas_id.to_vec())
                        .filter(sas_slots::Column::ExpiresAt.gt(utc(now)))
                        .select_only()
                        .column(sas_slots::Column::SasId)
                        .into_tuple()
                        .one(&txn)
                        .await,
                )?;
                return if exists.is_some() {
                    Err(AgentError::Conflict("phone commitment already recorded"))
                } else {
                    Err(AgentError::NotFound)
                };
            }
            let model = db_agent(
                sas_slots::Entity::find_by_id(sas_id.to_vec())
                    .one(&txn)
                    .await,
            )?
            .ok_or(AgentError::NotFound)?;
            Ok(sas_slot_from_model(columns, model)?)
        }
        .await;
        finish_agent(txn, outcome).await
    }

    async fn lock_sas_phone_commit(
        &self,
        sas_id: [u8; 32],
        now: OffsetDateTime,
    ) -> Result<SasPairingSlot, AgentError> {
        let columns = self.columns();
        let txn = db_agent(self.writer().begin().await)?;
        let outcome = async {
            let model = db_agent(
                sas_slots::Entity::find_by_id(sas_id.to_vec())
                    .filter(sas_slots::Column::ExpiresAt.gt(utc(now)))
                    .one(&txn)
                    .await,
            )?
            .ok_or(AgentError::NotFound)?;
            if model.c_phone.is_some() && !model.c_phone_locked {
                db_agent(
                    sas_slots::Entity::update_many()
                        .set(sas_slots::ActiveModel {
                            c_phone_locked: Set(true),
                            ..Default::default()
                        })
                        .filter(sas_slots::Column::SasId.eq(sas_id.to_vec()))
                        .exec(&txn)
                        .await,
                )?;
                let refreshed = db_agent(
                    sas_slots::Entity::find_by_id(sas_id.to_vec())
                        .one(&txn)
                        .await,
                )?
                .ok_or(AgentError::NotFound)?;
                return Ok(sas_slot_from_model(columns, refreshed)?);
            }
            Ok(sas_slot_from_model(columns, model)?)
        }
        .await;
        finish_agent(txn, outcome).await
    }

    async fn set_sas_runner_commit(
        &self,
        sas_id: [u8; 32],
        runner_id: RunnerId,
        dpop_jkt: &str,
        commit_body: Vec<u8>,
        runner_sig: Vec<u8>,
        r_runner: [u8; 32],
        now: OffsetDateTime,
    ) -> Result<SasPairingSlot, AgentError> {
        let columns = self.columns();
        let txn = db_agent(self.writer().begin().await)?;
        let outcome = async {
            if runner_tombstone_exists(&txn, runner_id).await? {
                return Err(AgentError::Conflict(
                    "runner_id is already registered or permanently revoked",
                ));
            }
            let updated = db_agent(
                sas_slots::Entity::update_many()
                    .set(sas_slots::ActiveModel {
                        runner_id: Set(Some(runner_id.0)),
                        runner_dpop_jkt: Set(Some(dpop_jkt.to_owned())),
                        runner_commit_body: Set(Some(commit_body)),
                        runner_sig: Set(Some(runner_sig)),
                        r_runner: Set(Some(r_runner.to_vec())),
                        ..Default::default()
                    })
                    .filter(sas_slots::Column::SasId.eq(sas_id.to_vec()))
                    .filter(sas_slots::Column::ExpiresAt.gt(utc(now)))
                    .filter(sas_slots::Column::CPhoneLocked.eq(true))
                    .filter(sas_slots::Column::CPhone.is_not_null())
                    .filter(sas_slots::Column::RunnerCommitBody.is_null())
                    .exec(&txn)
                    .await,
            )?;
            if updated.rows_affected != 1 {
                let exists: Option<Option<Uuid>> = db_agent(
                    sas_slots::Entity::find_by_id(sas_id.to_vec())
                        .filter(sas_slots::Column::ExpiresAt.gt(utc(now)))
                        .select_only()
                        .column(sas_slots::Column::RunnerId)
                        .into_tuple()
                        .one(&txn)
                        .await,
                )?;
                return match exists {
                    Some(Some(_)) => Err(AgentError::Conflict("runner already committed")),
                    Some(None) => Err(AgentError::Conflict(
                        "phone commitment must be fetched and locked before runner commits",
                    )),
                    None => Err(AgentError::NotFound),
                };
            }
            let model = db_agent(
                sas_slots::Entity::find_by_id(sas_id.to_vec())
                    .one(&txn)
                    .await,
            )?
            .ok_or(AgentError::NotFound)?;
            Ok(sas_slot_from_model(columns, model)?)
        }
        .await;
        finish_agent(txn, outcome).await
    }

    async fn set_sas_phone_reveal(
        &self,
        sas_id: [u8; 32],
        user: UserId,
        phone_init_body: Vec<u8>,
        phone_sig: Vec<u8>,
        r_phone: [u8; 32],
        now: OffsetDateTime,
    ) -> Result<SasPairingSlot, AgentError> {
        let columns = self.columns();
        let txn = db_agent(self.writer().begin().await)?;
        let outcome = async {
            let updated = db_agent(
                sas_slots::Entity::update_many()
                    .set(sas_slots::ActiveModel {
                        phone_init_body: Set(Some(phone_init_body)),
                        phone_sig: Set(Some(phone_sig)),
                        r_phone: Set(Some(r_phone.to_vec())),
                        ..Default::default()
                    })
                    .filter(sas_slots::Column::SasId.eq(sas_id.to_vec()))
                    .filter(sas_slots::Column::UserId.eq(user.0))
                    .filter(sas_slots::Column::ExpiresAt.gt(utc(now)))
                    .filter(sas_slots::Column::RunnerCommitBody.is_not_null())
                    .filter(sas_slots::Column::PhoneInitBody.is_null())
                    .exec(&txn)
                    .await,
            )?;
            if updated.rows_affected != 1 {
                let exists: Option<Option<Vec<u8>>> = db_agent(
                    sas_slots::Entity::find_by_id(sas_id.to_vec())
                        .filter(sas_slots::Column::UserId.eq(user.0))
                        .filter(sas_slots::Column::ExpiresAt.gt(utc(now)))
                        .select_only()
                        .column(sas_slots::Column::RPhone)
                        .into_tuple()
                        .one(&txn)
                        .await,
                )?;
                return match exists {
                    Some(Some(_)) => Err(AgentError::Conflict("phone already revealed")),
                    Some(None) => Err(AgentError::Conflict(
                        "runner must commit before phone reveals commitment",
                    )),
                    None => Err(AgentError::NotFound),
                };
            }
            let model = db_agent(
                sas_slots::Entity::find_by_id(sas_id.to_vec())
                    .one(&txn)
                    .await,
            )?
            .ok_or(AgentError::NotFound)?;
            Ok(sas_slot_from_model(columns, model)?)
        }
        .await;
        finish_agent(txn, outcome).await
    }

    async fn activate_sas_slot(
        &self,
        user: UserId,
        sas_id: [u8; 32],
        approver_set_signed: &[u8],
        runner: &PairedRunner,
        staged: &StagedRunnerTokens,
        now: OffsetDateTime,
    ) -> Result<(), AgentError> {
        let (sealed_access, sealed_refresh) =
            seal_staged_tokens(self.columns(), "sas_slots", &sas_id, staged)?;
        let txn = db_agent(self.writer().begin().await)?;
        let outcome = async {
            require_approver_set_in(&txn, user, approver_set_signed).await?;
            require_runner_room_in(&txn, user).await?;
            if runner_tombstone_exists(&txn, runner.runner_id).await? {
                return Err(AgentError::Conflict(
                    "runner_id is already registered or permanently revoked",
                ));
            }
            let updated = db_agent(
                sas_slots::Entity::update_many()
                    .set(sas_slots::ActiveModel {
                        activated: Set(true),
                        staged_access_token: Set(Some(sealed_access)),
                        staged_refresh_token: Set(Some(sealed_refresh)),
                        staged_expires_in: Set(Some(staged.expires_in)),
                        ..Default::default()
                    })
                    .filter(sas_slots::Column::SasId.eq(sas_id.to_vec()))
                    .filter(sas_slots::Column::UserId.eq(user.0))
                    .filter(sas_slots::Column::ExpiresAt.gt(utc(now)))
                    .filter(sas_slots::Column::RunnerCommitBody.is_not_null())
                    .filter(sas_slots::Column::PhoneInitBody.is_not_null())
                    .filter(sas_slots::Column::Activated.eq(false))
                    .exec(&txn)
                    .await,
            )?;
            if updated.rows_affected != 1 {
                let exists: Option<bool> = db_agent(
                    sas_slots::Entity::find_by_id(sas_id.to_vec())
                        .filter(sas_slots::Column::UserId.eq(user.0))
                        .filter(sas_slots::Column::ExpiresAt.gt(utc(now)))
                        .select_only()
                        .column(sas_slots::Column::Activated)
                        .into_tuple()
                        .one(&txn)
                        .await,
                )?;
                return match exists {
                    Some(true) => Err(AgentError::Conflict("SAS slot already activated")),
                    Some(false) => Err(AgentError::Conflict(
                        "SAS commit-reveal steps must complete before activation",
                    )),
                    None => Err(AgentError::NotFound),
                };
            }
            let runner_model = runners::ActiveModel {
                runner_id: Set(runner.runner_id.0),
                user_id: Set(runner.user.0),
                dpop_jkt: Set(runner.dpop_jkt.clone()),
                access_token_hash: Set(runner.access_token_hash.to_vec()),
                refresh_token_hash: Set(runner.refresh_token_hash.to_vec()),
                access_expires_at: Set(utc(runner.access_expires_at)),
                revoked: Set(false),
                created_at: Set(utc(runner.created_at)),
                revoked_at: Set(None),
                prev_refresh_hash: Set(None),
                refresh_salt: Set(None),
                refresh_rotated_at: Set(None),
                pq_key_hash: Set(None),
            };
            match runners::Entity::insert(runner_model).exec(&txn).await {
                Ok(_) => Ok(()),
                Err(e) if is_unique_violation(&e) => Err(AgentError::Conflict(
                    "runner_id is already registered or permanently revoked",
                )),
                Err(e) => Err(AgentError::Store(map_db(e))),
            }
        }
        .await;
        finish_agent(txn, outcome).await
    }

    async fn claim_sas_slot(
        &self,
        sas_id: [u8; 32],
        dpop_jkt: &str,
        now: OffsetDateTime,
    ) -> Result<StagedRunnerTokens, AgentError> {
        let columns = self.columns();
        let txn = db_agent(self.writer().begin().await)?;
        let outcome = async {
            let model = db_agent(
                sas_slots::Entity::find_by_id(sas_id.to_vec())
                    .filter(sas_slots::Column::ExpiresAt.gt(utc(now)))
                    .one(&txn)
                    .await,
            )?
            .ok_or(AgentError::NotFound)?;
            if !model.activated {
                return Err(AgentError::Conflict("SAS slot not yet activated"));
            }
            if model.runner_dpop_jkt.as_deref() != Some(dpop_jkt) {
                return Err(AgentError::Invalid(
                    "DPoP key does not match committed runner",
                ));
            }
            let deleted = db_agent(
                sas_slots::Entity::delete_many()
                    .filter(sas_slots::Column::SasId.eq(sas_id.to_vec()))
                    .exec(&txn)
                    .await,
            )?;
            if deleted.rows_affected != 1 {
                return Err(AgentError::NotFound);
            }
            open_staged_tokens(
                columns,
                "sas_slots",
                &sas_id,
                model.runner_id,
                model.staged_access_token,
                model.staged_refresh_token,
                model.staged_expires_in,
            )?
            .ok_or(AgentError::NotFound)
        }
        .await;
        finish_agent(txn, outcome).await
    }

    async fn runner_by_id(&self, runner_id: RunnerId) -> Result<Option<PairedRunner>, StoreError> {
        runners::Entity::find_by_id(runner_id.0)
            .one(self.reader())
            .await
            .store()?
            .map(runner_from_model)
            .transpose()
    }

    async fn runner_by_access_hash(
        &self,
        access_hash: [u8; 32],
    ) -> Result<Option<PairedRunner>, StoreError> {
        if access_hash == [0u8; 32] {
            return Ok(None);
        }
        runners::Entity::find()
            .filter(runners::Column::AccessTokenHash.eq(access_hash.to_vec()))
            .filter(runners::Column::Revoked.eq(false))
            .one(self.reader())
            .await
            .store()?
            .map(runner_from_model)
            .transpose()
    }

    async fn runner_by_refresh_hash(
        &self,
        refresh_hash: [u8; 32],
    ) -> Result<Option<PairedRunner>, StoreError> {
        if refresh_hash == [0u8; 32] {
            return Ok(None);
        }
        runners::Entity::find()
            .filter(runners::Column::RefreshTokenHash.eq(refresh_hash.to_vec()))
            .filter(runners::Column::Revoked.eq(false))
            .one(self.reader())
            .await
            .store()?
            .map(runner_from_model)
            .transpose()
    }

    async fn runner_by_spent_refresh_hash(
        &self,
        refresh_hash: [u8; 32],
    ) -> Result<Option<SpentRunnerRefresh>, StoreError> {
        if refresh_hash == [0u8; 32] {
            return Ok(None);
        }
        let Some(model) = runners::Entity::find()
            .filter(runners::Column::PrevRefreshHash.eq(refresh_hash.to_vec()))
            .filter(runners::Column::Revoked.eq(false))
            .one(self.reader())
            .await
            .store()?
        else {
            return Ok(None);
        };
        let (Some(salt), Some(rotated_at)) =
            (model.refresh_salt.as_deref(), model.refresh_rotated_at)
        else {
            return Ok(None);
        };
        let salt = array32(salt, "runner refresh salt")?;
        Ok(Some(SpentRunnerRefresh {
            runner: runner_from_model(model)?,
            salt,
            rotated_at,
        }))
    }

    async fn runner_second_key(&self, runner_id: RunnerId) -> Result<Option<[u8; 32]>, StoreError> {
        runners::Entity::find_by_id(runner_id.0)
            .one(self.writer())
            .await
            .store()?
            .and_then(|model| model.pq_key_hash)
            .map(|hash| array32(&hash, "runner second key hash"))
            .transpose()
    }

    async fn enrol_runner_second_key(
        &self,
        runner_id: RunnerId,
        jkt: &str,
        second_key: [u8; 32],
    ) -> Result<bool, StoreError> {
        let updated = runners::Entity::update_many()
            .col_expr(runners::Column::PqKeyHash, Expr::value(second_key.to_vec()))
            .filter(runners::Column::RunnerId.eq(runner_id.0))
            .filter(runners::Column::DpopJkt.eq(jkt))
            .filter(runners::Column::Revoked.eq(false))
            .filter(
                Condition::any()
                    .add(runners::Column::PqKeyHash.is_null())
                    .add(runners::Column::PqKeyHash.eq(second_key.to_vec())),
            )
            .exec(self.writer())
            .await
            .store()?;
        Ok(updated.rows_affected == 1)
    }

    async fn rotate_runner_tokens(
        &self,
        runner_id: RunnerId,
        old_refresh_hash: [u8; 32],
        new_access_hash: [u8; 32],
        new_refresh_hash: [u8; 32],
        new_access_expires_at: OffsetDateTime,
        salt: [u8; 32],
        now: OffsetDateTime,
        second_key: Option<[u8; 32]>,
    ) -> Result<Option<PairedRunner>, StoreError> {
        let checked = match second_key {
            Some(hash) => runners::Column::PqKeyHash.eq(hash.to_vec()),
            None => runners::Column::PqKeyHash.is_null(),
        };
        let txn = self.writer().begin().await.store()?;
        let outcome = async {
            let updated = runners::Entity::update_many()
                .set(runners::ActiveModel {
                    access_token_hash: Set(new_access_hash.to_vec()),
                    refresh_token_hash: Set(new_refresh_hash.to_vec()),
                    access_expires_at: Set(utc(new_access_expires_at)),
                    prev_refresh_hash: Set(Some(old_refresh_hash.to_vec())),
                    refresh_salt: Set(Some(salt.to_vec())),
                    refresh_rotated_at: Set(Some(utc(now))),
                    ..Default::default()
                })
                .filter(runners::Column::RunnerId.eq(runner_id.0))
                .filter(runners::Column::Revoked.eq(false))
                .filter(runners::Column::RefreshTokenHash.eq(old_refresh_hash.to_vec()))
                .filter(checked)
                .exec(&txn)
                .await
                .store()?;
            if updated.rows_affected != 1 {
                return Ok(None);
            }
            runners::Entity::find_by_id(runner_id.0)
                .one(&txn)
                .await
                .store()?
                .map(runner_from_model)
                .transpose()
        }
        .await;
        finish_store(txn, outcome).await
    }

    async fn revoke_runner(
        &self,
        user: UserId,
        runner_id: RunnerId,
        now: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        let txn = self.writer().begin().await.store()?;
        let outcome = async {
            let zero_hash = vec![0u8; 32];
            // Only write `revoked_at` on the active -> revoked transition so idempotent retries
            // preserve the original revocation timestamp.
            let updated = runners::Entity::update_many()
                .set(runners::ActiveModel {
                    revoked: Set(true),
                    revoked_at: Set(Some(utc(now))),
                    access_token_hash: Set(zero_hash.clone()),
                    refresh_token_hash: Set(zero_hash),
                    prev_refresh_hash: Set(None),
                    refresh_salt: Set(None),
                    refresh_rotated_at: Set(None),
                    ..Default::default()
                })
                .filter(runners::Column::RunnerId.eq(runner_id.0))
                .filter(runners::Column::UserId.eq(user.0))
                .filter(runners::Column::Revoked.eq(false))
                .exec(&txn)
                .await
                .store()?;
            if updated.rows_affected == 0 {
                let exists: Option<Uuid> = runners::Entity::find_by_id(runner_id.0)
                    .filter(runners::Column::UserId.eq(user.0))
                    .select_only()
                    .column(runners::Column::RunnerId)
                    .into_tuple()
                    .one(&txn)
                    .await
                    .store()?;
                return Ok(exists.is_some());
            }
            requests::Entity::delete_many()
                .filter(requests::Column::RunnerId.eq(runner_id.0))
                .exec(&txn)
                .await
                .store()?;
            notices::Entity::delete_many()
                .filter(notices::Column::RunnerId.eq(runner_id.0))
                .exec(&txn)
                .await
                .store()?;
            controls::Entity::delete_many()
                .filter(controls::Column::RunnerId.eq(runner_id.0))
                .exec(&txn)
                .await
                .store()?;
            approver_boxes::Entity::delete_many()
                .filter(approver_boxes::Column::RunnerId.eq(runner_id.0))
                .exec(&txn)
                .await
                .store()?;
            manifests::Entity::delete_many()
                .filter(manifests::Column::RunnerId.eq(runner_id.0))
                .exec(&txn)
                .await
                .store()?;
            Ok(true)
        }
        .await;
        finish_store(txn, outcome).await
    }

    async fn create_request(
        &self,
        request: PendingAgentRequest,
        now: OffsetDateTime,
    ) -> Result<(), AgentError> {
        let txn = db_agent(self.writer().begin().await)?;
        let outcome = async {
            // Lock the runner row (`FOR UPDATE` on Postgres/MySQL) so concurrent bursts cannot
            // exceed `MAX_OPEN_REQUESTS_PER_RUNNER` or race with `revoke_runner`.
            lock_active_runner_in(&txn, request.runner_id, request.user).await?;

            // Prune expired unanswered requests AND expired released rows past the 15s grace
            // window for this runner.
            let grace_cutoff = now - Duration::seconds(RELEASE_TRANSIT_GRACE_SECS);
            db_agent(
                requests::Entity::delete_many()
                    .filter(requests::Column::RunnerId.eq(request.runner_id.0))
                    .filter(requests::Column::ExpiresAt.lte(utc(now)))
                    .filter(
                        Condition::any()
                            .add(requests::Column::ReleaseBox.is_null())
                            .add(requests::Column::ExpiresAt.lt(utc(grace_cutoff))),
                    )
                    .exec(&txn)
                    .await,
            )?;
            let open_count = db_agent(
                requests::Entity::find()
                    .filter(requests::Column::RunnerId.eq(request.runner_id.0))
                    .filter(requests::Column::ReleasedAt.is_null())
                    .filter(requests::Column::ExpiresAt.gt(utc(now)))
                    .count(&txn)
                    .await,
            )?;
            if open_count >= MAX_OPEN_REQUESTS_PER_RUNNER as u64 {
                return Err(AgentError::TooManyOpenRequests);
            }
            let encoded_boxes = encode_key_boxes(&request.key_boxes)?;
            let model = requests::ActiveModel {
                request_id: Set(request.request_id.0),
                user_id: Set(request.user.0),
                runner_id: Set(request.runner_id.0),
                body_ct: Set(request.body_ct),
                key_boxes: Set(encoded_boxes),
                release_box: Set(None),
                released_by: Set(None),
                released_at: Set(None),
                created_at: Set(utc(request.created_at)),
                expires_at: Set(utc(request.expires_at)),
            };
            match requests::Entity::insert(model).exec(&txn).await {
                Ok(_) => Ok(()),
                Err(e) if is_unique_violation(&e) => {
                    Err(AgentError::Conflict("request_id already exists"))
                }
                Err(e) => Err(AgentError::Store(map_db(e))),
            }
        }
        .await;
        finish_agent(txn, outcome).await
    }

    async fn list_pending_requests_for_approver(
        &self,
        user: UserId,
        approver_id: ApproverId,
        now: OffsetDateTime,
        limit: usize,
    ) -> Result<Vec<ApproverPendingRequest>, StoreError> {
        let cap = limit.clamp(1, MAX_PENDING_REQUESTS_PAGE_LIMIT);
        let chunk_size = cap as u64;
        let mut out = Vec::new();
        let mut cursor: Option<(OffsetDateTime, Uuid)> = None;
        loop {
            let mut query = requests::Entity::find()
                .filter(requests::Column::UserId.eq(user.0))
                .filter(requests::Column::ReleasedAt.is_null())
                .filter(requests::Column::ExpiresAt.gt(utc(now)))
                .order_by_asc(requests::Column::CreatedAt)
                .order_by_asc(requests::Column::RequestId)
                .limit(chunk_size);
            if let Some((cur_t, cur_id)) = cursor {
                query = query.filter(
                    Condition::any()
                        .add(requests::Column::CreatedAt.gt(utc(cur_t)))
                        .add(
                            Condition::all()
                                .add(requests::Column::CreatedAt.eq(utc(cur_t)))
                                .add(requests::Column::RequestId.gt(cur_id)),
                        ),
                );
            }
            let rows = query.all(self.reader()).await.store()?;
            let fetched = rows.len();
            if let Some(last) = rows.last() {
                cursor = Some((last.created_at, last.request_id));
            }
            for row in rows {
                if let Some(key_box) = find_key_box(&row.key_boxes, approver_id)? {
                    out.push(ApproverPendingRequest {
                        request_id: AgentRequestId(row.request_id),
                        runner_id: RunnerId(row.runner_id),
                        created_at: row.created_at,
                        expires_at: row.expires_at,
                        body_ct: row.body_ct,
                        key_box,
                    });
                    if out.len() >= cap {
                        return Ok(out);
                    }
                }
            }
            if fetched < cap {
                return Ok(out);
            }
        }
    }

    async fn submit_release(
        &self,
        user: UserId,
        approver_id: ApproverId,
        request_id: AgentRequestId,
        release_box: Vec<u8>,
        now: OffsetDateTime,
    ) -> Result<RunnerId, AgentError> {
        let txn = db_agent(self.writer().begin().await)?;
        let outcome = async {
            let updated = db_agent(
                requests::Entity::update_many()
                    .set(requests::ActiveModel {
                        release_box: Set(Some(release_box)),
                        released_by: Set(Some(approver_id.0)),
                        released_at: Set(Some(utc(now))),
                        body_ct: Set(Vec::new()),
                        key_boxes: Set(Vec::new()),
                        ..Default::default()
                    })
                    .filter(requests::Column::RequestId.eq(request_id.0))
                    .filter(requests::Column::UserId.eq(user.0))
                    .filter(requests::Column::ReleasedAt.is_null())
                    .filter(requests::Column::ExpiresAt.gt(utc(now)))
                    .exec(&txn)
                    .await,
            )?;
            if updated.rows_affected != 1 {
                // Uniform 409 Conflict whether the request is missing, owned by another user,
                // already released, cancelled, or expired (no cross-tenant request_id oracle).
                return Err(AgentError::Conflict(
                    "request not open (answered, cancelled, or expired)",
                ));
            }
            let runner_id: Uuid = db_agent(
                requests::Entity::find_by_id(request_id.0)
                    .select_only()
                    .column(requests::Column::RunnerId)
                    .into_tuple()
                    .one(&txn)
                    .await,
            )?
            .ok_or(AgentError::Conflict(
                "request not open (answered, cancelled, or expired)",
            ))?;
            Ok(RunnerId(runner_id))
        }
        .await;
        finish_agent(txn, outcome).await
    }

    async fn runner_owns_request(
        &self,
        runner_id: RunnerId,
        request_id: AgentRequestId,
    ) -> Result<bool, StoreError> {
        Ok(requests::Entity::find_by_id(request_id.0)
            .filter(requests::Column::RunnerId.eq(runner_id.0))
            .select_only()
            .column(requests::Column::RequestId)
            .into_tuple::<Uuid>()
            .one(self.reader())
            .await
            .store()?
            .is_some())
    }

    async fn take_release(
        &self,
        runner_id: RunnerId,
        request_id: AgentRequestId,
        now: OffsetDateTime,
    ) -> Result<ReleaseFetchOutcome, StoreError> {
        // Read-before-write fast path: poll `self.reader()` without acquiring the writer lock when
        // the request does not exist or is still pending. Select ONLY `(released_at, expires_at)`
        // so pending polls never touch BLOB columns.
        let peek: Option<(Option<OffsetDateTime>, OffsetDateTime)> =
            requests::Entity::find_by_id(request_id.0)
                .filter(requests::Column::RunnerId.eq(runner_id.0))
                .filter(undelivered())
                .select_only()
                .column(requests::Column::ReleasedAt)
                .column(requests::Column::ExpiresAt)
                .into_tuple()
                .one(self.reader())
                .await
                .store()?;
        match peek {
            None => return Ok(ReleaseFetchOutcome::NotFound),
            Some((None, expires_at)) if now <= expires_at => {
                return Ok(ReleaseFetchOutcome::Pending);
            }
            Some(_) => {}
        }

        let txn = self.writer().begin().await.store()?;
        let grace = Duration::seconds(RELEASE_TRANSIT_GRACE_SECS);
        let outcome = async {
            let Some(row) = requests::Entity::find_by_id(request_id.0)
                .filter(requests::Column::RunnerId.eq(runner_id.0))
                .filter(undelivered())
                .one(&txn)
                .await
                .store()?
            else {
                return Ok(ReleaseFetchOutcome::NotFound);
            };
            if let Some(release_box) = row.release_box {
                if now > row.expires_at + grace {
                    let deleted = requests::Entity::delete_many()
                        .filter(requests::Column::RequestId.eq(request_id.0))
                        .exec(&txn)
                        .await
                        .store()?;
                    return Ok(if deleted.rows_affected == 1 {
                        ReleaseFetchOutcome::Expired
                    } else {
                        ReleaseFetchOutcome::NotFound
                    });
                }
                // Erase the box on read and keep the ids for the runner's results.
                let kept_until = now + Duration::seconds(DELIVERED_REQUEST_RETENTION_SECS);
                let delivered = requests::Entity::update_many()
                    .set(requests::ActiveModel {
                        release_box: Set(None),
                        expires_at: Set(utc(kept_until)),
                        ..Default::default()
                    })
                    .filter(requests::Column::RequestId.eq(request_id.0))
                    .filter(requests::Column::ReleaseBox.is_not_null())
                    .exec(&txn)
                    .await
                    .store()?;
                if delivered.rows_affected != 1 {
                    return Ok(ReleaseFetchOutcome::NotFound);
                }
                return Ok(ReleaseFetchOutcome::Released(release_box));
            }
            if now > row.expires_at {
                requests::Entity::delete_many()
                    .filter(requests::Column::RequestId.eq(request_id.0))
                    .exec(&txn)
                    .await
                    .store()?;
                return Ok(ReleaseFetchOutcome::Expired);
            }
            Ok(ReleaseFetchOutcome::Pending)
        }
        .await;
        finish_store(txn, outcome).await
    }

    async fn cancel_request(
        &self,
        runner_id: RunnerId,
        request_id: AgentRequestId,
        notice: AgentNoticeItem,
        _now: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        let txn = self.writer().begin().await.store()?;
        let outcome = async {
            // The runner first, then its request, as `create_request` and `revoke_runner` do.
            lock_runner_row_in(&txn, runner_id).await?;
            let deleted = requests::Entity::delete_many()
                .filter(requests::Column::RequestId.eq(request_id.0))
                .filter(requests::Column::RunnerId.eq(runner_id.0))
                .filter(undelivered())
                .exec(&txn)
                .await
                .store()?;
            if deleted.rows_affected > 0 {
                append_notice_in(&txn, notice).await?;
                Ok(true)
            } else {
                Ok(false)
            }
        }
        .await;
        finish_store(txn, outcome).await
    }

    async fn append_notice(&self, notice: AgentNoticeItem) -> Result<(), StoreError> {
        let txn = self.writer().begin().await.store()?;
        let outcome = append_notice_in(&txn, notice).await;
        finish_store(txn, outcome).await
    }

    async fn list_notices_for_approver(
        &self,
        user: UserId,
        approver_id: ApproverId,
        limit: usize,
        after: Option<NoticeId>,
    ) -> Result<(Vec<ApproverNotice>, bool), StoreError> {
        let cap = limit.clamp(1, MAX_NOTICES_PAGE_LIMIT);
        let chunk_size = (cap + 1) as u64;
        let mut cursor: Option<(OffsetDateTime, Uuid)> = if let Some(after_id) = after {
            let found: Option<(OffsetDateTime, Uuid)> = notices::Entity::find_by_id(after_id.0)
                .filter(notices::Column::UserId.eq(user.0))
                .select_only()
                .column(notices::Column::CreatedAt)
                .column(notices::Column::NoticeId)
                .into_tuple()
                .one(self.reader())
                .await
                .store()?;
            let Some(anchor) = found else {
                return Ok((Vec::new(), false));
            };
            Some(anchor)
        } else {
            None
        };

        let mut out = Vec::new();
        loop {
            let mut query = notices::Entity::find()
                .filter(notices::Column::UserId.eq(user.0))
                .order_by_asc(notices::Column::CreatedAt)
                .order_by_asc(notices::Column::NoticeId)
                .limit(chunk_size);
            if let Some((cur_t, cur_id)) = cursor {
                query = query.filter(
                    Condition::any()
                        .add(notices::Column::CreatedAt.gt(utc(cur_t)))
                        .add(
                            Condition::all()
                                .add(notices::Column::CreatedAt.eq(utc(cur_t)))
                                .add(notices::Column::NoticeId.gt(cur_id)),
                        ),
                );
            }
            let rows = query.all(self.reader()).await.store()?;
            let fetched = rows.len();
            if let Some(last) = rows.last() {
                cursor = Some((last.created_at, last.notice_id));
            }
            for row in rows {
                if let Some(key_box) = find_key_box(&row.key_boxes, approver_id)? {
                    let kind =
                        AgentNoticeKind::parse(&row.kind).ok_or_else(|| corrupt("notice kind"))?;
                    out.push(ApproverNotice {
                        notice_id: NoticeId(row.notice_id),
                        runner_id: RunnerId(row.runner_id),
                        request_id: AgentRequestId(row.request_id),
                        kind,
                        created_at: row.created_at,
                        body_ct: row.body_ct,
                        key_box,
                    });
                    if out.len() > cap {
                        out.truncate(cap);
                        return Ok((out, true));
                    }
                }
            }
            if fetched <= cap {
                return Ok((out, false));
            }
        }
    }

    async fn delete_notice(&self, user: UserId, notice_id: NoticeId) -> Result<bool, StoreError> {
        let deleted = notices::Entity::delete_many()
            .filter(notices::Column::NoticeId.eq(notice_id.0))
            .filter(notices::Column::UserId.eq(user.0))
            .exec(self.writer())
            .await
            .store()?;
        Ok(deleted.rows_affected > 0)
    }

    async fn push_control(&self, item: RunnerControlItem) -> Result<(), AgentError> {
        let txn = db_agent(self.writer().begin().await)?;
        let outcome = async {
            lock_active_runner_in(&txn, item.runner_id, item.user).await?;
            let cutoff = item.created_at - Duration::seconds(CONTROL_TTL_SECS);
            db_agent(
                controls::Entity::delete_many()
                    .filter(controls::Column::RunnerId.eq(item.runner_id.0))
                    .filter(controls::Column::CreatedAt.lt(utc(cutoff)))
                    .exec(&txn)
                    .await,
            )?;
            let count = db_agent(
                controls::Entity::find()
                    .filter(controls::Column::RunnerId.eq(item.runner_id.0))
                    .count(&txn)
                    .await,
            )?;
            if count >= MAX_CONTROLS_PER_RUNNER as u64 {
                return Err(AgentError::TooManyControls);
            }
            let model = controls::ActiveModel {
                runner_id: Set(item.runner_id.0),
                control_id: Set(item.control_id.0),
                user_id: Set(item.user.0),
                control_box: Set(item.control_box),
                created_at: Set(utc(item.created_at)),
            };
            match controls::Entity::insert(model).exec(&txn).await {
                Ok(_) => Ok(()),
                Err(e) if is_unique_violation(&e) => {
                    Err(AgentError::Conflict("control_id already exists"))
                }
                Err(e) => Err(AgentError::Store(map_db(e))),
            }
        }
        .await;
        finish_agent(txn, outcome).await
    }

    async fn put_manifest(&self, manifest: RunnerManifest) -> Result<(), AgentError> {
        let txn = db_agent(self.writer().begin().await)?;
        let outcome = async {
            lock_active_runner_in(&txn, manifest.runner_id, manifest.user).await?;
            let seq_i64 = u64_to_i64(manifest.manifest_seq, "manifest seq")?;
            let updated = db_agent(
                manifests::Entity::update_many()
                    .set(manifests::ActiveModel {
                        manifest_seq: Set(seq_i64),
                        box_bytes: Set(manifest.box_bytes.clone()),
                        updated_at: Set(utc(manifest.updated_at)),
                        ..Default::default()
                    })
                    .filter(manifests::Column::RunnerId.eq(manifest.runner_id.0))
                    .filter(manifests::Column::UserId.eq(manifest.user.0))
                    .filter(manifests::Column::ManifestSeq.lt(seq_i64))
                    .exec(&txn)
                    .await,
            )?;
            if updated.rows_affected == 1 {
                return Ok(());
            }
            let existing: Option<i64> = db_agent(
                manifests::Entity::find_by_id(manifest.runner_id.0)
                    .select_only()
                    .column(manifests::Column::ManifestSeq)
                    .into_tuple()
                    .one(&txn)
                    .await,
            )?;
            if existing.is_some() {
                return Err(AgentError::Conflict(
                    "manifest_seq must be strictly greater than existing manifest_seq",
                ));
            }
            let model = manifests::ActiveModel {
                runner_id: Set(manifest.runner_id.0),
                user_id: Set(manifest.user.0),
                manifest_seq: Set(seq_i64),
                box_bytes: Set(manifest.box_bytes),
                updated_at: Set(utc(manifest.updated_at)),
            };
            match manifests::Entity::insert(model).exec(&txn).await {
                Ok(_) => Ok(()),
                Err(e) if is_unique_violation(&e) => Err(AgentError::Conflict(
                    "manifest_seq must be strictly greater than existing manifest_seq",
                )),
                Err(e) => Err(AgentError::Store(map_db(e))),
            }
        }
        .await;
        finish_agent(txn, outcome).await
    }

    async fn runner_inbox(&self, runner_id: RunnerId) -> Result<RunnerInbox, StoreError> {
        let reader = self.reader();
        let controls_fut = async {
            controls::Entity::find()
                .filter(controls::Column::RunnerId.eq(runner_id.0))
                .order_by_asc(controls::Column::CreatedAt)
                .all(reader)
                .await
                .store()
        };
        let approvers_fut = async {
            approver_boxes::Entity::find()
                .filter(approver_boxes::Column::RunnerId.eq(runner_id.0))
                .order_by_asc(approver_boxes::Column::ApproverEpoch)
                // The oldest first: the runner takes them in order, and gets the rest next time.
                .limit(MAX_APPROVER_UPDATES_PER_RUNNER as u64)
                .all(reader)
                .await
                .store()
        };
        let manifest_fut = async {
            manifests::Entity::find_by_id(runner_id.0)
                .select_only()
                .column(manifests::Column::ManifestSeq)
                .into_tuple::<i64>()
                .one(reader)
                .await
                .store()
        };

        let (control_rows, approver_rows, manifest_seq_row) =
            tokio::try_join!(controls_fut, approvers_fut, manifest_fut)?;

        let controls = control_rows
            .into_iter()
            .map(|r| RunnerControlItem {
                control_id: ControlId(r.control_id),
                user: UserId(r.user_id),
                runner_id: RunnerId(r.runner_id),
                control_box: r.control_box,
                created_at: r.created_at,
            })
            .collect();

        let mut approver_updates = Vec::with_capacity(approver_rows.len());
        for r in approver_rows {
            approver_updates.push(RunnerApproverUpdate {
                user: UserId(r.user_id),
                runner_id: RunnerId(r.runner_id),
                approver_epoch: i64_to_u64(r.approver_epoch, "approver box epoch")?,
                box_bytes: r.box_bytes,
                created_at: r.created_at,
            });
        }

        let latest_manifest_seq = manifest_seq_row
            .map(|seq| i64_to_u64(seq, "manifest seq"))
            .transpose()?;

        Ok(RunnerInbox {
            controls,
            approver_updates,
            latest_manifest_seq,
        })
    }

    async fn ack_control(
        &self,
        runner_id: RunnerId,
        control_id: ControlId,
    ) -> Result<bool, StoreError> {
        let deleted = controls::Entity::delete_many()
            .filter(controls::Column::ControlId.eq(control_id.0))
            .filter(controls::Column::RunnerId.eq(runner_id.0))
            .exec(self.writer())
            .await
            .store()?;
        Ok(deleted.rows_affected > 0)
    }

    async fn ack_approver_update(
        &self,
        runner_id: RunnerId,
        approver_epoch: u64,
    ) -> Result<bool, StoreError> {
        let epoch_i64 = u64_to_i64(approver_epoch, "approver epoch")?;
        let deleted = approver_boxes::Entity::delete_many()
            .filter(approver_boxes::Column::RunnerId.eq(runner_id.0))
            .filter(approver_boxes::Column::ApproverEpoch.eq(epoch_i64))
            .exec(self.writer())
            .await
            .store()?;
        Ok(deleted.rows_affected > 0)
    }

    async fn get_manifest(
        &self,
        runner_id: RunnerId,
    ) -> Result<Option<RunnerManifest>, StoreError> {
        manifests::Entity::find_by_id(runner_id.0)
            .one(self.reader())
            .await
            .store()?
            .map(|m| {
                Ok(RunnerManifest {
                    user: UserId(m.user_id),
                    runner_id: RunnerId(m.runner_id),
                    manifest_seq: i64_to_u64(m.manifest_seq, "manifest seq")?,
                    box_bytes: m.box_bytes,
                    updated_at: m.updated_at,
                })
            })
            .transpose()
    }

    async fn purge_expired(
        &self,
        now: OffsetDateTime,
        batch_limit: u64,
    ) -> Result<u64, StoreError> {
        let cap = batch_limit.max(1);
        let grace_cutoff = now - Duration::seconds(RELEASE_TRANSIT_GRACE_SECS);
        let mut deleted: u64 = 0;

        for _ in 0..PURGE_PASSES {
            let enroll_ids: Vec<Vec<u8>> = enroll_slots::Entity::find()
                .filter(enroll_slots::Column::ExpiresAt.lte(utc(now)))
                .select_only()
                .column(enroll_slots::Column::EnrollId)
                .limit(cap)
                .into_tuple()
                .all(self.writer())
                .await
                .store()?;
            let found = enroll_ids.len() as u64;
            if !enroll_ids.is_empty() {
                deleted += enroll_slots::Entity::delete_many()
                    .filter(enroll_slots::Column::EnrollId.is_in(enroll_ids))
                    .exec(self.writer())
                    .await
                    .store()?
                    .rows_affected;
            }
            if found < cap {
                break;
            }
        }

        for _ in 0..PURGE_PASSES {
            let pair_ids: Vec<Vec<u8>> = pairing_slots::Entity::find()
                .filter(pairing_slots::Column::ExpiresAt.lte(utc(now)))
                .select_only()
                .column(pairing_slots::Column::PairingId)
                .limit(cap)
                .into_tuple()
                .all(self.writer())
                .await
                .store()?;
            let found = pair_ids.len() as u64;
            if !pair_ids.is_empty() {
                deleted += pairing_slots::Entity::delete_many()
                    .filter(pairing_slots::Column::PairingId.is_in(pair_ids))
                    .exec(self.writer())
                    .await
                    .store()?
                    .rows_affected;
            }
            if found < cap {
                break;
            }
        }

        for _ in 0..PURGE_PASSES {
            let sas_ids: Vec<Vec<u8>> = sas_slots::Entity::find()
                .filter(sas_slots::Column::ExpiresAt.lte(utc(now)))
                .select_only()
                .column(sas_slots::Column::SasId)
                .limit(cap)
                .into_tuple()
                .all(self.writer())
                .await
                .store()?;
            let found = sas_ids.len() as u64;
            if !sas_ids.is_empty() {
                deleted += sas_slots::Entity::delete_many()
                    .filter(sas_slots::Column::SasId.is_in(sas_ids))
                    .exec(self.writer())
                    .await
                    .store()?
                    .rows_affected;
            }
            if found < cap {
                break;
            }
        }

        for _ in 0..PURGE_PASSES {
            let req_ids: Vec<Uuid> = requests::Entity::find()
                .filter(requests::Column::ExpiresAt.lte(utc(now)))
                .filter(
                    Condition::any()
                        .add(requests::Column::ReleaseBox.is_null())
                        .add(requests::Column::ExpiresAt.lt(utc(grace_cutoff))),
                )
                .select_only()
                .column(requests::Column::RequestId)
                .limit(cap)
                .into_tuple()
                .all(self.writer())
                .await
                .store()?;
            let found = req_ids.len() as u64;
            if !req_ids.is_empty() {
                deleted += requests::Entity::delete_many()
                    .filter(requests::Column::RequestId.is_in(req_ids))
                    .exec(self.writer())
                    .await
                    .store()?
                    .rows_affected;
            }
            if found < cap {
                break;
            }
        }

        let control_cutoff = now - Duration::seconds(CONTROL_TTL_SECS);
        for _ in 0..PURGE_PASSES {
            let control_ids: Vec<Uuid> = controls::Entity::find()
                .filter(controls::Column::CreatedAt.lt(utc(control_cutoff)))
                .select_only()
                .column(controls::Column::ControlId)
                .limit(cap)
                .into_tuple()
                .all(self.writer())
                .await
                .store()?;
            let found = control_ids.len() as u64;
            if !control_ids.is_empty() {
                // The key is `(runner_id, control_id)`: the age test keeps another runner's newer
                // control of the same id.
                deleted += controls::Entity::delete_many()
                    .filter(controls::Column::ControlId.is_in(control_ids))
                    .filter(controls::Column::CreatedAt.lt(utc(control_cutoff)))
                    .exec(self.writer())
                    .await
                    .store()?
                    .rows_affected;
            }
            if found < cap {
                break;
            }
        }

        Ok(deleted)
    }
}

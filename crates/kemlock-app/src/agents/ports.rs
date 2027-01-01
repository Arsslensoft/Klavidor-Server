//! Repository port (`AgentRepo`) and domain error types for Klavidor Agent Access.

use crate::ports::StoreError;
use kemlock_domain::agents::{
    AgentAccountState, AgentNoticeItem, ApproverBinding, ApproverNotice, ApproverPendingRequest,
    EnrollPhoneSlot, PairedRunner, PairingSlot, PendingAgentRequest, RunnerApproverUpdate,
    RunnerControlItem, RunnerInbox, RunnerManifest, SasPairingSlot, StagedRunnerTokens,
};
use kemlock_domain::{AgentRequestId, ApproverId, ControlId, DeviceId, NoticeId, RunnerId, UserId};
use std::future::Future;
use time::OffsetDateTime;

/// Errors raised by Agent Access repository and use-case operations.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AgentError {
    #[error("{0}")]
    Invalid(&'static str),
    #[error("agent access is not enabled for this account")]
    NotEnabled,
    #[error("agent access is already enabled for this account")]
    AlreadyEnabled,
    #[error("caller device is not an active enrolled approver")]
    NotEnrolledApprover,
    #[error("not found")]
    NotFound,
    #[error("conflict: {0}")]
    Conflict(&'static str),
    /// An `ApproverSet` update left these active runners without their box.
    #[error("conflict: an active runner has no approver set box")]
    MissingRunnerBoxes(Vec<RunnerId>),
    /// The account has as many paired runners as it may.
    #[error("too many paired runners for this account")]
    TooManyRunners,
    /// The account has as many unexpired pairing or enrolment slots as it may.
    #[error("too many open pairing or enrolment slots for this account")]
    TooManySlots,
    /// This runner has as many approver set boxes waiting as it may.
    #[error("conflict: a runner has not taken in earlier approver sets")]
    RunnerBacklog(RunnerId),
    #[error("expired")]
    Gone,
    #[error("too many open requests for this runner")]
    TooManyOpenRequests,
    #[error("too many queued controls for this runner")]
    TooManyControls,
    #[error("server capacity for ephemeral pairing slots reached")]
    Overloaded,
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// A runner found by the refresh token its current one replaced.
#[derive(Clone)]
pub struct SpentRunnerRefresh {
    pub runner: PairedRunner,
    /// The salt the current tokens were made with.
    pub salt: [u8; 32],
    /// When the token was replaced.
    pub rotated_at: OffsetDateTime,
}

impl std::fmt::Debug for SpentRunnerRefresh {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpentRunnerRefresh")
            .field("runner", &self.runner)
            .field("rotated_at", &self.rotated_at)
            .finish_non_exhaustive()
    }
}

/// Outcome of a runner polling `GET /kem/v1/agents/runner/requests/{requestId}`.
#[derive(Clone, PartialEq, Eq)]
pub enum ReleaseFetchOutcome {
    /// Request is still open and awaiting an approver's decision (`202`).
    Pending,
    /// Request expired before an answer arrived (or transit grace elapsed) (`410`).
    Expired,
    /// Request was answered: raw exact `34,397 B` `release_box`, atomically deleted on read (`200`).
    Released(Vec<u8>),
    /// Unknown request id, already consumed, or belongs to another runner (`404`).
    NotFound,
}

impl std::fmt::Debug for ReleaseFetchOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReleaseFetchOutcome::Pending => f.write_str("Pending"),
            ReleaseFetchOutcome::Expired => f.write_str("Expired"),
            ReleaseFetchOutcome::Released(bytes) => {
                f.debug_tuple("Released").field(&bytes.len()).finish()
            }
            ReleaseFetchOutcome::NotFound => f.write_str("NotFound"),
        }
    }
}

/// Storage port for Klavidor Agent Access state, runners, pairing slots, ephemeral requests, and
/// bounded runner/approver inboxes.
pub trait AgentRepo: Send + Sync {
    // ---- Account state & approvers ----

    fn account_state(
        &self,
        user: UserId,
    ) -> impl Future<Output = Result<Option<AgentAccountState>, StoreError>> + Send;

    /// Fast boolean check whether Agent Access is enabled for `user` without loading the full
    /// `approver_set_signed` BLOB.
    fn is_account_enabled(
        &self,
        user: UserId,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// Enables Agent Access for `state.user` with initial epoch-1 `approvers`. Fails with
    /// [`AgentError::AlreadyEnabled`] if already enabled.
    fn enable_account(
        &self,
        state: &AgentAccountState,
        approvers: &[ApproverBinding],
    ) -> impl Future<Output = Result<(), AgentError>> + Send;

    /// Disables Agent Access, permanently tombstoning all paired runners and purging all slots,
    /// open requests, releases, notices, controls, approver boxes, and manifests. Returns the IDs
    /// of runners revoked so live sockets can be closed immediately.
    fn disable_account(
        &self,
        user: UserId,
        now: OffsetDateTime,
    ) -> impl Future<Output = Result<Vec<RunnerId>, StoreError>> + Send;

    /// Stores the DPoP thumbprint an active approver's key signed for. `false` when this
    /// approver on this device is not active.
    fn bind_approver_session(
        &self,
        user: UserId,
        approver_id: ApproverId,
        device_id: DeviceId,
        dpop_jkt: &str,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// Returns the active enrolled `ApproverBinding` bound to `device_id` for `user`, if any.
    fn active_approver_for_device(
        &self,
        user: UserId,
        device_id: DeviceId,
    ) -> impl Future<Output = Result<Option<ApproverBinding>, StoreError>> + Send;

    /// Returns the authenticated `DeviceId`s of every active enrolled approver for `user`.
    fn active_approver_devices(
        &self,
        user: UserId,
    ) -> impl Future<Output = Result<Vec<DeviceId>, StoreError>> + Send;

    /// Atomically advances the account's `ApproverSet` from `expected_epoch` to
    /// `next_state.current_approver_epoch` (CAS), updates active/revoked approver bindings,
    /// enqueues sealed `ApproverSetBox`es for active runners, and deletes the account's pairing
    /// slots that were not activated. Fails with [`AgentError::MissingRunnerBoxes`] unless every
    /// active runner has a box.
    fn update_approver_set(
        &self,
        user: UserId,
        expected_epoch: u64,
        next_state: &AgentAccountState,
        next_approvers: &[ApproverBinding],
        runner_boxes: &[RunnerApproverUpdate],
    ) -> impl Future<Output = Result<(), AgentError>> + Send;

    // ---- Phone-to-phone approver enrollment (`agent1/enroll-phone`) ----

    fn create_enroll_slot(
        &self,
        slot: &EnrollPhoneSlot,
        now: OffsetDateTime,
    ) -> impl Future<Output = Result<(), AgentError>> + Send;

    fn get_enroll_slot(
        &self,
        user: UserId,
        enroll_id: [u8; 32],
        now: OffsetDateTime,
    ) -> impl Future<Output = Result<Option<EnrollPhoneSlot>, StoreError>> + Send;

    fn delete_enroll_slot(
        &self,
        user: UserId,
        enroll_id: [u8; 32],
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    // ---- QR pairing (`agent1/pair`) ----

    fn create_pairing_slot(
        &self,
        slot: &PairingSlot,
        now: OffsetDateTime,
    ) -> impl Future<Output = Result<(), AgentError>> + Send;

    fn get_pairing_slot(
        &self,
        pairing_id: [u8; 32],
        now: OffsetDateTime,
    ) -> impl Future<Output = Result<Option<PairingSlot>, StoreError>> + Send;

    #[allow(clippy::too_many_arguments)]
    fn commit_pairing_slot(
        &self,
        pairing_id: [u8; 32],
        runner_id: RunnerId,
        dpop_jkt: &str,
        commit_body: Vec<u8>,
        runner_sig: Vec<u8>,
        runner_mac: [u8; 32],
        now: OffsetDateTime,
    ) -> impl Future<Output = Result<PairingSlot, AgentError>> + Send;

    /// Activates a committed slot and registers its runner. Fails with [`AgentError::Conflict`]
    /// unless Agent Access is on and `approver_set_signed`, the set the slot was opened with, is
    /// still the account's current one.
    fn activate_pairing_slot(
        &self,
        user: UserId,
        pairing_id: [u8; 32],
        approver_set_signed: &[u8],
        runner: &PairedRunner,
        staged: &StagedRunnerTokens,
        now: OffsetDateTime,
    ) -> impl Future<Output = Result<(), AgentError>> + Send;

    fn claim_pairing_slot(
        &self,
        pairing_id: [u8; 32],
        dpop_jkt: &str,
        now: OffsetDateTime,
    ) -> impl Future<Output = Result<StagedRunnerTokens, AgentError>> + Send;

    // ---- Sequential Vaudenay 7-word SAS pairing (`agent1/pair/sas/*`) ----

    fn create_sas_slot(
        &self,
        slot: &SasPairingSlot,
        now: OffsetDateTime,
    ) -> impl Future<Output = Result<(), AgentError>> + Send;

    fn get_sas_slot(
        &self,
        sas_id: [u8; 32],
        now: OffsetDateTime,
    ) -> impl Future<Output = Result<Option<SasPairingSlot>, StoreError>> + Send;

    fn set_sas_phone_commit(
        &self,
        sas_id: [u8; 32],
        user: UserId,
        enrolling_approver_id: ApproverId,
        c_phone: [u8; 32],
        now: OffsetDateTime,
    ) -> impl Future<Output = Result<SasPairingSlot, AgentError>> + Send;

    fn lock_sas_phone_commit(
        &self,
        sas_id: [u8; 32],
        now: OffsetDateTime,
    ) -> impl Future<Output = Result<SasPairingSlot, AgentError>> + Send;

    #[allow(clippy::too_many_arguments)]
    fn set_sas_runner_commit(
        &self,
        sas_id: [u8; 32],
        runner_id: RunnerId,
        dpop_jkt: &str,
        commit_body: Vec<u8>,
        runner_sig: Vec<u8>,
        r_runner: [u8; 32],
        now: OffsetDateTime,
    ) -> impl Future<Output = Result<SasPairingSlot, AgentError>> + Send;

    fn set_sas_phone_reveal(
        &self,
        sas_id: [u8; 32],
        user: UserId,
        phone_init_body: Vec<u8>,
        phone_sig: Vec<u8>,
        r_phone: [u8; 32],
        now: OffsetDateTime,
    ) -> impl Future<Output = Result<SasPairingSlot, AgentError>> + Send;

    /// As [`AgentRepo::activate_pairing_slot`], for a SAS slot.
    fn activate_sas_slot(
        &self,
        user: UserId,
        sas_id: [u8; 32],
        approver_set_signed: &[u8],
        runner: &PairedRunner,
        staged: &StagedRunnerTokens,
        now: OffsetDateTime,
    ) -> impl Future<Output = Result<(), AgentError>> + Send;

    fn claim_sas_slot(
        &self,
        sas_id: [u8; 32],
        dpop_jkt: &str,
        now: OffsetDateTime,
    ) -> impl Future<Output = Result<StagedRunnerTokens, AgentError>> + Send;

    // ---- Paired runners & DPoP tokens ----

    fn runner_by_id(
        &self,
        runner_id: RunnerId,
    ) -> impl Future<Output = Result<Option<PairedRunner>, StoreError>> + Send;

    fn runner_by_access_hash(
        &self,
        access_hash: [u8; 32],
    ) -> impl Future<Output = Result<Option<PairedRunner>, StoreError>> + Send;

    fn runner_by_refresh_hash(
        &self,
        refresh_hash: [u8; 32],
    ) -> impl Future<Output = Result<Option<PairedRunner>, StoreError>> + Send;

    /// The non-revoked runner whose current refresh token replaced `refresh_hash`, if any.
    fn runner_by_spent_refresh_hash(
        &self,
        refresh_hash: [u8; 32],
    ) -> impl Future<Output = Result<Option<SpentRunnerRefresh>, StoreError>> + Send;

    /// The hash of the runner's second public key (`docs/agent-access.md` §6.2), once a refresh
    /// proved one.
    fn runner_second_key(
        &self,
        runner_id: RunnerId,
    ) -> impl Future<Output = Result<Option<[u8; 32]>, StoreError>> + Send;

    /// Keeps `second_key` as the runner's, in one conditional write: only while the runner is not
    /// revoked, has the DPoP key `jkt` and holds no second key or this one. False when nothing
    /// was written.
    fn enrol_runner_second_key(
        &self,
        runner_id: RunnerId,
        jkt: &str,
        second_key: [u8; 32],
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// Atomically rotates a non-revoked runner's access and refresh token hashes, keeping
    /// `old_refresh_hash`, the `salt` of the new tokens and `now` as the spent token.
    /// `second_key` is the one the request proved, or none: the write names it too, so a
    /// refresh that proved nothing can't rotate past a key stored meanwhile.
    /// Returns `Ok(None)` if the runner is revoked, or `old_refresh_hash` or `second_key` no
    /// longer matches.
    #[allow(clippy::too_many_arguments)]
    fn rotate_runner_tokens(
        &self,
        runner_id: RunnerId,
        old_refresh_hash: [u8; 32],
        new_access_hash: [u8; 32],
        new_refresh_hash: [u8; 32],
        new_access_expires_at: OffsetDateTime,
        salt: [u8; 32],
        now: OffsetDateTime,
        second_key: Option<[u8; 32]>,
    ) -> impl Future<Output = Result<Option<PairedRunner>, StoreError>> + Send;

    /// Permanently revokes `runner_id` (tombstone) and purges all pending requests, notices,
    /// controls, approver boxes, and manifests for it. Returns `true` if the runner belonged to
    /// `user`.
    fn revoke_runner(
        &self,
        user: UserId,
        runner_id: RunnerId,
        now: OffsetDateTime,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    // ---- Ephemeral requests & atomic releases ----

    fn create_request(
        &self,
        request: PendingAgentRequest,
        now: OffsetDateTime,
    ) -> impl Future<Output = Result<(), AgentError>> + Send;

    fn list_pending_requests_for_approver(
        &self,
        user: UserId,
        approver_id: ApproverId,
        now: OffsetDateTime,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<ApproverPendingRequest>, StoreError>> + Send;

    /// Atomic first-writer-wins release submission (`34,397 B`). Returns the target `RunnerId` on
    /// success so the caller can wake the runner immediately.
    fn submit_release(
        &self,
        user: UserId,
        approver_id: ApproverId,
        request_id: AgentRequestId,
        release_box: Vec<u8>,
        now: OffsetDateTime,
    ) -> impl Future<Output = Result<RunnerId, AgentError>> + Send;

    /// Whether `request_id` is a request of `runner_id`: open, released, or already delivered.
    fn runner_owns_request(
        &self,
        runner_id: RunnerId,
        request_id: AgentRequestId,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// Runner fetches release status (`Pending`, `Expired`, `Released(bytes)` atomically deleted on
    /// read, or `NotFound`).
    fn take_release(
        &self,
        runner_id: RunnerId,
        request_id: AgentRequestId,
        now: OffsetDateTime,
    ) -> impl Future<Output = Result<ReleaseFetchOutcome, StoreError>> + Send;

    /// Runner cancels a pending request, deleting it so no phone can release it, and appends the
    /// sealed `AgentNotice(cancel)` to the bounded notice inbox.
    fn cancel_request(
        &self,
        runner_id: RunnerId,
        request_id: AgentRequestId,
        notice: AgentNoticeItem,
        now: OffsetDateTime,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    // ---- Bounded runner-to-phone notice inbox ----

    /// Keeps `notice`, unless its runner has been revoked.
    fn append_notice(
        &self,
        notice: AgentNoticeItem,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// Returns up to `limit` (clamped `1..=100`) notices for `approver_id` strictly after `after`,
    /// along with `has_more`.
    fn list_notices_for_approver(
        &self,
        user: UserId,
        approver_id: ApproverId,
        limit: usize,
        after: Option<NoticeId>,
    ) -> impl Future<Output = Result<(Vec<ApproverNotice>, bool), StoreError>> + Send;

    fn delete_notice(
        &self,
        user: UserId,
        notice_id: NoticeId,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    // ---- Runner control / approver-chain / manifest inbox ----

    fn push_control(
        &self,
        item: RunnerControlItem,
    ) -> impl Future<Output = Result<(), AgentError>> + Send;

    fn put_manifest(
        &self,
        manifest: RunnerManifest,
    ) -> impl Future<Output = Result<(), AgentError>> + Send;

    fn runner_inbox(
        &self,
        runner_id: RunnerId,
    ) -> impl Future<Output = Result<RunnerInbox, StoreError>> + Send;

    fn ack_control(
        &self,
        runner_id: RunnerId,
        control_id: ControlId,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    fn ack_approver_update(
        &self,
        runner_id: RunnerId,
        approver_epoch: u64,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    fn get_manifest(
        &self,
        runner_id: RunnerId,
    ) -> impl Future<Output = Result<Option<RunnerManifest>, StoreError>> + Send;

    /// Deletes expired rows of each ephemeral table (`agent_enroll_slots`,
    /// `agent_pairing_slots`, `agent_sas_slots`, and expired/orphaned `agent_requests`),
    /// `batch_limit` at a time, repeating a table until a pass finds fewer than that, with a
    /// bound on the passes of one run. Returns total rows removed.
    fn purge_expired(
        &self,
        now: OffsetDateTime,
        batch_limit: u64,
    ) -> impl Future<Output = Result<u64, StoreError>> + Send;
}

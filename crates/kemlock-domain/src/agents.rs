//! Klavidor Agent Access domain types, limits, and binary upload framing (`docs/agent-access.md` v2).
//!
//! Pure data structures and wire-level bounds with no I/O. Cryptographic envelope verification
//! lives in `kemlock-crypto::agent1`; the server stores only opaque fixed-size ciphertexts and
//! routing/lifecycle metadata.

use crate::ids::{AgentRequestId, ApproverId, ControlId, DeviceId, NoticeId, RunnerId, UserId};
use std::collections::BTreeSet;
use time::OffsetDateTime;

/// Current binary framing version for `/kem/v1/agents/runner/*` upload endpoints.
pub const UPLOAD_FRAME_VERSION: u8 = 1;

/// Exact AES-256-GCM ciphertext length of a sealed `AgentRequest` body (`16,384 + 28`).
pub const REQUEST_BODY_CT_LEN: usize = 16_412;
/// Exact `kx1` sealed-box length wrapping a 32-byte symmetric key (`1,629 + 32`).
pub const KEY_BOX_LEN: usize = 1_661;
/// Exact `kx1` sealed-box length of an `AgentRelease` (`32,768 + 1,629`).
pub const RELEASE_BOX_LEN: usize = 34_397;
/// Exact AES-256-GCM ciphertext length of a sealed `AgentNotice` body (`16,384 + 28`).
pub const NOTICE_BODY_CT_LEN: usize = 16_412;
/// Exact `kx1` sealed-box length of a `RunnerControl` (`8,192 + 1,629`).
pub const CONTROL_BOX_LEN: usize = 9_821;
/// Maximum wire size of a `kx1`-sealed `ApproverSetBox` (64 KiB).
pub const MAX_APPROVER_SET_BOX_LEN: usize = 65_536;
/// Maximum wire size of a `kx1`-sealed `CapabilityManifestBox` (128 KiB).
pub const MAX_MANIFEST_BOX_LEN: usize = 131_072;

/// Maximum active enrolled phones per account.
pub const MAX_APPROVERS: usize = 8;

/// QR pairing initial scan TTL in seconds (§4.2).
pub const QR_SCAN_TTL_SECS: i64 = 180;
/// QR pairing extension TTL after phone opens the slot (§4.2).
pub const QR_EXTEND_TTL_SECS: i64 = 120;
/// QR pairing maximum total TTL from display (§4.2).
pub const QR_MAX_TOTAL_TTL_SECS: i64 = 300;
/// Sequential Vaudenay 7-word SAS total TTL in seconds (§4.4).
pub const SAS_TTL_SECS: i64 = 300;
/// Phone-to-phone approver enrollment slot TTL in seconds (§4.5).
pub const ENROLL_PHONE_TTL_SECS: i64 = 180;

/// Maximum concurrent open (unanswered, uncancelled, unexpired) requests per runner (§6.3).
pub const MAX_OPEN_REQUESTS_PER_RUNNER: usize = 10;
/// Maximum requests a runner may open per hour (§6.3).
pub const MAX_REQUESTS_PER_HOUR_PER_RUNNER: u32 = 60;
/// Default request TTL in seconds (§5.3).
pub const DEFAULT_REQUEST_TTL_SECS: i64 = 300;
/// Maximum request TTL in seconds (§5.3).
pub const MAX_REQUEST_TTL_SECS: i64 = 900;
/// Transit grace after `expires_at` during which an already-released box remains fetchable (§5.3).
pub const RELEASE_TRANSIT_GRACE_SECS: i64 = 15;

/// Bounded runner notice inbox caps per runner (FIFO eviction, §6.1).
pub const MAX_NOTICES_PER_RUNNER: usize = 200;
pub const MAX_NOTICE_BYTES_PER_RUNNER: usize = 4 * 1024 * 1024;
/// Maximum paired (not revoked) runners of one account.
pub const MAX_RUNNERS_PER_USER: usize = 32;
/// Unexpired pairing, SAS or enrolment slots one account may hold at once.
pub const MAX_OPEN_AGENT_SLOTS_PER_USER: usize = 16;
/// Maximum `ApproverSetBox`es a runner may have waiting to be acknowledged, and the most one
/// inbox answer carries.
pub const MAX_APPROVER_UPDATES_PER_RUNNER: usize = 32;
/// Maximum queued un-acked `RunnerControl` items per runner.
pub const MAX_CONTROLS_PER_RUNNER: usize = 64;
/// How long an un-acked `RunnerControl` is kept. A runner refuses one issued more than 300 s ago,
/// so an older one only takes a place in the queue.
pub const CONTROL_TTL_SECS: i64 = 600;
/// How long a request whose release was fetched is remembered, without its boxes, so that the
/// runner's results for it are accepted.
pub const DELIVERED_REQUEST_RETENTION_SECS: i64 = 604_800;
/// Maximum result notices a runner may post per hour.
pub const MAX_RESULTS_PER_HOUR_PER_RUNNER: u32 = 120;
/// Global cap on concurrent active unauthenticated SAS pairing slots.
pub const MAX_GLOBAL_SAS_SLOTS: usize = 10_000;
/// Maximum items returned per page by `GET /kem/v1/agents/notices`.
pub const MAX_NOTICES_PAGE_LIMIT: usize = 100;
/// Maximum open requests returned by `GET /kem/v1/agents/requests`.
pub const MAX_PENDING_REQUESTS_PAGE_LIMIT: usize = 50;

/// Runner access token lifetime in seconds (10 minutes, §6.2).
pub const RUNNER_ACCESS_TTL_SECS: i64 = 600;
/// Rate limit window for `POST /kem/v1/agents/runner/lease-wake` (1/hour/runner, §6.3).
pub const LEASE_WAKE_WINDOW_SECS: i64 = 3_600;
/// Maximum concurrent `/kem/v1/live` WebSockets per runner (§6.4).
pub const MAX_SOCKETS_PER_RUNNER: usize = 2;

/// Prefix distinguishing `agent-runner` access tokens from standard account JWT access tokens.
pub const RUNNER_ACCESS_TOKEN_PREFIX: &str = "klv_ra_";
/// Prefix for `agent-runner` refresh tokens.
pub const RUNNER_REFRESH_TOKEN_PREFIX: &str = "klv_rr_";

/// Account-level Agent Access state (opt-in per account, home server only).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentAccountState {
    pub user: UserId,
    pub enabled: bool,
    pub current_approver_epoch: u64,
    pub approver_set_hash: [u8; 32],
    pub approver_set_signed: Vec<u8>,
    pub updated_at: OffsetDateTime,
}

/// Binding between an enrolled `approver_id` and its authenticated mobile `device_id`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApproverBinding {
    pub user: UserId,
    pub approver_id: ApproverId,
    pub device_id: DeviceId,
    pub sig_suite: u8,
    pub approver_sig_pk: Vec<u8>,
    pub active: bool,
    pub enrolled_at: OffsetDateTime,
    /// The DPoP thumbprint the approver key signed for: only a session with that key has the
    /// approver role. `None` in a change of the set keeps the stored one.
    pub dpop_jkt: Option<String>,
}

/// A paired `klavidor-agentd` runner (or permanent revocation tombstone).
#[derive(Clone, PartialEq, Eq)]
pub struct PairedRunner {
    pub runner_id: RunnerId,
    pub user: UserId,
    pub dpop_jkt: String,
    pub access_token_hash: [u8; 32],
    pub refresh_token_hash: [u8; 32],
    pub access_expires_at: OffsetDateTime,
    /// Permanent tombstone: once `true`, this `runner_id` can never be reactivated.
    pub revoked: bool,
    pub created_at: OffsetDateTime,
    pub revoked_at: Option<OffsetDateTime>,
}

impl std::fmt::Debug for PairedRunner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairedRunner")
            .field("runner_id", &self.runner_id)
            .field("user", &self.user)
            .field("dpop_jkt", &self.dpop_jkt)
            .field("access_expires_at", &self.access_expires_at)
            .field("revoked", &self.revoked)
            .field("created_at", &self.created_at)
            .field("revoked_at", &self.revoked_at)
            .finish_non_exhaustive()
    }
}

/// Credentials staged on pairing activation and returned once on `/claim`.
#[derive(Clone, PartialEq, Eq)]
pub struct StagedRunnerTokens {
    pub runner_id: RunnerId,
    pub access_token: String,
    pub refresh_token: String,
    pub expires_in: i64,
}

impl std::fmt::Debug for StagedRunnerTokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StagedRunnerTokens")
            .field("runner_id", &self.runner_id)
            .field("expires_in", &self.expires_in)
            .finish_non_exhaustive()
    }
}

/// Ephemeral QR pairing slot (`agent1/pair`, two-phase TTL 180s / +120s max 300s).
#[derive(Clone, PartialEq, Eq)]
pub struct PairingSlot {
    pub pairing_id: [u8; 32],
    pub user: UserId,
    pub enrolling_approver_id: ApproverId,
    pub poll_verifier: [u8; 32],
    pub phone_init_body: Vec<u8>,
    pub phone_sig: Vec<u8>,
    pub phone_mac: [u8; 32],
    pub runner_commit_body: Option<Vec<u8>>,
    pub runner_sig: Option<Vec<u8>>,
    pub runner_mac: Option<[u8; 32]>,
    pub runner_id: Option<RunnerId>,
    pub runner_dpop_jkt: Option<String>,
    pub activated: bool,
    pub staged_tokens: Option<StagedRunnerTokens>,
    pub created_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
}

impl std::fmt::Debug for PairingSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairingSlot")
            .field("user", &self.user)
            .field("enrolling_approver_id", &self.enrolling_approver_id)
            .field("committed", &self.runner_commit_body.is_some())
            .field("activated", &self.activated)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// Ephemeral sequential Vaudenay 7-word SAS pairing slot (300s TTL, §4.4).
#[derive(Clone, PartialEq, Eq)]
pub struct SasPairingSlot {
    pub sas_id: [u8; 32],
    pub poll_verifier: [u8; 32],
    pub user: Option<UserId>,
    pub enrolling_approver_id: Option<ApproverId>,
    /// Step A: Phone's commitment `C_phone`.
    pub c_phone: Option<[u8; 32]>,
    /// Set `true` atomically when runner fetches `C_phone`, making it immutable before Step B.
    pub c_phone_locked: bool,
    /// Step B: Runner's commit and randomness `r_runner`.
    pub runner_commit_body: Option<Vec<u8>>,
    pub runner_sig: Option<Vec<u8>>,
    pub r_runner: Option<[u8; 32]>,
    pub runner_id: Option<RunnerId>,
    pub runner_dpop_jkt: Option<String>,
    /// Step C: Phone's opening `(PhonePairInitBody, phone_sig, r_phone)` after verifying `C_phone`.
    pub phone_init_body: Option<Vec<u8>>,
    pub phone_sig: Option<Vec<u8>>,
    pub r_phone: Option<[u8; 32]>,
    /// Step E: Activated by phone after 7-word check & biometric confirmation.
    pub activated: bool,
    pub staged_tokens: Option<StagedRunnerTokens>,
    pub created_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
}

impl std::fmt::Debug for SasPairingSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SasPairingSlot")
            .field("user", &self.user)
            .field("c_phone_set", &self.c_phone.is_some())
            .field("c_phone_locked", &self.c_phone_locked)
            .field("runner_committed", &self.runner_commit_body.is_some())
            .field("phone_revealed", &self.phone_init_body.is_some())
            .field("activated", &self.activated)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// Ephemeral phone-to-phone approver enrollment slot (`agent1/enroll-phone`, 180s TTL, §4.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnrollPhoneSlot {
    pub enroll_id: [u8; 32],
    pub user: UserId,
    pub candidate_device_id: DeviceId,
    pub candidate_approver_id: ApproverId,
    pub entry_bytes: Vec<u8>,
    pub sig: Vec<u8>,
    pub mac: [u8; 32],
    pub created_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
    /// The DPoP thumbprint of the session that asked to enrol.
    pub dpop_jkt: Option<String>,
}

/// Per-approver `kx1` symmetric key wrap (`1,661 B`).
#[derive(Clone, PartialEq, Eq)]
pub struct ApproverKeyBox {
    pub approver_id: ApproverId,
    pub key_box: Vec<u8>,
}

impl std::fmt::Debug for ApproverKeyBox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApproverKeyBox")
            .field("approver_id", &self.approver_id)
            .field("key_box_len", &self.key_box.len())
            .finish()
    }
}

/// Ephemeral pending `AgentRequest` + optional atomic first-writer-wins `AgentRelease`.
#[derive(Clone, PartialEq, Eq)]
pub struct PendingAgentRequest {
    pub request_id: AgentRequestId,
    pub user: UserId,
    pub runner_id: RunnerId,
    /// Exact `16,412 B` AES-256-GCM body while pending; cleared once released.
    pub body_ct: Vec<u8>,
    /// Per-approver `1,661 B` key boxes while pending; cleared once released.
    pub key_boxes: Vec<ApproverKeyBox>,
    /// Exact `34,397 B` sealed release once answered; hard-deleted on runner fetch.
    pub release_box: Option<Vec<u8>>,
    pub released_by: Option<ApproverId>,
    pub released_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
}

impl std::fmt::Debug for PendingAgentRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingAgentRequest")
            .field("request_id", &self.request_id)
            .field("user", &self.user)
            .field("runner_id", &self.runner_id)
            .field("released", &self.release_box.is_some())
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// Open request summary projected for one enrolled approver phone.
#[derive(Clone, PartialEq, Eq)]
pub struct ApproverPendingRequest {
    pub request_id: AgentRequestId,
    pub runner_id: RunnerId,
    pub created_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
    pub body_ct: Vec<u8>,
    pub key_box: Vec<u8>,
}

impl std::fmt::Debug for ApproverPendingRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApproverPendingRequest")
            .field("request_id", &self.request_id)
            .field("runner_id", &self.runner_id)
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// Kind of runner-to-phone notice stored in the bounded notice inbox.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentNoticeKind {
    Cancel,
    Result,
}

impl AgentNoticeKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            AgentNoticeKind::Cancel => "cancel",
            AgentNoticeKind::Result => "result",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "cancel" => Some(AgentNoticeKind::Cancel),
            "result" => Some(AgentNoticeKind::Result),
            _ => None,
        }
    }
}

/// Runner-to-phone sealed notice (`AgentCancel` / `AgentResult` / `HumanRequired`).
#[derive(Clone, PartialEq, Eq)]
pub struct AgentNoticeItem {
    pub notice_id: NoticeId,
    pub user: UserId,
    pub runner_id: RunnerId,
    pub request_id: AgentRequestId,
    pub kind: AgentNoticeKind,
    /// Exact `16,412 B` AES-256-GCM ciphertext.
    pub body_ct: Vec<u8>,
    pub key_boxes: Vec<ApproverKeyBox>,
    pub created_at: OffsetDateTime,
}

impl AgentNoticeItem {
    /// Total ciphertext bytes counted against the 4 MiB per-runner notice inbox budget.
    pub fn byte_size(&self) -> usize {
        self.body_ct.len()
            + self
                .key_boxes
                .iter()
                .map(|b| 16 + b.key_box.len())
                .sum::<usize>()
    }
}

impl std::fmt::Debug for AgentNoticeItem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentNoticeItem")
            .field("notice_id", &self.notice_id)
            .field("runner_id", &self.runner_id)
            .field("request_id", &self.request_id)
            .field("kind", &self.kind)
            .field("created_at", &self.created_at)
            .finish_non_exhaustive()
    }
}

/// Notice projected for one enrolled approver phone.
#[derive(Clone, PartialEq, Eq)]
pub struct ApproverNotice {
    pub notice_id: NoticeId,
    pub runner_id: RunnerId,
    pub request_id: AgentRequestId,
    pub kind: AgentNoticeKind,
    pub created_at: OffsetDateTime,
    pub body_ct: Vec<u8>,
    pub key_box: Vec<u8>,
}

impl std::fmt::Debug for ApproverNotice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApproverNotice")
            .field("notice_id", &self.notice_id)
            .field("runner_id", &self.runner_id)
            .field("request_id", &self.request_id)
            .field("kind", &self.kind)
            .field("created_at", &self.created_at)
            .finish_non_exhaustive()
    }
}

/// Phone-to-runner sealed `RunnerControl` (`9,821 B`).
#[derive(Clone, PartialEq, Eq)]
pub struct RunnerControlItem {
    pub control_id: ControlId,
    pub user: UserId,
    pub runner_id: RunnerId,
    pub control_box: Vec<u8>,
    pub created_at: OffsetDateTime,
}

impl std::fmt::Debug for RunnerControlItem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunnerControlItem")
            .field("control_id", &self.control_id)
            .field("runner_id", &self.runner_id)
            .field("created_at", &self.created_at)
            .finish_non_exhaustive()
    }
}

/// Phone-to-runner ordered `ApproverSetBox` update (`<= 65,536 B`).
#[derive(Clone, PartialEq, Eq)]
pub struct RunnerApproverUpdate {
    pub user: UserId,
    pub runner_id: RunnerId,
    pub approver_epoch: u64,
    pub box_bytes: Vec<u8>,
    pub created_at: OffsetDateTime,
}

impl std::fmt::Debug for RunnerApproverUpdate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunnerApproverUpdate")
            .field("runner_id", &self.runner_id)
            .field("approver_epoch", &self.approver_epoch)
            .field("box_len", &self.box_bytes.len())
            .finish()
    }
}

/// Phone-to-runner latest `CapabilityManifestBox` (`<= 131,072 B`).
#[derive(Clone, PartialEq, Eq)]
pub struct RunnerManifest {
    pub user: UserId,
    pub runner_id: RunnerId,
    pub manifest_seq: u64,
    pub box_bytes: Vec<u8>,
    pub updated_at: OffsetDateTime,
}

impl std::fmt::Debug for RunnerManifest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunnerManifest")
            .field("runner_id", &self.runner_id)
            .field("manifest_seq", &self.manifest_seq)
            .field("box_len", &self.box_bytes.len())
            .finish()
    }
}

/// Everything pending in a runner's inbox (`GET /kem/v1/agents/runner/inbox`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RunnerInbox {
    pub controls: Vec<RunnerControlItem>,
    /// Strictly ascending by `approver_epoch` so runners validate every chain link without gaps.
    pub approver_updates: Vec<RunnerApproverUpdate>,
    pub latest_manifest_seq: Option<u64>,
}

// ---- Strict Binary Upload Framing (§6.3) ----

/// Error decoding a binary upload frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum FrameError {
    #[error("unsupported binary frame version")]
    Version,
    #[error("binary frame length does not match expected constant-size layout")]
    Length,
    #[error("key box count must be between 1 and {MAX_APPROVERS}")]
    KeyBoxCount,
    #[error("duplicate approver_id in key boxes")]
    DuplicateApprover,
}

/// Binary framing for `POST /kem/v1/agents/runner/requests`:
/// `u8(1) ‖ request_id(16) ‖ expires_at(i64be) ‖ body_ct(16,412) ‖ u16be(N) ‖ N × (approver_id(16) ‖ key_box(1,661))`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentRequestUploadFrame {
    pub request_id: AgentRequestId,
    pub expires_at: i64,
    pub body_ct: Vec<u8>,
    pub key_boxes: Vec<ApproverKeyBox>,
}

impl AgentRequestUploadFrame {
    const HEADER_LEN: usize = 1 + 16 + 8 + REQUEST_BODY_CT_LEN + 2;
    const ENTRY_LEN: usize = 16 + KEY_BOX_LEN;

    pub fn encode(&self) -> Result<Vec<u8>, FrameError> {
        if self.body_ct.len() != REQUEST_BODY_CT_LEN {
            return Err(FrameError::Length);
        }
        if self.key_boxes.is_empty() || self.key_boxes.len() > MAX_APPROVERS {
            return Err(FrameError::KeyBoxCount);
        }
        let mut seen = BTreeSet::new();
        for kb in &self.key_boxes {
            if kb.key_box.len() != KEY_BOX_LEN {
                return Err(FrameError::Length);
            }
            if !seen.insert(kb.approver_id) {
                return Err(FrameError::DuplicateApprover);
            }
        }
        let count = u16::try_from(self.key_boxes.len()).map_err(|_| FrameError::KeyBoxCount)?;
        let mut out = Vec::with_capacity(Self::HEADER_LEN + self.key_boxes.len() * Self::ENTRY_LEN);
        out.push(UPLOAD_FRAME_VERSION);
        out.extend_from_slice(self.request_id.as_bytes());
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        out.extend_from_slice(&self.body_ct);
        out.extend_from_slice(&count.to_be_bytes());
        for kb in &self.key_boxes {
            out.extend_from_slice(kb.approver_id.as_bytes());
            out.extend_from_slice(&kb.key_box);
        }
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, FrameError> {
        if bytes.len() < Self::HEADER_LEN {
            return Err(FrameError::Length);
        }
        if bytes[0] != UPLOAD_FRAME_VERSION {
            return Err(FrameError::Version);
        }
        let mut req_id_bytes = [0u8; 16];
        req_id_bytes.copy_from_slice(&bytes[1..17]);
        let mut exp_bytes = [0u8; 8];
        exp_bytes.copy_from_slice(&bytes[17..25]);
        let expires_at = i64::from_be_bytes(exp_bytes);
        let body_end = 25 + REQUEST_BODY_CT_LEN;
        let body_ct = bytes[25..body_end].to_vec();
        let count = usize::from(u16::from_be_bytes([bytes[body_end], bytes[body_end + 1]]));
        if count == 0 || count > MAX_APPROVERS {
            return Err(FrameError::KeyBoxCount);
        }
        let expected_len = Self::HEADER_LEN + count * Self::ENTRY_LEN;
        if bytes.len() != expected_len {
            return Err(FrameError::Length);
        }
        let mut key_boxes = Vec::with_capacity(count);
        let mut seen = BTreeSet::new();
        let mut offset = Self::HEADER_LEN;
        for _ in 0..count {
            let mut aid = [0u8; 16];
            aid.copy_from_slice(&bytes[offset..offset + 16]);
            let approver_id = ApproverId(uuid::Uuid::from_bytes(aid));
            if !seen.insert(approver_id) {
                return Err(FrameError::DuplicateApprover);
            }
            let key_box = bytes[offset + 16..offset + Self::ENTRY_LEN].to_vec();
            key_boxes.push(ApproverKeyBox {
                approver_id,
                key_box,
            });
            offset += Self::ENTRY_LEN;
        }
        Ok(AgentRequestUploadFrame {
            request_id: AgentRequestId(uuid::Uuid::from_bytes(req_id_bytes)),
            expires_at,
            body_ct,
            key_boxes,
        })
    }
}

/// Binary framing for `POST /kem/v1/agents/runner/requests/{id}/cancel` and `/result`:
/// `u8(1) ‖ body_ct(16,412) ‖ u16be(N) ‖ N × (approver_id(16) ‖ key_box(1,661))`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentNoticeUploadFrame {
    pub body_ct: Vec<u8>,
    pub key_boxes: Vec<ApproverKeyBox>,
}

impl AgentNoticeUploadFrame {
    const HEADER_LEN: usize = 1 + NOTICE_BODY_CT_LEN + 2;
    const ENTRY_LEN: usize = 16 + KEY_BOX_LEN;

    pub fn encode(&self) -> Result<Vec<u8>, FrameError> {
        if self.body_ct.len() != NOTICE_BODY_CT_LEN {
            return Err(FrameError::Length);
        }
        if self.key_boxes.is_empty() || self.key_boxes.len() > MAX_APPROVERS {
            return Err(FrameError::KeyBoxCount);
        }
        let mut seen = BTreeSet::new();
        for kb in &self.key_boxes {
            if kb.key_box.len() != KEY_BOX_LEN {
                return Err(FrameError::Length);
            }
            if !seen.insert(kb.approver_id) {
                return Err(FrameError::DuplicateApprover);
            }
        }
        let count = u16::try_from(self.key_boxes.len()).map_err(|_| FrameError::KeyBoxCount)?;
        let mut out = Vec::with_capacity(Self::HEADER_LEN + self.key_boxes.len() * Self::ENTRY_LEN);
        out.push(UPLOAD_FRAME_VERSION);
        out.extend_from_slice(&self.body_ct);
        out.extend_from_slice(&count.to_be_bytes());
        for kb in &self.key_boxes {
            out.extend_from_slice(kb.approver_id.as_bytes());
            out.extend_from_slice(&kb.key_box);
        }
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, FrameError> {
        if bytes.len() < Self::HEADER_LEN {
            return Err(FrameError::Length);
        }
        if bytes[0] != UPLOAD_FRAME_VERSION {
            return Err(FrameError::Version);
        }
        let body_end = 1 + NOTICE_BODY_CT_LEN;
        let body_ct = bytes[1..body_end].to_vec();
        let count = usize::from(u16::from_be_bytes([bytes[body_end], bytes[body_end + 1]]));
        if count == 0 || count > MAX_APPROVERS {
            return Err(FrameError::KeyBoxCount);
        }
        let expected_len = Self::HEADER_LEN + count * Self::ENTRY_LEN;
        if bytes.len() != expected_len {
            return Err(FrameError::Length);
        }
        let mut key_boxes = Vec::with_capacity(count);
        let mut seen = BTreeSet::new();
        let mut offset = Self::HEADER_LEN;
        for _ in 0..count {
            let mut aid = [0u8; 16];
            aid.copy_from_slice(&bytes[offset..offset + 16]);
            let approver_id = ApproverId(uuid::Uuid::from_bytes(aid));
            if !seen.insert(approver_id) {
                return Err(FrameError::DuplicateApprover);
            }
            let key_box = bytes[offset + 16..offset + Self::ENTRY_LEN].to_vec();
            key_boxes.push(ApproverKeyBox {
                approver_id,
                key_box,
            });
            offset += Self::ENTRY_LEN;
        }
        Ok(AgentNoticeUploadFrame { body_ct, key_boxes })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_upload_frame_round_trips_and_enforces_exact_sizes() {
        let frame = AgentRequestUploadFrame {
            request_id: AgentRequestId::random(),
            expires_at: 1_800_000_300,
            body_ct: vec![0xAA; REQUEST_BODY_CT_LEN],
            key_boxes: vec![
                ApproverKeyBox {
                    approver_id: ApproverId::random(),
                    key_box: vec![0xBB; KEY_BOX_LEN],
                },
                ApproverKeyBox {
                    approver_id: ApproverId::random(),
                    key_box: vec![0xCC; KEY_BOX_LEN],
                },
            ],
        };
        let encoded = frame.encode().expect("encode");
        let decoded = AgentRequestUploadFrame::decode(&encoded).expect("decode");
        assert_eq!(decoded, frame);

        // Trailing byte rejected.
        let mut extra = encoded.clone();
        extra.push(0);
        assert_eq!(
            AgentRequestUploadFrame::decode(&extra),
            Err(FrameError::Length)
        );

        // Wrong version rejected.
        let mut bad_ver = encoded;
        bad_ver[0] = 2;
        assert_eq!(
            AgentRequestUploadFrame::decode(&bad_ver),
            Err(FrameError::Version)
        );
    }

    #[test]
    fn notice_upload_frame_rejects_duplicate_approvers_and_bad_sizes() {
        let aid = ApproverId::random();
        let dup = AgentNoticeUploadFrame {
            body_ct: vec![0x11; NOTICE_BODY_CT_LEN],
            key_boxes: vec![
                ApproverKeyBox {
                    approver_id: aid,
                    key_box: vec![0x22; KEY_BOX_LEN],
                },
                ApproverKeyBox {
                    approver_id: aid,
                    key_box: vec![0x33; KEY_BOX_LEN],
                },
            ],
        };
        assert_eq!(dup.encode(), Err(FrameError::DuplicateApprover));

        let ok = AgentNoticeUploadFrame {
            body_ct: vec![0x11; NOTICE_BODY_CT_LEN],
            key_boxes: vec![ApproverKeyBox {
                approver_id: aid,
                key_box: vec![0x22; KEY_BOX_LEN],
            }],
        };
        let bytes = ok.encode().expect("encode");
        assert_eq!(AgentNoticeUploadFrame::decode(&bytes), Ok(ok));
    }
}

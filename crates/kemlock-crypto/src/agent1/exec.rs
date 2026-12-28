//! `agent1/exec`: WYSIWYS canonicalization, constant-size `AgentRequest` (16 KiB),
//! `AgentRelease` (32 KiB), `AgentNotice` (16 KiB), `RunnerControl` (8 KiB), and
//! hash-chained `AuditReceipt` batches (`docs/agent-access.md` §§5, 7.5).

use zeroize::Zeroizing;

use crate::{
    Error,
    backend::{Active, Backend},
    kx1, sealed_box,
    sig::{SigPublicKey, SigSigningKey, SigSuite, context as sig_ctx},
    wire::{Reader, lp},
};

use super::{
    AAD_NOTICE_BODY, AAD_REQUEST_BODY, CONTROL_BOX_LEN, CONTROL_BUCKET_SIZE, HybridEnvelope,
    KxSuite, MAX_ACTION_PAYLOAD_BYTES, MAX_NARROWED_POLICY_BYTES, MAX_NOTICE_EXTRA_BYTES,
    MAX_REASON_BYTES, MAX_RELEASE_PAYLOAD_BYTES, MAX_SUMMARY_BYTES, MAX_SUMMARY_FIELDS,
    NOTICE_BODY_CT_LEN, NOTICE_BUCKET_SIZE, PROTOCOL_VERSION, RELEASE_BOX_LEN, RELEASE_BUCKET_SIZE,
    REQUEST_BODY_CT_LEN, REQUEST_BUCKET_SIZE, approver::ApproverSetBody, decode_signed_envelope,
    encode_signed_envelope_in, lp16, open_hybrid_in, pad, read_i64, read_lp, read_lp16, read_u16,
    seal_hybrid_in, unpad, validate_printable_utf8, validate_server_origin,
    verify_signed_envelope_in,
};

const LABEL_WYSIWYS: &[u8] = b"klavidor/v1/agent-wysiwys";
const LABEL_RECEIPT_CHAIN: &[u8] = b"klavidor/v1/agent-receipt-chain";

/// Request flags bitmask (`AgentRequestBody.flags`, §5.3).
pub mod request_flags {
    pub const SANDBOX_VERIFIED: u8 = 1 << 0;
    pub const RAW_CDP_REQUESTED: u8 = 1 << 1;
    pub const WYSIWYS_PRESENT: u8 = 1 << 2;
    pub const PARENT_REQUEST_PRESENT: u8 = 1 << 3;
    pub const INLINE_WYSIWYS_STEPUP: u8 = 1 << 4;
    pub const KNOWN_MASK: u8 = SANDBOX_VERIFIED
        | RAW_CDP_REQUESTED
        | WYSIWYS_PRESENT
        | PARENT_REQUEST_PRESENT
        | INLINE_WYSIWYS_STEPUP;
}

/// Release narrowed flags bitmask (`AgentReleaseBody.narrowed_flags`, §5.4).
pub mod release_flags {
    pub const DOWNGRADED_TO_ONCE: u8 = 1 << 0;
    pub const RAW_CDP_GRANTED: u8 = 1 << 1;
    pub const WIPE_ON_LOCK: u8 = 1 << 2;
    pub const PINNED_LOCAL_ALLOWED: u8 = 1 << 3;
    pub const DOWNGRADED_TO_READ_ONLY: u8 = 1 << 4;
    pub const KNOWN_MASK: u8 = DOWNGRADED_TO_ONCE
        | RAW_CDP_GRANTED
        | WIPE_ON_LOCK
        | PINNED_LOCAL_ALLOWED
        | DOWNGRADED_TO_READ_ONLY;
}

/// Action kind byte (§5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ActionKind {
    HttpTask = 0x01,
    HttpOnce = 0x02,
    ProfileRun = 0x03,
    BrowserSignIn = 0x04,
    TotpCode = 0x05,
    PasskeyAssert = 0x06,
    BrowserCreateLogin = 0x07,
    SshLogin = 0x08,
    GitSign = 0x09,
    MtlsHandshake = 0x0A,
    ProfilePin = 0x0B,
}

impl ActionKind {
    pub const fn from_byte(b: u8) -> Result<ActionKind, Error> {
        match b {
            0x01 => Ok(ActionKind::HttpTask),
            0x02 => Ok(ActionKind::HttpOnce),
            0x03 => Ok(ActionKind::ProfileRun),
            0x04 => Ok(ActionKind::BrowserSignIn),
            0x05 => Ok(ActionKind::TotpCode),
            0x06 => Ok(ActionKind::PasskeyAssert),
            0x07 => Ok(ActionKind::BrowserCreateLogin),
            0x08 => Ok(ActionKind::SshLogin),
            0x09 => Ok(ActionKind::GitSign),
            0x0A => Ok(ActionKind::MtlsHandshake),
            0x0B => Ok(ActionKind::ProfilePin),
            _ => Err(Error::invalid()),
        }
    }

    /// Returns `true` for the 8 action kinds that require a WYSIWYS `action_digest` (§5.2).
    pub const fn requires_wysiwys(self) -> bool {
        matches!(
            self,
            ActionKind::HttpOnce
                | ActionKind::ProfileRun
                | ActionKind::TotpCode
                | ActionKind::PasskeyAssert
                | ActionKind::SshLogin
                | ActionKind::GitSign
                | ActionKind::MtlsHandshake
                | ActionKind::ProfilePin
        )
    }
}

/// Security class byte (§1.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SecurityClass {
    None = 0x00,
    ClassA = 0x01,
    ClassB = 0x02,
    ClassC = 0x03,
}

impl SecurityClass {
    pub const fn from_byte(b: u8) -> Result<SecurityClass, Error> {
        match b {
            0x00 => Ok(SecurityClass::None),
            0x01 => Ok(SecurityClass::ClassA),
            0x02 => Ok(SecurityClass::ClassB),
            0x03 => Ok(SecurityClass::ClassC),
            _ => Err(Error::invalid()),
        }
    }
}

/// Decision byte inside `AgentReleaseBody` (§5.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Decision {
    Deny = 0x00,
    Approve = 0x01,
    DenyAndPause10m = 0x02,
}

impl Decision {
    pub const fn from_byte(b: u8) -> Result<Decision, Error> {
        match b {
            0x00 => Ok(Decision::Deny),
            0x01 => Ok(Decision::Approve),
            0x02 => Ok(Decision::DenyAndPause10m),
            _ => Err(Error::invalid()),
        }
    }
}

/// Release payload kind byte (§5.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum PayloadKind {
    EmptyDeny = 0x00,
    HttpSecret = 0x01,
    BrowserLogin = 0x02,
    TotpCode = 0x03,
    PasskeyAssertion = 0x04,
    SshSignature = 0x05,
    GitSignature = 0x06,
    MtlsCertVerify = 0x07,
    ProfileSecrets = 0x08,
    ProfilePinAck = 0x09,
}

impl PayloadKind {
    pub const fn from_byte(b: u8) -> Result<PayloadKind, Error> {
        match b {
            0x00 => Ok(PayloadKind::EmptyDeny),
            0x01 => Ok(PayloadKind::HttpSecret),
            0x02 => Ok(PayloadKind::BrowserLogin),
            0x03 => Ok(PayloadKind::TotpCode),
            0x04 => Ok(PayloadKind::PasskeyAssertion),
            0x05 => Ok(PayloadKind::SshSignature),
            0x06 => Ok(PayloadKind::GitSignature),
            0x07 => Ok(PayloadKind::MtlsCertVerify),
            0x08 => Ok(PayloadKind::ProfileSecrets),
            0x09 => Ok(PayloadKind::ProfilePinAck),
            _ => Err(Error::invalid()),
        }
    }
}

/// Notice kind byte inside `AgentNoticeBody` (§5.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum NoticeKind {
    Cancel = 0x01,
    Result = 0x02,
    HumanRequired = 0x03,
}

impl NoticeKind {
    pub const fn from_byte(b: u8) -> Result<NoticeKind, Error> {
        match b {
            0x01 => Ok(NoticeKind::Cancel),
            0x02 => Ok(NoticeKind::Result),
            0x03 => Ok(NoticeKind::HumanRequired),
            _ => Err(Error::invalid()),
        }
    }
}

/// Control kind byte inside `RunnerControlBody` (§5.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ControlKind {
    AgentStop = 0x01,
    LeaseRefresh = 0x02,
    AgentUnpause = 0x03,
}

impl ControlKind {
    pub const fn from_byte(b: u8) -> Result<ControlKind, Error> {
        match b {
            0x01 => Ok(ControlKind::AgentStop),
            0x02 => Ok(ControlKind::LeaseRefresh),
            0x03 => Ok(ControlKind::AgentUnpause),
            _ => Err(Error::invalid()),
        }
    }
}

/// Signer key kind inside `RunnerControlBody` (§5.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ControlSignerKey {
    ApproverSig = 0x01,
    LeaseSig = 0x02,
}

impl ControlSignerKey {
    pub const fn from_byte(b: u8) -> Result<ControlSignerKey, Error> {
        match b {
            0x01 => Ok(ControlSignerKey::ApproverSig),
            0x02 => Ok(ControlSignerKey::LeaseSig),
            _ => Err(Error::invalid()),
        }
    }
}

/// Runner-verified summary key/value field displayed separately from untrusted agent reason (§5.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SummaryField {
    pub key: String,
    pub value: String,
}

/// Headers excluded from `WysiwysHttp` canonicalization (§5.2).
const WYSIWYS_EXCLUDED_HEADERS: &[&str] = &[
    "host",
    "authorization",
    "proxy-authorization",
    "connection",
    "keep-alive",
    "transfer-encoding",
    "te",
    "trailer",
    "upgrade",
    "accept-encoding",
    "content-length",
];

/// Computes canonical `action_digest` for `0x02 http_once` (§5.2).
pub fn wysiwys_http_digest(
    method: &str,
    host: &str,
    port: u16,
    normalized_path_and_query: &str,
    headers: &[(String, String)],
    auth_injection_header_lower: Option<&str>,
    canonical_body_bytes: &[u8],
) -> Result<[u8; 32], Error> {
    wysiwys_http_digest_in::<Active>(
        method,
        host,
        port,
        normalized_path_and_query,
        headers,
        auth_injection_header_lower,
        canonical_body_bytes,
    )
}

pub(crate) fn wysiwys_http_digest_in<B: Backend>(
    method: &str,
    host: &str,
    port: u16,
    normalized_path_and_query: &str,
    headers: &[(String, String)],
    auth_injection_header_lower: Option<&str>,
    canonical_body_bytes: &[u8],
) -> Result<[u8; 32], Error> {
    let method_upper = method.to_ascii_uppercase();
    let host_lower = host.to_ascii_lowercase();
    let auth_hdr_lower = auth_injection_header_lower.map(str::to_ascii_lowercase);
    let mut filtered: Vec<(String, String)> = headers
        .iter()
        .filter_map(|(k, v)| {
            let kl = k.to_ascii_lowercase();
            if WYSIWYS_EXCLUDED_HEADERS.contains(&kl.as_str())
                || auth_hdr_lower.as_deref() == Some(kl.as_str())
            {
                return None;
            }
            let vt = v.trim_matches(|c| c == ' ' || c == '\t').to_owned();
            Some((kl, vt))
        })
        .collect();
    filtered.sort();

    let body_hash = B::sha256(canonical_body_bytes);
    let body_len = u64::try_from(canonical_body_bytes.len()).map_err(|_| Error::invalid())?;
    let mut buf = Vec::with_capacity(256 + filtered.len() * 64);
    buf.extend_from_slice(LABEL_WYSIWYS);
    buf.push(ActionKind::HttpOnce as u8);
    lp(&mut buf, method_upper.as_bytes())?;
    lp(&mut buf, b"https")?;
    lp(&mut buf, host_lower.as_bytes())?;
    buf.extend_from_slice(&port.to_be_bytes());
    lp(&mut buf, normalized_path_and_query.as_bytes())?;
    let h_count = u16::try_from(filtered.len()).map_err(|_| Error::invalid())?;
    buf.extend_from_slice(&h_count.to_be_bytes());
    for (k, v) in &filtered {
        lp(&mut buf, k.as_bytes())?;
        lp(&mut buf, v.as_bytes())?;
    }
    buf.extend_from_slice(&body_hash);
    buf.extend_from_slice(&body_len.to_be_bytes());
    Ok(B::sha256(&buf))
}

/// Computes canonical `action_digest` for `0x03 profile_run` (§5.2).
pub fn wysiwys_profile_run_digest(
    profile_manifest_hash: &[u8; 32],
    canonical_args_json: &[u8],
    resolved_cwd_utf8: &str,
    workspace_tree_hash: &[u8; 32],
) -> Result<[u8; 32], Error> {
    let mut buf = Vec::with_capacity(128 + canonical_args_json.len() + resolved_cwd_utf8.len());
    buf.extend_from_slice(LABEL_WYSIWYS);
    buf.push(ActionKind::ProfileRun as u8);
    buf.extend_from_slice(profile_manifest_hash);
    lp(&mut buf, canonical_args_json)?;
    lp(&mut buf, resolved_cwd_utf8.as_bytes())?;
    buf.extend_from_slice(workspace_tree_hash);
    Ok(Active::sha256(&buf))
}

/// Computes canonical `action_digest` for `0x05 totp_code` (§5.2).
pub fn wysiwys_totp_digest(
    parent_request_id: &[u8; 16],
    sign_in_host: &str,
) -> Result<[u8; 32], Error> {
    let mut buf = Vec::with_capacity(64 + sign_in_host.len());
    buf.extend_from_slice(LABEL_WYSIWYS);
    buf.push(ActionKind::TotpCode as u8);
    buf.extend_from_slice(parent_request_id);
    lp(&mut buf, sign_in_host.to_ascii_lowercase().as_bytes())?;
    Ok(Active::sha256(&buf))
}

/// Computes canonical `action_digest` for `0x06 passkey_assert` (§5.2).
pub fn wysiwys_passkey_digest(
    origin_exact: &str,
    rp_id: &str,
    challenge: &[u8],
) -> Result<[u8; 32], Error> {
    let mut buf = Vec::with_capacity(64 + origin_exact.len() + rp_id.len() + challenge.len());
    buf.extend_from_slice(LABEL_WYSIWYS);
    buf.push(ActionKind::PasskeyAssert as u8);
    lp(&mut buf, origin_exact.as_bytes())?;
    lp(&mut buf, rp_id.as_bytes())?;
    lp(&mut buf, challenge)?;
    Ok(Active::sha256(&buf))
}

/// Computes canonical `action_digest` for `0x08 ssh_login` (§5.2).
pub fn wysiwys_ssh_digest(
    host_key_blob: &[u8],
    ssh_session_id: &[u8],
    username: &str,
    ssh_sig_alg: &str,
) -> Result<[u8; 32], Error> {
    let mut buf = Vec::with_capacity(
        64 + host_key_blob.len() + ssh_session_id.len() + username.len() + ssh_sig_alg.len(),
    );
    buf.extend_from_slice(LABEL_WYSIWYS);
    buf.push(ActionKind::SshLogin as u8);
    lp(&mut buf, host_key_blob)?;
    lp(&mut buf, ssh_session_id)?;
    lp(&mut buf, username.as_bytes())?;
    lp(&mut buf, ssh_sig_alg.as_bytes())?;
    Ok(Active::sha256(&buf))
}

/// Computes canonical `action_digest` for `0x09 git_sign` (`SSHSIG` namespace `"git"`, SHA-512, §5.2).
pub fn wysiwys_git_sign_digest(
    object_type: &str,
    git_object_bytes: &[u8],
) -> Result<[u8; 32], Error> {
    if object_type != "commit" && object_type != "tag" {
        return Err(Error::invalid());
    }
    let sha512 = Active::sha512(git_object_bytes);
    let mut buf = Vec::with_capacity(128);
    buf.extend_from_slice(LABEL_WYSIWYS);
    buf.push(ActionKind::GitSign as u8);
    lp(&mut buf, object_type.as_bytes())?;
    lp(&mut buf, b"git")?;
    buf.extend_from_slice(&sha512);
    Ok(Active::sha256(&buf))
}

/// Computes canonical `action_digest` for `0x0A mtls_handshake` (§5.2).
pub fn wysiwys_mtls_digest(
    peer_host: &str,
    peer_leaf_cert_der: &[u8],
    tls_sig_scheme: u16,
    tls13_transcript_hash: &[u8],
) -> Result<[u8; 32], Error> {
    let cert_hash = Active::sha256(peer_leaf_cert_der);
    let mut buf = Vec::with_capacity(96 + peer_host.len() + tls13_transcript_hash.len());
    buf.extend_from_slice(LABEL_WYSIWYS);
    buf.push(ActionKind::MtlsHandshake as u8);
    lp(&mut buf, peer_host.to_ascii_lowercase().as_bytes())?;
    buf.extend_from_slice(&cert_hash);
    buf.extend_from_slice(&tls_sig_scheme.to_be_bytes());
    lp(&mut buf, tls13_transcript_hash)?;
    Ok(Active::sha256(&buf))
}

/// Computes canonical `action_digest` for `0x0B profile_pin` (§5.2).
pub fn wysiwys_profile_pin_digest(
    profile_manifest_hash: &[u8; 32],
    prev_profile_manifest_hash: &[u8; 32],
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(LABEL_WYSIWYS.len() + 1 + 64);
    buf.extend_from_slice(LABEL_WYSIWYS);
    buf.push(ActionKind::ProfilePin as u8);
    buf.extend_from_slice(profile_manifest_hash);
    buf.extend_from_slice(prev_profile_manifest_hash);
    Active::sha256(&buf)
}

/// Unpadded `AgentRequestBody` (§5.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentRequestBody {
    pub sig_suite: SigSuite,
    pub server_origin: String,
    pub account_id: [u8; 16],
    pub runner_id: [u8; 16],
    pub agent_id: [u8; 16],
    pub connection_id: [u8; 16],
    pub request_id: [u8; 16],
    pub runner_approver_epoch: u64,
    pub action_kind: ActionKind,
    pub flags: u8,
    pub parent_request_id: [u8; 16],
    pub grant_handle: String,
    pub verified_target: String,
    pub profile_or_policy_hash: [u8; 32],
    pub action_digest: [u8; 32],
    pub summary_fields: Vec<SummaryField>,
    pub requested_duration_sec: u32,
    pub one_time_kx_suite: KxSuite,
    pub one_time_kx1_public_key: kx1::PublicKey,
    pub created_at: i64,
    pub expires_at: i64,
    pub agent_reason: String,
    pub self_reported_run_id: String,
    pub action_payload_kind: u8,
    pub action_payload_bytes: Vec<u8>,
}

impl AgentRequestBody {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        validate_server_origin(&self.server_origin)?;
        if self.runner_approver_epoch == 0
            || self.flags & !request_flags::KNOWN_MASK != 0
            || self.grant_handle.is_empty()
            || self.verified_target.is_empty()
            || self.requested_duration_sec > 3600
            || self
                .expires_at
                .checked_sub(self.created_at)
                .is_none_or(|d| d <= 0 || d > 900)
            || self.summary_fields.len() > MAX_SUMMARY_FIELDS
            || self.action_payload_bytes.len() > MAX_ACTION_PAYLOAD_BYTES
        {
            return Err(Error::invalid());
        }
        if self.action_kind.requires_wysiwys() && (self.flags & request_flags::WYSIWYS_PRESENT == 0)
        {
            return Err(Error::invalid());
        }
        if (self.flags & request_flags::PARENT_REQUEST_PRESENT == 0)
            && self.parent_request_id != [0u8; 16]
        {
            return Err(Error::invalid());
        }
        if (self.flags & request_flags::WYSIWYS_PRESENT == 0) && self.action_digest != [0u8; 32] {
            return Err(Error::invalid());
        }
        validate_printable_utf8(self.grant_handle.as_bytes(), 128)?;
        validate_printable_utf8(self.verified_target.as_bytes(), 255)?;
        validate_printable_utf8(self.agent_reason.as_bytes(), MAX_REASON_BYTES)?;
        validate_printable_utf8(self.self_reported_run_id.as_bytes(), 64)?;

        let mut summary_buf = Vec::new();
        let sc = u16::try_from(self.summary_fields.len()).map_err(|_| Error::invalid())?;
        summary_buf.extend_from_slice(&sc.to_be_bytes());
        for sf in &self.summary_fields {
            if sf.key.is_empty() {
                return Err(Error::invalid());
            }
            validate_printable_utf8(sf.key.as_bytes(), 64)?;
            validate_printable_utf8(sf.value.as_bytes(), 128)?;
            lp16(&mut summary_buf, sf.key.as_bytes())?;
            lp16(&mut summary_buf, sf.value.as_bytes())?;
        }
        if summary_buf.len() > MAX_SUMMARY_BYTES {
            return Err(Error::invalid());
        }

        let mut out = Vec::with_capacity(2_048 + self.action_payload_bytes.len());
        out.push(PROTOCOL_VERSION);
        out.push(self.sig_suite.to_wire_byte());
        lp16(&mut out, self.server_origin.as_bytes())?;
        out.extend_from_slice(&self.account_id);
        out.extend_from_slice(&self.runner_id);
        out.extend_from_slice(&self.agent_id);
        out.extend_from_slice(&self.connection_id);
        out.extend_from_slice(&self.request_id);
        out.extend_from_slice(&self.runner_approver_epoch.to_be_bytes());
        out.push(self.action_kind as u8);
        out.push(self.flags);
        out.extend_from_slice(&self.parent_request_id);
        lp16(&mut out, self.grant_handle.as_bytes())?;
        lp16(&mut out, self.verified_target.as_bytes())?;
        out.extend_from_slice(&self.profile_or_policy_hash);
        out.extend_from_slice(&self.action_digest);
        out.extend_from_slice(&summary_buf);
        out.extend_from_slice(&self.requested_duration_sec.to_be_bytes());
        out.push(self.one_time_kx_suite.to_wire_byte());
        lp(&mut out, self.one_time_kx1_public_key.as_bytes())?;
        out.extend_from_slice(&self.created_at.to_be_bytes());
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        lp16(&mut out, self.agent_reason.as_bytes())?;
        lp16(&mut out, self.self_reported_run_id.as_bytes())?;
        out.push(self.action_payload_kind);
        lp(&mut out, &self.action_payload_bytes)?;
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<AgentRequestBody, Error> {
        let mut r = Reader::new(bytes);
        if r.u8()? != PROTOCOL_VERSION {
            return Err(Error::invalid());
        }
        let sig_suite = SigSuite::from_wire_byte(r.u8()?)?;
        let server_origin = core::str::from_utf8(read_lp16(&mut r, 255)?)
            .map_err(|_| Error::invalid())?
            .to_owned();
        validate_server_origin(&server_origin)?;
        let account_id = r.array::<16>()?;
        let runner_id = r.array::<16>()?;
        let agent_id = r.array::<16>()?;
        let connection_id = r.array::<16>()?;
        let request_id = r.array::<16>()?;
        let runner_approver_epoch = r.u64()?;
        let action_kind = ActionKind::from_byte(r.u8()?)?;
        let flags = r.u8()?;
        if flags & !request_flags::KNOWN_MASK != 0 {
            return Err(Error::invalid());
        }
        let parent_request_id = r.array::<16>()?;
        let grant_handle = validate_printable_utf8(read_lp16(&mut r, 128)?, 128)?.to_owned();
        let verified_target = validate_printable_utf8(read_lp16(&mut r, 255)?, 255)?.to_owned();
        let profile_or_policy_hash = r.array::<32>()?;
        let action_digest = r.array::<32>()?;

        let sf_count = usize::from(read_u16(&mut r)?);
        if sf_count > MAX_SUMMARY_FIELDS {
            return Err(Error::invalid());
        }
        let mut summary_bytes_used = 2usize;
        let mut summary_fields = Vec::with_capacity(sf_count);
        for _ in 0..sf_count {
            let kb = read_lp16(&mut r, 64)?;
            let vb = read_lp16(&mut r, 128)?;
            summary_bytes_used = summary_bytes_used
                .checked_add(4 + kb.len() + vb.len())
                .ok_or_else(Error::invalid)?;
            if summary_bytes_used > MAX_SUMMARY_BYTES || kb.is_empty() {
                return Err(Error::invalid());
            }
            summary_fields.push(SummaryField {
                key: validate_printable_utf8(kb, 64)?.to_owned(),
                value: validate_printable_utf8(vb, 128)?.to_owned(),
            });
        }

        let requested_duration_sec = r.u32()?;
        let one_time_kx_suite = KxSuite::from_wire_byte(r.u8()?)?;
        let one_time_kx1_public_key =
            kx1::PublicKey::from_bytes(read_lp(&mut r, kx1::PUBLIC_KEY_LEN)?)?;
        let created_at = read_i64(&mut r)?;
        let expires_at = read_i64(&mut r)?;
        let agent_reason =
            validate_printable_utf8(read_lp16(&mut r, MAX_REASON_BYTES)?, MAX_REASON_BYTES)?
                .to_owned();
        let self_reported_run_id = validate_printable_utf8(read_lp16(&mut r, 64)?, 64)?.to_owned();
        let action_payload_kind = r.u8()?;
        let action_payload_bytes = read_lp(&mut r, MAX_ACTION_PAYLOAD_BYTES)?.to_vec();
        r.finish()?;

        let body = AgentRequestBody {
            sig_suite,
            server_origin,
            account_id,
            runner_id,
            agent_id,
            connection_id,
            request_id,
            runner_approver_epoch,
            action_kind,
            flags,
            parent_request_id,
            grant_handle,
            verified_target,
            profile_or_policy_hash,
            action_digest,
            summary_fields,
            requested_duration_sec,
            one_time_kx_suite,
            one_time_kx1_public_key,
            created_at,
            expires_at,
            agent_reason,
            self_reported_run_id,
            action_payload_kind,
            action_payload_bytes,
        };
        // Re-validate cross-field constraints via encode constraints check.
        if body.runner_approver_epoch == 0
            || body.grant_handle.is_empty()
            || body.verified_target.is_empty()
            || body.requested_duration_sec > 3600
            || body
                .expires_at
                .checked_sub(body.created_at)
                .is_none_or(|d| d <= 0 || d > 900)
            || (body.action_kind.requires_wysiwys()
                && (body.flags & request_flags::WYSIWYS_PRESENT == 0))
            || ((body.flags & request_flags::PARENT_REQUEST_PRESENT == 0)
                && body.parent_request_id != [0u8; 16])
            || ((body.flags & request_flags::WYSIWYS_PRESENT == 0)
                && body.action_digest != [0u8; 32])
        {
            return Err(Error::invalid());
        }
        Ok(body)
    }

    /// Signs, pads to 16,384 B, and hybrid-seals this request to every active phone in `approvers`.
    /// Returns `(HybridEnvelope, request_body_hash)`.
    pub fn seal(
        &self,
        runner_sig: &SigSigningKey,
        approvers: &ApproverSetBody,
    ) -> Result<(HybridEnvelope, [u8; 32]), Error> {
        self.seal_in::<Active>(runner_sig, approvers)
    }

    pub(crate) fn seal_in<B: Backend>(
        &self,
        runner_sig: &SigSigningKey,
        approvers: &ApproverSetBody,
    ) -> Result<(HybridEnvelope, [u8; 32]), Error> {
        if runner_sig.suite() != self.sig_suite || approvers.account_id != self.account_id {
            return Err(Error::invalid());
        }
        let body_bytes = self.encode()?;
        let body_hash = B::sha256(&body_bytes);
        let signed =
            encode_signed_envelope_in::<B>(runner_sig, sig_ctx::AGENT_REQUEST, &body_bytes)?;
        let padded = pad(&signed, REQUEST_BUCKET_SIZE)?;
        let recipients: Vec<([u8; 16], &kx1::PublicKey)> = approvers
            .active
            .iter()
            .map(|e| (e.approver_id, &e.approver_kx_pk))
            .collect();
        let env = seal_hybrid_in::<B>(
            AAD_REQUEST_BODY,
            sealed_box::context::AGENT_REQUEST_KEY,
            &self.account_id,
            &self.runner_id,
            &self.request_id,
            &padded,
            &recipients,
        )?;
        Ok((env, body_hash))
    }

    /// Opens and verifies an `AgentRequest` on an enrolled phone, returning `(body, request_body_hash)`.
    #[allow(clippy::too_many_arguments)]
    pub fn open(
        account_id: &[u8; 16],
        runner_id: &[u8; 16],
        request_id: &[u8; 16],
        approver_id: &[u8; 16],
        approver_kx_sk: &kx1::PrivateKey,
        runner_sig_pk: &SigPublicKey,
        body_ct: &[u8],
        key_box: &[u8],
    ) -> Result<(AgentRequestBody, [u8; 32]), Error> {
        Self::open_in::<Active>(
            account_id,
            runner_id,
            request_id,
            approver_id,
            approver_kx_sk,
            runner_sig_pk,
            body_ct,
            key_box,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn open_in<B: Backend>(
        account_id: &[u8; 16],
        runner_id: &[u8; 16],
        request_id: &[u8; 16],
        approver_id: &[u8; 16],
        approver_kx_sk: &kx1::PrivateKey,
        runner_sig_pk: &SigPublicKey,
        body_ct: &[u8],
        key_box: &[u8],
    ) -> Result<(AgentRequestBody, [u8; 32]), Error> {
        let padded = open_hybrid_in::<B>(
            AAD_REQUEST_BODY,
            sealed_box::context::AGENT_REQUEST_KEY,
            REQUEST_BODY_CT_LEN,
            account_id,
            runner_id,
            request_id,
            approver_id,
            approver_kx_sk,
            body_ct,
            key_box,
        )?;
        let signed = unpad(&padded, REQUEST_BUCKET_SIZE)?;
        let (outer_suite, body_bytes) =
            verify_signed_envelope_in::<B>(runner_sig_pk, sig_ctx::AGENT_REQUEST, &signed)?;
        let body = AgentRequestBody::decode(body_bytes)?;
        if outer_suite != body.sig_suite
            || &body.account_id != account_id
            || &body.runner_id != runner_id
            || &body.request_id != request_id
        {
            return Err(Error::invalid());
        }
        Ok((body, B::sha256(body_bytes)))
    }
}

/// Unpadded `AgentReleaseBody` (§5.4).
#[derive(Clone, PartialEq, Eq)]
pub struct AgentReleaseBody {
    pub sig_suite: SigSuite,
    pub request_body_hash: [u8; 32],
    pub account_id: [u8; 16],
    pub runner_id: [u8; 16],
    pub request_id: [u8; 16],
    pub approver_id: [u8; 16],
    pub approver_epoch: u64,
    pub decision: Decision,
    pub security_class: SecurityClass,
    pub item_id: [u8; 16],
    pub action_digest_bound: [u8; 32],
    pub narrowed_flags: u8,
    pub issued_at: i64,
    pub expires_at: i64,
    pub narrowed_policy_json: Vec<u8>,
    pub payload_kind: PayloadKind,
    /// Released secret or Class A signature (redacted in `Debug`).
    pub payload_bytes: Zeroizing<Vec<u8>>,
}

impl core::fmt::Debug for AgentReleaseBody {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AgentReleaseBody")
            .field("request_id", &self.request_id)
            .field("decision", &self.decision)
            .field("security_class", &self.security_class)
            .field("payload_kind", &self.payload_kind)
            .field("payload_len", &self.payload_bytes.len())
            .finish_non_exhaustive()
    }
}

fn release_aad(account_id: &[u8; 16], runner_id: &[u8; 16], request_id: &[u8; 16]) -> [u8; 48] {
    let mut aad = [0u8; 48];
    aad[0..16].copy_from_slice(account_id);
    aad[16..32].copy_from_slice(runner_id);
    aad[32..48].copy_from_slice(request_id);
    aad
}

impl AgentReleaseBody {
    pub fn validate_internal(&self) -> Result<(), Error> {
        if self.approver_epoch == 0
            || self.narrowed_flags & !release_flags::KNOWN_MASK != 0
            || self.narrowed_policy_json.len() > MAX_NARROWED_POLICY_BYTES
            || self.payload_bytes.len() > MAX_RELEASE_PAYLOAD_BYTES
        {
            return Err(Error::invalid());
        }
        match self.decision {
            Decision::Deny | Decision::DenyAndPause10m => {
                if self.security_class != SecurityClass::None
                    || self.item_id != [0u8; 16]
                    || self.action_digest_bound != [0u8; 32]
                    || self.narrowed_flags != 0
                    || self.expires_at != 0
                    || self.payload_kind != PayloadKind::EmptyDeny
                    || !self.payload_bytes.is_empty()
                    || !self.narrowed_policy_json.is_empty()
                {
                    return Err(Error::invalid());
                }
            }
            Decision::Approve => match self.security_class {
                SecurityClass::None => {
                    if self.payload_kind != PayloadKind::ProfilePinAck
                        || self.expires_at != 0
                        || !self.narrowed_policy_json.is_empty()
                    {
                        return Err(Error::invalid());
                    }
                }
                SecurityClass::ClassA => {
                    if self.expires_at != 0 || !self.narrowed_policy_json.is_empty() {
                        return Err(Error::invalid());
                    }
                }
                SecurityClass::ClassB | SecurityClass::ClassC => {
                    if self
                        .expires_at
                        .checked_sub(self.issued_at)
                        .is_none_or(|d| d <= 0 || d > 3600)
                    {
                        return Err(Error::invalid());
                    }
                }
            },
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        self.validate_internal()?;
        let mut out = Zeroizing::new(Vec::with_capacity(
            200 + self.narrowed_policy_json.len() + self.payload_bytes.len(),
        ));
        out.push(PROTOCOL_VERSION);
        out.push(self.sig_suite.to_wire_byte());
        out.extend_from_slice(&self.request_body_hash);
        out.extend_from_slice(&self.account_id);
        out.extend_from_slice(&self.runner_id);
        out.extend_from_slice(&self.request_id);
        out.extend_from_slice(&self.approver_id);
        out.extend_from_slice(&self.approver_epoch.to_be_bytes());
        out.push(self.decision as u8);
        out.push(self.security_class as u8);
        out.extend_from_slice(&self.item_id);
        out.extend_from_slice(&self.action_digest_bound);
        out.push(self.narrowed_flags);
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        lp(&mut out, &self.narrowed_policy_json)?;
        out.push(self.payload_kind as u8);
        lp(&mut out, &self.payload_bytes)?;
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<AgentReleaseBody, Error> {
        let mut r = Reader::new(bytes);
        if r.u8()? != PROTOCOL_VERSION {
            return Err(Error::invalid());
        }
        let sig_suite = SigSuite::from_wire_byte(r.u8()?)?;
        let request_body_hash = r.array::<32>()?;
        let account_id = r.array::<16>()?;
        let runner_id = r.array::<16>()?;
        let request_id = r.array::<16>()?;
        let approver_id = r.array::<16>()?;
        let approver_epoch = r.u64()?;
        let decision = Decision::from_byte(r.u8()?)?;
        let security_class = SecurityClass::from_byte(r.u8()?)?;
        let item_id = r.array::<16>()?;
        let action_digest_bound = r.array::<32>()?;
        let narrowed_flags = r.u8()?;
        let issued_at = read_i64(&mut r)?;
        let expires_at = read_i64(&mut r)?;
        let narrowed_policy_json = read_lp(&mut r, MAX_NARROWED_POLICY_BYTES)?.to_vec();
        let payload_kind = PayloadKind::from_byte(r.u8()?)?;
        let payload_bytes = Zeroizing::new(read_lp(&mut r, MAX_RELEASE_PAYLOAD_BYTES)?.to_vec());
        r.finish()?;
        let body = AgentReleaseBody {
            sig_suite,
            request_body_hash,
            account_id,
            runner_id,
            request_id,
            approver_id,
            approver_epoch,
            decision,
            security_class,
            item_id,
            action_digest_bound,
            narrowed_flags,
            issued_at,
            expires_at,
            narrowed_policy_json,
            payload_kind,
            payload_bytes,
        };
        body.validate_internal()?;
        Ok(body)
    }

    /// Signs with biometric `approver_sig`, pads to 32,768 B, and seals to the request's ephemeral
    /// `one_time_kx1_public_key`, producing an exact **34,397 B** `release_box`.
    pub fn seal(
        &self,
        approver_sig: &SigSigningKey,
        one_time_kx1_pk: &kx1::PublicKey,
    ) -> Result<Vec<u8>, Error> {
        self.seal_in::<Active>(approver_sig, one_time_kx1_pk)
    }

    pub(crate) fn seal_in<B: Backend>(
        &self,
        approver_sig: &SigSigningKey,
        one_time_kx1_pk: &kx1::PublicKey,
    ) -> Result<Vec<u8>, Error> {
        if approver_sig.suite() != self.sig_suite {
            return Err(Error::invalid());
        }
        let body_bytes = self.encode()?;
        let signed = Zeroizing::new(encode_signed_envelope_in::<B>(
            approver_sig,
            sig_ctx::AGENT_RELEASE,
            &body_bytes,
        )?);
        let padded = pad(&signed, RELEASE_BUCKET_SIZE)?;
        let aad = release_aad(&self.account_id, &self.runner_id, &self.request_id);
        let boxed = sealed_box::seal_in::<B>(
            one_time_kx1_pk,
            sealed_box::context::AGENT_RELEASE_BOX,
            &aad,
            &padded,
        )?;
        debug_assert_eq!(boxed.len(), RELEASE_BOX_LEN);
        Ok(boxed)
    }

    /// Opens and fully verifies a `34,397 B` `release_box` against the original `request`,
    /// `request_body_hash`, pinned `approvers`, and wall-clock `now` (consuming `one_time_kx1_sk`
    /// by value so it is zeroized immediately on return regardless of outcome).
    pub fn open_and_verify(
        one_time_kx1_sk: kx1::PrivateKey,
        request: &AgentRequestBody,
        request_body_hash: &[u8; 32],
        approvers: &ApproverSetBody,
        now: i64,
        release_box: &[u8],
    ) -> Result<AgentReleaseBody, Error> {
        Self::open_and_verify_in::<Active>(
            one_time_kx1_sk,
            request,
            request_body_hash,
            approvers,
            now,
            release_box,
        )
    }

    pub(crate) fn open_and_verify_in<B: Backend>(
        one_time_kx1_sk: kx1::PrivateKey,
        request: &AgentRequestBody,
        request_body_hash: &[u8; 32],
        approvers: &ApproverSetBody,
        now: i64,
        release_box: &[u8],
    ) -> Result<AgentReleaseBody, Error> {
        // Ensure ephemeral key is always dropped & zeroized at scope exit.
        let sk = one_time_kx1_sk;
        if release_box.len() != RELEASE_BOX_LEN {
            return Err(Error::invalid());
        }
        let aad = release_aad(&request.account_id, &request.runner_id, &request.request_id);
        let padded = sealed_box::open_in::<B>(
            &sk,
            sealed_box::context::AGENT_RELEASE_BOX,
            &aad,
            release_box,
        )?;
        drop(sk);

        let signed = unpad(&padded, RELEASE_BUCKET_SIZE)?;
        let (outer_suite, _sig, body_bytes) = decode_signed_envelope(&signed)?;
        let body = AgentReleaseBody::decode(body_bytes)?;
        if outer_suite != body.sig_suite {
            return Err(Error::invalid());
        }
        // Must be signed by an active phone's biometric `approver_sig_pk` (NEVER `lease_sig_pk`).
        let signer = approvers
            .find_active(&body.approver_id)
            .ok_or_else(Error::invalid)?;
        verify_signed_envelope_in::<B>(&signer.approver_sig_pk, sig_ctx::AGENT_RELEASE, &signed)?;

        // Binding & epoch checks.
        if &body.request_body_hash != request_body_hash
            || body.account_id != request.account_id
            || body.runner_id != request.runner_id
            || body.request_id != request.request_id
            || body.approver_epoch != approvers.approver_epoch
        {
            return Err(Error::invalid());
        }

        // Branched timestamp & transit-grace checks (§5.4 step 4) — overflow-safe!
        if request
            .created_at
            .checked_sub(60)
            .is_none_or(|min_iat| body.issued_at < min_iat)
            || request
                .expires_at
                .checked_add(60)
                .is_none_or(|max_iat| body.issued_at > max_iat)
            || request
                .expires_at
                .checked_add(15)
                .is_none_or(|grace_end| now > grace_end)
        {
            return Err(Error::invalid());
        }

        if body.decision == Decision::Approve {
            // WYSIWYS digest binding.
            if (request.flags & request_flags::WYSIWYS_PRESENT != 0)
                && body.action_digest_bound != request.action_digest
            {
                return Err(Error::invalid());
            }
            // Cross-field consistency matrix (§5.4 step 5).
            if (body.narrowed_flags & release_flags::RAW_CDP_GRANTED != 0)
                && (request.flags & request_flags::RAW_CDP_REQUESTED == 0
                    || request.action_kind != ActionKind::BrowserSignIn)
            {
                return Err(Error::invalid());
            }
            if matches!(
                body.security_class,
                SecurityClass::ClassB | SecurityClass::ClassC
            ) {
                if now >= body.expires_at {
                    return Err(Error::invalid());
                }
                if request.requested_duration_sec > 0
                    && body
                        .expires_at
                        .checked_sub(body.issued_at)
                        .is_none_or(|d| d <= 0 || d > i64::from(request.requested_duration_sec))
                {
                    return Err(Error::invalid());
                }
            }
            let valid_combo = matches!(
                (request.action_kind, body.security_class, body.payload_kind),
                (
                    ActionKind::HttpTask | ActionKind::HttpOnce,
                    SecurityClass::ClassB,
                    PayloadKind::HttpSecret
                ) | (
                    ActionKind::ProfileRun,
                    SecurityClass::ClassB | SecurityClass::ClassC,
                    PayloadKind::ProfileSecrets
                ) | (
                    ActionKind::BrowserSignIn | ActionKind::BrowserCreateLogin,
                    SecurityClass::ClassB,
                    PayloadKind::BrowserLogin
                ) | (
                    ActionKind::TotpCode,
                    SecurityClass::ClassB,
                    PayloadKind::TotpCode
                ) | (
                    ActionKind::PasskeyAssert,
                    SecurityClass::ClassA,
                    PayloadKind::PasskeyAssertion
                ) | (
                    ActionKind::SshLogin,
                    SecurityClass::ClassA,
                    PayloadKind::SshSignature
                ) | (
                    ActionKind::GitSign,
                    SecurityClass::ClassA,
                    PayloadKind::GitSignature
                ) | (
                    ActionKind::MtlsHandshake,
                    SecurityClass::ClassA,
                    PayloadKind::MtlsCertVerify
                ) | (
                    ActionKind::ProfilePin,
                    SecurityClass::None,
                    PayloadKind::ProfilePinAck
                )
            );
            if !valid_combo {
                return Err(Error::invalid());
            }
        }
        Ok(body)
    }
}

/// Compact ~254 B hash-chained `AuditReceiptBody` (§7.5) — NO per-receipt `sig2`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditReceiptBody {
    pub sig_suite: SigSuite,
    pub signer_role: u8, // 0x01 runner, 0x02 phone
    pub receipt_id: [u8; 16],
    pub prev_receipt_hash: [u8; 32],
    pub account_id: [u8; 16],
    pub runner_id: [u8; 16],
    pub agent_id: [u8; 16],
    pub request_id: [u8; 16],
    pub approver_id: [u8; 16],
    pub action_kind: ActionKind,
    pub security_class: SecurityClass,
    pub outcome_code: u8,
    pub calls_made: u32,
    pub writes_made: u32,
    pub bytes_uploaded: u64,
    pub bytes_downloaded: u64,
    pub started_at: i64,
    pub ended_at: i64,
    pub verified_target: String,
    pub self_reported_run_id: String,
    pub action_digest: [u8; 32],
}

impl AuditReceiptBody {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if !matches!(self.signer_role, 0x01 | 0x02) || self.ended_at < self.started_at {
            return Err(Error::invalid());
        }
        validate_printable_utf8(self.verified_target.as_bytes(), 255)?;
        validate_printable_utf8(self.self_reported_run_id.as_bytes(), 64)?;
        let mut out = Vec::with_capacity(260);
        out.push(PROTOCOL_VERSION);
        out.push(self.sig_suite.to_wire_byte());
        out.push(self.signer_role);
        out.extend_from_slice(&self.receipt_id);
        out.extend_from_slice(&self.prev_receipt_hash);
        out.extend_from_slice(&self.account_id);
        out.extend_from_slice(&self.runner_id);
        out.extend_from_slice(&self.agent_id);
        out.extend_from_slice(&self.request_id);
        out.extend_from_slice(&self.approver_id);
        out.push(self.action_kind as u8);
        out.push(self.security_class as u8);
        out.push(self.outcome_code);
        out.extend_from_slice(&self.calls_made.to_be_bytes());
        out.extend_from_slice(&self.writes_made.to_be_bytes());
        out.extend_from_slice(&self.bytes_uploaded.to_be_bytes());
        out.extend_from_slice(&self.bytes_downloaded.to_be_bytes());
        out.extend_from_slice(&self.started_at.to_be_bytes());
        out.extend_from_slice(&self.ended_at.to_be_bytes());
        lp16(&mut out, self.verified_target.as_bytes())?;
        lp16(&mut out, self.self_reported_run_id.as_bytes())?;
        out.extend_from_slice(&self.action_digest);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<AuditReceiptBody, Error> {
        let mut r = Reader::new(bytes);
        if r.u8()? != PROTOCOL_VERSION {
            return Err(Error::invalid());
        }
        let sig_suite = SigSuite::from_wire_byte(r.u8()?)?;
        let signer_role = r.u8()?;
        if !matches!(signer_role, 0x01 | 0x02) {
            return Err(Error::invalid());
        }
        let receipt_id = r.array::<16>()?;
        let prev_receipt_hash = r.array::<32>()?;
        let account_id = r.array::<16>()?;
        let runner_id = r.array::<16>()?;
        let agent_id = r.array::<16>()?;
        let request_id = r.array::<16>()?;
        let approver_id = r.array::<16>()?;
        let action_kind = ActionKind::from_byte(r.u8()?)?;
        let security_class = SecurityClass::from_byte(r.u8()?)?;
        let outcome_code = r.u8()?;
        let calls_made = r.u32()?;
        let writes_made = r.u32()?;
        let bytes_uploaded = r.u64()?;
        let bytes_downloaded = r.u64()?;
        let started_at = read_i64(&mut r)?;
        let ended_at = read_i64(&mut r)?;
        if ended_at < started_at {
            return Err(Error::invalid());
        }
        let verified_target = validate_printable_utf8(read_lp16(&mut r, 255)?, 255)?.to_owned();
        let self_reported_run_id = validate_printable_utf8(read_lp16(&mut r, 64)?, 64)?.to_owned();
        let action_digest = r.array::<32>()?;
        r.finish()?;
        Ok(AuditReceiptBody {
            sig_suite,
            signer_role,
            receipt_id,
            prev_receipt_hash,
            account_id,
            runner_id,
            agent_id,
            request_id,
            approver_id,
            action_kind,
            security_class,
            outcome_code,
            calls_made,
            writes_made,
            bytes_uploaded,
            bytes_downloaded,
            started_at,
            ended_at,
            verified_target,
            self_reported_run_id,
            action_digest,
        })
    }

    /// Hash-chain link digest: `SHA-256("klavidor/v1/agent-receipt-chain" ‖ AuditReceiptBody)`.
    pub fn receipt_hash(&self) -> Result<[u8; 32], Error> {
        let encoded = self.encode()?;
        let mut buf = Vec::with_capacity(LABEL_RECEIPT_CHAIN.len() + encoded.len());
        buf.extend_from_slice(LABEL_RECEIPT_CHAIN);
        buf.extend_from_slice(&encoded);
        Ok(Active::sha256(&buf))
    }
}

/// Checkpoint-signs a batch of chained receipts with ONE `approver_sig` (`"agent-receipt-batch"`).
pub fn sign_receipt_batch(
    approver_sig: &SigSigningKey,
    receipts: &[AuditReceiptBody],
) -> Result<Vec<u8>, Error> {
    sign_receipt_batch_in::<Active>(approver_sig, receipts)
}

pub(crate) fn sign_receipt_batch_in<B: Backend>(
    approver_sig: &SigSigningKey,
    receipts: &[AuditReceiptBody],
) -> Result<Vec<u8>, Error> {
    if receipts.is_empty() {
        return Err(Error::invalid());
    }
    let mut batch_bytes = Vec::new();
    batch_bytes.push(PROTOCOL_VERSION);
    let count = u16::try_from(receipts.len()).map_err(|_| Error::invalid())?;
    batch_bytes.extend_from_slice(&count.to_be_bytes());
    let mut prev_hash: Option<[u8; 32]> = None;
    for r in receipts {
        if let Some(expected) = prev_hash
            && r.prev_receipt_hash != expected
        {
            return Err(Error::invalid());
        }
        let enc = r.encode()?;
        lp(&mut batch_bytes, &enc)?;
        prev_hash = Some(r.receipt_hash()?);
    }
    encode_signed_envelope_in::<B>(approver_sig, sig_ctx::AGENT_RECEIPT_BATCH, &batch_bytes)
}

/// Verifies a checkpoint-signed `agent-receipt-batch` and its internal hash chain.
pub fn verify_receipt_batch(
    approver_sig_pk: &SigPublicKey,
    signed_batch: &[u8],
) -> Result<Vec<AuditReceiptBody>, Error> {
    let (_suite, body_bytes) = verify_signed_envelope_in::<Active>(
        approver_sig_pk,
        sig_ctx::AGENT_RECEIPT_BATCH,
        signed_batch,
    )?;
    let mut r = Reader::new(body_bytes);
    if r.u8()? != PROTOCOL_VERSION {
        return Err(Error::invalid());
    }
    let count = usize::from(read_u16(&mut r)?);
    if count == 0 {
        return Err(Error::invalid());
    }
    let mut out = Vec::with_capacity(count);
    let mut prev_hash: Option<[u8; 32]> = None;
    for _ in 0..count {
        let item_bytes = read_lp(&mut r, 4_096)?;
        let item = AuditReceiptBody::decode(item_bytes)?;
        if let Some(expected) = prev_hash
            && item.prev_receipt_hash != expected
        {
            return Err(Error::invalid());
        }
        prev_hash = Some(item.receipt_hash()?);
        out.push(item);
    }
    r.finish()?;
    Ok(out)
}

/// Runner → Phone `AgentNoticeBody` (`Cancel`, `Result` + single-sig receipt, `HumanRequired`, §5.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentNoticeBody {
    pub sig_suite: SigSuite,
    pub account_id: [u8; 16],
    pub runner_id: [u8; 16],
    pub agent_id: [u8; 16],
    pub request_id: [u8; 16],
    pub notice_kind: NoticeKind,
    pub issued_at: i64,
    pub audit_receipt_bytes: Vec<u8>,
    pub extra_payload_bytes: Vec<u8>,
}

impl AgentNoticeBody {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.audit_receipt_bytes.len() > 2_048
            || self.extra_payload_bytes.len() > MAX_NOTICE_EXTRA_BYTES
        {
            return Err(Error::invalid());
        }
        let mut out = Vec::with_capacity(
            128 + self.audit_receipt_bytes.len() + self.extra_payload_bytes.len(),
        );
        out.push(PROTOCOL_VERSION);
        out.push(self.sig_suite.to_wire_byte());
        out.extend_from_slice(&self.account_id);
        out.extend_from_slice(&self.runner_id);
        out.extend_from_slice(&self.agent_id);
        out.extend_from_slice(&self.request_id);
        out.push(self.notice_kind as u8);
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        lp(&mut out, &self.audit_receipt_bytes)?;
        lp(&mut out, &self.extra_payload_bytes)?;
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<AgentNoticeBody, Error> {
        let mut r = Reader::new(bytes);
        if r.u8()? != PROTOCOL_VERSION {
            return Err(Error::invalid());
        }
        let sig_suite = SigSuite::from_wire_byte(r.u8()?)?;
        let account_id = r.array::<16>()?;
        let runner_id = r.array::<16>()?;
        let agent_id = r.array::<16>()?;
        let request_id = r.array::<16>()?;
        let notice_kind = NoticeKind::from_byte(r.u8()?)?;
        let issued_at = read_i64(&mut r)?;
        let audit_receipt_bytes = read_lp(&mut r, 2_048)?.to_vec();
        let extra_payload_bytes = read_lp(&mut r, MAX_NOTICE_EXTRA_BYTES)?.to_vec();
        r.finish()?;
        Ok(AgentNoticeBody {
            sig_suite,
            account_id,
            runner_id,
            agent_id,
            request_id,
            notice_kind,
            issued_at,
            audit_receipt_bytes,
            extra_payload_bytes,
        })
    }

    /// Signs once by `runner_sig`, pads to 16,384 B, and hybrid-seals to all active enrolled phones.
    pub fn seal(
        &self,
        runner_sig: &SigSigningKey,
        approvers: &ApproverSetBody,
    ) -> Result<HybridEnvelope, Error> {
        self.seal_in::<Active>(runner_sig, approvers)
    }

    pub(crate) fn seal_in<B: Backend>(
        &self,
        runner_sig: &SigSigningKey,
        approvers: &ApproverSetBody,
    ) -> Result<HybridEnvelope, Error> {
        if runner_sig.suite() != self.sig_suite || approvers.account_id != self.account_id {
            return Err(Error::invalid());
        }
        let body = self.encode()?;
        let signed = encode_signed_envelope_in::<B>(runner_sig, sig_ctx::AGENT_NOTICE, &body)?;
        let padded = pad(&signed, NOTICE_BUCKET_SIZE)?;
        let recipients: Vec<([u8; 16], &kx1::PublicKey)> = approvers
            .active
            .iter()
            .map(|e| (e.approver_id, &e.approver_kx_pk))
            .collect();
        seal_hybrid_in::<B>(
            AAD_NOTICE_BODY,
            sealed_box::context::AGENT_NOTICE_KEY,
            &self.account_id,
            &self.runner_id,
            &self.request_id,
            &padded,
            &recipients,
        )
    }

    /// Opens and verifies a `16,412 B` `AgentNotice` on an enrolled phone.
    #[allow(clippy::too_many_arguments)]
    pub fn open(
        account_id: &[u8; 16],
        runner_id: &[u8; 16],
        request_id: &[u8; 16],
        approver_id: &[u8; 16],
        approver_kx_sk: &kx1::PrivateKey,
        runner_sig_pk: &SigPublicKey,
        body_ct: &[u8],
        key_box: &[u8],
    ) -> Result<AgentNoticeBody, Error> {
        Self::open_in::<Active>(
            account_id,
            runner_id,
            request_id,
            approver_id,
            approver_kx_sk,
            runner_sig_pk,
            body_ct,
            key_box,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn open_in<B: Backend>(
        account_id: &[u8; 16],
        runner_id: &[u8; 16],
        request_id: &[u8; 16],
        approver_id: &[u8; 16],
        approver_kx_sk: &kx1::PrivateKey,
        runner_sig_pk: &SigPublicKey,
        body_ct: &[u8],
        key_box: &[u8],
    ) -> Result<AgentNoticeBody, Error> {
        let padded = open_hybrid_in::<B>(
            AAD_NOTICE_BODY,
            sealed_box::context::AGENT_NOTICE_KEY,
            NOTICE_BODY_CT_LEN,
            account_id,
            runner_id,
            request_id,
            approver_id,
            approver_kx_sk,
            body_ct,
            key_box,
        )?;
        let signed = unpad(&padded, NOTICE_BUCKET_SIZE)?;
        let (outer_suite, body_bytes) =
            verify_signed_envelope_in::<B>(runner_sig_pk, sig_ctx::AGENT_NOTICE, &signed)?;
        let body = AgentNoticeBody::decode(body_bytes)?;
        if outer_suite != body.sig_suite
            || &body.account_id != account_id
            || &body.runner_id != runner_id
            || &body.request_id != request_id
        {
            return Err(Error::invalid());
        }
        Ok(body)
    }
}

/// Phone → Runner `RunnerControlBody` (`AgentStop`, `LeaseRefresh`, `AgentUnpause`, §5.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunnerControlBody {
    pub sig_suite: SigSuite,
    pub account_id: [u8; 16],
    pub runner_id: [u8; 16],
    pub approver_id: [u8; 16],
    pub approver_epoch: u64,
    pub control_id: [u8; 16],
    pub control_kind: ControlKind,
    pub signer_key_kind: ControlSignerKey,
    pub target_scope: u8, // 0x00 all_runner, 0x01 specific_agent, 0x02 specific_request
    pub target_id: [u8; 16],
    pub reason_code: u8,
    pub issued_at: i64,
}

fn control_aad(account_id: &[u8; 16], runner_id: &[u8; 16], control_id: &[u8; 16]) -> [u8; 48] {
    let mut aad = [0u8; 48];
    aad[0..16].copy_from_slice(account_id);
    aad[16..32].copy_from_slice(runner_id);
    aad[32..48].copy_from_slice(control_id);
    aad
}

impl RunnerControlBody {
    fn signing_context(&self) -> Result<&'static str, Error> {
        match (self.control_kind, self.signer_key_kind) {
            (
                ControlKind::AgentStop | ControlKind::LeaseRefresh,
                ControlSignerKey::LeaseSig | ControlSignerKey::ApproverSig,
            ) => Ok(sig_ctx::AGENT_CONTROL_LEASE),
            // `AgentUnpause` MUST ONLY be signed by biometric `approver_sig`!
            (ControlKind::AgentUnpause, ControlSignerKey::ApproverSig) => {
                Ok(sig_ctx::AGENT_CONTROL_ADMIN)
            }
            (ControlKind::AgentUnpause, ControlSignerKey::LeaseSig) => Err(Error::invalid()),
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let _ = self.signing_context()?;
        if self.approver_epoch == 0
            || self.target_scope > 0x02
            || self.reason_code > 0x03
            || (self.target_scope == 0x00 && self.target_id != [0u8; 16])
        {
            return Err(Error::invalid());
        }
        let mut out = Vec::with_capacity(110);
        out.push(PROTOCOL_VERSION);
        out.push(self.sig_suite.to_wire_byte());
        out.extend_from_slice(&self.account_id);
        out.extend_from_slice(&self.runner_id);
        out.extend_from_slice(&self.approver_id);
        out.extend_from_slice(&self.approver_epoch.to_be_bytes());
        out.extend_from_slice(&self.control_id);
        out.push(self.control_kind as u8);
        out.push(self.signer_key_kind as u8);
        out.push(self.target_scope);
        out.extend_from_slice(&self.target_id);
        out.push(self.reason_code);
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<RunnerControlBody, Error> {
        let mut r = Reader::new(bytes);
        if r.u8()? != PROTOCOL_VERSION {
            return Err(Error::invalid());
        }
        let sig_suite = SigSuite::from_wire_byte(r.u8()?)?;
        let account_id = r.array::<16>()?;
        let runner_id = r.array::<16>()?;
        let approver_id = r.array::<16>()?;
        let approver_epoch = r.u64()?;
        let control_id = r.array::<16>()?;
        let control_kind = ControlKind::from_byte(r.u8()?)?;
        let signer_key_kind = ControlSignerKey::from_byte(r.u8()?)?;
        let target_scope = r.u8()?;
        let target_id = r.array::<16>()?;
        let reason_code = r.u8()?;
        let issued_at = read_i64(&mut r)?;
        r.finish()?;
        let body = RunnerControlBody {
            sig_suite,
            account_id,
            runner_id,
            approver_id,
            approver_epoch,
            control_id,
            control_kind,
            signer_key_kind,
            target_scope,
            target_id,
            reason_code,
            issued_at,
        };
        let _ = body.signing_context()?;
        if body.approver_epoch == 0
            || body.target_scope > 0x02
            || body.reason_code > 0x03
            || (body.target_scope == 0x00 && body.target_id != [0u8; 16])
        {
            return Err(Error::invalid());
        }
        Ok(body)
    }

    /// Signs, pads to 8,192 B, and seals to `runner_kx_pk` → exact **9,821 B** box.
    pub fn seal(
        &self,
        signing_key: &SigSigningKey,
        runner_kx_pk: &kx1::PublicKey,
    ) -> Result<Vec<u8>, Error> {
        self.seal_in::<Active>(signing_key, runner_kx_pk)
    }

    pub(crate) fn seal_in<B: Backend>(
        &self,
        signing_key: &SigSigningKey,
        runner_kx_pk: &kx1::PublicKey,
    ) -> Result<Vec<u8>, Error> {
        if signing_key.suite() != self.sig_suite {
            return Err(Error::invalid());
        }
        let ctx = self.signing_context()?;
        let body = self.encode()?;
        let signed = encode_signed_envelope_in::<B>(signing_key, ctx, &body)?;
        let padded = pad(&signed, CONTROL_BUCKET_SIZE)?;
        let aad = control_aad(&self.account_id, &self.runner_id, &self.control_id);
        let boxed = sealed_box::seal_in::<B>(
            runner_kx_pk,
            sealed_box::context::AGENT_CONTROL_BOX,
            &aad,
            &padded,
        )?;
        debug_assert_eq!(boxed.len(), CONTROL_BOX_LEN);
        Ok(boxed)
    }

    /// Opens and verifies a `9,821 B` `RunnerControl` box, enforcing key-role separation,
    /// `±300s` clock window, and monotonic `issued_at >= last_control_ts`.
    #[allow(clippy::too_many_arguments)]
    pub fn open_and_verify(
        runner_kx_sk: &kx1::PrivateKey,
        approvers: &ApproverSetBody,
        runner_id: &[u8; 16],
        control_id: &[u8; 16],
        now: i64,
        last_control_ts: Option<i64>,
        control_box: &[u8],
    ) -> Result<RunnerControlBody, Error> {
        Self::open_and_verify_in::<Active>(
            runner_kx_sk,
            approvers,
            runner_id,
            control_id,
            now,
            last_control_ts,
            control_box,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn open_and_verify_in<B: Backend>(
        runner_kx_sk: &kx1::PrivateKey,
        approvers: &ApproverSetBody,
        runner_id: &[u8; 16],
        control_id: &[u8; 16],
        now: i64,
        last_control_ts: Option<i64>,
        control_box: &[u8],
    ) -> Result<RunnerControlBody, Error> {
        if control_box.len() != CONTROL_BOX_LEN {
            return Err(Error::invalid());
        }
        let aad = control_aad(&approvers.account_id, runner_id, control_id);
        let padded = sealed_box::open_in::<B>(
            runner_kx_sk,
            sealed_box::context::AGENT_CONTROL_BOX,
            &aad,
            control_box,
        )?;
        let signed = unpad(&padded, CONTROL_BUCKET_SIZE)?;
        let (outer_suite, _sig, body_bytes) = decode_signed_envelope(&signed)?;
        let body = RunnerControlBody::decode(body_bytes)?;
        if outer_suite != body.sig_suite
            || body.account_id != approvers.account_id
            || &body.runner_id != runner_id
            || &body.control_id != control_id
            || body.approver_epoch != approvers.approver_epoch
        {
            return Err(Error::invalid());
        }
        if body.issued_at.abs_diff(now) > 300 {
            return Err(Error::invalid());
        }
        if let Some(prev) = last_control_ts
            && body.issued_at < prev
        {
            return Err(Error::invalid());
        }
        let signer = approvers
            .find_active(&body.approver_id)
            .ok_or_else(Error::invalid)?;
        let ctx = body.signing_context()?;
        let pk = match body.signer_key_kind {
            ControlSignerKey::ApproverSig => &signer.approver_sig_pk,
            ControlSignerKey::LeaseSig => &signer.lease_sig_pk,
        };
        verify_signed_envelope_in::<B>(pk, ctx, &signed)?;
        Ok(body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        agent1::{KEY_BOX_LEN, approver::ApproverEntry},
        sig2,
    };

    fn fixture() -> (
        ApproverSetBody,
        SigSigningKey,
        SigSigningKey,
        kx1::PrivateKey,
        SigSigningKey,
        kx1::PrivateKey,
    ) {
        let p_sk = SigSigningKey::Sig2(sig2::SigningKey::from_bytes(&[10u8; 64]));
        let l_sk = SigSigningKey::Sig2(sig2::SigningKey::from_bytes(&[11u8; 64]));
        let p_kx = kx1::PrivateKey::from_bytes(&[12u8; 96]);
        let r_sk = SigSigningKey::Sig2(sig2::SigningKey::from_bytes(&[13u8; 64]));
        let r_kx = kx1::PrivateKey::from_bytes(&[14u8; 96]);
        let entry = ApproverEntry {
            approver_id: [0xA1u8; 16],
            device_id: [0xA2u8; 16],
            sig_suite: SigSuite::Sig2,
            approver_sig_pk: p_sk.public_key().expect("pk"),
            lease_sig_pk: l_sk.public_key().expect("lpk"),
            kx_suite: KxSuite::Kx1,
            approver_kx_pk: p_kx.public_key().expect("pkx"),
            device_label: "Phone".to_owned(),
            enrolled_at: 1_800_000_000,
        };
        let aset = ApproverSetBody {
            sig_suite: SigSuite::Sig2,
            account_id: [0x01u8; 16],
            account_key_version: 1,
            approver_epoch: 1,
            prev_approver_set_hash: [0u8; 32],
            signer_approver_id: entry.approver_id,
            active: vec![entry],
            revoked: vec![],
            issued_at: 1_800_000_000,
        };
        (aset, p_sk, l_sk, p_kx, r_sk, r_kx)
    }

    #[test]
    fn request_release_approve_and_deny_have_identical_exact_sizes() {
        let (aset, p_sk, l_sk, p_kx, r_sk, _r_kx) = fixture();
        let runner_pk = r_sk.public_key().expect("r pk");
        let ot_sk = kx1::PrivateKey::from_bytes(&[77u8; 96]);
        let ot_pk = ot_sk.public_key().expect("ot pk");

        let digest = wysiwys_http_digest(
            "POST",
            "api.stripe.com",
            443,
            "/v1/refunds",
            &[(
                "Content-Type".into(),
                "application/x-www-form-urlencoded".into(),
            )],
            Some("authorization"),
            b"amount=4200&charge=ch_123",
        )
        .expect("digest");

        let req = AgentRequestBody {
            sig_suite: SigSuite::Sig2,
            server_origin: "https://klavidor.example".to_owned(),
            account_id: aset.account_id,
            runner_id: [0x02u8; 16],
            agent_id: [0x03u8; 16],
            connection_id: [0x04u8; 16],
            request_id: [0x05u8; 16],
            runner_approver_epoch: 1,
            action_kind: ActionKind::HttpOnce,
            flags: request_flags::SANDBOX_VERIFIED | request_flags::WYSIWYS_PRESENT,
            parent_request_id: [0u8; 16],
            grant_handle: "stripe-billing".to_owned(),
            verified_target: "api.stripe.com".to_owned(),
            profile_or_policy_hash: [0u8; 32],
            action_digest: digest,
            summary_fields: vec![
                SummaryField {
                    key: "method".into(),
                    value: "POST".into(),
                },
                SummaryField {
                    key: "amount".into(),
                    value: "4200".into(),
                },
            ],
            requested_duration_sec: 0,
            one_time_kx_suite: KxSuite::Kx1,
            one_time_kx1_public_key: ot_pk.clone(),
            created_at: 1_800_000_000,
            expires_at: 1_800_000_300,
            agent_reason: "Refund duplicate charge #4821".to_owned(),
            self_reported_run_id: "run-1".to_owned(),
            action_payload_kind: 0,
            action_payload_bytes: vec![],
        };

        let (henv, req_hash) = req.seal(&r_sk, &aset).expect("seal req");
        assert_eq!(henv.body_ct.len(), REQUEST_BODY_CT_LEN);
        assert_eq!(henv.key_boxes[0].key_box.len(), KEY_BOX_LEN);

        let (opened_req, opened_hash) = AgentRequestBody::open(
            &req.account_id,
            &req.runner_id,
            &req.request_id,
            &aset.active[0].approver_id,
            &p_kx,
            &runner_pk,
            &henv.body_ct,
            &henv.key_boxes[0].key_box,
        )
        .expect("open req");
        assert_eq!(opened_req, req);
        assert_eq!(opened_hash, req_hash);

        // Approve release (Class B)
        let rel_approve = AgentReleaseBody {
            sig_suite: SigSuite::Sig2,
            request_body_hash: req_hash,
            account_id: req.account_id,
            runner_id: req.runner_id,
            request_id: req.request_id,
            approver_id: aset.active[0].approver_id,
            approver_epoch: 1,
            decision: Decision::Approve,
            security_class: SecurityClass::ClassB,
            item_id: [0x99u8; 16],
            action_digest_bound: digest,
            narrowed_flags: release_flags::WIPE_ON_LOCK,
            issued_at: 1_800_000_020,
            expires_at: 1_800_000_320,
            narrowed_policy_json: br#"{"hosts":["api.stripe.com"]}"#.to_vec(),
            payload_kind: PayloadKind::HttpSecret,
            payload_bytes: Zeroizing::new(b"sk_live_canary_secret".to_vec()),
        };
        let box_approve = rel_approve.seal(&p_sk, &ot_pk).expect("seal approve");
        assert_eq!(box_approve.len(), RELEASE_BOX_LEN);

        // Deny release MUST produce identical 34,397 B length
        let rel_deny = AgentReleaseBody {
            sig_suite: SigSuite::Sig2,
            request_body_hash: req_hash,
            account_id: req.account_id,
            runner_id: req.runner_id,
            request_id: req.request_id,
            approver_id: aset.active[0].approver_id,
            approver_epoch: 1,
            decision: Decision::Deny,
            security_class: SecurityClass::None,
            item_id: [0u8; 16],
            action_digest_bound: [0u8; 32],
            narrowed_flags: 0,
            issued_at: 1_800_000_020,
            expires_at: 0,
            narrowed_policy_json: vec![],
            payload_kind: PayloadKind::EmptyDeny,
            payload_bytes: Zeroizing::new(vec![]),
        };
        let box_deny = rel_deny.seal(&p_sk, &ot_pk).expect("seal deny");
        assert_eq!(box_deny.len(), RELEASE_BOX_LEN);

        // Signing AgentRelease with lease_sig MUST fail verification!
        let bad_box = rel_approve.seal(&l_sk, &ot_pk).expect("seal with lease");
        assert!(
            AgentReleaseBody::open_and_verify(
                ot_sk.clone(),
                &req,
                &req_hash,
                &aset,
                1_800_000_025,
                &bad_box,
            )
            .is_err()
        );

        // Valid approve opens cleanly; valid deny opens cleanly (expires_at == 0 works!).
        let opened_app = AgentReleaseBody::open_and_verify(
            ot_sk.clone(),
            &req,
            &req_hash,
            &aset,
            1_800_000_025,
            &box_approve,
        )
        .expect("open approve");
        assert_eq!(
            opened_app.payload_bytes.as_slice(),
            b"sk_live_canary_secret"
        );

        let opened_den = AgentReleaseBody::open_and_verify(
            ot_sk,
            &req,
            &req_hash,
            &aset,
            1_800_000_025,
            &box_deny,
        )
        .expect("open deny");
        assert_eq!(opened_den.decision, Decision::Deny);
    }

    #[test]
    fn control_enforces_lease_sig_restriction_and_notice_receipt_fits_single_sig() {
        let (aset, p_sk, l_sk, p_kx, r_sk, r_kx) = fixture();
        let runner_kx_pk = r_kx.public_key().expect("rkx");
        let runner_pk = r_sk.public_key().expect("rpk");

        // LeaseRefresh signed by lease_sig succeeds.
        let ctrl_lease = RunnerControlBody {
            sig_suite: SigSuite::Sig2,
            account_id: aset.account_id,
            runner_id: [0x02u8; 16],
            approver_id: aset.active[0].approver_id,
            approver_epoch: 1,
            control_id: [0x51u8; 16],
            control_kind: ControlKind::LeaseRefresh,
            signer_key_kind: ControlSignerKey::LeaseSig,
            target_scope: 0,
            target_id: [0u8; 16],
            reason_code: 0,
            issued_at: 1_800_000_100,
        };
        let cbox = ctrl_lease.seal(&l_sk, &runner_kx_pk).expect("seal ctrl");
        assert_eq!(cbox.len(), CONTROL_BOX_LEN);
        let opened = RunnerControlBody::open_and_verify(
            &r_kx,
            &aset,
            &ctrl_lease.runner_id,
            &ctrl_lease.control_id,
            1_800_000_110,
            None,
            &cbox,
        )
        .expect("open ctrl");
        assert_eq!(opened, ctrl_lease);

        // AgentUnpause MUST reject lease_sig!
        let bad_unpause = RunnerControlBody {
            control_kind: ControlKind::AgentUnpause,
            signer_key_kind: ControlSignerKey::LeaseSig,
            ..ctrl_lease.clone()
        };
        assert!(bad_unpause.seal(&l_sk, &runner_kx_pk).is_err());

        // AgentUnpause signed by biometric approver_sig succeeds and has identical 9,821 B size.
        let ok_unpause = RunnerControlBody {
            control_id: [0x52u8; 16],
            control_kind: ControlKind::AgentUnpause,
            signer_key_kind: ControlSignerKey::ApproverSig,
            issued_at: 1_800_000_120,
            ..ctrl_lease
        };
        let ubox = ok_unpause.seal(&p_sk, &runner_kx_pk).expect("seal unpause");
        assert_eq!(ubox.len(), CONTROL_BOX_LEN);
        assert_eq!(
            RunnerControlBody::open_and_verify(
                &r_kx,
                &aset,
                &ok_unpause.runner_id,
                &ok_unpause.control_id,
                1_800_000_125,
                Some(1_800_000_100),
                &ubox,
            )
            .expect("open unpause"),
            ok_unpause
        );

        // AgentNotice(Result) with embedded AuditReceiptBody fits cleanly in 16,412 B!
        let receipt = AuditReceiptBody {
            sig_suite: SigSuite::Sig2,
            signer_role: 0x01,
            receipt_id: [0x61u8; 16],
            prev_receipt_hash: [0u8; 32],
            account_id: aset.account_id,
            runner_id: [0x02u8; 16],
            agent_id: [0x03u8; 16],
            request_id: [0x05u8; 16],
            approver_id: aset.active[0].approver_id,
            action_kind: ActionKind::HttpOnce,
            security_class: SecurityClass::ClassB,
            outcome_code: 0x01,
            calls_made: 1,
            writes_made: 1,
            bytes_uploaded: 256,
            bytes_downloaded: 512,
            started_at: 1_800_000_020,
            ended_at: 1_800_000_022,
            verified_target: "api.stripe.com".to_owned(),
            self_reported_run_id: "run-1".to_owned(),
            action_digest: [0x77u8; 32],
        };
        let notice = AgentNoticeBody {
            sig_suite: SigSuite::Sig2,
            account_id: aset.account_id,
            runner_id: [0x02u8; 16],
            agent_id: [0x03u8; 16],
            request_id: [0x05u8; 16],
            notice_kind: NoticeKind::Result,
            issued_at: 1_800_000_023,
            audit_receipt_bytes: receipt.encode().expect("enc receipt"),
            extra_payload_bytes: vec![],
        };
        let nenv = notice.seal(&r_sk, &aset).expect("seal notice");
        assert_eq!(nenv.body_ct.len(), NOTICE_BODY_CT_LEN);
        let opened_notice = AgentNoticeBody::open(
            &notice.account_id,
            &notice.runner_id,
            &notice.request_id,
            &aset.active[0].approver_id,
            &p_kx,
            &runner_pk,
            &nenv.body_ct,
            &nenv.key_boxes[0].key_box,
        )
        .expect("open notice");
        assert_eq!(opened_notice, notice);

        // Checkpoint-signed batch of 2 chained receipts.
        let receipt2 = AuditReceiptBody {
            receipt_id: [0x62u8; 16],
            prev_receipt_hash: receipt.receipt_hash().expect("rh1"),
            ..receipt.clone()
        };
        let signed_batch =
            sign_receipt_batch(&p_sk, &[receipt.clone(), receipt2.clone()]).expect("batch");
        let verified_batch =
            verify_receipt_batch(&aset.active[0].approver_sig_pk, &signed_batch).expect("vbatch");
        assert_eq!(verified_batch, vec![receipt, receipt2]);
    }

    #[test]
    fn parity_hardening_rejects_expired_release_missing_wysiwys_and_dirty_denies() {
        let (aset, p_sk, _l_sk, _p_kx, r_sk, _r_kx) = fixture();
        let ot_sk = kx1::PrivateKey::from_bytes(&[79u8; 96]);
        let ot_pk = ot_sk.public_key().expect("ot pk");

        // Case-insensitive auth_injection_header_lower matches Dart parity.
        let d_lower = wysiwys_http_digest(
            "POST",
            "api.stripe.com",
            443,
            "/v1/refunds",
            &[("X-Api-Key".into(), "secret".into())],
            Some("x-api-key"),
            b"x=1",
        )
        .expect("lower");
        let d_mixed = wysiwys_http_digest(
            "POST",
            "api.stripe.com",
            443,
            "/v1/refunds",
            &[("X-Api-Key".into(), "secret".into())],
            Some("X-Api-Key"),
            b"x=1",
        )
        .expect("mixed");
        assert_eq!(d_lower, d_mixed);

        // Mandatory WYSIWYS_PRESENT on all 8 WYSIWYS action kinds.
        let mut req = AgentRequestBody {
            sig_suite: SigSuite::Sig2,
            server_origin: "https://klavidor.example".to_owned(),
            account_id: aset.account_id,
            runner_id: [0x02u8; 16],
            agent_id: [0x03u8; 16],
            connection_id: [0x04u8; 16],
            request_id: [0x05u8; 16],
            runner_approver_epoch: 1,
            action_kind: ActionKind::HttpOnce,
            flags: request_flags::SANDBOX_VERIFIED,
            parent_request_id: [0u8; 16],
            grant_handle: "stripe".to_owned(),
            verified_target: "api.stripe.com".to_owned(),
            profile_or_policy_hash: [0u8; 32],
            action_digest: [0u8; 32],
            summary_fields: vec![],
            requested_duration_sec: 60,
            one_time_kx_suite: KxSuite::Kx1,
            one_time_kx1_public_key: ot_pk.clone(),
            created_at: 1_800_000_000,
            expires_at: 1_800_000_300,
            agent_reason: "test".to_owned(),
            self_reported_run_id: String::new(),
            action_payload_kind: 0,
            action_payload_bytes: vec![],
        };
        assert!(
            req.encode().is_err(),
            "HttpOnce without WYSIWYS_PRESENT must fail"
        );

        // Valid request with WYSIWYS_PRESENT.
        req.flags |= request_flags::WYSIWYS_PRESENT;
        req.action_digest = d_lower;
        let (_env, req_hash) = req.seal(&r_sk, &aset).expect("seal");

        // Class B release already expired at `now` MUST be rejected!
        let rel = AgentReleaseBody {
            sig_suite: SigSuite::Sig2,
            request_body_hash: req_hash,
            account_id: req.account_id,
            runner_id: req.runner_id,
            request_id: req.request_id,
            approver_id: aset.active[0].approver_id,
            approver_epoch: 1,
            decision: Decision::Approve,
            security_class: SecurityClass::ClassB,
            item_id: [0x11u8; 16],
            action_digest_bound: d_lower,
            narrowed_flags: 0,
            issued_at: 1_800_000_010,
            expires_at: 1_800_000_050,
            narrowed_policy_json: vec![],
            payload_kind: PayloadKind::HttpSecret,
            payload_bytes: Zeroizing::new(b"secret".to_vec()),
        };
        let rel_box = rel.seal(&p_sk, &ot_pk).expect("seal rel");
        assert!(
            AgentReleaseBody::open_and_verify(
                ot_sk,
                &req,
                &req_hash,
                &aset,
                1_800_000_050,
                &rel_box,
            )
            .is_err(),
            "release at now == expires_at must fail"
        );

        // Non-zero deny metadata MUST fail.
        let bad_deny = AgentReleaseBody {
            decision: Decision::Deny,
            security_class: SecurityClass::None,
            item_id: [0x01u8; 16],
            action_digest_bound: [0u8; 32],
            narrowed_flags: 0,
            expires_at: 0,
            narrowed_policy_json: vec![],
            payload_kind: PayloadKind::EmptyDeny,
            payload_bytes: Zeroizing::new(vec![]),
            ..rel.clone()
        };
        assert!(bad_deny.encode().is_err());

        // Class A with non-empty narrowed_policy_json MUST fail.
        let bad_class_a = AgentReleaseBody {
            security_class: SecurityClass::ClassA,
            expires_at: 0,
            narrowed_policy_json: b"{}".to_vec(),
            payload_kind: PayloadKind::GitSignature,
            ..rel
        };
        assert!(bad_class_a.encode().is_err());

        // ApproverEntry with approver_sig_pk == lease_sig_pk MUST fail.
        let mut dup = aset.active[0].clone();
        dup.lease_sig_pk = dup.approver_sig_pk.clone();
        let mut buf = Vec::new();
        assert!(dup.encode(&mut buf).is_err());

        // Extreme i64 timestamps must never wrap around and bypass TTL bounds.
        let mut wrap_req = req.clone();
        wrap_req.created_at = i64::MIN;
        wrap_req.expires_at = 0;
        assert!(wrap_req.encode().is_err());

        // Dropping an active approver without adding it to `revoked` MUST fail.
        let p2_sk = SigSigningKey::Sig2(sig2::SigningKey::from_bytes(&[20u8; 64]));
        let p2_lsk = SigSigningKey::Sig2(sig2::SigningKey::from_bytes(&[21u8; 64]));
        let p2_kx = kx1::PrivateKey::from_bytes(&[22u8; 96]);
        let p2 = ApproverEntry {
            approver_id: [0xB2u8; 16],
            device_id: [0xB3u8; 16],
            sig_suite: SigSuite::Sig2,
            approver_sig_pk: p2_sk.public_key().expect("p2 pk"),
            lease_sig_pk: p2_lsk.public_key().expect("p2 lpk"),
            kx_suite: KxSuite::Kx1,
            approver_kx_pk: p2_kx.public_key().expect("p2 kx"),
            device_label: "Backup".to_owned(),
            enrolled_at: 1_800_000_000,
        };
        let aset_h1 = aset.body_hash().expect("h1");
        let silent_drop = ApproverSetBody {
            approver_epoch: 2,
            prev_approver_set_hash: aset_h1,
            active: vec![p2],
            revoked: vec![], // dropped aset.active[0] WITHOUT tombstoning it!
            ..aset.clone()
        };
        let silent_drop_signed = silent_drop.sign(&p_sk).expect("sign");
        assert!(
            crate::agent1::approver::verify_next_approver_set(&aset, &aset_h1, &silent_drop_signed)
                .is_err(),
            "silently dropping active approver without tombstone must fail"
        );
    }
}

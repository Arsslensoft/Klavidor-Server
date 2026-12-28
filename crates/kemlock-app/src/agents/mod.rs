//! Klavidor Agent Access ports and helpers (`docs/agent-access.md` v2).

pub mod memory;
pub mod ports;

pub use memory::MemoryAgentRepo;
pub use ports::{AgentError, AgentRepo, ReleaseFetchOutcome, SpentRunnerRefresh};

use crate::b64url;
use crate::platform::Platform;
use kemlock_crypto::hash;
use kemlock_crypto::sig::{SigPublicKey, context as sig_ctx};
use kemlock_domain::agents::{RUNNER_ACCESS_TOKEN_PREFIX, RUNNER_REFRESH_TOKEN_PREFIX};

/// Domain-separation prefix for the approver device proof-of-possession signature.
const APPROVER_POP_PREFIX: &[u8] = b"klavidor/v1/agent-approver-device-pop";

/// Canonical message signed by `approver_sig` (under context `"agent-enroll-phone"`) to bind an
/// `approver_id` to its authenticated `device_id` and DPoP key thumbprint during `/enable`.
pub fn approver_device_pop_message(
    account_id: &[u8; 16],
    device_id: &[u8; 16],
    approver_id: &[u8; 16],
    dpop_jkt: &str,
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(APPROVER_POP_PREFIX.len() + 48 + dpop_jkt.len());
    msg.extend_from_slice(APPROVER_POP_PREFIX);
    msg.extend_from_slice(account_id);
    msg.extend_from_slice(device_id);
    msg.extend_from_slice(approver_id);
    msg.extend_from_slice(dpop_jkt.as_bytes());
    msg
}

/// Verifies `approver_sig` proof-of-possession binding `approver_id` to `device_id` and `dpop_jkt`.
pub fn verify_approver_device_pop(
    approver_sig_pk: &SigPublicKey,
    account_id: &[u8; 16],
    device_id: &[u8; 16],
    approver_id: &[u8; 16],
    dpop_jkt: &str,
    signature: &[u8],
) -> Result<(), AgentError> {
    let msg = approver_device_pop_message(account_id, device_id, approver_id, dpop_jkt);
    approver_sig_pk
        .verify(sig_ctx::AGENT_ENROLL_PHONE, &msg, signature)
        .map_err(|_| {
            AgentError::Invalid("approver device proof-of-possession signature is invalid")
        })
}

/// Returns `true` when `token` carries the `agent-runner` access token prefix.
pub fn is_runner_access_token(token: &str) -> bool {
    token.starts_with(RUNNER_ACCESS_TOKEN_PREFIX)
}

/// Fresh DPoP-bound runner access and refresh tokens paired with their SHA-256 hashes.
#[derive(Clone)]
pub struct GeneratedRunnerTokens {
    pub access_token: String,
    pub access_hash: [u8; 32],
    pub refresh_token: String,
    pub refresh_hash: [u8; 32],
}

impl std::fmt::Debug for GeneratedRunnerTokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GeneratedRunnerTokens")
            .finish_non_exhaustive()
    }
}

/// Generates a fresh `(access_token, refresh_token)` pair and their SHA-256 hashes.
pub fn generate_runner_tokens<P: Platform>(platform: &P) -> GeneratedRunnerTokens {
    let mut access_raw = [0u8; 32];
    let mut refresh_raw = [0u8; 32];
    platform.fill(&mut access_raw);
    platform.fill(&mut refresh_raw);
    runner_tokens(&access_raw, &refresh_raw)
}

/// Set the successors' digests apart from each other and from every other use of SHA-256.
const RUNNER_ACCESS_SUCCESSOR_DOMAIN: &[u8] = b"klavidor/v1/agent-runner-access-successor";
const RUNNER_REFRESH_SUCCESSOR_DOMAIN: &[u8] = b"klavidor/v1/agent-runner-refresh-successor";

/// The tokens that follow `refresh_token`, made with the salt stored as it is used. So they can be
/// answered again without being stored; neither the old token alone nor a copy of the database
/// gives them.
pub fn successor_runner_tokens(salt: &[u8; 32], refresh_token: &str) -> GeneratedRunnerTokens {
    let derive = |domain: &[u8]| {
        let input = [domain, salt.as_slice(), refresh_token.as_bytes()].concat();
        hash::sha256(&input)
    };
    runner_tokens(
        &derive(RUNNER_ACCESS_SUCCESSOR_DOMAIN),
        &derive(RUNNER_REFRESH_SUCCESSOR_DOMAIN),
    )
}

fn runner_tokens(access_raw: &[u8; 32], refresh_raw: &[u8; 32]) -> GeneratedRunnerTokens {
    let access_token = format!("{RUNNER_ACCESS_TOKEN_PREFIX}{}", b64url::encode(access_raw));
    let refresh_token = format!(
        "{RUNNER_REFRESH_TOKEN_PREFIX}{}",
        b64url::encode(refresh_raw)
    );
    let access_hash = hash::sha256(access_token.as_bytes());
    let refresh_hash = hash::sha256(refresh_token.as_bytes());
    GeneratedRunnerTokens {
        access_token,
        access_hash,
        refresh_token,
        refresh_hash,
    }
}

/// Computes SHA-256 of an ASCII token string for database lookup.
pub fn hash_token(token: &str) -> [u8; 32] {
    hash::sha256(token.as_bytes())
}

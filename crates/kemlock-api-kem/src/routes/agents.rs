//! Klavidor Agent Access HTTP routes (`/kem/v1/agents/*`, `docs/agent-access.md` v2).
//!
//! Enforces:
//! - Feature flag `agent_access_1` (`KEMLOCK_AGENT_ACCESS_1`, default `false`).
//! - Home-server-only isolation (`409 {"error":"home_server_required"}` on replicas).
//! - `X-Klavidor-Server-Now` and `DPoP-Nonce` on every response.
//! - Strict namespace separation: `agent-runner` tokens (`klv_ra_*`) are rejected with `403` on
//!   every phone/account endpoint and accepted only under `/kem/v1/agents/runner/*` (and
//!   `/kem/v1/live`), while account JWT tokens are rejected with `403` on `/runner/*`.
//! - Authenticated `approver_id <-> device_id` binding on all enrolled-approver phone endpoints
//!   (defeating spoofed `DeviceKind` attacks).

use super::view::MaybeView;
use crate::device_proof::{self, DeviceProofDto, DpopText};
use crate::dpop::{DpopError, Pending, jwk_thumbprint_from_json};
use crate::dto::{FreshProof, decode};
use crate::extract::{
    Authed, Body, DPOP_NONCE, dpop_auth_token, dpop_challenge, dpop_problem, invalid_token,
    peer_and_header, proof_header,
};
use crate::openapi::ProblemDoc;
use crate::problem::{Problem, rate_limited};
use crate::ratelimit::{Limiter, ip_key, ip_key_48};
use crate::state::{Api, Crypto, RunnerLiveAuth, Store};
use axum::Json;
use axum::Router;
use axum::body::{Body as HttpBody, Bytes};
use axum::extract::{FromRequest, FromRequestParts, Path, Query, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use kemlock_app::admin::Live;
use kemlock_app::agents::{
    AgentError, AgentRepo, ReleaseFetchOutcome, generate_runner_tokens, hash_token,
    is_runner_access_token, successor_runner_tokens, verify_approver_device_pop,
};
use kemlock_app::devices::pq_proof::{self, KeyHash, Purpose, Shown};
use kemlock_app::federation_view::SharedView;
use kemlock_app::notices::BoxFuture;
use kemlock_app::ports::{DeviceRepo, TokenSigner, UserRepo};
use kemlock_app::refresh::REUSE_GRACE;
use kemlock_app::{AppError, b64url};
use kemlock_crypto::agent1::approver::{
    ApproverEntry, ApproverSetBody, verify_initial_approver_set, verify_next_approver_set,
};
use kemlock_crypto::agent1::pairing::{
    PhonePairInitBody, RunnerPairCommitBody, poll_verifier, sas_phone_commit,
};
use kemlock_crypto::hash::{ct_eq, sha256};
use kemlock_crypto::sig::{SigPublicKey, SigSuite, context as sig_ctx};
use kemlock_domain::agents::{
    AgentAccountState, AgentNoticeItem, AgentNoticeKind, AgentNoticeUploadFrame,
    AgentRequestUploadFrame, ApproverBinding, CONTROL_BOX_LEN, ENROLL_PHONE_TTL_SECS, FrameError,
    LEASE_WAKE_WINDOW_SECS, MAX_APPROVER_SET_BOX_LEN, MAX_MANIFEST_BOX_LEN, MAX_NOTICES_PAGE_LIMIT,
    MAX_PENDING_REQUESTS_PAGE_LIMIT, MAX_REQUEST_TTL_SECS, MAX_REQUESTS_PER_HOUR_PER_RUNNER,
    MAX_RESULTS_PER_HOUR_PER_RUNNER, PairedRunner, PairingSlot, PendingAgentRequest,
    QR_EXTEND_TTL_SECS, QR_MAX_TOTAL_TTL_SECS, QR_SCAN_TTL_SECS, RELEASE_BOX_LEN,
    RUNNER_ACCESS_TTL_SECS, RUNNER_REFRESH_TOKEN_PREFIX, RunnerApproverUpdate, RunnerControlItem,
    RunnerManifest, SAS_TTL_SECS, SasPairingSlot, StagedRunnerTokens,
};
use kemlock_domain::{
    AgentRequestId, ApproverId, ControlId, DeviceId, NoticeId, Owner, RunnerId, UserId,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;
use time::{Duration, OffsetDateTime};
use utoipa::{OpenApi, ToSchema};
use uuid::Uuid;

/// Header returning server Unix timestamp (seconds) on every Agent Access response (§6.1).
pub(crate) const SERVER_NOW_HEADER: HeaderName = HeaderName::from_static("x-klavidor-server-now");
/// Header carrying `base64url(k_pair_poll)` on runner pairing endpoints (§4.3).
pub(crate) const PAIR_POLL_HEADER: &str = "x-klavidor-pair-poll";
/// Header naming the `control_id` UUID on `POST /kem/v1/agents/runners/{runnerId}/control`.
pub(crate) const CONTROL_ID_HEADER: &str = "x-control-id";
/// Header naming the monotonic `manifest_seq` on runner manifest upload and fetch.
pub(crate) const MANIFEST_SEQ_HEADER: &str = "x-manifest-seq";

/// Clock-skew tolerance on QR display timestamps and pairing timestamps (seconds).
const QR_CLOCK_SKEW_SECS: i64 = 30;
/// Tight pre-buffer body limits enforced before reading request bodies into memory.
const MAX_SMALL_JSON_BYTES: usize = 4 * 1024;
/// A runner's refresh, with the device proof it may carry.
const MAX_REFRESH_BODY_BYTES: usize = 16 * 1024;
const MAX_DISABLE_BODY_BYTES: usize = 16 * 1024;
const MAX_ENROLL_BODY_BYTES: usize = 32 * 1024;
const MAX_UPLOAD_FRAME_BYTES: usize = 32 * 1024;
const MAX_PAIR_BODY_BYTES: usize = 128 * 1024;
const MAX_APPROVERS_BODY_BYTES: usize = 1024 * 1024;
/// Wait advertised on `TooManyOpenRequests` / `TooManyControls`.
const OPEN_REQUESTS_RETRY_SECS: u64 = 30;
/// SAS slots one source may start in the time a slot lives. Every account shares one pool of them
/// ([`MAX_GLOBAL_SAS_SLOTS`](kemlock_domain::agents::MAX_GLOBAL_SAS_SLOTS)), and starting one
/// needs no account.
const SAS_SLOTS_PER_SOURCE: u32 = 10;

// ---- Router state & live-auth adapter ----

struct AgentLimits {
    /// 60 requests/hour per runner (`POST /kem/v1/agents/runner/requests`).
    request_hour: Limiter,
    /// 60 cancels/hour per runner (`POST /kem/v1/agents/runner/requests/{id}/cancel`).
    cancel_hour: Limiter,
    /// 120 results/hour per runner (`POST /kem/v1/agents/runner/requests/{id}/result`).
    result_hour: Limiter,
    /// 1 lease-wake/hour per runner (`POST /kem/v1/agents/runner/lease-wake`).
    lease_wake: Limiter,
    /// 60 token renewals a minute per runner: the released runner renews once for every
    /// request that found its access token ended, and may have ten of those open.
    refresh: Limiter,
    /// Unauthenticated pairing polling/commits per IP: flat 60/min (no exponential backoff on
    /// honest 1-second pairing polls).
    pair_open: Limiter,
    /// Unauthenticated SAS slot creation per IP: 10/min with doubling backoff.
    sas_start: Limiter,
    /// SAS slots per IPv4 address or IPv6 /48 in a slot's lifetime, so one source holds few of
    /// the shared pool.
    sas_live: Limiter,
}

impl Default for AgentLimits {
    fn default() -> Self {
        AgentLimits {
            request_hour: Limiter::new(MAX_REQUESTS_PER_HOUR_PER_RUNNER, 3_600),
            cancel_hour: Limiter::new(MAX_REQUESTS_PER_HOUR_PER_RUNNER, 3_600),
            result_hour: Limiter::new(MAX_RESULTS_PER_HOUR_PER_RUNNER, 3_600),
            lease_wake: Limiter::new(1, LEASE_WAKE_WINDOW_SECS),
            refresh: Limiter::new(60, 60),
            pair_open: Limiter::new(60, 60),
            sas_start: Limiter::new(10, 60),
            sas_live: Limiter::new(SAS_SLOTS_PER_SOURCE, SAS_TTL_SECS),
        }
    }
}

struct Env<S, P, K, A> {
    api: Api<S, P, K>,
    agents: A,
    limits: Arc<AgentLimits>,
}

impl<S, P, K, A: Clone> Clone for Env<S, P, K, A> {
    fn clone(&self) -> Self {
        Env {
            api: self.api.clone(),
            agents: self.agents.clone(),
            limits: Arc::clone(&self.limits),
        }
    }
}

/// Bridges `AgentRepo`, `UserRepo`, and runtime `Live` settings into `Api::runner_live_auth` for
/// `/kem/v1/live` (holding no reference to `Api` to prevent `Arc` cycles).
struct RepoRunnerAuth<S, A> {
    store: S,
    live: Live,
    agents: A,
}

impl<S, A> std::fmt::Debug for RepoRunnerAuth<S, A> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RepoRunnerAuth").finish_non_exhaustive()
    }
}

impl<S: Store, A: AgentRepo + 'static> RunnerLiveAuth for RepoRunnerAuth<S, A> {
    fn authenticate_runner<'a>(
        &'a self,
        access_token_hash: [u8; 32],
        jkt: &'a str,
        now: OffsetDateTime,
    ) -> BoxFuture<'a, Option<(RunnerId, UserId, i64)>> {
        Box::pin(async move {
            if !self.live.agent_access_1() {
                return None;
            }
            let runner = self
                .agents
                .runner_by_access_hash(access_token_hash)
                .await
                .ok()??;
            if runner.revoked
                || runner.access_expires_at <= now
                || !ct_eq(runner.dpop_jkt.as_bytes(), jkt.as_bytes())
            {
                return None;
            }
            if !self.agents.is_account_enabled(runner.user).await.ok()? {
                return None;
            }
            if UserRepo::account_disabled(&self.store, runner.user)
                .await
                .unwrap_or(true)
                || UserRepo::erasure_pending(&self.store, runner.user)
                    .await
                    .map_or(true, |pending| pending.is_some())
            {
                return None;
            }
            Some((
                runner.runner_id,
                runner.user,
                runner.access_expires_at.unix_timestamp(),
            ))
        })
    }

    fn runner_is_live<'a>(&'a self, runner_id: RunnerId, jkt: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            if !self.live.agent_access_1() {
                return false;
            }
            let Ok(Some(runner)) = self.agents.runner_by_id(runner_id).await else {
                return false;
            };
            if runner.revoked || !ct_eq(runner.dpop_jkt.as_bytes(), jkt.as_bytes()) {
                return false;
            }
            if !self
                .agents
                .is_account_enabled(runner.user)
                .await
                .unwrap_or(false)
            {
                return false;
            }
            if UserRepo::account_disabled(&self.store, runner.user)
                .await
                .unwrap_or(true)
                || UserRepo::erasure_pending(&self.store, runner.user)
                    .await
                    .map_or(true, |pending| pending.is_some())
            {
                return false;
            }
            true
        })
    }
}

/// Offloads CPU-intensive ML-DSA-87 / ML-DSA-65 verifications onto the blocking thread pool under
/// the shared per-CPU verification semaphore so async workers never stall.
async fn verify_blocking<T, F>(f: F) -> Result<T, Problem>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, Problem> + Send + 'static,
{
    let permit = super::write_sig::verify_permits()
        .acquire_owned()
        .await
        .map_err(|_| Problem::from(AppError::Store("a signature check didn't start".to_owned())))?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        f()
    })
    .await
    .map_err(|_| {
        Problem::from(AppError::Store(
            "a signature check didn't finish".to_owned(),
        ))
    })?
}

/// Request body extractor enforcing a tight compile-time byte cap BEFORE buffering.
struct CappedBody<const MAX: usize>(Bytes);

impl<const MAX: usize> CappedBody<MAX> {
    fn json<T: DeserializeOwned>(&self) -> Result<T, Problem> {
        Body(self.0.clone()).json()
    }

    fn is_blank(&self) -> bool {
        self.0.trim_ascii().is_empty()
    }

    fn into_vec(self) -> Vec<u8> {
        Vec::from(self.0)
    }
}

impl<S: Send + Sync, const MAX: usize> FromRequest<S> for CappedBody<MAX> {
    type Rejection = Problem;

    async fn from_request(req: Request, _state: &S) -> Result<Self, Problem> {
        let body: HttpBody = req.into_body();
        axum::body::to_bytes(body, MAX)
            .await
            .map(CappedBody)
            .map_err(|_| Problem::payload_too_large())
    }
}

// ---- Error mapping ----

fn agent_problem(error: AgentError) -> Problem {
    match error {
        AgentError::Invalid(detail) => Problem::bad_request(detail),
        AgentError::NotEnabled => Problem::new(
            StatusCode::FORBIDDEN,
            "agent-access-not-enabled",
            "Agent Access is not enabled for this account",
        ),
        AgentError::AlreadyEnabled => Problem::new(
            StatusCode::CONFLICT,
            "agent-access-already-enabled",
            "Agent Access is already enabled for this account",
        ),
        AgentError::NotEnrolledApprover => Problem::new(
            StatusCode::FORBIDDEN,
            "not-enrolled-approver",
            "This device is not an active enrolled approver",
        ),
        AgentError::NotFound => Problem::not_found(),
        AgentError::Conflict(detail) => Problem::new(
            StatusCode::CONFLICT,
            "agent-conflict",
            "The operation conflicts with current Agent Access state",
        )
        .detail(detail),
        AgentError::MissingRunnerBoxes(runners) => Problem::new(
            StatusCode::CONFLICT,
            "agent-conflict",
            "The operation conflicts with current Agent Access state",
        )
        .detail("every active runner needs an entry in runnerBoxes")
        .with(
            "missingRunnerIds",
            json!(runners.iter().map(|r| r.0).collect::<Vec<Uuid>>()),
        ),
        AgentError::TooManyRunners => Problem::new(
            StatusCode::CONFLICT,
            "too-many-runners",
            "This account has as many agent runners as it may",
        )
        .detail("remove a runner to pair another"),
        AgentError::TooManySlots => Problem::new(
            StatusCode::CONFLICT,
            "too-many-slots",
            "This account has as many open pairing or enrolment slots as it may",
        )
        .detail("finish or wait for an open pairing or enrolment to expire"),
        AgentError::RunnerBacklog(runner) => Problem::new(
            StatusCode::CONFLICT,
            "agent-conflict",
            "The operation conflicts with current Agent Access state",
        )
        .detail(
            "a runner hasn't taken in earlier approver changes: revoke it, or let it catch up",
        )
        .with("runnerId", json!(runner.0)),
        AgentError::Gone => Problem::new(
            StatusCode::GONE,
            "agent-expired",
            "The Agent Access resource has expired",
        ),
        AgentError::TooManyOpenRequests => Problem::new(
            StatusCode::TOO_MANY_REQUESTS,
            "too-many-open-requests",
            "Too many open requests for this runner",
        )
        .with("retryAfter", json!(OPEN_REQUESTS_RETRY_SECS))
        .header(header::RETRY_AFTER, &OPEN_REQUESTS_RETRY_SECS.to_string()),
        AgentError::TooManyControls => Problem::new(
            StatusCode::TOO_MANY_REQUESTS,
            "too-many-controls",
            "Too many unacknowledged controls queued for this runner",
        )
        .with("retryAfter", json!(OPEN_REQUESTS_RETRY_SECS))
        .header(header::RETRY_AFTER, &OPEN_REQUESTS_RETRY_SECS.to_string()),
        AgentError::Overloaded => Problem::overloaded(),
        AgentError::Store(e) => Problem::from(AppError::from(e)),
    }
}

fn home_server_problem() -> Problem {
    Problem::new(
        StatusCode::CONFLICT,
        "home-server-required",
        "Agent Access is only available on the account's home server",
    )
    .with("error", json!("home_server_required"))
}

fn runner_token_forbidden() -> Problem {
    Problem::new(
        StatusCode::FORBIDDEN,
        "runner-token-forbidden",
        "Agent runner tokens are restricted to /kem/v1/agents/runner/*",
    )
}

fn account_token_forbidden() -> Problem {
    Problem::new(
        StatusCode::FORBIDDEN,
        "account-token-forbidden",
        "Runner endpoints require an agent-runner token",
    )
}

async fn require_home_server(view: Option<&SharedView>, user: UserId) -> Result<(), Problem> {
    let Some(view) = view else {
        return Ok(());
    };
    let is_replica = (view
        .is_replica_account(user)
        .await
        .map_err(AppError::from)?
        && !view.became_home(user).await.map_err(AppError::from)?)
        || view
            .send_home(user)
            .await
            .map_err(AppError::from)?
            .is_some();
    if is_replica {
        return Err(home_server_problem());
    }
    Ok(())
}

// ---- Extractors ----

/// Authenticated account/phone session on `/kem/v1/agents/*`: explicitly rejects `agent-runner`
/// tokens with `403` and enforces home-server-only isolation (`409 home_server_required`).
struct PhoneAuthed(Authed);

impl<S, P, K, A> FromRequestParts<Env<S, P, K, A>> for PhoneAuthed
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    A: AgentRepo + Clone + 'static,
{
    type Rejection = Problem;

    async fn from_request_parts(parts: &mut Parts, env: &Env<S, P, K, A>) -> Result<Self, Problem> {
        if let Some(token) = dpop_auth_token(&parts.headers)
            && is_runner_access_token(token)
        {
            return Err(runner_token_forbidden());
        }
        let authed = Authed::from_request_parts(parts, &env.api).await?;
        let view = parts.extensions.get::<SharedView>();
        require_home_server(view, authed.actor.user).await?;
        Ok(PhoneAuthed(authed))
    }
}

/// The calling device's approver binding, if this session has the key the approver signed for. A
/// device id alone is not enough: any sign-in to the account can name it.
async fn approver_of_session<A: AgentRepo>(
    agents: &A,
    authed: &Authed,
) -> Result<Option<ApproverBinding>, Problem> {
    Ok(agents
        .active_approver_for_device(authed.actor.user, authed.actor.device)
        .await
        .map_err(AppError::from)?
        .filter(|b| b.dpop_jkt.as_deref() == Some(authed.jkt.as_str())))
}

/// Authenticated enrolled approver phone: verifies `PhoneAuthed`, account Agent Access opt-in,
/// and `caller.device_id` bound to an active `approver_id` (defeating spoofed `DeviceKind` DoS).
struct EnrolledApprover {
    authed: Authed,
    binding: ApproverBinding,
}

impl<S, P, K, A> FromRequestParts<Env<S, P, K, A>> for EnrolledApprover
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    A: AgentRepo + Clone + 'static,
{
    type Rejection = Problem;

    async fn from_request_parts(parts: &mut Parts, env: &Env<S, P, K, A>) -> Result<Self, Problem> {
        let PhoneAuthed(authed) = PhoneAuthed::from_request_parts(parts, env).await?;
        let enabled = env
            .agents
            .is_account_enabled(authed.actor.user)
            .await
            .map_err(AppError::from)?;
        if !enabled {
            return Err(agent_problem(AgentError::NotEnabled));
        }
        let binding = approver_of_session(&env.agents, &authed)
            .await?
            .ok_or_else(|| agent_problem(AgentError::NotEnrolledApprover))?;
        Ok(EnrolledApprover { authed, binding })
    }
}

/// Authenticated `agent-runner` session on `/kem/v1/agents/runner/*`: requires `klv_ra_*` token,
/// per-IP failure rate limiting, live non-revoked runner lookup, non-disabled account check,
/// DPoP (`htu`, `ath`, `nonce`), and home-server isolation.
struct RunnerAuthed {
    runner: PairedRunner,
}

impl<S, P, K, A> FromRequestParts<Env<S, P, K, A>> for RunnerAuthed
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    A: AgentRepo + Clone + 'static,
{
    type Rejection = Problem;

    async fn from_request_parts(parts: &mut Parts, env: &Env<S, P, K, A>) -> Result<Self, Problem> {
        let ip = peer_and_header(parts, &env.api);
        let now_unix = env.api.now();
        let ip_k = ip_key(ip);
        env.api
            .limits
            .proof
            .blocked(&ip_k, now_unix)
            .map_err(rate_limited)?;

        let token = dpop_auth_token(&parts.headers)
            .ok_or_else(|| dpop_challenge("send Authorization: DPoP <runner access token>"))?
            .to_owned();
        if !is_runner_access_token(&token) {
            return Err(account_token_forbidden());
        }
        let proof = proof_header(parts, &env.api)?;
        let pending = env
            .api
            .dpop
            .verify_unrecorded_with(
                proof,
                parts.method.as_str(),
                parts.uri.path(),
                now_unix,
                Some(&token),
            )
            .map_err(|e| {
                if !matches!(e, DpopError::UseNonce) {
                    env.api.limits.proof.fail(&ip_k, now_unix);
                }
                dpop_problem(&env.api, e)
            })?;
        let now = env.api.crypto.now();
        let Some(runner) = env
            .agents
            .runner_by_access_hash(hash_token(&token))
            .await
            .map_err(AppError::from)?
        else {
            env.api.limits.proof.fail(&ip_k, now_unix);
            return Err(invalid_token(Problem::from(AppError::Unauthorized)));
        };
        if runner.revoked
            || runner.access_expires_at <= now
            || !ct_eq(runner.dpop_jkt.as_bytes(), pending.jkt.as_bytes())
        {
            env.api.limits.proof.fail(&ip_k, now_unix);
            return Err(invalid_token(Problem::from(AppError::Unauthorized)));
        }
        let enabled = env
            .agents
            .is_account_enabled(runner.user)
            .await
            .map_err(AppError::from)?;
        if !enabled {
            env.api.limits.proof.fail(&ip_k, now_unix);
            return Err(invalid_token(Problem::from(AppError::Unauthorized)));
        }
        if UserRepo::account_disabled(&env.api.store, runner.user)
            .await
            .map_err(AppError::from)?
            || UserRepo::erasure_pending(&env.api.store, runner.user)
                .await
                .map_err(AppError::from)?
                .is_some()
        {
            env.api.limits.proof.fail(&ip_k, now_unix);
            return Err(invalid_token(Problem::from(AppError::Unauthorized)));
        }
        let view = parts.extensions.get::<SharedView>();
        require_home_server(view, runner.user).await?;

        let runner_key = format!("runner:{}", runner.runner_id.0);
        let runners_key = format!("runners:{}", runner.user);
        env.api
            .limits
            .device_proof
            .flat(&runner_key, now_unix)
            .map_err(rate_limited)?;
        if let Err(wait) = env.api.limits.runner_account.flat(&runners_key, now_unix) {
            env.api.limits.device_proof.refund(&runner_key, now_unix);
            return Err(rate_limited(wait));
        }
        // A runner's proofs have a share of their own: they take no room from the owner's devices.
        env.api
            .dpop
            .record_for_account(&pending, runner_key.as_bytes(), now_unix)
            .map_err(|e| dpop_problem(&env.api, e))?;
        Ok(RunnerAuthed { runner })
    }
}

/// Unrecorded DPoP proof for unauthenticated pairing/refresh endpoints (`DPoP-Nonce` enforced,
/// recorded only after the pairing/refresh secret validates).
struct UnrecordedDpop {
    jkt: String,
    ip: IpAddr,
    pending: Pending,
}

impl<S, P, K, A> FromRequestParts<Env<S, P, K, A>> for UnrecordedDpop
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    A: AgentRepo + Clone + 'static,
{
    type Rejection = Problem;

    async fn from_request_parts(parts: &mut Parts, env: &Env<S, P, K, A>) -> Result<Self, Problem> {
        let ip = peer_and_header(parts, &env.api);
        env.api
            .limits
            .proof
            .check(&ip_key(ip), env.api.now())
            .map_err(rate_limited)?;
        let proof = proof_header(parts, &env.api)?;
        let pending = env
            .api
            .dpop
            .verify_unrecorded(
                proof,
                parts.method.as_str(),
                parts.uri.path(),
                env.api.now(),
            )
            .map_err(|e| dpop_problem(&env.api, e))?;
        Ok(UnrecordedDpop {
            jkt: pending.jkt.clone(),
            ip,
            pending,
        })
    }
}

/// Pre-body IP rate-limit guard for unauthenticated SAS slot creation (`10/min/IP` with doubling
/// backoff), running in `FromRequestParts` before any body bytes are buffered.
struct SasStartGuarded;

impl<S, P, K, A> FromRequestParts<Env<S, P, K, A>> for SasStartGuarded
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    A: AgentRepo + Clone + 'static,
{
    type Rejection = Problem;

    async fn from_request_parts(parts: &mut Parts, env: &Env<S, P, K, A>) -> Result<Self, Problem> {
        let ip = peer_and_header(parts, &env.api);
        let now = env.api.now();
        env.limits
            .sas_start
            .check(&ip_key(ip), now)
            .map_err(rate_limited)?;
        env.limits
            .sas_live
            .flat(&ip_key_48(ip), now)
            .map_err(rate_limited)?;
        Ok(SasStartGuarded)
    }
}

/// Pre-body flat IP rate-limit guard (`60/min/IP`) for unauthenticated pairing fetch/poll
/// endpoints, running before any body is read.
struct PairPollGuarded;

impl<S, P, K, A> FromRequestParts<Env<S, P, K, A>> for PairPollGuarded
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    A: AgentRepo + Clone + 'static,
{
    type Rejection = Problem;

    async fn from_request_parts(parts: &mut Parts, env: &Env<S, P, K, A>) -> Result<Self, Problem> {
        let ip = peer_and_header(parts, &env.api);
        env.limits
            .pair_open
            .flat(&ip_key(ip), env.api.now())
            .map_err(rate_limited)?;
        Ok(PairPollGuarded)
    }
}

/// Pre-body flat IP rate-limit guard (`60/min/IP`) combined with [`UnrecordedDpop`] for pairing
/// commit and claim endpoints.
struct PairDpopGuarded(UnrecordedDpop);

impl<S, P, K, A> FromRequestParts<Env<S, P, K, A>> for PairDpopGuarded
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    A: AgentRepo + Clone + 'static,
{
    type Rejection = Problem;

    async fn from_request_parts(parts: &mut Parts, env: &Env<S, P, K, A>) -> Result<Self, Problem> {
        let ip = peer_and_header(parts, &env.api);
        env.limits
            .pair_open
            .flat(&ip_key(ip), env.api.now())
            .map_err(rate_limited)?;
        let dpop = UnrecordedDpop::from_request_parts(parts, env).await?;
        Ok(PairDpopGuarded(dpop))
    }
}

// ---- Helper parsers & crypto checks ----

fn decode_array<const N: usize>(field: &str, raw: &str) -> Result<[u8; N], Problem> {
    let bytes = decode(field, raw)?;
    bytes
        .try_into()
        .map_err(|_| Problem::bad_request(format!("{field} must be exactly {N} bytes")))
}

fn require_octet_stream(headers: &HeaderMap) -> Result<(), Problem> {
    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.split(';').next().unwrap_or("").trim())
        .unwrap_or("");
    if !ct.eq_ignore_ascii_case("application/octet-stream") {
        return Err(Problem::bad_request(
            "Content-Type must be application/octet-stream",
        ));
    }
    Ok(())
}

fn parse_pair_poll_header(headers: &HeaderMap) -> Result<[u8; 32], Problem> {
    let raw = headers
        .get(PAIR_POLL_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            Problem::new(
                StatusCode::UNAUTHORIZED,
                "pair-poll-required",
                "X-Klavidor-Pair-Poll header is required",
            )
        })?;
    decode_array::<32>("X-Klavidor-Pair-Poll", raw).map_err(|_| {
        Problem::new(
            StatusCode::UNAUTHORIZED,
            "invalid-pair-poll",
            "X-Klavidor-Pair-Poll is invalid",
        )
    })
}

fn check_pair_poll(headers: &HeaderMap, expected_verifier: &[u8; 32]) -> Result<(), Problem> {
    let presented = parse_pair_poll_header(headers)?;
    let actual = poll_verifier(&presented);
    if !ct_eq(&actual, expected_verifier) {
        return Err(Problem::new(
            StatusCode::UNAUTHORIZED,
            "invalid-pair-poll",
            "X-Klavidor-Pair-Poll does not match this pairing slot",
        ));
    }
    Ok(())
}

fn parse_uuid_param(field: &str, raw: &str) -> Result<Uuid, Problem> {
    raw.parse::<Uuid>()
        .map_err(|_| Problem::bad_request(format!("{field} must be a UUID")))
}

fn parse_control_id_header(headers: &HeaderMap) -> Result<ControlId, Problem> {
    let raw = headers
        .get(CONTROL_ID_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .ok_or_else(|| Problem::bad_request("X-Control-Id header is required"))?;
    parse_uuid_param("X-Control-Id", raw).map(ControlId)
}

fn parse_manifest_seq_header(headers: &HeaderMap) -> Result<u64, Problem> {
    let raw = headers
        .get(MANIFEST_SEQ_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .ok_or_else(|| Problem::bad_request("X-Manifest-Seq header is required"))?;
    let seq = raw
        .parse::<u64>()
        .map_err(|_| Problem::bad_request("X-Manifest-Seq must be a positive integer"))?;
    if seq == 0 {
        return Err(Problem::bad_request("X-Manifest-Seq must be >= 1"));
    }
    Ok(seq)
}

fn approver_binding_from_entry(
    user: UserId,
    entry: &ApproverEntry,
    now: OffsetDateTime,
) -> ApproverBinding {
    ApproverBinding {
        user,
        approver_id: ApproverId(Uuid::from_bytes(entry.approver_id)),
        device_id: DeviceId(Uuid::from_bytes(entry.device_id)),
        sig_suite: entry.sig_suite.to_wire_byte(),
        approver_sig_pk: entry.approver_sig_pk.as_bytes().to_vec(),
        active: true,
        enrolled_at: OffsetDateTime::from_unix_timestamp(entry.enrolled_at).unwrap_or(now),
        dpop_jkt: None,
    }
}

fn approver_pk_from_binding(binding: &ApproverBinding) -> Result<SigPublicKey, Problem> {
    let suite = SigSuite::from_wire_byte(binding.sig_suite)
        .map_err(|_| Problem::bad_request("stored approver signature suite is invalid"))?;
    SigPublicKey::from_bytes(suite, &binding.approver_sig_pk)
        .map_err(|_| Problem::bad_request("stored approver public key is invalid"))
}

/// Extracts `ApproverSetBody` from a stored `ApproverSetSigned` envelope
/// (`u8(suite) ‖ u32be(sig_len) ‖ sig ‖ u32be(body_len) ‖ body`).
fn decode_stored_approver_set_body(signed: &[u8]) -> Result<ApproverSetBody, Problem> {
    if signed.len() < 9 {
        return Err(Problem::from(AppError::Store(
            "stored approver_set_signed is truncated".to_owned(),
        )));
    }
    let sig_len = u32::from_be_bytes([signed[1], signed[2], signed[3], signed[4]]) as usize;
    let body_len_off = 5usize
        .checked_add(sig_len)
        .ok_or_else(|| Problem::from(AppError::Store("approver_set_signed overflow".to_owned())))?;
    if body_len_off + 4 > signed.len() {
        return Err(Problem::from(AppError::Store(
            "stored approver_set_signed is truncated".to_owned(),
        )));
    }
    let body_len = u32::from_be_bytes([
        signed[body_len_off],
        signed[body_len_off + 1],
        signed[body_len_off + 2],
        signed[body_len_off + 3],
    ]) as usize;
    let body_start = body_len_off + 4;
    let body_end = body_start
        .checked_add(body_len)
        .ok_or_else(|| Problem::from(AppError::Store("approver_set_signed overflow".to_owned())))?;
    if body_end != signed.len() {
        return Err(Problem::from(AppError::Store(
            "stored approver_set_signed trailing bytes".to_owned(),
        )));
    }
    ApproverSetBody::decode(&signed[body_start..body_end]).map_err(|_| {
        Problem::from(AppError::Store(
            "stored approver_set_signed body is corrupt".to_owned(),
        ))
    })
}

/// Computes an opaque APNs `collapseId` (<= 64 bytes) from `request_id` without leaking account
/// or target metadata.
fn opaque_collapse_id(request_id: AgentRequestId) -> String {
    let mut input = Vec::with_capacity(48);
    input.extend_from_slice(b"klavidor/v1/agent-alert-collapse");
    input.extend_from_slice(request_id.as_bytes());
    let digest = sha256(&input);
    b64url::encode(&digest[..18])
}

fn frame_problem(err: FrameError) -> Problem {
    Problem::bad_request(err.to_string())
}

// ---- Wire DTOs ----

/// Body of `POST /kem/v1/agents/enable`.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct EnableAgentsRequest {
    /// OPAQUE login state from `POST /kem/v1/auth/opaque/start` (password accounts).
    #[serde(default)]
    pub(crate) login_state: Option<String>,
    /// OPAQUE finalization message (password accounts).
    #[serde(default)]
    pub(crate) finalization: Option<String>,
    /// Fresh second-step or WebAuthn passkey proof (`routes/reauth.rs`).
    #[serde(default)]
    pub(crate) proof: Option<FreshProof>,
    /// Epoch-1 `ApproverSetSigned`, base64url.
    pub(crate) approver_set_signed: String,
    /// `approver_sig` proof-of-possession binding `approver_id` to `device_id` and `dpop_jkt`, base64url.
    pub(crate) approver_device_pop: String,
}

impl std::fmt::Debug for EnableAgentsRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnableAgentsRequest")
            .field("has_login_state", &self.login_state.is_some())
            .field("has_proof", &self.proof.is_some())
            .finish_non_exhaustive()
    }
}

/// Optional body of `POST /kem/v1/agents/disable` (required only if caller is not an active
/// enrolled approver).
#[derive(Default, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct DisableAgentsRequest {
    #[serde(default)]
    pub(crate) login_state: Option<String>,
    #[serde(default)]
    pub(crate) finalization: Option<String>,
    #[serde(default)]
    pub(crate) proof: Option<FreshProof>,
}

impl std::fmt::Debug for DisableAgentsRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DisableAgentsRequest")
            .field("has_login_state", &self.login_state.is_some())
            .field("has_proof", &self.proof.is_some())
            .finish_non_exhaustive()
    }
}

/// Body of `POST /kem/v1/agents/approvers/rebind`.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RebindApproverRequest {
    /// `approver_sig` proof-of-possession binding `approver_id` to `device_id` and the `dpop_jkt`
    /// of this session, base64url.
    pub(crate) approver_device_pop: String,
}

/// Body of `POST /kem/v1/agents/approvers/enroll`.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct EnrollApproverRequest {
    /// `enroll_id` (32 bytes, base64url).
    pub(crate) enroll_id: String,
    /// Encoded `ApproverEntry`, base64url.
    pub(crate) entry: String,
    /// Candidate self-signature under context `"agent-enroll-phone"`, base64url.
    pub(crate) sig: String,
    /// 32-byte HMAC-SHA256 under `k_enroll`, base64url.
    pub(crate) mac: String,
}

/// Answer of `POST /kem/v1/agents/approvers/enroll`.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct EnrollApproverResponse {
    pub(crate) enroll_id: String,
    pub(crate) expires_at: i64,
}

/// Answer of `GET /kem/v1/agents/approvers/enroll/{enrollId}`.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct EnrollCandidateResponse {
    pub(crate) enroll_id: String,
    pub(crate) candidate_device_id: Uuid,
    pub(crate) candidate_approver_id: Uuid,
    pub(crate) entry: String,
    pub(crate) sig: String,
    pub(crate) mac: String,
    pub(crate) expires_at: i64,
}

/// One runner's sealed `ApproverSetBox` inside `POST /kem/v1/agents/approvers`.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RunnerApproverBoxDto {
    pub(crate) runner_id: Uuid,
    /// `kx1`-sealed `ApproverSetBox` (<= 65,536 bytes), base64url.
    #[serde(rename = "box")]
    pub(crate) box_b64u: String,
}

/// Body of `POST /kem/v1/agents/approvers`.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct UpdateApproversRequest {
    /// Hash-chained `ApproverSetSigned` for `epoch == current + 1`, base64url.
    pub(crate) approver_set_signed: String,
    /// Optional `enrollId` (32 bytes, base64url) when adding a candidate phone enrolled via QR.
    #[serde(default)]
    pub(crate) enroll_id: Option<String>,
    /// Per-runner `ApproverSetBox` updates queued for active runners.
    #[serde(default)]
    pub(crate) runner_boxes: Vec<RunnerApproverBoxDto>,
}

/// Body of `POST /kem/v1/agents/pair`.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct OpenPairRequest {
    /// 32-byte `pairing_id`, base64url.
    pub(crate) pairing_id: String,
    /// 32-byte `poll_verifier`, base64url.
    pub(crate) poll_verifier: String,
    /// Encoded `PhonePairInitBody`, base64url.
    pub(crate) phone_init_body: String,
    /// `approver_sig` over `phone_init_body`, base64url.
    pub(crate) phone_sig: String,
    /// 32-byte `HMAC-SHA256(k_pair_phone, ...)`, base64url.
    pub(crate) phone_mac: String,
    /// Optional Unix timestamp when the runner displayed the QR code (for two-phase 180s/+120s TTL).
    #[serde(default)]
    pub(crate) qr_created_at: Option<i64>,
}

/// Answer of `POST /kem/v1/agents/pair`.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct OpenPairResponse {
    pub(crate) pairing_id: String,
    pub(crate) expires_at: i64,
}

/// Answer of `GET /kem/v1/agents/pair/{pairingId}`.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PairStatusResponse {
    pub(crate) pairing_id: String,
    /// `"open"`, `"committed"`, or `"activated"`.
    pub(crate) status: &'static str,
    pub(crate) expires_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) runner_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) runner_commit_body: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) runner_sig: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) runner_mac: Option<String>,
}

/// Answer of `POST /kem/v1/agents/pair/{pairingId}/fetch`.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PairFetchResponse {
    pub(crate) pairing_id: String,
    pub(crate) account_id: Uuid,
    pub(crate) phone_init_body: String,
    pub(crate) phone_sig: String,
    pub(crate) phone_mac: String,
    pub(crate) expires_at: i64,
}

/// Body of `POST /kem/v1/agents/pair/{pairingId}/commit`.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RunnerPairCommitRequest {
    pub(crate) runner_commit_body: String,
    pub(crate) runner_sig: String,
    pub(crate) runner_mac: String,
}

/// Answer of `POST /kem/v1/agents/pair/{pairingId}/claim`, SAS `/claim`, and `/runner/token/refresh`.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RunnerTokenResponse {
    pub(crate) runner_id: Uuid,
    pub(crate) access_token: String,
    pub(crate) expires_in: i64,
    pub(crate) refresh_token: String,
}

impl std::fmt::Debug for RunnerTokenResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunnerTokenResponse")
            .field("runner_id", &self.runner_id)
            .field("expires_in", &self.expires_in)
            .finish_non_exhaustive()
    }
}

/// Optional body of `POST /kem/v1/agents/pair/sas/start`.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct SasStartRequest {
    /// Optional client-derived 32-byte `poll_verifier`, base64url. If omitted, the server
    /// generates a fresh `pairPoll` secret and returns it once.
    #[serde(default)]
    pub(crate) poll_verifier: Option<String>,
}

/// Answer of `POST /kem/v1/agents/pair/sas/start`.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SasStartResponse {
    pub(crate) sas_id: String,
    pub(crate) expires_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) pair_poll: Option<String>,
}

impl std::fmt::Debug for SasStartResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SasStartResponse")
            .field("sas_id", &self.sas_id)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// Body of `POST /kem/v1/agents/pair/sas/commit` (Step A — phone commits `C_phone`).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct SasPhoneCommitRequest {
    pub(crate) sas_id: String,
    pub(crate) c_phone: String,
}

/// Answer of `POST /kem/v1/agents/pair/sas/{sasId}/fetch`.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SasFetchResponse {
    pub(crate) sas_id: String,
    /// `"waiting_phone_commit"`, `"phone_committed"`, or `"phone_revealed"`.
    pub(crate) status: &'static str,
    pub(crate) expires_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) account_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) c_phone: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) phone_init_body: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) phone_sig: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) r_phone: Option<String>,
    pub(crate) activated: bool,
}

/// Body of `POST /kem/v1/agents/pair/sas/{sasId}/commit` (Step B — runner commits after `C_phone` lock).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct SasRunnerCommitRequest {
    pub(crate) runner_commit_body: String,
    pub(crate) runner_sig: String,
    pub(crate) r_runner: String,
}

/// Answer of `GET /kem/v1/agents/pair/sas/{sasId}` (phone polls runner commit).
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SasPhoneStatusResponse {
    pub(crate) sas_id: String,
    pub(crate) status: &'static str,
    pub(crate) c_phone_locked: bool,
    pub(crate) expires_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) runner_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) runner_commit_body: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) runner_sig: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) r_runner: Option<String>,
    pub(crate) activated: bool,
}

/// Body of `POST /kem/v1/agents/pair/sas/{sasId}/reveal` (Step C — phone opens `C_phone`).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct SasPhoneRevealRequest {
    pub(crate) phone_init_body: String,
    pub(crate) phone_sig: String,
    pub(crate) r_phone: String,
}

/// Body of `POST /kem/v1/agents/runner/token/refresh`.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RunnerRefreshRequest {
    pub(crate) refresh_token: String,
    /// The runner's second key's proof, from a runner that keeps one.
    #[serde(default)]
    pub(crate) device_proof: Option<DeviceProofDto>,
}

impl std::fmt::Debug for RunnerRefreshRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunnerRefreshRequest")
            .finish_non_exhaustive()
    }
}

/// One pending request projected for the calling enrolled approver (`GET /kem/v1/agents/requests`).
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PendingRequestDto {
    pub(crate) request_id: Uuid,
    pub(crate) runner_id: Uuid,
    pub(crate) created_at: i64,
    pub(crate) expires_at: i64,
    /// Exact 16,412-byte AES-256-GCM body ciphertext, base64url.
    pub(crate) body_ct: String,
    /// Exact 1,661-byte `kx1` symmetric key box for this approver, base64url.
    pub(crate) key_box: String,
}

/// Answer of `GET /kem/v1/agents/requests`.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PendingRequestsResponse {
    pub(crate) requests: Vec<PendingRequestDto>,
}

/// Answer of `POST /kem/v1/agents/runner/requests`.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CreatedRequestResponse {
    pub(crate) request_id: Uuid,
    pub(crate) expires_at: i64,
}

/// Pending status body for `202 Accepted` on `GET /kem/v1/agents/runner/requests/{requestId}` or `/claim`.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PendingStatusResponse {
    pub(crate) status: &'static str,
}

/// One sealed runner notice projected for the calling enrolled approver (`GET /kem/v1/agents/notices`).
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ApproverNoticeDto {
    pub(crate) notice_id: Uuid,
    pub(crate) runner_id: Uuid,
    pub(crate) request_id: Uuid,
    /// `"cancel"` or `"result"`.
    pub(crate) kind: &'static str,
    pub(crate) created_at: i64,
    /// Exact 16,412-byte AES-256-GCM notice body ciphertext, base64url.
    pub(crate) body_ct: String,
    /// Exact 1,661-byte `kx1` key box for this approver, base64url.
    pub(crate) key_box: String,
}

/// Query parameters on `GET /kem/v1/agents/requests`.
#[derive(Debug, Default, Deserialize)]
struct RequestsQuery {
    limit: Option<usize>,
}

/// Query parameters on `GET /kem/v1/agents/notices`.
#[derive(Debug, Default, Deserialize)]
struct NoticesQuery {
    limit: Option<usize>,
    after: Option<String>,
}

/// Answer of `GET /kem/v1/agents/notices`.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ApproverNoticesResponse {
    pub(crate) notices: Vec<ApproverNoticeDto>,
    pub(crate) has_more: bool,
}

/// One pending control inside `GET /kem/v1/agents/runner/inbox`.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RunnerControlDto {
    pub(crate) control_id: Uuid,
    /// Exact 9,821-byte `kx1`-sealed `RunnerControl`, base64url.
    pub(crate) control_box: String,
    pub(crate) created_at: i64,
}

/// One ordered `ApproverSetBox` update inside `GET /kem/v1/agents/runner/inbox`.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RunnerApproverUpdateDto {
    pub(crate) approver_epoch: u64,
    /// `kx1`-sealed `ApproverSetBox`, base64url.
    #[serde(rename = "box")]
    pub(crate) box_b64u: String,
    pub(crate) created_at: i64,
}

/// Answer of `GET /kem/v1/agents/runner/inbox`.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RunnerInboxResponse {
    pub(crate) controls: Vec<RunnerControlDto>,
    pub(crate) approver_updates: Vec<RunnerApproverUpdateDto>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) latest_manifest_seq: Option<u64>,
}

// ---- Phone / Enrolled Approver Handlers ----

async fn enable_agents<S, P, K, A>(
    State(env): State<Env<S, P, K, A>>,
    PhoneAuthed(authed): PhoneAuthed,
    body: CappedBody<MAX_PAIR_BODY_BYTES>,
) -> Result<StatusCode, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    A: AgentRepo + Clone + 'static,
{
    let req: EnableAgentsRequest = body.json()?;
    let user = UserRepo::by_id(&env.api.store, authed.actor.user)
        .await
        .map_err(AppError::from)?
        .ok_or_else(|| Problem::from(AppError::Unauthorized))?;

    // Validate all inputs and current account state BEFORE spending the password/passkey proof.
    if env
        .agents
        .is_account_enabled(user.id)
        .await
        .map_err(AppError::from)?
    {
        return Err(agent_problem(AgentError::AlreadyEnabled));
    }
    let signed_bytes = decode("approverSetSigned", &req.approver_set_signed)?;
    let pop_bytes = decode("approverDevicePop", &req.approver_device_pop)?;
    let user_id_bytes = user.id.0.into_bytes();
    let user_key_version = user.key_version;
    let caller_device_bytes = authed.actor.device.0.into_bytes();
    let caller_jkt = authed.jkt.clone();
    let (signed_bytes, set_body, set_hash) = verify_blocking(move || {
        let (set_body, set_hash) = verify_initial_approver_set(&signed_bytes).map_err(|_| {
            Problem::bad_request("approverSetSigned failed cryptographic verification")
        })?;
        if set_body.account_id != user_id_bytes
            || set_body.account_key_version != user_key_version
            || set_body.approver_epoch != 1
            || set_body.active.len() != 1
            || !set_body.revoked.is_empty()
        {
            return Err(Problem::bad_request(
                "initial ApproverSet must be epoch 1 with exactly one active approver matching this account",
            ));
        }
        let entry = &set_body.active[0];
        if entry.device_id != caller_device_bytes {
            return Err(Problem::bad_request(
                "initial approver entry device_id must match the calling device",
            ));
        }
        verify_approver_device_pop(
            &entry.approver_sig_pk,
            &set_body.account_id,
            &entry.device_id,
            &entry.approver_id,
            &caller_jkt,
            &pop_bytes,
        )
        .map_err(agent_problem)?;
        Ok((signed_bytes, set_body, set_hash))
    })
    .await?;
    let entry = &set_body.active[0];

    // Inline OPAQUE / WebAuthn re-authentication matching `routes/reauth.rs` verbatim.
    let gate = super::reauth::owner_proof(
        &env.api,
        &authed,
        &user,
        req.login_state.as_deref(),
        req.finalization.as_deref(),
        req.proof.as_ref(),
        "a fresh proof is needed beside the password to enable Agent Access",
    )
    .await?;
    gate.spend(&env.api, &authed, &user).await?;

    let now = env.api.crypto.now();
    let state = AgentAccountState {
        user: user.id,
        enabled: true,
        current_approver_epoch: 1,
        approver_set_hash: set_hash,
        approver_set_signed: signed_bytes,
        updated_at: now,
    };
    let binding = ApproverBinding {
        dpop_jkt: Some(authed.jkt.clone()),
        ..approver_binding_from_entry(user.id, entry, now)
    };
    env.agents
        .enable_account(&state, &[binding])
        .await
        .map_err(agent_problem)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn disable_agents<S, P, K, A>(
    State(env): State<Env<S, P, K, A>>,
    PhoneAuthed(authed): PhoneAuthed,
    body: CappedBody<MAX_DISABLE_BODY_BYTES>,
) -> Result<StatusCode, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    A: AgentRepo + Clone + 'static,
{
    let req: DisableAgentsRequest = if body.is_blank() {
        DisableAgentsRequest::default()
    } else {
        body.json()?
    };
    let is_enrolled = approver_of_session(&env.agents, &authed)
        .await?
        .is_some();
    if !is_enrolled {
        let has_reauth =
            req.login_state.is_some() || req.finalization.is_some() || req.proof.is_some();
        if !has_reauth {
            return Err(agent_problem(AgentError::NotEnrolledApprover));
        }
        let user = UserRepo::by_id(&env.api.store, authed.actor.user)
            .await
            .map_err(AppError::from)?
            .ok_or_else(|| Problem::from(AppError::Unauthorized))?;
        let gate = super::reauth::owner_proof(
            &env.api,
            &authed,
            &user,
            req.login_state.as_deref(),
            req.finalization.as_deref(),
            req.proof.as_ref(),
            "a fresh proof is needed beside the password to disable Agent Access from a non-enrolled device",
        )
        .await?;
        gate.spend(&env.api, &authed, &user).await?;
    }
    let now = env.api.crypto.now();
    let _ = env
        .agents
        .disable_account(authed.actor.user, now)
        .await
        .map_err(AppError::from)?;
    env.api.hub.revoke_user_runners(authed.actor.user);
    Ok(StatusCode::NO_CONTENT)
}

/// An approver signs for the key of the session it uses now, after it signed in again.
async fn rebind_approver<S, P, K, A>(
    State(env): State<Env<S, P, K, A>>,
    PhoneAuthed(authed): PhoneAuthed,
    body: CappedBody<MAX_ENROLL_BODY_BYTES>,
) -> Result<StatusCode, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    A: AgentRepo + Clone + 'static,
{
    let req: RebindApproverRequest = body.json()?;
    let pop_bytes = decode("approverDevicePop", &req.approver_device_pop)?;
    let user = authed.actor.user;
    let current = env
        .agents
        .account_state(user)
        .await
        .map_err(AppError::from)?
        .filter(|s| s.enabled)
        .ok_or_else(|| agent_problem(AgentError::NotEnabled))?;
    let binding = env
        .agents
        .active_approver_for_device(user, authed.actor.device)
        .await
        .map_err(AppError::from)?
        .ok_or_else(|| agent_problem(AgentError::NotEnrolledApprover))?;
    let set = decode_stored_approver_set_body(&current.approver_set_signed)?;
    let approver_id = binding.approver_id.0.into_bytes();
    let entry = set
        .active
        .into_iter()
        .find(|e| e.approver_id == approver_id)
        .ok_or_else(|| agent_problem(AgentError::NotEnrolledApprover))?;
    let account_id = user.0.into_bytes();
    let device_id = authed.actor.device.0.into_bytes();
    let jkt = authed.jkt.clone();
    verify_blocking(move || {
        verify_approver_device_pop(
            &entry.approver_sig_pk,
            &account_id,
            &device_id,
            &approver_id,
            &jkt,
            &pop_bytes,
        )
        .map_err(agent_problem)
    })
    .await?;
    let bound = env
        .agents
        .bind_approver_session(user, binding.approver_id, authed.actor.device, &authed.jkt)
        .await
        .map_err(AppError::from)?;
    if !bound {
        return Err(agent_problem(AgentError::NotEnrolledApprover));
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn enroll_approver<S, P, K, A>(
    State(env): State<Env<S, P, K, A>>,
    PhoneAuthed(authed): PhoneAuthed,
    body: CappedBody<MAX_ENROLL_BODY_BYTES>,
) -> Result<(StatusCode, Json<EnrollApproverResponse>), Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    A: AgentRepo + Clone + 'static,
{
    crate::limits::server_has_room(&env.api.live)?;
    let enabled = env
        .agents
        .is_account_enabled(authed.actor.user)
        .await
        .map_err(AppError::from)?;
    if !enabled {
        return Err(agent_problem(AgentError::NotEnabled));
    }
    if approver_of_session(&env.agents, &authed).await?.is_some() {
        return Err(agent_problem(AgentError::Conflict(
            "this device is already an active enrolled approver",
        )));
    }
    let req: EnrollApproverRequest = body.json()?;
    let enroll_id = decode_array::<32>("enrollId", &req.enroll_id)?;
    let entry_bytes = decode("entry", &req.entry)?;
    let sig_bytes = decode("sig", &req.sig)?;
    let mac_bytes = decode_array::<32>("mac", &req.mac)?;

    let caller_device_bytes = authed.actor.device.0.into_bytes();
    let (entry_bytes, sig_bytes, candidate_approver_id) = verify_blocking(move || {
        let entry = ApproverEntry::from_bytes(&entry_bytes)
            .map_err(|_| Problem::bad_request("entry is not a valid ApproverEntry"))?;
        if entry.device_id != caller_device_bytes {
            return Err(Problem::bad_request(
                "candidate ApproverEntry device_id must match the calling device",
            ));
        }
        entry
            .approver_sig_pk
            .verify(sig_ctx::AGENT_ENROLL_PHONE, &entry_bytes, &sig_bytes)
            .map_err(|_| Problem::bad_request("candidate self-signature is invalid"))?;
        let candidate_approver_id = ApproverId(Uuid::from_bytes(entry.approver_id));
        Ok((entry_bytes, sig_bytes, candidate_approver_id))
    })
    .await?;

    let now = env.api.crypto.now();
    let expires_at = now + Duration::seconds(ENROLL_PHONE_TTL_SECS);
    let slot = kemlock_domain::agents::EnrollPhoneSlot {
        enroll_id,
        user: authed.actor.user,
        candidate_device_id: authed.actor.device,
        candidate_approver_id,
        entry_bytes,
        sig: sig_bytes,
        mac: mac_bytes,
        created_at: now,
        expires_at,
        dpop_jkt: Some(authed.jkt.clone()),
    };
    env.agents
        .create_enroll_slot(&slot, now)
        .await
        .map_err(agent_problem)?;
    Ok((
        StatusCode::CREATED,
        Json(EnrollApproverResponse {
            enroll_id: b64url::encode(&enroll_id),
            expires_at: expires_at.unix_timestamp(),
        }),
    ))
}

async fn get_enroll_candidate<S, P, K, A>(
    State(env): State<Env<S, P, K, A>>,
    caller: EnrolledApprover,
    Path(enroll_id_raw): Path<String>,
) -> Result<Json<EnrollCandidateResponse>, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    A: AgentRepo + Clone + 'static,
{
    let enroll_id = decode_array::<32>("enrollId", &enroll_id_raw)?;
    let now = env.api.crypto.now();
    let slot = env
        .agents
        .get_enroll_slot(caller.authed.actor.user, enroll_id, now)
        .await
        .map_err(AppError::from)?
        .ok_or_else(Problem::not_found)?;
    Ok(Json(EnrollCandidateResponse {
        enroll_id: b64url::encode(&slot.enroll_id),
        candidate_device_id: slot.candidate_device_id.0,
        candidate_approver_id: slot.candidate_approver_id.0,
        entry: b64url::encode(&slot.entry_bytes),
        sig: b64url::encode(&slot.sig),
        mac: b64url::encode(&slot.mac),
        expires_at: slot.expires_at.unix_timestamp(),
    }))
}

async fn update_approvers<S, P, K, A>(
    State(env): State<Env<S, P, K, A>>,
    caller: EnrolledApprover,
    body: CappedBody<MAX_APPROVERS_BODY_BYTES>,
) -> Result<StatusCode, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    A: AgentRepo + Clone + 'static,
{
    let req: UpdateApproversRequest = body.json()?;
    let user = caller.authed.actor.user;
    let current = env
        .agents
        .account_state(user)
        .await
        .map_err(AppError::from)?
        .filter(|s| s.enabled)
        .ok_or_else(|| agent_problem(AgentError::NotEnabled))?;
    let current_body = decode_stored_approver_set_body(&current.approver_set_signed)?;

    let next_signed = decode("approverSetSigned", &req.approver_set_signed)?;
    let current_epoch = current.current_approver_epoch;
    let current_hash = current.approver_set_hash;
    // Verify hash-chain continuity, consecutive epoch == current + 1, active signer, and
    // monotonic tombstone preservation on the blocking pool.
    let (current_body, next_signed, next_body, next_hash) = verify_blocking(move || {
        let (next_body, next_hash) =
            verify_next_approver_set(&current_body, &current_hash, &next_signed).map_err(|_| {
                if let Ok(decoded) = decode_stored_approver_set_body(&next_signed)
                    && decoded.approver_epoch != current_epoch.saturating_add(1)
                {
                    return agent_problem(AgentError::Conflict(
                        "approver_epoch does not equal current_approver_epoch + 1",
                    ));
                }
                Problem::bad_request("approverSetSigned failed hash-chain or signature check")
            })?;
        Ok((current_body, next_signed, next_body, next_hash))
    })
    .await?;
    if next_body.signer_approver_id != caller.binding.approver_id.0.into_bytes() {
        return Err(Problem::new(
            StatusCode::FORBIDDEN,
            "signer-mismatch",
            "ApproverSet update must be signed by the calling enrolled approver",
        ));
    }

    let now = env.api.crypto.now();
    // Verify that every newly introduced approver corresponds to an active device of this account
    // that completed authenticated proof-of-possession via `/approvers/enroll`, with no duplicate
    // `device_id` and no in-place key mutation on existing active approvers.
    let current_by_id: BTreeMap<[u8; 16], &ApproverEntry> = current_body
        .active
        .iter()
        .map(|e| (e.approver_id, e))
        .collect();
    let user_devices: BTreeSet<DeviceId> = DeviceRepo::list(&env.api.store, user)
        .await
        .map_err(AppError::from)?
        .into_iter()
        .map(|d| d.id)
        .collect();

    let enroll_slot = match req.enroll_id.as_deref() {
        Some(raw) => {
            let id = decode_array::<32>("enrollId", raw)?;
            let slot = env
                .agents
                .get_enroll_slot(user, id, now)
                .await
                .map_err(AppError::from)?
                .ok_or_else(|| Problem::bad_request("enrollId was not found or has expired"))?;
            Some(slot)
        }
        None => None,
    };

    let mut seen_devices = BTreeSet::new();
    for entry in &next_body.active {
        let dev_id = DeviceId(Uuid::from_bytes(entry.device_id));
        if !seen_devices.insert(dev_id) {
            return Err(Problem::bad_request(
                "duplicate device_id across active approvers",
            ));
        }
        if !user_devices.contains(&dev_id) {
            return Err(Problem::bad_request(
                "every active approver device_id must belong to an active device of this account",
            ));
        }
        if let Some(prev) = current_by_id.get(&entry.approver_id) {
            if prev.device_id != entry.device_id
                || prev.sig_suite != entry.sig_suite
                || prev.approver_sig_pk != entry.approver_sig_pk
                || prev.lease_sig_pk != entry.lease_sig_pk
                || prev.kx_suite != entry.kx_suite
                || prev.approver_kx_pk != entry.approver_kx_pk
            {
                return Err(Problem::bad_request(
                    "existing approver_id cannot mutate device_id, suites, or public keys in place",
                ));
            }
        } else {
            let slot = enroll_slot.as_ref().ok_or_else(|| {
                Problem::bad_request(
                    "adding a new approver requires enrollId from POST /kem/v1/agents/approvers/enroll",
                )
            })?;
            let enrolled_entry = ApproverEntry::from_bytes(&slot.entry_bytes)
                .map_err(|_| Problem::bad_request("enrolled candidate entry is corrupt"))?;
            if &enrolled_entry != entry {
                return Err(Problem::bad_request(
                    "new approver entry does not match the authenticated candidate enrollment slot",
                ));
            }
        }
    }

    // Validate per-runner ApproverSetBoxes.
    let mut seen_runners = BTreeSet::new();
    let mut runner_updates = Vec::with_capacity(req.runner_boxes.len());
    for item in &req.runner_boxes {
        let runner_id = RunnerId(item.runner_id);
        if !seen_runners.insert(runner_id) {
            return Err(Problem::bad_request("duplicate runnerId in runnerBoxes"));
        }
        let box_bytes = decode("box", &item.box_b64u)?;
        if box_bytes.is_empty() || box_bytes.len() > MAX_APPROVER_SET_BOX_LEN {
            return Err(Problem::bad_request(
                "ApproverSetBox length must be between 1 and 65,536 bytes",
            ));
        }
        runner_updates.push(RunnerApproverUpdate {
            user,
            runner_id,
            approver_epoch: next_body.approver_epoch,
            box_bytes,
            created_at: now,
        });
    }

    let next_state = AgentAccountState {
        user,
        enabled: true,
        current_approver_epoch: next_body.approver_epoch,
        approver_set_hash: next_hash,
        approver_set_signed: next_signed,
        updated_at: now,
    };
    let next_bindings: Vec<ApproverBinding> = next_body
        .active
        .iter()
        .map(|entry| {
            let mut binding = approver_binding_from_entry(user, entry, now);
            // Only a new approver brings a key: the session that asked to enrol it.
            if !current_by_id.contains_key(&entry.approver_id) {
                binding.dpop_jkt = enroll_slot.as_ref().and_then(|s| s.dpop_jkt.clone());
            }
            binding
        })
        .collect();

    env.agents
        .update_approver_set(
            user,
            current.current_approver_epoch,
            &next_state,
            &next_bindings,
            &runner_updates,
        )
        .await
        .map_err(agent_problem)?;

    if let Some(slot) = enroll_slot {
        let _ = env.agents.delete_enroll_slot(user, slot.enroll_id).await;
    }
    for update in &runner_updates {
        env.api.hub.wake_runner(update.runner_id);
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn open_pair<S, P, K, A>(
    State(env): State<Env<S, P, K, A>>,
    caller: EnrolledApprover,
    body: CappedBody<MAX_PAIR_BODY_BYTES>,
) -> Result<(StatusCode, Json<OpenPairResponse>), Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    A: AgentRepo + Clone + 'static,
{
    crate::limits::server_has_room(&env.api.live)?;
    let req: OpenPairRequest = body.json()?;
    let pairing_id = decode_array::<32>("pairingId", &req.pairing_id)?;
    let verifier = decode_array::<32>("pollVerifier", &req.poll_verifier)?;
    let phone_init_body = decode("phoneInitBody", &req.phone_init_body)?;
    let phone_sig = decode("phoneSig", &req.phone_sig)?;
    let phone_mac = decode_array::<32>("phoneMac", &req.phone_mac)?;

    let account_state = env
        .agents
        .account_state(caller.authed.actor.user)
        .await
        .map_err(AppError::from)?
        .filter(|s| s.enabled)
        .ok_or_else(|| agent_problem(AgentError::NotEnabled))?;

    let pk = approver_pk_from_binding(&caller.binding)?;
    let user_bytes = caller.authed.actor.user.0.into_bytes();
    let approver_bytes = caller.binding.approver_id.0.into_bytes();
    let expected_approver_set = account_state.approver_set_signed;
    let (phone_init_body, phone_sig, init_expires_at) = verify_blocking(move || {
        let init = PhonePairInitBody::decode(&phone_init_body)
            .map_err(|_| Problem::bad_request("phoneInitBody is malformed"))?;
        if init.pairing_id != pairing_id
            || init.account_id != user_bytes
            || init.enrolling_approver_id != approver_bytes
        {
            return Err(Problem::bad_request(
                "phoneInitBody does not match pairingId, account, or calling approver",
            ));
        }
        if init.approver_set_signed != expected_approver_set {
            return Err(agent_problem(AgentError::Conflict(
                "phoneInitBody approver_set_signed does not match current account ApproverSet",
            )));
        }
        pk.verify(sig_ctx::AGENT_PAIR_PHONE, &phone_init_body, &phone_sig)
            .map_err(|_| Problem::bad_request("phoneSig failed verification"))?;
        Ok((phone_init_body, phone_sig, init.expires_at))
    })
    .await?;

    let now = env.api.crypto.now();
    let now_unix = now.unix_timestamp();
    let expires_unix = if let Some(qr_created) = req.qr_created_at {
        if qr_created > now_unix + QR_CLOCK_SKEW_SECS
            || qr_created < now_unix - QR_SCAN_TTL_SECS - QR_CLOCK_SKEW_SECS
        {
            return Err(Problem::bad_request("QR code has expired"));
        }
        (now_unix + QR_EXTEND_TTL_SECS)
            .min(qr_created + QR_MAX_TOTAL_TTL_SECS)
            .min(init_expires_at)
    } else {
        (now_unix + QR_SCAN_TTL_SECS).min(init_expires_at)
    };
    if expires_unix <= now_unix {
        return Err(Problem::bad_request(
            "pairing slot expires_at is in the past",
        ));
    }
    let expires_at = OffsetDateTime::from_unix_timestamp(expires_unix)
        .map_err(|_| Problem::bad_request("invalid expiresAt"))?;

    let slot = PairingSlot {
        pairing_id,
        user: caller.authed.actor.user,
        enrolling_approver_id: caller.binding.approver_id,
        poll_verifier: verifier,
        phone_init_body,
        phone_sig,
        phone_mac,
        runner_commit_body: None,
        runner_sig: None,
        runner_mac: None,
        runner_id: None,
        runner_dpop_jkt: None,
        activated: false,
        staged_tokens: None,
        created_at: now,
        expires_at,
    };
    env.agents
        .create_pairing_slot(&slot, now)
        .await
        .map_err(agent_problem)?;
    Ok((
        StatusCode::CREATED,
        Json(OpenPairResponse {
            pairing_id: b64url::encode(&pairing_id),
            expires_at: expires_unix,
        }),
    ))
}

async fn get_pair_status<S, P, K, A>(
    State(env): State<Env<S, P, K, A>>,
    caller: EnrolledApprover,
    Path(pairing_id_raw): Path<String>,
) -> Result<Json<PairStatusResponse>, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    A: AgentRepo + Clone + 'static,
{
    let pairing_id = decode_array::<32>("pairingId", &pairing_id_raw)?;
    let now = env.api.crypto.now();
    let slot = env
        .agents
        .get_pairing_slot(pairing_id, now)
        .await
        .map_err(AppError::from)?
        .filter(|s| s.user == caller.authed.actor.user)
        .ok_or_else(Problem::not_found)?;
    let status = if slot.activated {
        "activated"
    } else if slot.runner_commit_body.is_some() {
        "committed"
    } else {
        "open"
    };
    Ok(Json(PairStatusResponse {
        pairing_id: b64url::encode(&slot.pairing_id),
        status,
        expires_at: slot.expires_at.unix_timestamp(),
        runner_id: slot.runner_id.map(|r| r.0),
        runner_commit_body: slot.runner_commit_body.as_deref().map(b64url::encode),
        runner_sig: slot.runner_sig.as_deref().map(b64url::encode),
        runner_mac: slot.runner_mac.as_ref().map(|m| b64url::encode(m)),
    }))
}

/// The signed `ApproverSet` a slot's `PhonePairInit` was opened with. Activation requires it to be
/// the account's current one still.
fn opened_approver_set(phone_init_body: &[u8]) -> Result<Vec<u8>, Problem> {
    PhonePairInitBody::decode(phone_init_body)
        .map(|init| init.approver_set_signed)
        .map_err(|_| {
            Problem::from(AppError::Store(
                "stored phoneInitBody is malformed".to_owned(),
            ))
        })
}

async fn activate_pair<S, P, K, A>(
    State(env): State<Env<S, P, K, A>>,
    caller: EnrolledApprover,
    Path(pairing_id_raw): Path<String>,
) -> Result<StatusCode, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    A: AgentRepo + Clone + 'static,
{
    let pairing_id = decode_array::<32>("pairingId", &pairing_id_raw)?;
    let now = env.api.crypto.now();
    let slot = env
        .agents
        .get_pairing_slot(pairing_id, now)
        .await
        .map_err(AppError::from)?
        .filter(|s| s.user == caller.authed.actor.user)
        .ok_or_else(Problem::not_found)?;
    if slot.enrolling_approver_id != caller.binding.approver_id {
        return Err(Problem::new(
            StatusCode::FORBIDDEN,
            "approver-mismatch",
            "Only the enrolling approver that opened this pairing slot may activate it",
        ));
    }
    let (Some(runner_id), Some(dpop_jkt)) = (slot.runner_id, slot.runner_dpop_jkt) else {
        return Err(agent_problem(AgentError::Conflict(
            "runner has not committed to this pairing slot yet",
        )));
    };
    let approver_set_signed = opened_approver_set(&slot.phone_init_body)?;
    // A runner brings notices and a manifest: none is added to a full account or disk.
    crate::limits::check_new_data(
        &env.api.store,
        &env.api.live,
        Owner::User(caller.authed.actor.user),
        1,
    )
    .await?;
    let generated = generate_runner_tokens(&env.api.crypto);
    let runner = PairedRunner {
        runner_id,
        user: caller.authed.actor.user,
        dpop_jkt,
        access_token_hash: generated.access_hash,
        refresh_token_hash: generated.refresh_hash,
        access_expires_at: now + Duration::seconds(RUNNER_ACCESS_TTL_SECS),
        revoked: false,
        created_at: now,
        revoked_at: None,
    };
    let staged = StagedRunnerTokens {
        runner_id,
        access_token: generated.access_token,
        refresh_token: generated.refresh_token,
        expires_in: RUNNER_ACCESS_TTL_SECS,
    };
    env.agents
        .activate_pairing_slot(
            caller.authed.actor.user,
            pairing_id,
            &approver_set_signed,
            &runner,
            &staged,
            now,
        )
        .await
        .map_err(agent_problem)?;
    Ok(StatusCode::NO_CONTENT)
}

// ---- Runner QR Pairing Handlers ----

async fn runner_pair_fetch<S, P, K, A>(
    State(env): State<Env<S, P, K, A>>,
    _guard: PairPollGuarded,
    MaybeView(view): MaybeView,
    Path(pairing_id_raw): Path<String>,
    headers: HeaderMap,
) -> Result<Json<PairFetchResponse>, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    A: AgentRepo + Clone + 'static,
{
    let pairing_id = decode_array::<32>("pairingId", &pairing_id_raw)?;
    let now = env.api.crypto.now();
    let slot = env
        .agents
        .get_pairing_slot(pairing_id, now)
        .await
        .map_err(AppError::from)?
        .ok_or_else(Problem::not_found)?;
    check_pair_poll(&headers, &slot.poll_verifier)?;
    require_home_server(view.as_ref(), slot.user).await?;
    Ok(Json(PairFetchResponse {
        pairing_id: b64url::encode(&slot.pairing_id),
        account_id: slot.user.0,
        phone_init_body: b64url::encode(&slot.phone_init_body),
        phone_sig: b64url::encode(&slot.phone_sig),
        phone_mac: b64url::encode(&slot.phone_mac),
        expires_at: slot.expires_at.unix_timestamp(),
    }))
}

async fn runner_pair_commit<S, P, K, A>(
    State(env): State<Env<S, P, K, A>>,
    PairDpopGuarded(dpop): PairDpopGuarded,
    MaybeView(view): MaybeView,
    Path(pairing_id_raw): Path<String>,
    headers: HeaderMap,
    body: CappedBody<MAX_PAIR_BODY_BYTES>,
) -> Result<StatusCode, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    A: AgentRepo + Clone + 'static,
{
    let pairing_id = decode_array::<32>("pairingId", &pairing_id_raw)?;
    let now = env.api.crypto.now();
    let slot = env
        .agents
        .get_pairing_slot(pairing_id, now)
        .await
        .map_err(AppError::from)?
        .ok_or_else(Problem::not_found)?;
    check_pair_poll(&headers, &slot.poll_verifier)?;
    require_home_server(view.as_ref(), slot.user).await?;

    let req: RunnerPairCommitRequest = body.json()?;
    let commit_body = decode("runnerCommitBody", &req.runner_commit_body)?;
    let runner_sig = decode("runnerSig", &req.runner_sig)?;
    let runner_mac = decode_array::<32>("runnerMac", &req.runner_mac)?;

    let expected_init_hash = sha256(&slot.phone_init_body);
    let slot_user_bytes = slot.user.0.into_bytes();
    let dpop_jkt = dpop.jkt.clone();
    let (commit_body, runner_sig, runner_id) = verify_blocking(move || {
        let commit = RunnerPairCommitBody::decode(&commit_body)
            .map_err(|_| Problem::bad_request("runnerCommitBody is malformed"))?;
        if commit.pairing_id != pairing_id || commit.account_id != slot_user_bytes {
            return Err(Problem::bad_request(
                "runnerCommitBody does not match pairingId or account",
            ));
        }
        if !ct_eq(&commit.phone_binding_hash, &expected_init_hash) {
            return Err(Problem::bad_request(
                "runnerCommitBody phone_binding_hash does not match PhonePairInitBody",
            ));
        }
        let commit_jkt = jwk_thumbprint_from_json(&commit.dpop_jwk_json)
            .map_err(|_| Problem::bad_request("runnerCommitBody dpop_jwk_json is invalid"))?;
        if !ct_eq(commit_jkt.as_bytes(), dpop_jkt.as_bytes()) {
            return Err(Problem::bad_request(
                "runnerCommitBody dpop_jwk_json does not match DPoP proof key",
            ));
        }
        commit
            .runner_sig_pk
            .verify(sig_ctx::AGENT_PAIR_RUNNER, &commit_body, &runner_sig)
            .map_err(|_| Problem::bad_request("runnerSig failed verification"))?;
        let runner_id = RunnerId(Uuid::from_bytes(commit.runner_id));
        Ok((commit_body, runner_sig, runner_id))
    })
    .await?;

    env.api
        .dpop
        .record_for_account(
            &dpop.pending,
            format!("runner-pairing:{}", slot.user).as_bytes(),
            env.api.now(),
        )
        .map_err(|e| dpop_problem(&env.api, e))?;

    env.agents
        .commit_pairing_slot(
            pairing_id,
            runner_id,
            &dpop.jkt,
            commit_body,
            runner_sig,
            runner_mac,
            now,
        )
        .await
        .map_err(agent_problem)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn runner_pair_claim<S, P, K, A>(
    State(env): State<Env<S, P, K, A>>,
    PairDpopGuarded(dpop): PairDpopGuarded,
    MaybeView(view): MaybeView,
    Path(pairing_id_raw): Path<String>,
    headers: HeaderMap,
) -> Result<Response, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    A: AgentRepo + Clone + 'static,
{
    let pairing_id = decode_array::<32>("pairingId", &pairing_id_raw)?;
    let now = env.api.crypto.now();
    let slot = env
        .agents
        .get_pairing_slot(pairing_id, now)
        .await
        .map_err(AppError::from)?
        .ok_or_else(Problem::not_found)?;
    check_pair_poll(&headers, &slot.poll_verifier)?;
    require_home_server(view.as_ref(), slot.user).await?;

    if !slot.activated {
        return Ok((
            StatusCode::ACCEPTED,
            Json(PendingStatusResponse {
                status: "pending_activation",
            }),
        )
            .into_response());
    }
    if !slot
        .runner_dpop_jkt
        .as_deref()
        .is_some_and(|expected| ct_eq(expected.as_bytes(), dpop.jkt.as_bytes()))
    {
        return Err(agent_problem(AgentError::Invalid(
            "DPoP key does not match committed runner",
        )));
    }
    // Record DPoP jti BEFORE destructive one-time slot claim so a replayed jti cannot destroy the
    // staged tokens before rejection.
    env.api
        .dpop
        .record_for_account(
            &dpop.pending,
            format!("runner-pairing:{}", slot.user).as_bytes(),
            env.api.now(),
        )
        .map_err(|e| dpop_problem(&env.api, e))?;

    let staged = env
        .agents
        .claim_pairing_slot(pairing_id, &dpop.jkt, now)
        .await
        .map_err(agent_problem)?;
    Ok(Json(RunnerTokenResponse {
        runner_id: staged.runner_id.0,
        access_token: staged.access_token,
        expires_in: staged.expires_in,
        refresh_token: staged.refresh_token,
    })
    .into_response())
}

// ---- Sequential Vaudenay 7-Word SAS Pairing Handlers (§4.4) ----

async fn sas_start<S, P, K, A>(
    State(env): State<Env<S, P, K, A>>,
    _guard: SasStartGuarded,
    body: CappedBody<MAX_SMALL_JSON_BYTES>,
) -> Result<(StatusCode, Json<SasStartResponse>), Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    A: AgentRepo + Clone + 'static,
{
    let req: SasStartRequest = if body.is_blank() {
        SasStartRequest::default()
    } else {
        body.json()?
    };
    let mut sas_id = [0u8; 32];
    env.api.crypto.fill(&mut sas_id);
    let (verifier, pair_poll) = match req.poll_verifier {
        Some(raw) => (decode_array::<32>("pollVerifier", &raw)?, None),
        None => {
            let mut k_poll = [0u8; 32];
            env.api.crypto.fill(&mut k_poll);
            (poll_verifier(&k_poll), Some(b64url::encode(&k_poll)))
        }
    };
    let now = env.api.crypto.now();
    let expires_at = now + Duration::seconds(SAS_TTL_SECS);
    let slot = SasPairingSlot {
        sas_id,
        poll_verifier: verifier,
        user: None,
        enrolling_approver_id: None,
        c_phone: None,
        c_phone_locked: false,
        runner_commit_body: None,
        runner_sig: None,
        r_runner: None,
        runner_id: None,
        runner_dpop_jkt: None,
        phone_init_body: None,
        phone_sig: None,
        r_phone: None,
        activated: false,
        staged_tokens: None,
        created_at: now,
        expires_at,
    };
    env.agents
        .create_sas_slot(&slot, now)
        .await
        .map_err(agent_problem)?;
    Ok((
        StatusCode::CREATED,
        Json(SasStartResponse {
            sas_id: b64url::encode(&sas_id),
            expires_at: expires_at.unix_timestamp(),
            pair_poll,
        }),
    ))
}

async fn sas_phone_commit_handler<S, P, K, A>(
    State(env): State<Env<S, P, K, A>>,
    caller: EnrolledApprover,
    body: CappedBody<MAX_SMALL_JSON_BYTES>,
) -> Result<StatusCode, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    A: AgentRepo + Clone + 'static,
{
    crate::limits::server_has_room(&env.api.live)?;
    let req: SasPhoneCommitRequest = body.json()?;
    let sas_id = decode_array::<32>("sasId", &req.sas_id)?;
    let c_phone = decode_array::<32>("cPhone", &req.c_phone)?;
    let now = env.api.crypto.now();
    env.agents
        .set_sas_phone_commit(
            sas_id,
            caller.authed.actor.user,
            caller.binding.approver_id,
            c_phone,
            now,
        )
        .await
        .map_err(agent_problem)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn sas_runner_fetch<S, P, K, A>(
    State(env): State<Env<S, P, K, A>>,
    _guard: PairPollGuarded,
    MaybeView(view): MaybeView,
    Path(sas_id_raw): Path<String>,
    headers: HeaderMap,
) -> Result<Response, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    A: AgentRepo + Clone + 'static,
{
    let sas_id = decode_array::<32>("sasId", &sas_id_raw)?;
    let now = env.api.crypto.now();
    let slot = env
        .agents
        .get_sas_slot(sas_id, now)
        .await
        .map_err(AppError::from)?
        .ok_or_else(Problem::not_found)?;
    check_pair_poll(&headers, &slot.poll_verifier)?;
    if let Some(user) = slot.user {
        require_home_server(view.as_ref(), user).await?;
    }
    if slot.c_phone.is_none() {
        return Ok((
            StatusCode::ACCEPTED,
            Json(SasFetchResponse {
                sas_id: b64url::encode(&slot.sas_id),
                status: "waiting_phone_commit",
                expires_at: slot.expires_at.unix_timestamp(),
                account_id: slot.user.map(|u| u.0),
                c_phone: None,
                phone_init_body: None,
                phone_sig: None,
                r_phone: None,
                activated: false,
            }),
        )
            .into_response());
    }
    // Atomically lock C_phone immutable before Step B.
    let locked = if !slot.c_phone_locked {
        env.agents
            .lock_sas_phone_commit(sas_id, now)
            .await
            .map_err(agent_problem)?
    } else {
        slot
    };
    let status = if locked.phone_init_body.is_some() {
        "phone_revealed"
    } else {
        "phone_committed"
    };
    Ok(Json(SasFetchResponse {
        sas_id: b64url::encode(&locked.sas_id),
        status,
        expires_at: locked.expires_at.unix_timestamp(),
        account_id: locked.user.map(|u| u.0),
        c_phone: locked.c_phone.as_ref().map(|c| b64url::encode(c)),
        phone_init_body: locked.phone_init_body.as_deref().map(b64url::encode),
        phone_sig: locked.phone_sig.as_deref().map(b64url::encode),
        r_phone: locked.r_phone.as_ref().map(|r| b64url::encode(r)),
        activated: locked.activated,
    })
    .into_response())
}

async fn sas_runner_commit<S, P, K, A>(
    State(env): State<Env<S, P, K, A>>,
    PairDpopGuarded(dpop): PairDpopGuarded,
    MaybeView(view): MaybeView,
    Path(sas_id_raw): Path<String>,
    headers: HeaderMap,
    body: CappedBody<MAX_PAIR_BODY_BYTES>,
) -> Result<StatusCode, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    A: AgentRepo + Clone + 'static,
{
    let sas_id = decode_array::<32>("sasId", &sas_id_raw)?;
    let now = env.api.crypto.now();
    let slot = env
        .agents
        .get_sas_slot(sas_id, now)
        .await
        .map_err(AppError::from)?
        .ok_or_else(Problem::not_found)?;
    check_pair_poll(&headers, &slot.poll_verifier)?;
    let (Some(user), Some(c_phone)) = (slot.user, slot.c_phone) else {
        return Err(agent_problem(AgentError::Conflict(
            "phone has not committed C_phone yet",
        )));
    };
    if !slot.c_phone_locked {
        return Err(agent_problem(AgentError::Conflict(
            "runner must fetch and lock C_phone before committing",
        )));
    }
    require_home_server(view.as_ref(), user).await?;

    let req: SasRunnerCommitRequest = body.json()?;
    let commit_body = decode("runnerCommitBody", &req.runner_commit_body)?;
    let runner_sig = decode("runnerSig", &req.runner_sig)?;
    let r_runner = decode_array::<32>("rRunner", &req.r_runner)?;

    let user_bytes = user.0.into_bytes();
    let dpop_jkt = dpop.jkt.clone();
    let (commit_body, runner_sig, runner_id) = verify_blocking(move || {
        let commit = RunnerPairCommitBody::decode(&commit_body)
            .map_err(|_| Problem::bad_request("runnerCommitBody is malformed"))?;
        if commit.pairing_id != sas_id
            || commit.account_id != user_bytes
            || !ct_eq(&commit.phone_binding_hash, &c_phone)
        {
            return Err(Problem::bad_request(
                "runnerCommitBody does not match sasId, account, or locked C_phone",
            ));
        }
        let commit_jkt = jwk_thumbprint_from_json(&commit.dpop_jwk_json)
            .map_err(|_| Problem::bad_request("runnerCommitBody dpop_jwk_json is invalid"))?;
        if !ct_eq(commit_jkt.as_bytes(), dpop_jkt.as_bytes()) {
            return Err(Problem::bad_request(
                "runnerCommitBody dpop_jwk_json does not match DPoP proof key",
            ));
        }
        commit
            .runner_sig_pk
            .verify(sig_ctx::AGENT_PAIR_RUNNER, &commit_body, &runner_sig)
            .map_err(|_| Problem::bad_request("runnerSig failed verification"))?;
        let runner_id = RunnerId(Uuid::from_bytes(commit.runner_id));
        Ok((commit_body, runner_sig, runner_id))
    })
    .await?;

    env.api
        .dpop
        .record_for_account(
            &dpop.pending,
            format!("runner-pairing:{user}").as_bytes(),
            env.api.now(),
        )
        .map_err(|e| dpop_problem(&env.api, e))?;

    env.agents
        .set_sas_runner_commit(
            sas_id,
            runner_id,
            &dpop.jkt,
            commit_body,
            runner_sig,
            r_runner,
            now,
        )
        .await
        .map_err(agent_problem)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn sas_phone_status<S, P, K, A>(
    State(env): State<Env<S, P, K, A>>,
    caller: EnrolledApprover,
    Path(sas_id_raw): Path<String>,
) -> Result<Json<SasPhoneStatusResponse>, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    A: AgentRepo + Clone + 'static,
{
    let sas_id = decode_array::<32>("sasId", &sas_id_raw)?;
    let now = env.api.crypto.now();
    let slot = env
        .agents
        .get_sas_slot(sas_id, now)
        .await
        .map_err(AppError::from)?
        .filter(|s| s.user == Some(caller.authed.actor.user))
        .ok_or_else(Problem::not_found)?;
    let status = if slot.activated {
        "activated"
    } else if slot.phone_init_body.is_some() {
        "phone_revealed"
    } else if slot.runner_commit_body.is_some() {
        "runner_committed"
    } else if slot.c_phone_locked {
        "c_phone_locked"
    } else {
        "phone_committed"
    };
    Ok(Json(SasPhoneStatusResponse {
        sas_id: b64url::encode(&slot.sas_id),
        status,
        c_phone_locked: slot.c_phone_locked,
        expires_at: slot.expires_at.unix_timestamp(),
        runner_id: slot.runner_id.map(|r| r.0),
        runner_commit_body: slot.runner_commit_body.as_deref().map(b64url::encode),
        runner_sig: slot.runner_sig.as_deref().map(b64url::encode),
        r_runner: slot.r_runner.as_ref().map(|r| b64url::encode(r)),
        activated: slot.activated,
    }))
}

async fn sas_phone_reveal<S, P, K, A>(
    State(env): State<Env<S, P, K, A>>,
    caller: EnrolledApprover,
    Path(sas_id_raw): Path<String>,
    body: CappedBody<MAX_PAIR_BODY_BYTES>,
) -> Result<StatusCode, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    A: AgentRepo + Clone + 'static,
{
    crate::limits::server_has_room(&env.api.live)?;
    let sas_id = decode_array::<32>("sasId", &sas_id_raw)?;
    let req: SasPhoneRevealRequest = body.json()?;
    let phone_init_body = decode("phoneInitBody", &req.phone_init_body)?;
    let phone_sig = decode("phoneSig", &req.phone_sig)?;
    let r_phone = decode_array::<32>("rPhone", &req.r_phone)?;

    let now = env.api.crypto.now();
    let slot = env
        .agents
        .get_sas_slot(sas_id, now)
        .await
        .map_err(AppError::from)?
        .filter(|s| s.user == Some(caller.authed.actor.user))
        .ok_or_else(Problem::not_found)?;
    if slot.enrolling_approver_id != Some(caller.binding.approver_id) {
        return Err(Problem::new(
            StatusCode::FORBIDDEN,
            "approver-mismatch",
            "Only the enrolling approver that committed C_phone may reveal it",
        ));
    }
    let Some(c_phone) = slot.c_phone else {
        return Err(agent_problem(AgentError::Conflict(
            "phone has not committed C_phone",
        )));
    };
    if slot.runner_commit_body.is_none() {
        return Err(agent_problem(AgentError::Conflict(
            "phone cannot reveal before runner commits",
        )));
    }
    let account_state = env
        .agents
        .account_state(caller.authed.actor.user)
        .await
        .map_err(AppError::from)?
        .filter(|s| s.enabled)
        .ok_or_else(|| agent_problem(AgentError::NotEnabled))?;

    let pk = approver_pk_from_binding(&caller.binding)?;
    let user_bytes = caller.authed.actor.user.0.into_bytes();
    let approver_bytes = caller.binding.approver_id.0.into_bytes();
    let expected_approver_set = account_state.approver_set_signed;
    let (phone_init_body, phone_sig) = verify_blocking(move || {
        let computed_c = sas_phone_commit(&phone_init_body, &phone_sig, &r_phone)
            .map_err(|_| Problem::bad_request("failed to compute SAS commitment"))?;
        if !ct_eq(&computed_c, &c_phone) {
            return Err(Problem::bad_request(
                "revealed opening does not match committed C_phone",
            ));
        }
        let init = PhonePairInitBody::decode(&phone_init_body)
            .map_err(|_| Problem::bad_request("phoneInitBody is malformed"))?;
        if init.pairing_id != sas_id
            || init.account_id != user_bytes
            || init.enrolling_approver_id != approver_bytes
        {
            return Err(Problem::bad_request(
                "phoneInitBody does not match sasId, account, or calling approver",
            ));
        }
        if init.approver_set_signed != expected_approver_set {
            return Err(agent_problem(AgentError::Conflict(
                "phoneInitBody approver_set_signed does not match current account ApproverSet",
            )));
        }
        pk.verify(sig_ctx::AGENT_PAIR_PHONE, &phone_init_body, &phone_sig)
            .map_err(|_| Problem::bad_request("phoneSig failed verification"))?;
        Ok((phone_init_body, phone_sig))
    })
    .await?;

    env.agents
        .set_sas_phone_reveal(
            sas_id,
            caller.authed.actor.user,
            phone_init_body,
            phone_sig,
            r_phone,
            now,
        )
        .await
        .map_err(agent_problem)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn sas_activate<S, P, K, A>(
    State(env): State<Env<S, P, K, A>>,
    caller: EnrolledApprover,
    Path(sas_id_raw): Path<String>,
) -> Result<StatusCode, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    A: AgentRepo + Clone + 'static,
{
    let sas_id = decode_array::<32>("sasId", &sas_id_raw)?;
    let now = env.api.crypto.now();
    let slot = env
        .agents
        .get_sas_slot(sas_id, now)
        .await
        .map_err(AppError::from)?
        .filter(|s| s.user == Some(caller.authed.actor.user))
        .ok_or_else(Problem::not_found)?;
    if slot.enrolling_approver_id != Some(caller.binding.approver_id) {
        return Err(Problem::new(
            StatusCode::FORBIDDEN,
            "approver-mismatch",
            "Only the enrolling approver that ran this SAS handshake may activate it",
        ));
    }
    let (Some(runner_id), Some(dpop_jkt), Some(phone_init_body)) =
        (slot.runner_id, slot.runner_dpop_jkt, slot.phone_init_body)
    else {
        return Err(agent_problem(AgentError::Conflict(
            "SAS handshake is not ready to activate",
        )));
    };
    let approver_set_signed = opened_approver_set(&phone_init_body)?;
    // A runner brings notices and a manifest: none is added to a full account or disk.
    crate::limits::check_new_data(
        &env.api.store,
        &env.api.live,
        Owner::User(caller.authed.actor.user),
        1,
    )
    .await?;
    let generated = generate_runner_tokens(&env.api.crypto);
    let runner = PairedRunner {
        runner_id,
        user: caller.authed.actor.user,
        dpop_jkt,
        access_token_hash: generated.access_hash,
        refresh_token_hash: generated.refresh_hash,
        access_expires_at: now + Duration::seconds(RUNNER_ACCESS_TTL_SECS),
        revoked: false,
        created_at: now,
        revoked_at: None,
    };
    let staged = StagedRunnerTokens {
        runner_id,
        access_token: generated.access_token,
        refresh_token: generated.refresh_token,
        expires_in: RUNNER_ACCESS_TTL_SECS,
    };
    env.agents
        .activate_sas_slot(
            caller.authed.actor.user,
            sas_id,
            &approver_set_signed,
            &runner,
            &staged,
            now,
        )
        .await
        .map_err(agent_problem)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn sas_runner_claim<S, P, K, A>(
    State(env): State<Env<S, P, K, A>>,
    PairDpopGuarded(dpop): PairDpopGuarded,
    MaybeView(view): MaybeView,
    Path(sas_id_raw): Path<String>,
    headers: HeaderMap,
) -> Result<Response, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    A: AgentRepo + Clone + 'static,
{
    let sas_id = decode_array::<32>("sasId", &sas_id_raw)?;
    let now = env.api.crypto.now();
    let slot = env
        .agents
        .get_sas_slot(sas_id, now)
        .await
        .map_err(AppError::from)?
        .ok_or_else(Problem::not_found)?;
    check_pair_poll(&headers, &slot.poll_verifier)?;
    if let Some(user) = slot.user {
        require_home_server(view.as_ref(), user).await?;
    }
    if !slot.activated {
        return Ok((
            StatusCode::ACCEPTED,
            Json(PendingStatusResponse {
                status: "pending_activation",
            }),
        )
            .into_response());
    }
    if !slot
        .runner_dpop_jkt
        .as_deref()
        .is_some_and(|expected| ct_eq(expected.as_bytes(), dpop.jkt.as_bytes()))
    {
        return Err(agent_problem(AgentError::Invalid(
            "DPoP key does not match committed runner",
        )));
    }
    // Record DPoP jti BEFORE destructive one-time slot claim.
    if let Some(user) = slot.user {
        env.api
            .dpop
            .record_for_account(
                &dpop.pending,
                format!("runner-pairing:{user}").as_bytes(),
                env.api.now(),
            )
            .map_err(|e| dpop_problem(&env.api, e))?;
    }
    let staged = env
        .agents
        .claim_sas_slot(sas_id, &dpop.jkt, now)
        .await
        .map_err(agent_problem)?;
    Ok(Json(RunnerTokenResponse {
        runner_id: staged.runner_id.0,
        access_token: staged.access_token,
        expires_in: staged.expires_in,
        refresh_token: staged.refresh_token,
    })
    .into_response())
}

// ---- Phone Runner Management, Requests, Releases, Controls, Manifests & Notices ----

async fn revoke_runner_handler<S, P, K, A>(
    State(env): State<Env<S, P, K, A>>,
    caller: EnrolledApprover,
    Path(runner_id_raw): Path<String>,
) -> Result<StatusCode, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    A: AgentRepo + Clone + 'static,
{
    let runner_id = RunnerId(parse_uuid_param("runnerId", &runner_id_raw)?);
    let now = env.api.crypto.now();
    let revoked = env
        .agents
        .revoke_runner(caller.authed.actor.user, runner_id, now)
        .await
        .map_err(AppError::from)?;
    if !revoked {
        return Err(Problem::not_found());
    }
    env.api.hub.revoke_runner(runner_id);
    Ok(StatusCode::NO_CONTENT)
}

async fn list_requests<S, P, K, A>(
    State(env): State<Env<S, P, K, A>>,
    caller: EnrolledApprover,
    Query(query): Query<RequestsQuery>,
) -> Result<Json<PendingRequestsResponse>, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    A: AgentRepo + Clone + 'static,
{
    let now = env.api.crypto.now();
    let limit = query
        .limit
        .unwrap_or(MAX_PENDING_REQUESTS_PAGE_LIMIT)
        .clamp(1, MAX_PENDING_REQUESTS_PAGE_LIMIT);
    let items = env
        .agents
        .list_pending_requests_for_approver(
            caller.authed.actor.user,
            caller.binding.approver_id,
            now,
            limit,
        )
        .await
        .map_err(AppError::from)?;
    let requests = items
        .into_iter()
        .map(|r| PendingRequestDto {
            request_id: r.request_id.0,
            runner_id: r.runner_id.0,
            created_at: r.created_at.unix_timestamp(),
            expires_at: r.expires_at.unix_timestamp(),
            body_ct: b64url::encode(&r.body_ct),
            key_box: b64url::encode(&r.key_box),
        })
        .collect();
    Ok(Json(PendingRequestsResponse { requests }))
}

async fn submit_release<S, P, K, A>(
    State(env): State<Env<S, P, K, A>>,
    caller: EnrolledApprover,
    Path(request_id_raw): Path<String>,
    headers: HeaderMap,
    body: CappedBody<RELEASE_BOX_LEN>,
) -> Result<StatusCode, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    A: AgentRepo + Clone + 'static,
{
    require_octet_stream(&headers)?;
    let request_id = AgentRequestId(parse_uuid_param("requestId", &request_id_raw)?);
    if body.0.len() != RELEASE_BOX_LEN {
        return Err(Problem::bad_request(format!(
            "release box must be exactly {RELEASE_BOX_LEN} bytes"
        )));
    }
    let now = env.api.crypto.now();
    let runner_id = env
        .agents
        .submit_release(
            caller.authed.actor.user,
            caller.binding.approver_id,
            request_id,
            body.into_vec(),
            now,
        )
        .await
        .map_err(agent_problem)?;
    env.api.hub.wake_runner(runner_id);
    Ok(StatusCode::NO_CONTENT)
}

async fn push_control<S, P, K, A>(
    State(env): State<Env<S, P, K, A>>,
    caller: EnrolledApprover,
    Path(runner_id_raw): Path<String>,
    headers: HeaderMap,
    body: CappedBody<CONTROL_BOX_LEN>,
) -> Result<StatusCode, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    A: AgentRepo + Clone + 'static,
{
    require_octet_stream(&headers)?;
    let runner_id = RunnerId(parse_uuid_param("runnerId", &runner_id_raw)?);
    let control_id = parse_control_id_header(&headers)?;
    if body.0.len() != CONTROL_BOX_LEN {
        return Err(Problem::bad_request(format!(
            "control box must be exactly {CONTROL_BOX_LEN} bytes"
        )));
    }
    let now = env.api.crypto.now();
    let item = RunnerControlItem {
        control_id,
        user: caller.authed.actor.user,
        runner_id,
        control_box: body.into_vec(),
        created_at: now,
    };
    env.agents.push_control(item).await.map_err(agent_problem)?;
    env.api.hub.wake_runner(runner_id);
    Ok(StatusCode::NO_CONTENT)
}

async fn put_manifest<S, P, K, A>(
    State(env): State<Env<S, P, K, A>>,
    caller: EnrolledApprover,
    Path(runner_id_raw): Path<String>,
    headers: HeaderMap,
    body: CappedBody<MAX_MANIFEST_BOX_LEN>,
) -> Result<StatusCode, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    A: AgentRepo + Clone + 'static,
{
    require_octet_stream(&headers)?;
    let runner_id = RunnerId(parse_uuid_param("runnerId", &runner_id_raw)?);
    let manifest_seq = parse_manifest_seq_header(&headers)?;
    if body.0.is_empty() || body.0.len() > MAX_MANIFEST_BOX_LEN {
        return Err(Problem::bad_request(format!(
            "CapabilityManifestBox must be 1..={MAX_MANIFEST_BOX_LEN} bytes"
        )));
    }
    // A manifest that takes no more room than the one it replaces always passes: narrowing what a
    // runner may do must not wait for room.
    let held = env
        .agents
        .get_manifest(runner_id)
        .await
        .map_err(AppError::from)?
        .filter(|m| m.user == caller.authed.actor.user)
        .map_or(0, |m| m.box_bytes.len());
    let grown = body.0.len().saturating_sub(held);
    if grown > 0 {
        crate::limits::check_new_data(
            &env.api.store,
            &env.api.live,
            Owner::User(caller.authed.actor.user),
            grown as u64,
        )
        .await?;
    }
    let now = env.api.crypto.now();
    let manifest = RunnerManifest {
        user: caller.authed.actor.user,
        runner_id,
        manifest_seq,
        box_bytes: body.into_vec(),
        updated_at: now,
    };
    env.agents
        .put_manifest(manifest)
        .await
        .map_err(agent_problem)?;
    env.api.hub.wake_runner(runner_id);
    Ok(StatusCode::NO_CONTENT)
}

async fn list_notices<S, P, K, A>(
    State(env): State<Env<S, P, K, A>>,
    caller: EnrolledApprover,
    Query(query): Query<NoticesQuery>,
) -> Result<Json<ApproverNoticesResponse>, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    A: AgentRepo + Clone + 'static,
{
    let limit = query
        .limit
        .unwrap_or(MAX_NOTICES_PAGE_LIMIT)
        .clamp(1, MAX_NOTICES_PAGE_LIMIT);
    let after = query
        .after
        .as_deref()
        .map(|raw| parse_uuid_param("after", raw).map(NoticeId))
        .transpose()?;
    let (items, has_more) = env
        .agents
        .list_notices_for_approver(
            caller.authed.actor.user,
            caller.binding.approver_id,
            limit,
            after,
        )
        .await
        .map_err(AppError::from)?;
    let notices = items
        .into_iter()
        .map(|n| ApproverNoticeDto {
            notice_id: n.notice_id.0,
            runner_id: n.runner_id.0,
            request_id: n.request_id.0,
            kind: n.kind.as_str(),
            created_at: n.created_at.unix_timestamp(),
            body_ct: b64url::encode(&n.body_ct),
            key_box: b64url::encode(&n.key_box),
        })
        .collect();
    Ok(Json(ApproverNoticesResponse { notices, has_more }))
}

async fn delete_notice<S, P, K, A>(
    State(env): State<Env<S, P, K, A>>,
    caller: EnrolledApprover,
    Path(notice_id_raw): Path<String>,
) -> Result<StatusCode, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    A: AgentRepo + Clone + 'static,
{
    let notice_id = NoticeId(parse_uuid_param("noticeId", &notice_id_raw)?);
    let deleted = env
        .agents
        .delete_notice(caller.authed.actor.user, notice_id)
        .await
        .map_err(AppError::from)?;
    if !deleted {
        return Err(Problem::not_found());
    }
    Ok(StatusCode::NO_CONTENT)
}

// ---- Runner Handlers (`/kem/v1/agents/runner/*`) ----

async fn runner_token_refresh<S, P, K, A>(
    State(env): State<Env<S, P, K, A>>,
    dpop: UnrecordedDpop,
    dpop_text: DpopText,
    MaybeView(view): MaybeView,
    body: CappedBody<MAX_REFRESH_BODY_BYTES>,
) -> Result<Json<RunnerTokenResponse>, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    A: AgentRepo + Clone + 'static,
{
    let req: RunnerRefreshRequest = body.json()?;
    let second = device_proof::decoded(req.device_proof.as_ref())?;
    let old_hash = hash_token(&req.refresh_token);
    let ip_k = ip_key(dpop.ip);
    let now_unix = env.api.now();
    let now = env.api.crypto.now();
    let current = env
        .agents
        .runner_by_refresh_hash(old_hash)
        .await
        .map_err(AppError::from)?;
    // A token that was just replaced is answered again with its successor, as for device sessions
    // (`kemlock_app::refresh`): the reply that carried it may not have arrived.
    let (runner, spent) = if let Some(runner) = current {
        (runner, None)
    } else {
        let Some(spent) = env
            .agents
            .runner_by_spent_refresh_hash(old_hash)
            .await
            .map_err(AppError::from)?
        else {
            env.api.limits.proof.fail(&ip_k, now_unix);
            return Err(invalid_token(Problem::from(AppError::Unauthorized)));
        };
        (spent.runner, Some((spent.salt, spent.rotated_at)))
    };
    let own_key = ct_eq(runner.dpop_jkt.as_bytes(), dpop.jkt.as_bytes());
    // The second key, before the rules for a replaced token. A request by another DPoP key is
    // left to those rules, and its proof is not looked at.
    let mut held = None;
    let mut proven = None;
    if own_key && !runner.revoked {
        held = env
            .agents
            .runner_second_key(runner.runner_id)
            .await
            .map_err(AppError::from)?;
        let checked = runner_proof(
            device_proof::shown(second.as_ref(), &dpop_text),
            &req.refresh_token,
            held,
        );
        proven = match checked {
            Ok(proven) => proven,
            Err(error) => {
                // A missing proof is what a runner repeats with one: it is no failed try.
                if !matches!(error, AppError::DeviceProofRequired) {
                    env.api.limits.proof.fail(&ip_k, now_unix);
                }
                return Err(refuse_runner_proof(&env, &runner, error).await);
            }
        };
    }
    let replayed_salt = match spent {
        None => None,
        Some((salt, rotated_at)) => {
            if !own_key || now - rotated_at >= REUSE_GRACE {
                // Anything else is reuse: two parties hold the chain.
                env.agents
                    .revoke_runner(runner.user, runner.runner_id, now)
                    .await
                    .map_err(AppError::from)?;
                env.api.hub.revoke_runner(runner.runner_id);
                tracing::warn!(
                    user = %runner.user,
                    "a spent runner refresh token was used again: the runner is revoked"
                );
                env.api.limits.proof.fail(&ip_k, now_unix);
                return Err(invalid_token(Problem::from(AppError::Unauthorized)));
            }
            Some(salt)
        }
    };
    if runner.revoked || !ct_eq(runner.dpop_jkt.as_bytes(), dpop.jkt.as_bytes()) {
        env.api.limits.proof.fail(&ip_k, now_unix);
        return Err(invalid_token(Problem::from(AppError::Unauthorized)));
    }
    let enabled = env
        .agents
        .is_account_enabled(runner.user)
        .await
        .map_err(AppError::from)?;
    if !enabled
        || UserRepo::account_disabled(&env.api.store, runner.user)
            .await
            .map_err(AppError::from)?
        || UserRepo::erasure_pending(&env.api.store, runner.user)
            .await
            .map_err(AppError::from)?
            .is_some()
    {
        env.api.limits.proof.fail(&ip_k, now_unix);
        return Err(invalid_token(Problem::from(AppError::Unauthorized)));
    }
    require_home_server(view.as_ref(), runner.user).await?;

    let runner_key = format!("runner:{}", runner.runner_id.0);
    env.limits
        .refresh
        .flat(&runner_key, now_unix)
        .map_err(rate_limited)?;
    env.api
        .dpop
        .record_for_account(&dpop.pending, runner_key.as_bytes(), now_unix)
        .map_err(|e| dpop_problem(&env.api, e))?;

    // Only the server the account lives on gets this far, so it is the one that enrols.
    if let Some(second_key) = proven
        && held.is_none()
    {
        enrol_runner(&env, &runner, second_key).await?;
    }

    let (salt, expires_at) = if let Some(salt) = replayed_salt {
        (salt, runner.access_expires_at)
    } else {
        let salt = env.api.crypto.bytes::<32>();
        let next = successor_runner_tokens(&salt, &req.refresh_token);
        let expires_at = now + Duration::seconds(RUNNER_ACCESS_TTL_SECS);
        let rotated = env
            .agents
            .rotate_runner_tokens(
                runner.runner_id,
                old_hash,
                next.access_hash,
                next.refresh_hash,
                expires_at,
                salt,
                now,
                proven,
            )
            .await
            .map_err(AppError::from)?;
        if rotated.is_some() {
            (salt, expires_at)
        } else {
            // A second key stored since this request was checked, which proved none.
            if proven.is_none()
                && env
                    .agents
                    .runner_second_key(runner.runner_id)
                    .await
                    .map_err(AppError::from)?
                    .is_some()
            {
                let error = AppError::DeviceProofRequired;
                return Err(refuse_runner_proof(&env, &runner, error).await);
            }
            // Another renewal with this token got there first: join it.
            let spent = env
                .agents
                .runner_by_spent_refresh_hash(old_hash)
                .await
                .map_err(AppError::from)?
                .ok_or_else(|| invalid_token(Problem::from(AppError::Unauthorized)))?;
            (spent.salt, spent.runner.access_expires_at)
        }
    };
    let generated = successor_runner_tokens(&salt, &req.refresh_token);
    Ok(Json(RunnerTokenResponse {
        runner_id: runner.runner_id.0,
        access_token: generated.access_token,
        expires_in: (expires_at - now).whole_seconds().max(0),
        refresh_token: generated.refresh_token,
    }))
}

/// Verifies the proof of a runner's refresh over the 32 bytes of its refresh token, and compares
/// its key with the one held. The hash of the key it proved.
fn runner_proof(
    shown: Option<Shown<'_>>,
    refresh_token: &str,
    held: Option<KeyHash>,
) -> Result<Option<KeyHash>, AppError> {
    let subject = refresh_token
        .strip_prefix(RUNNER_REFRESH_TOKEN_PREFIX)
        .and_then(b64url::decode)
        .ok_or(AppError::Unauthorized)?;
    let proven = pq_proof::proven(shown, Purpose::Refresh, &subject)?;
    pq_proof::compare(held.as_ref(), proven.as_ref())?;
    Ok(proven)
}

/// Answers a refused device proof. Another key than the stored one revokes the runner: it has to
/// pair again.
async fn refuse_runner_proof<S, P, K, A>(
    env: &Env<S, P, K, A>,
    runner: &PairedRunner,
    error: AppError,
) -> Problem
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    A: AgentRepo + Clone + 'static,
{
    let action = match error {
        AppError::DeviceProofRequired => Some(pq_proof::EVENT_MISSING),
        AppError::DeviceProofMismatch => Some(pq_proof::EVENT_MISMATCH),
        _ => None,
    };
    if matches!(error, AppError::DeviceProofMismatch) {
        let revoked = env
            .agents
            .revoke_runner(runner.user, runner.runner_id, env.api.crypto.now())
            .await;
        if let Err(store) = revoked {
            return Problem::from(AppError::from(store));
        }
        env.api.hub.revoke_runner(runner.runner_id);
        tracing::warn!(
            user = %runner.user,
            "a runner proved another second key: the runner is revoked"
        );
    }
    if let Some(action) = action {
        record_runner_event(env, runner, action).await;
    }
    Problem::from(error)
}

/// Keeps the second key the runner just proved. Where another refresh got there first, the
/// stored one decides.
async fn enrol_runner<S, P, K, A>(
    env: &Env<S, P, K, A>,
    runner: &PairedRunner,
    second_key: KeyHash,
) -> Result<(), Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    A: AgentRepo + Clone + 'static,
{
    let enrolled = env
        .agents
        .enrol_runner_second_key(runner.runner_id, &runner.dpop_jkt, second_key)
        .await
        .map_err(AppError::from)?;
    if !enrolled {
        let usable = env
            .agents
            .runner_by_id(runner.runner_id)
            .await
            .map_err(AppError::from)?
            .is_some_and(|now| !now.revoked && now.dpop_jkt == runner.dpop_jkt);
        if !usable {
            return Err(invalid_token(Problem::from(AppError::Unauthorized)));
        }
        let held = env
            .agents
            .runner_second_key(runner.runner_id)
            .await
            .map_err(AppError::from)?;
        if let Err(error) = pq_proof::compare(held.as_ref(), Some(&second_key)) {
            return Err(refuse_runner_proof(env, runner, error).await);
        }
        // Held already, this one: some databases count an unchanged row as not written.
        return Ok(());
    }
    record_runner_event(env, runner, pq_proof::EVENT_ENROLLED).await;
    Ok(())
}

/// Writes an event of a runner's second key. A runner is no device, so it is the target.
async fn record_runner_event<S, P, K, A>(
    env: &Env<S, P, K, A>,
    runner: &PairedRunner,
    action: &'static str,
) where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    A: AgentRepo + Clone + 'static,
{
    let target = Some(runner.runner_id.0.to_string());
    env.api
        .sessions()
        .record_about(action, runner.user, None, target)
        .await;
}

async fn runner_create_request<S, P, K, A>(
    State(env): State<Env<S, P, K, A>>,
    RunnerAuthed { runner }: RunnerAuthed,
    headers: HeaderMap,
    body: CappedBody<MAX_UPLOAD_FRAME_BYTES>,
) -> Result<(StatusCode, Json<CreatedRequestResponse>), Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    A: AgentRepo + Clone + 'static,
{
    require_octet_stream(&headers)?;
    let frame = AgentRequestUploadFrame::decode(&body.0).map_err(frame_problem)?;
    let now = env.api.crypto.now();
    let now_unix = now.unix_timestamp();
    if frame.expires_at <= now_unix || frame.expires_at > now_unix + MAX_REQUEST_TTL_SECS {
        return Err(Problem::bad_request(format!(
            "expiresAt must be in (now, now + {MAX_REQUEST_TTL_SECS}]"
        )));
    }
    let expires_at = OffsetDateTime::from_unix_timestamp(frame.expires_at)
        .map_err(|_| Problem::bad_request("invalid expiresAt"))?;

    crate::limits::server_has_room(&env.api.live)?;
    let limiter_key = format!("runner:{}", runner.runner_id.0);
    env.limits
        .request_hour
        .flat(&limiter_key, now_unix)
        .map_err(rate_limited)?;

    let request_id = frame.request_id;
    let pending = PendingAgentRequest {
        request_id,
        user: runner.user,
        runner_id: runner.runner_id,
        body_ct: frame.body_ct,
        key_boxes: frame.key_boxes,
        release_box: None,
        released_by: None,
        released_at: None,
        created_at: now,
        expires_at,
    };
    if let Err(err) = env.agents.create_request(pending, now).await {
        env.limits.request_hour.refund(&limiter_key, now_unix);
        return Err(agent_problem(err));
    }

    // Wake enrolled phones immediately across replicas via LiveHub WS-only nudge and fast-path push.
    env.api.hub.nudge_user_ws(runner.user);
    if let Some(push) = env.api.agent_push() {
        let target_devices = env
            .agents
            .active_approver_devices(runner.user)
            .await
            .unwrap_or_default();
        if !target_devices.is_empty() {
            let exp_sec =
                u32::try_from((frame.expires_at - now_unix).clamp(1, MAX_REQUEST_TTL_SECS))
                    .unwrap_or(300);
            push.notify_alert(
                runner.user,
                target_devices,
                opaque_collapse_id(request_id),
                exp_sec,
            );
        }
    }

    Ok((
        StatusCode::CREATED,
        Json(CreatedRequestResponse {
            request_id: request_id.0,
            expires_at: frame.expires_at,
        }),
    ))
}

async fn runner_get_request<S, P, K, A>(
    State(env): State<Env<S, P, K, A>>,
    RunnerAuthed { runner }: RunnerAuthed,
    Path(request_id_raw): Path<String>,
) -> Result<Response, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    A: AgentRepo + Clone + 'static,
{
    let request_id = AgentRequestId(parse_uuid_param("requestId", &request_id_raw)?);
    let now = env.api.crypto.now();
    match env
        .agents
        .take_release(runner.runner_id, request_id, now)
        .await
        .map_err(AppError::from)?
    {
        ReleaseFetchOutcome::Pending => Ok((
            StatusCode::ACCEPTED,
            Json(PendingStatusResponse { status: "pending" }),
        )
            .into_response()),
        ReleaseFetchOutcome::Expired => Err(agent_problem(AgentError::Gone)),
        ReleaseFetchOutcome::NotFound => Err(Problem::not_found()),
        ReleaseFetchOutcome::Released(bytes) => {
            if bytes.len() != RELEASE_BOX_LEN {
                return Err(Problem::from(AppError::Store(
                    "stored release box has unexpected length".to_owned(),
                )));
            }
            Ok((
                StatusCode::OK,
                [(header::CONTENT_TYPE, "application/octet-stream")],
                Bytes::from(bytes),
            )
                .into_response())
        }
    }
}

async fn runner_cancel_request<S, P, K, A>(
    State(env): State<Env<S, P, K, A>>,
    RunnerAuthed { runner }: RunnerAuthed,
    Path(request_id_raw): Path<String>,
    headers: HeaderMap,
    body: CappedBody<MAX_UPLOAD_FRAME_BYTES>,
) -> Result<StatusCode, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    A: AgentRepo + Clone + 'static,
{
    require_octet_stream(&headers)?;
    let request_id = AgentRequestId(parse_uuid_param("requestId", &request_id_raw)?);
    let frame = AgentNoticeUploadFrame::decode(&body.0).map_err(frame_problem)?;
    let now = env.api.crypto.now();
    let now_unix = now.unix_timestamp();
    let limiter_key = format!("runner:{}", runner.runner_id.0);
    env.limits
        .cancel_hour
        .flat(&limiter_key, now_unix)
        .map_err(rate_limited)?;
    let notice = AgentNoticeItem {
        notice_id: NoticeId::random(),
        user: runner.user,
        runner_id: runner.runner_id,
        request_id,
        kind: AgentNoticeKind::Cancel,
        body_ct: frame.body_ct,
        key_boxes: frame.key_boxes,
        created_at: now,
    };
    let deleted = env
        .agents
        .cancel_request(runner.runner_id, request_id, notice, now)
        .await
        .map_err(AppError::from)?;
    if !deleted {
        return Err(Problem::not_found());
    }
    env.api.hub.nudge_user_ws(runner.user);
    if let Some(push) = env.api.agent_push() {
        let target_devices = env
            .agents
            .active_approver_devices(runner.user)
            .await
            .unwrap_or_default();
        if !target_devices.is_empty() {
            push.notify_cancel(runner.user, target_devices, opaque_collapse_id(request_id));
        }
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn runner_post_result<S, P, K, A>(
    State(env): State<Env<S, P, K, A>>,
    RunnerAuthed { runner }: RunnerAuthed,
    Path(request_id_raw): Path<String>,
    headers: HeaderMap,
    body: CappedBody<MAX_UPLOAD_FRAME_BYTES>,
) -> Result<StatusCode, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    A: AgentRepo + Clone + 'static,
{
    require_octet_stream(&headers)?;
    let request_id = AgentRequestId(parse_uuid_param("requestId", &request_id_raw)?);
    let frame = AgentNoticeUploadFrame::decode(&body.0).map_err(frame_problem)?;
    let now = env.api.crypto.now();
    let limiter_key = format!("runner:{}", runner.runner_id.0);
    env.limits
        .result_hour
        .flat(&limiter_key, now.unix_timestamp())
        .map_err(rate_limited)?;
    let owned = env
        .agents
        .runner_owns_request(runner.runner_id, request_id)
        .await
        .map_err(AppError::from)?;
    if !owned {
        return Err(Problem::not_found());
    }
    crate::limits::server_has_room(&env.api.live)?;
    let notice = AgentNoticeItem {
        notice_id: NoticeId::random(),
        user: runner.user,
        runner_id: runner.runner_id,
        request_id,
        kind: AgentNoticeKind::Result,
        body_ct: frame.body_ct,
        key_boxes: frame.key_boxes,
        created_at: now,
    };
    env.agents
        .append_notice(notice)
        .await
        .map_err(AppError::from)?;
    env.api.hub.nudge_user_ws(runner.user);
    Ok(StatusCode::NO_CONTENT)
}

async fn runner_inbox<S, P, K, A>(
    State(env): State<Env<S, P, K, A>>,
    RunnerAuthed { runner }: RunnerAuthed,
) -> Result<Json<RunnerInboxResponse>, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    A: AgentRepo + Clone + 'static,
{
    let inbox = env
        .agents
        .runner_inbox(runner.runner_id)
        .await
        .map_err(AppError::from)?;
    Ok(Json(RunnerInboxResponse {
        controls: inbox
            .controls
            .into_iter()
            .map(|c| RunnerControlDto {
                control_id: c.control_id.0,
                control_box: b64url::encode(&c.control_box),
                created_at: c.created_at.unix_timestamp(),
            })
            .collect(),
        approver_updates: inbox
            .approver_updates
            .into_iter()
            .map(|u| RunnerApproverUpdateDto {
                approver_epoch: u.approver_epoch,
                box_b64u: b64url::encode(&u.box_bytes),
                created_at: u.created_at.unix_timestamp(),
            })
            .collect(),
        latest_manifest_seq: inbox.latest_manifest_seq,
    }))
}

async fn runner_ack_control<S, P, K, A>(
    State(env): State<Env<S, P, K, A>>,
    RunnerAuthed { runner }: RunnerAuthed,
    Path(control_id_raw): Path<String>,
) -> Result<StatusCode, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    A: AgentRepo + Clone + 'static,
{
    let control_id = ControlId(parse_uuid_param("controlId", &control_id_raw)?);
    let deleted = env
        .agents
        .ack_control(runner.runner_id, control_id)
        .await
        .map_err(AppError::from)?;
    if !deleted {
        return Err(Problem::not_found());
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn runner_ack_approver<S, P, K, A>(
    State(env): State<Env<S, P, K, A>>,
    RunnerAuthed { runner }: RunnerAuthed,
    Path(epoch_raw): Path<String>,
) -> Result<StatusCode, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    A: AgentRepo + Clone + 'static,
{
    let epoch = epoch_raw
        .parse::<u64>()
        .map_err(|_| Problem::bad_request("approverEpoch must be an unsigned integer"))?;
    let deleted = env
        .agents
        .ack_approver_update(runner.runner_id, epoch)
        .await
        .map_err(AppError::from)?;
    if !deleted {
        return Err(Problem::not_found());
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn runner_get_manifest<S, P, K, A>(
    State(env): State<Env<S, P, K, A>>,
    RunnerAuthed { runner }: RunnerAuthed,
) -> Result<Response, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    A: AgentRepo + Clone + 'static,
{
    let manifest = env
        .agents
        .get_manifest(runner.runner_id)
        .await
        .map_err(AppError::from)?
        .ok_or_else(Problem::not_found)?;
    let mut response = (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/octet-stream")],
        Bytes::from(manifest.box_bytes),
    )
        .into_response();
    if let Ok(seq) = HeaderValue::from_str(&manifest.manifest_seq.to_string()) {
        response
            .headers_mut()
            .insert(HeaderName::from_static(MANIFEST_SEQ_HEADER), seq);
    }
    Ok(response)
}

async fn runner_lease_wake<S, P, K, A>(
    State(env): State<Env<S, P, K, A>>,
    RunnerAuthed { runner }: RunnerAuthed,
) -> Result<StatusCode, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    A: AgentRepo + Clone + 'static,
{
    let now_unix = env.api.now();
    env.limits
        .lease_wake
        .flat(&format!("runner:{}", runner.runner_id.0), now_unix)
        .map_err(rate_limited)?;
    env.api.hub.nudge_user_ws(runner.user);
    if let Some(push) = env.api.agent_push() {
        let target_devices = env
            .agents
            .active_approver_devices(runner.user)
            .await
            .unwrap_or_default();
        if !target_devices.is_empty() {
            push.notify_lease_wake(runner.user, target_devices);
        }
    }
    Ok(StatusCode::ACCEPTED)
}

// ---- Middleware & Router ----

/// Enforces the `agent_access_1` feature flag, attaches `X-Klavidor-Server-Now` on every
/// response, and attaches proactive `DPoP-Nonce` on non-`401` responses (never onto `401
/// invalid_token`; `dpop_problem(UseNonce)` sets `DPoP-Nonce` explicitly).
async fn agent_middleware<S, P, K, A>(
    State(env): State<Env<S, P, K, A>>,
    request: Request,
    next: Next,
) -> Response
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    A: AgentRepo + Clone + 'static,
{
    let now = env.api.now();
    let mut response = if !env.api.live.agent_access_1() {
        Problem::not_found().into_response()
    } else {
        next.run(request).await
    };
    if let Ok(ts) = HeaderValue::from_str(&now.to_string()) {
        response.headers_mut().insert(SERVER_NOW_HEADER, ts);
    }
    if response.status() != StatusCode::UNAUTHORIZED
        && !response.headers().contains_key(&DPOP_NONCE)
        && let Ok(nonce) = HeaderValue::from_str(&env.api.dpop.current_nonce(now))
    {
        response.headers_mut().insert(DPOP_NONCE, nonce);
    }
    response
}

/// The Klavidor Agent Access routes (`/kem/v1/agents/*`). Registers the runner WebSocket
/// authenticator on `api` for `/kem/v1/live` and merges cleanly beside [`crate::router`].
pub fn router<S, P, K, A>(api: Api<S, P, K>, agents: A) -> Router
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    A: AgentRepo + Clone + 'static,
{
    api.set_runner_live_auth(Arc::new(RepoRunnerAuth {
        store: api.store.clone(),
        live: api.live.clone(),
        agents: agents.clone(),
    }));
    let env = Env {
        api,
        agents,
        limits: Arc::new(AgentLimits::default()),
    };
    Router::new()
        // Account & approver lifecycle
        .route("/kem/v1/agents/enable", post(enable_agents::<S, P, K, A>))
        .route("/kem/v1/agents/disable", post(disable_agents::<S, P, K, A>))
        .route(
            "/kem/v1/agents/approvers/rebind",
            post(rebind_approver::<S, P, K, A>),
        )
        .route(
            "/kem/v1/agents/approvers/enroll",
            post(enroll_approver::<S, P, K, A>),
        )
        .route(
            "/kem/v1/agents/approvers/enroll/{enrollId}",
            get(get_enroll_candidate::<S, P, K, A>),
        )
        .route(
            "/kem/v1/agents/approvers",
            post(update_approvers::<S, P, K, A>),
        )
        // QR pairing
        .route("/kem/v1/agents/pair", post(open_pair::<S, P, K, A>))
        .route(
            "/kem/v1/agents/pair/{pairingId}",
            get(get_pair_status::<S, P, K, A>),
        )
        .route(
            "/kem/v1/agents/pair/{pairingId}/activate",
            post(activate_pair::<S, P, K, A>),
        )
        .route(
            "/kem/v1/agents/pair/{pairingId}/fetch",
            post(runner_pair_fetch::<S, P, K, A>),
        )
        .route(
            "/kem/v1/agents/pair/{pairingId}/commit",
            post(runner_pair_commit::<S, P, K, A>),
        )
        .route(
            "/kem/v1/agents/pair/{pairingId}/claim",
            post(runner_pair_claim::<S, P, K, A>),
        )
        // Sequential Vaudenay 7-word SAS pairing
        .route(
            "/kem/v1/agents/pair/sas/start",
            post(sas_start::<S, P, K, A>),
        )
        .route(
            "/kem/v1/agents/pair/sas/commit",
            post(sas_phone_commit_handler::<S, P, K, A>),
        )
        .route(
            "/kem/v1/agents/pair/sas/{sasId}",
            get(sas_phone_status::<S, P, K, A>),
        )
        .route(
            "/kem/v1/agents/pair/sas/{sasId}/fetch",
            post(sas_runner_fetch::<S, P, K, A>),
        )
        .route(
            "/kem/v1/agents/pair/sas/{sasId}/commit",
            post(sas_runner_commit::<S, P, K, A>),
        )
        .route(
            "/kem/v1/agents/pair/sas/{sasId}/reveal",
            post(sas_phone_reveal::<S, P, K, A>),
        )
        .route(
            "/kem/v1/agents/pair/sas/{sasId}/activate",
            post(sas_activate::<S, P, K, A>),
        )
        .route(
            "/kem/v1/agents/pair/sas/{sasId}/claim",
            post(sas_runner_claim::<S, P, K, A>),
        )
        // Phone runtime operations
        .route(
            "/kem/v1/agents/runners/{runnerId}",
            delete(revoke_runner_handler::<S, P, K, A>),
        )
        .route("/kem/v1/agents/requests", get(list_requests::<S, P, K, A>))
        .route(
            "/kem/v1/agents/requests/{requestId}/release",
            post(submit_release::<S, P, K, A>),
        )
        .route(
            "/kem/v1/agents/runners/{runnerId}/control",
            post(push_control::<S, P, K, A>),
        )
        .route(
            "/kem/v1/agents/runners/{runnerId}/manifest",
            post(put_manifest::<S, P, K, A>),
        )
        .route("/kem/v1/agents/notices", get(list_notices::<S, P, K, A>))
        .route(
            "/kem/v1/agents/notices/{noticeId}",
            delete(delete_notice::<S, P, K, A>),
        )
        // Runner namespace (`/kem/v1/agents/runner/*`)
        .route(
            "/kem/v1/agents/runner/token/refresh",
            post(runner_token_refresh::<S, P, K, A>),
        )
        .route(
            "/kem/v1/agents/runner/requests",
            post(runner_create_request::<S, P, K, A>),
        )
        .route(
            "/kem/v1/agents/runner/requests/{requestId}",
            get(runner_get_request::<S, P, K, A>),
        )
        .route(
            "/kem/v1/agents/runner/requests/{requestId}/cancel",
            post(runner_cancel_request::<S, P, K, A>),
        )
        .route(
            "/kem/v1/agents/runner/requests/{requestId}/result",
            post(runner_post_result::<S, P, K, A>),
        )
        .route(
            "/kem/v1/agents/runner/inbox",
            get(runner_inbox::<S, P, K, A>),
        )
        .route(
            "/kem/v1/agents/runner/inbox/controls/{controlId}",
            delete(runner_ack_control::<S, P, K, A>),
        )
        .route(
            "/kem/v1/agents/runner/inbox/approvers/{approverEpoch}",
            delete(runner_ack_approver::<S, P, K, A>),
        )
        .route(
            "/kem/v1/agents/runner/manifest",
            get(runner_get_manifest::<S, P, K, A>),
        )
        .route(
            "/kem/v1/agents/runner/lease-wake",
            post(runner_lease_wake::<S, P, K, A>),
        )
        .layer(middleware::from_fn_with_state(
            env.clone(),
            agent_middleware::<S, P, K, A>,
        ))
        .with_state(env)
}

// ---- OpenAPI ----

#[utoipa::path(
    post, path = "/kem/v1/agents/enable", tag = "agents",
    security(("dpop" = [])),
    request_body = EnableAgentsRequest,
    responses(
        (status = 204, description = "Agent Access enabled with initial epoch-1 ApproverSet"),
        (status = 400, description = "Invalid ApproverSet, PoP signature, or reauth proof", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 403, description = "Agent runner token rejected", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "Already enabled or replica server (home_server_required)", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_enable() {}

#[utoipa::path(
    post, path = "/kem/v1/agents/disable", tag = "agents",
    security(("dpop" = [])),
    request_body(content = Option<DisableAgentsRequest>, content_type = "application/json"),
    responses(
        (status = 204, description = "Agent Access disabled, runners revoked, and ephemeral state purged"),
        (status = 403, description = "Not an enrolled approver or runner token rejected", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "Replica server (home_server_required)", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_disable() {}

#[utoipa::path(
    post, path = "/kem/v1/agents/approvers/rebind", tag = "agents",
    security(("dpop" = [])),
    request_body = RebindApproverRequest,
    responses(
        (status = 204, description = "The approver's role now belongs to this session's key"),
        (status = 400, description = "Invalid proof-of-possession signature", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 403, description = "Agent Access disabled, not an enrolled approver, or runner token rejected", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "Replica server (home_server_required)", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_rebind_approver() {}

#[utoipa::path(
    post, path = "/kem/v1/agents/approvers/enroll", tag = "agents",
    security(("dpop" = [])),
    request_body = EnrollApproverRequest,
    responses(
        (status = 201, description = "Candidate approver entry staged (180s TTL)", body = EnrollApproverResponse),
        (status = 400, description = "Malformed entry or invalid self-signature", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 403, description = "Agent Access disabled or runner token rejected", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "Device already enrolled, slot exists, too many open slots, or replica server (home_server_required)", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 507, description = "The server is almost out of space", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_enroll_approver() {}

#[utoipa::path(
    get, path = "/kem/v1/agents/approvers/enroll/{enrollId}", tag = "agents",
    security(("dpop" = [])),
    params(("enrollId" = String, Path, description = "32-byte enroll_id in base64url")),
    responses(
        (status = 200, description = "Candidate approver entry", body = EnrollCandidateResponse),
        (status = 403, description = "Not an active enrolled approver", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 404, description = "Enrollment slot missing or expired", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "Replica server (home_server_required)", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_get_enroll_candidate() {}

#[utoipa::path(
    post, path = "/kem/v1/agents/approvers", tag = "agents",
    security(("dpop" = [])),
    request_body = UpdateApproversRequest,
    responses(
        (status = 204, description = "ApproverSet updated atomically (CAS epoch == current + 1)"),
        (status = 400, description = "Invalid ApproverSet chain, duplicate device_id, key mutation, or bad runner boxes", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 403, description = "Not an active enrolled approver or signer mismatch", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 404, description = "Target runner not found or revoked", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "Stale epoch, split-brain conflict, an active runner without its box (missingRunnerIds), or replica server (home_server_required)", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_update_approvers() {}

#[utoipa::path(
    post, path = "/kem/v1/agents/pair", tag = "agents",
    security(("dpop" = [])),
    request_body = OpenPairRequest,
    responses(
        (status = 201, description = "QR pairing slot opened", body = OpenPairResponse),
        (status = 400, description = "Malformed PhonePairInit or expired QR", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 403, description = "Not an active enrolled approver", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "Stale ApproverSetSigned, slot exists, too many open slots, or replica server (home_server_required)", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 507, description = "The server is almost out of space", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_open_pair() {}

#[utoipa::path(
    get, path = "/kem/v1/agents/pair/{pairingId}", tag = "agents",
    security(("dpop" = [])),
    params(("pairingId" = String, Path, description = "32-byte pairing_id in base64url")),
    responses(
        (status = 200, description = "QR pairing status and runner commit", body = PairStatusResponse),
        (status = 404, description = "Pairing slot missing or expired", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "Replica server (home_server_required)", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_get_pair_status() {}

#[utoipa::path(
    post, path = "/kem/v1/agents/pair/{pairingId}/activate", tag = "agents",
    security(("dpop" = [])),
    params(("pairingId" = String, Path, description = "32-byte pairing_id in base64url")),
    responses(
        (status = 204, description = "Runner activated and DPoP tokens staged for one-time claim"),
        (status = 403, description = "Caller is not the enrolling approver that opened this pairing slot", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 404, description = "Pairing slot missing or expired", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "Runner has not committed, already activated, or replica server (home_server_required)", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_activate_pair() {}

#[utoipa::path(
    post, path = "/kem/v1/agents/pair/{pairingId}/fetch", tag = "agents",
    params(
        ("pairingId" = String, Path, description = "32-byte pairing_id in base64url"),
        ("X-Klavidor-Pair-Poll" = String, Header, description = "32-byte pairing poll secret (base64url)"),
    ),
    responses(
        (status = 200, description = "PhonePairInit fetched by runner using X-Klavidor-Pair-Poll", body = PairFetchResponse),
        (status = 401, description = "Invalid X-Klavidor-Pair-Poll", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 404, description = "Pairing slot missing or expired", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "Replica server (home_server_required)", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 429, description = "Too many pairing requests from this IP", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_runner_pair_fetch() {}

#[utoipa::path(
    post, path = "/kem/v1/agents/pair/{pairingId}/commit", tag = "agents",
    params(
        ("pairingId" = String, Path, description = "32-byte pairing_id in base64url"),
        ("X-Klavidor-Pair-Poll" = String, Header, description = "32-byte pairing poll secret (base64url)"),
        ("DPoP" = String, Header, description = "DPoP proof signed by the runner key"),
    ),
    request_body = RunnerPairCommitRequest,
    responses(
        (status = 204, description = "RunnerPairCommit accepted"),
        (status = 400, description = "Malformed commit or key mismatch", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 401, description = "Invalid X-Klavidor-Pair-Poll or DPoP proof", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 404, description = "Pairing slot missing or expired", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "Already committed, runner_id tombstoned, or replica server (home_server_required)", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 429, description = "Too many pairing requests from this IP", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_runner_pair_commit() {}

#[utoipa::path(
    post, path = "/kem/v1/agents/pair/{pairingId}/claim", tag = "agents",
    params(
        ("pairingId" = String, Path, description = "32-byte pairing_id in base64url"),
        ("X-Klavidor-Pair-Poll" = String, Header, description = "32-byte pairing poll secret (base64url)"),
        ("DPoP" = String, Header, description = "DPoP proof signed by the committed runner key"),
    ),
    responses(
        (status = 200, description = "One-time runner tokens claimed; slot deleted", body = RunnerTokenResponse),
        (status = 202, description = "Awaiting phone activation", body = PendingStatusResponse),
        (status = 401, description = "Invalid X-Klavidor-Pair-Poll or DPoP proof", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 404, description = "Pairing slot missing, expired, or already claimed", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "Replica server (home_server_required)", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 429, description = "Too many pairing requests from this IP", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_runner_pair_claim() {}

#[utoipa::path(
    post, path = "/kem/v1/agents/pair/sas/start", tag = "agents",
    request_body(content = Option<SasStartRequest>, content_type = "application/json"),
    responses(
        (status = 201, description = "Sequential Vaudenay 7-word SAS session opened (300s TTL)", body = SasStartResponse),
        (status = 429, description = "Too many SAS pairing sessions created from this IP", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 503, description = "Global active SAS slot cap reached", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_sas_start() {}

#[utoipa::path(
    post, path = "/kem/v1/agents/pair/sas/commit", tag = "agents",
    security(("dpop" = [])),
    request_body = SasPhoneCommitRequest,
    responses(
        (status = 204, description = "Phone commitment C_phone recorded (Step A)"),
        (status = 404, description = "SAS session missing or expired", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "C_phone already locked/committed, too many open slots, or replica server (home_server_required)", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 507, description = "The server is almost out of space", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_sas_phone_commit() {}

#[utoipa::path(
    get, path = "/kem/v1/agents/pair/sas/{sasId}", tag = "agents",
    security(("dpop" = [])),
    params(("sasId" = String, Path, description = "32-byte sas_id in base64url")),
    responses(
        (status = 200, description = "Phone view of SAS pairing status", body = SasPhoneStatusResponse),
        (status = 404, description = "SAS session missing or expired", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "Replica server (home_server_required)", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_sas_phone_status() {}

#[utoipa::path(
    post, path = "/kem/v1/agents/pair/sas/{sasId}/fetch", tag = "agents",
    params(
        ("sasId" = String, Path, description = "32-byte sas_id in base64url"),
        ("X-Klavidor-Pair-Poll" = String, Header, description = "32-byte pairing poll secret (base64url)"),
    ),
    responses(
        (status = 200, description = "Locked C_phone or revealed PhonePairInit returned to runner", body = SasFetchResponse),
        (status = 202, description = "Waiting for phone C_phone commitment", body = SasFetchResponse),
        (status = 401, description = "Invalid X-Klavidor-Pair-Poll", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 404, description = "SAS session missing or expired", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "Replica server (home_server_required)", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 429, description = "Too many pairing requests from this IP", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_sas_runner_fetch() {}

#[utoipa::path(
    post, path = "/kem/v1/agents/pair/sas/{sasId}/commit", tag = "agents",
    params(
        ("sasId" = String, Path, description = "32-byte sas_id in base64url"),
        ("X-Klavidor-Pair-Poll" = String, Header, description = "32-byte pairing poll secret (base64url)"),
        ("DPoP" = String, Header, description = "DPoP proof signed by the runner key"),
    ),
    request_body = SasRunnerCommitRequest,
    responses(
        (status = 204, description = "Runner commit and r_runner recorded (Step B)"),
        (status = 400, description = "Malformed commit or mismatched C_phone", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 401, description = "Invalid X-Klavidor-Pair-Poll or DPoP proof", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "C_phone not yet locked, runner_id tombstoned, or replica server (home_server_required)", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 429, description = "Too many pairing requests from this IP", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_sas_runner_commit() {}

#[utoipa::path(
    post, path = "/kem/v1/agents/pair/sas/{sasId}/reveal", tag = "agents",
    security(("dpop" = [])),
    params(("sasId" = String, Path, description = "32-byte sas_id in base64url")),
    request_body = SasPhoneRevealRequest,
    responses(
        (status = 204, description = "Phone opening verified against C_phone and recorded (Step C)"),
        (status = 400, description = "Opening does not match C_phone or invalid signature", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 403, description = "Caller is not the enrolling approver that committed C_phone", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "Runner has not committed yet, stale ApproverSetSigned, or replica server (home_server_required)", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 507, description = "The server is almost out of space", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_sas_phone_reveal() {}

#[utoipa::path(
    post, path = "/kem/v1/agents/pair/sas/{sasId}/activate", tag = "agents",
    security(("dpop" = [])),
    params(("sasId" = String, Path, description = "32-byte sas_id in base64url")),
    responses(
        (status = 204, description = "SAS runner activated and tokens staged (Step E)"),
        (status = 403, description = "Caller is not the enrolling approver for this SAS slot", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "SAS handshake incomplete, already activated, or replica server (home_server_required)", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_sas_activate() {}

#[utoipa::path(
    post, path = "/kem/v1/agents/pair/sas/{sasId}/claim", tag = "agents",
    params(
        ("sasId" = String, Path, description = "32-byte sas_id in base64url"),
        ("X-Klavidor-Pair-Poll" = String, Header, description = "32-byte pairing poll secret (base64url)"),
        ("DPoP" = String, Header, description = "DPoP proof signed by the committed runner key"),
    ),
    responses(
        (status = 200, description = "One-time runner tokens claimed; SAS slot deleted", body = RunnerTokenResponse),
        (status = 202, description = "Awaiting phone activation", body = PendingStatusResponse),
        (status = 401, description = "Invalid X-Klavidor-Pair-Poll or DPoP proof", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 404, description = "SAS slot missing, expired, or already claimed", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "Replica server (home_server_required)", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 429, description = "Too many pairing requests from this IP", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_sas_runner_claim() {}

#[utoipa::path(
    delete, path = "/kem/v1/agents/runners/{runnerId}", tag = "agents",
    security(("dpop" = [])),
    params(("runnerId" = Uuid, Path, description = "Runner UUID")),
    responses(
        (status = 204, description = "Runner permanently tombstoned and state purged"),
        (status = 404, description = "Runner not found", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "Replica server (home_server_required)", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_revoke_runner() {}

#[utoipa::path(
    get, path = "/kem/v1/agents/requests", tag = "agents",
    security(("dpop" = [])),
    params(
        ("limit" = Option<usize>, Query, description = "Maximum pending requests to return (1..=50, default 50)"),
    ),
    responses(
        (status = 200, description = "Open pending requests for the calling enrolled approver", body = PendingRequestsResponse),
        (status = 403, description = "Not an active enrolled approver", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "Replica server (home_server_required)", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_list_requests() {}

#[utoipa::path(
    post, path = "/kem/v1/agents/requests/{requestId}/release", tag = "agents",
    security(("dpop" = [])),
    params(("requestId" = Uuid, Path, description = "Pending AgentRequest UUID")),
    request_body(content = Vec<u8>, content_type = "application/octet-stream", description = "Exact 34,397-byte kx1-sealed AgentRelease"),
    responses(
        (status = 204, description = "Release stored atomically (first-writer-wins) and runner woken"),
        (status = 400, description = "Body length is not 34,397 bytes", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "Request missing, already answered, cancelled, expired, or replica server (home_server_required)", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_submit_release() {}

#[utoipa::path(
    post, path = "/kem/v1/agents/runners/{runnerId}/control", tag = "agents",
    security(("dpop" = [])),
    params(
        ("runnerId" = Uuid, Path, description = "Target runner UUID"),
        ("X-Control-Id" = Uuid, Header, description = "Unique UUID identifying this control message"),
    ),
    request_body(content = Vec<u8>, content_type = "application/octet-stream", description = "Exact 9,821-byte kx1-sealed RunnerControl"),
    responses(
        (status = 204, description = "Control queued and runner woken"),
        (status = 400, description = "Missing X-Control-Id or body length is not 9,821 bytes", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 404, description = "Runner not found or revoked", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "Duplicate X-Control-Id for this runner or replica server (home_server_required)", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 429, description = "Runner control inbox full (max 64 unacknowledged controls)", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_push_control() {}

#[utoipa::path(
    post, path = "/kem/v1/agents/runners/{runnerId}/manifest", tag = "agents",
    security(("dpop" = [])),
    params(
        ("runnerId" = Uuid, Path, description = "Target runner UUID"),
        ("X-Manifest-Seq" = u64, Header, description = "Strictly increasing manifest sequence number (>= 1)"),
    ),
    request_body(content = Vec<u8>, content_type = "application/octet-stream", description = "CapabilityManifestBox (1..=131,072 bytes)"),
    responses(
        (status = 204, description = "Latest CapabilityManifestBox stored and runner woken"),
        (status = 400, description = "Missing X-Manifest-Seq or oversized body", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 404, description = "Runner not found or revoked", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "X-Manifest-Seq is not strictly greater than current or replica server (home_server_required)", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_put_manifest() {}

#[utoipa::path(
    get, path = "/kem/v1/agents/notices", tag = "agents",
    security(("dpop" = [])),
    params(
        ("limit" = Option<usize>, Query, description = "Maximum notices to return (1..=100, default 100)"),
        ("after" = Option<Uuid>, Query, description = "Return notices ordered strictly after this noticeId"),
    ),
    responses(
        (status = 200, description = "Bounded page of sealed runner notices for the calling enrolled approver", body = ApproverNoticesResponse),
        (status = 409, description = "Replica server (home_server_required)", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_list_notices() {}

#[utoipa::path(
    delete, path = "/kem/v1/agents/notices/{noticeId}", tag = "agents",
    security(("dpop" = [])),
    params(("noticeId" = Uuid, Path, description = "Notice UUID")),
    responses(
        (status = 204, description = "Notice acknowledged and deleted"),
        (status = 404, description = "Notice not found", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "Replica server (home_server_required)", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_delete_notice() {}

#[utoipa::path(
    post, path = "/kem/v1/agents/runner/token/refresh", tag = "agents",
    params(("DPoP" = String, Header, description = "DPoP proof signed by the runner key")),
    request_body = RunnerRefreshRequest,
    responses(
        (status = 200, description = "Fresh DPoP-bound runner access and refresh tokens", body = RunnerTokenResponse),
        (status = 401, description = "Revoked runner, disabled account, invalid refresh token, or invalid DPoP proof; `device-proof-required`, `device-proof-invalid` or `device-proof-mismatch` (which revokes the runner) for its second key", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "Replica server (home_server_required)", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 429, description = "Rate limited", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_runner_refresh() {}

#[utoipa::path(
    post, path = "/kem/v1/agents/runner/requests", tag = "agents",
    security(("dpop" = [])),
    request_body(content = Vec<u8>, content_type = "application/octet-stream", description = "Binary AgentRequestUploadFrame (16,412 B body_ct + N * 1,661 B key_boxes)"),
    responses(
        (status = 201, description = "Pending AgentRequest created and fast-path alert queued", body = CreatedRequestResponse),
        (status = 400, description = "Invalid binary framing or expiresAt", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "Duplicate requestId or replica server (home_server_required)", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 429, description = "Too many open requests (max 10) or hourly limit (60/hr) exceeded", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_runner_create_request() {}

#[utoipa::path(
    get, path = "/kem/v1/agents/runner/requests/{requestId}", tag = "agents",
    security(("dpop" = [])),
    params(("requestId" = Uuid, Path, description = "AgentRequest UUID")),
    responses(
        (status = 200, description = "Exact 34,397-byte AgentRelease box (atomically deleted on read)", body = Vec<u8>, content_type = "application/octet-stream"),
        (status = 202, description = "Request still pending approver decision", body = PendingStatusResponse),
        (status = 404, description = "Unknown or already consumed request", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "Replica server (home_server_required)", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 410, description = "Request expired before an answer arrived", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_runner_get_request() {}

#[utoipa::path(
    post, path = "/kem/v1/agents/runner/requests/{requestId}/cancel", tag = "agents",
    security(("dpop" = [])),
    params(("requestId" = Uuid, Path, description = "AgentRequest UUID")),
    request_body(content = Vec<u8>, content_type = "application/octet-stream", description = "Binary AgentNoticeUploadFrame (cancel)"),
    responses(
        (status = 204, description = "Request deleted and silent cancel wake dispatched"),
        (status = 409, description = "Replica server (home_server_required)", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_runner_cancel_request() {}

#[utoipa::path(
    post, path = "/kem/v1/agents/runner/requests/{requestId}/result", tag = "agents",
    security(("dpop" = [])),
    params(("requestId" = Uuid, Path, description = "AgentRequest UUID")),
    request_body(content = Vec<u8>, content_type = "application/octet-stream", description = "Binary AgentNoticeUploadFrame (result or human_required)"),
    responses(
        (status = 204, description = "Notice stored in bounded FIFO inbox"),
        (status = 404, description = "No such request of this runner", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "Replica server (home_server_required)", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 429, description = "Hourly limit (120/hr) exceeded", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_runner_post_result() {}

#[utoipa::path(
    get, path = "/kem/v1/agents/runner/inbox", tag = "agents",
    security(("dpop" = [])),
    responses(
        (status = 200, description = "Pending runner controls, ordered ApproverSet updates, and manifest sequence", body = RunnerInboxResponse),
        (status = 409, description = "Replica server (home_server_required)", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_runner_inbox() {}

#[utoipa::path(
    delete, path = "/kem/v1/agents/runner/inbox/controls/{controlId}", tag = "agents",
    security(("dpop" = [])),
    params(("controlId" = Uuid, Path, description = "RunnerControl UUID")),
    responses(
        (status = 204, description = "Control acknowledged and deleted"),
        (status = 404, description = "Control not found", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "Replica server (home_server_required)", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_runner_ack_control() {}

#[utoipa::path(
    delete, path = "/kem/v1/agents/runner/inbox/approvers/{approverEpoch}", tag = "agents",
    security(("dpop" = [])),
    params(("approverEpoch" = u64, Path, description = "ApproverSet epoch number")),
    responses(
        (status = 204, description = "ApproverSetBox update acknowledged and deleted"),
        (status = 404, description = "Approver update not found", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "Replica server (home_server_required)", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_runner_ack_approver() {}

#[utoipa::path(
    get, path = "/kem/v1/agents/runner/manifest", tag = "agents",
    security(("dpop" = [])),
    responses(
        (
            status = 200,
            description = "Latest CapabilityManifestBox",
            body = Vec<u8>,
            content_type = "application/octet-stream",
            headers(("X-Manifest-Seq" = u64, description = "Monotonic sequence number of this CapabilityManifestBox")),
        ),
        (status = 404, description = "No manifest queued for this runner", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "Replica server (home_server_required)", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_runner_get_manifest() {}

#[utoipa::path(
    post, path = "/kem/v1/agents/runner/lease-wake", tag = "agents",
    security(("dpop" = [])),
    responses(
        (status = 202, description = "Silent phone wake queued (rate-limited to 1/hour/runner)"),
        (status = 409, description = "Replica server (home_server_required)", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 429, description = "Lease-wake rate limit exceeded (1/hour/runner)", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_runner_lease_wake() {}

/// The Agent Access routes' part of `/kem/v1/openapi.json`.
#[derive(Debug, OpenApi)]
#[openapi(
    paths(
        doc_enable,
        doc_disable,
        doc_rebind_approver,
        doc_enroll_approver,
        doc_get_enroll_candidate,
        doc_update_approvers,
        doc_open_pair,
        doc_get_pair_status,
        doc_activate_pair,
        doc_runner_pair_fetch,
        doc_runner_pair_commit,
        doc_runner_pair_claim,
        doc_sas_start,
        doc_sas_phone_commit,
        doc_sas_phone_status,
        doc_sas_runner_fetch,
        doc_sas_runner_commit,
        doc_sas_phone_reveal,
        doc_sas_activate,
        doc_sas_runner_claim,
        doc_revoke_runner,
        doc_list_requests,
        doc_submit_release,
        doc_push_control,
        doc_put_manifest,
        doc_list_notices,
        doc_delete_notice,
        doc_runner_refresh,
        doc_runner_create_request,
        doc_runner_get_request,
        doc_runner_cancel_request,
        doc_runner_post_result,
        doc_runner_inbox,
        doc_runner_ack_control,
        doc_runner_ack_approver,
        doc_runner_get_manifest,
        doc_runner_lease_wake,
    ),
    components(schemas(
        EnableAgentsRequest,
        DisableAgentsRequest,
        EnrollApproverRequest,
        EnrollApproverResponse,
        EnrollCandidateResponse,
        RunnerApproverBoxDto,
        UpdateApproversRequest,
        OpenPairRequest,
        OpenPairResponse,
        PairStatusResponse,
        PairFetchResponse,
        RunnerPairCommitRequest,
        RunnerTokenResponse,
        SasStartRequest,
        SasStartResponse,
        SasPhoneCommitRequest,
        SasFetchResponse,
        SasRunnerCommitRequest,
        SasPhoneStatusResponse,
        SasPhoneRevealRequest,
        RunnerRefreshRequest,
        PendingRequestDto,
        PendingRequestsResponse,
        CreatedRequestResponse,
        PendingStatusResponse,
        ApproverNoticeDto,
        ApproverNoticesResponse,
        RunnerControlDto,
        RunnerApproverUpdateDto,
        RunnerInboxResponse,
    ))
)]
pub struct AgentsApiDoc;

/// The documented routes of this module, for `/kem/v1/openapi.json`.
pub(crate) fn document() -> utoipa::openapi::OpenApi {
    AgentsApiDoc::openapi()
}

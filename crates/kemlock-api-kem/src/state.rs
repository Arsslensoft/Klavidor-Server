//! The state every handler shares: the ports, the settings and the in-memory guards (DPoP replay
//! cache, rate limits, setup state).

use crate::background::Background;
use crate::dpop::DpopVerifier;
use crate::live::LiveHub;
use crate::problem::Problem;
use crate::ratelimit::{Limiter, Proxy};
use crate::replay::{Full, TimedSet};
use kemlock_app::admin::{AccountErasure, AdminError, InviteGate, InviteTicket, Live};
use kemlock_app::dedup::TagStore;
use kemlock_app::devices::{DeviceUseRepo, RecordDeviceUse, USE_GRANULARITY};
use kemlock_app::notices::{BoxFuture, Notice, Notices, Outbox};
use kemlock_app::ports::{
    DeviceRepo, EventLog, ItemStore, KeyWriteMarks, PasswordAuth, SecretSeal, ServerInfo,
    TokenRepo, TokenSigner, Totp, TwoFactorRepo, UserRepo,
};
use kemlock_app::privacy::PrivacyLog;
use kemlock_app::reports::SERVER_LOOKUPS_PER_MINUTE;
use kemlock_app::second_step_guard::SecondStepGuard;
use kemlock_app::spaces::{PutSpaceBatch, PutSpaceItem};
use kemlock_app::sso::{
    MembershipFacts, RequireSso, SignInMethods, SsoSettingsRepo, VerifiedDomainRepo,
};
use kemlock_app::two_step::{
    RecoveryCodeRepo, RecoveryCodes, RecoverySignIn, StepFilter, TwoStepSettings,
};
use kemlock_app::{
    AccountMoveRepo, AppError, AuthConfig, Authenticate, ConfirmTotp, EnrolTotp, FinishSetup,
    FirstAdminRepo, FirstRun, Platform, Prelogin, PutBatch, PutItem, Refresh, Register, Sessions,
    SetupCode, SetupState, SignIn, SyncDelta,
};
use kemlock_domain::{DeviceId, Email, Owner, RunnerId, UserId};
use std::net::IpAddr;
use std::ops::Deref;
use std::sync::Arc;
use time::OffsetDateTime;
use uuid::Uuid;

/// Live WebSocket authentication hook for `agent-runner` tokens on `/kem/v1/live`.
pub trait RunnerLiveAuth: Send + Sync + std::fmt::Debug {
    /// Verifies a runner access token hash + DPoP thumbprint at `now`, returning
    /// `(runner_id, user_id, access_expires_at_unix)` if active, non-revoked, and account enabled.
    fn authenticate_runner<'a>(
        &'a self,
        access_token_hash: [u8; 32],
        jkt: &'a str,
        now: OffsetDateTime,
    ) -> BoxFuture<'a, Option<(RunnerId, UserId, i64)>>;

    /// Rechecks whether `runner_id` is still active and bound to `jkt`.
    fn runner_is_live<'a>(&'a self, runner_id: RunnerId, jkt: &'a str) -> BoxFuture<'a, bool>;
}

/// Fast-path push notification hook for Agent Access events (bypasses 1s sync gather delay).
pub trait AgentPushHook: Send + Sync + std::fmt::Debug {
    fn notify_alert(
        &self,
        user: UserId,
        target_devices: Vec<DeviceId>,
        collapse_id: String,
        expiration_sec: u32,
    );
    fn notify_cancel(&self, user: UserId, target_devices: Vec<DeviceId>, collapse_id: String);
    fn notify_lease_wake(&self, user: UserId, target_devices: Vec<DeviceId>);
}

/// Every repository port in one bound. `SqlStore` implements all of them. `PrivacyLog` is the
/// sign-in log: every sign-in attempt on every route writes a row through it.
pub trait Store:
    UserRepo
    + AccountMoveRepo
    + KeyWriteMarks
    + FirstAdminRepo
    + DeviceRepo
    + TokenRepo
    + TwoFactorRepo
    + ItemStore
    + TagStore
    + EventLog
    + PrivacyLog
    + ServerInfo
    + DeviceUseRepo
    + MembershipFacts
    + SsoSettingsRepo
    + VerifiedDomainRepo
    + RecoveryCodeRepo
    + SecondStepGuard
    + Clone
    + 'static
{
}

impl<T> Store for T where
    T: UserRepo
        + AccountMoveRepo
        + KeyWriteMarks
        + FirstAdminRepo
        + DeviceRepo
        + TokenRepo
        + TwoFactorRepo
        + ItemStore
        + TagStore
        + EventLog
        + PrivacyLog
        + ServerInfo
        + DeviceUseRepo
        + MembershipFacts
        + SsoSettingsRepo
        + VerifiedDomainRepo
        + RecoveryCodeRepo
        + SecondStepGuard
        + Clone
        + 'static
{
}

/// Every non-store port in one bound: OPAQUE, sealing, TOTP, time, randomness and hashing.
pub trait Crypto: PasswordAuth + SecretSeal + Totp + Platform + Clone + 'static {}

impl<T> Crypto for T where T: PasswordAuth + SecretSeal + Totp + Platform + Clone + 'static {}

/// [`Api::background_notices`]'s outbox.
struct Behind<S, P, K> {
    api: Api<S, P, K>,
    notices: Notices,
}

impl<S: Store, P: Crypto, K: TokenSigner + Clone + 'static> Outbox for Behind<S, P, K> {
    fn deliver(&self, notice: Notice) -> BoxFuture<'_, ()> {
        let notices = self.notices.clone();
        self.api
            .background
            .spawn(async move { notices.send(notice).await });
        Box::pin(async {})
    }

    fn sends_mail(&self) -> bool {
        self.notices.mails()
    }
}

/// [`Api::erasing_to_its_end`]'s erasure.
struct ToItsEnd<S, P, K> {
    api: Api<S, P, K>,
    erasure: Arc<dyn AccountErasure>,
}

impl<S: Store, P: Crypto, K: TokenSigner + Clone + 'static> AccountErasure for ToItsEnd<S, P, K> {
    fn erase(&self, user: UserId, admin: UserId) -> BoxFuture<'_, Result<(), AdminError>> {
        let erasure = self.erasure.clone();
        Box::pin(async move {
            self.api
                .background
                .finish("account erasure", async move {
                    erasure.erase(user, admin).await
                })
                .await
                .unwrap_or_else(|| {
                    Err(AdminError::App(AppError::Store(
                        "the erasure stopped".to_owned(),
                    )))
                })
        })
    }
}

/// The most spent login states remembered at once, like the DPoP proof ids.
const MAX_USED_STATES: usize = 100_000;
/// How many spent login states of a signed-in caller one account may hold (kept about six minutes
/// each): far more password proofs than a person's apps make. The set has no cap of its own, so
/// no group of accounts can fill it for everybody else.
const USED_STATES_PER_ACCOUNT: usize = 250;
/// How many second-step challenges the limiter lets one account make in five minutes.
const CHALLENGES_PER_WINDOW: i64 = 10;
/// The window of that limiter, in seconds.
const CHALLENGES_WINDOW_SECS: i64 = 300;
/// The most spent login states remembered at once from unauthenticated finishes, which anyone can
/// fill through opaque/start and passkey options: they have a set of their own, so filling it
/// refuses new sign-ins and nothing else (see [`crate::dpop::MAX_OPEN_JTIS`]).
const MAX_OPEN_USED_STATES: usize = 100_000;
/// How many of them one client (an IPv4 address or an IPv6 /48) may take, so that it takes 400 of
/// them to fill the set.
const OPEN_USED_STATES_PER_SOURCE: usize = MAX_OPEN_USED_STATES / 400;
/// How long after a resend of an invitation the same member's invitation can't be resent.
pub(crate) const RESEND_WINDOW_SECS: i64 = 600;

/// Settings of the API.
#[derive(Clone, Debug)]
pub struct ApiConfig {
    /// `KEMLOCK_DOMAIN`: the address clients use, such as `https://vault.example.org`. DPoP proofs name
    /// it in `htu`. It says nothing about the connection a request came over.
    pub domain: String,
    /// The server's version, for `/config`.
    pub version: String,
    /// The git commit this build was made from, when the build knew it, for `/config`.
    pub commit: Option<String>,
    /// Where the Corresponding Source of this exact build can be had, for `/config`: AGPL-3.0
    /// section 13 offers it to every user of the server over the network.
    pub source_url: String,
    /// Token lifetimes, `KEMLOCK_SIGNUPS_ALLOWED` and item limits.
    pub auth: AuthConfig,
    /// `KEMLOCK_TRUSTED_PROXIES`: peers (addresses or blocks of them) whose forwarded header is
    /// believed.
    pub trusted_proxies: Vec<Proxy>,
    /// `KEMLOCK_IP_HEADER`: the header naming the client behind a trusted proxy.
    pub ip_header: Option<String>,
    /// `KEMLOCK_BROWSER_EXTENSION_IDS`: the ids of the Klavidor browser extensions that may take an
    /// SSO code at their own redirect address. Any other extension gets none.
    pub browser_extension_ids: Vec<String>,
    /// `KEMLOCK_SSO_ALLOW_UNPROVEN_UNLOCK`: a provider that says nothing of when a person signed
    /// in may still open a locked web vault.
    pub sso_allow_unproven_unlock: bool,
}

/// Secrets derived from `server.key` that the API itself needs.
#[derive(Clone)]
pub struct ApiSecrets {
    /// Keys the fake salts of unknown emails in prelogin.
    pub prelogin: [u8; 32],
    /// Keys DPoP server nonces.
    pub dpop_nonce: [u8; 32],
    /// Signs the creation options the connector page takes. One for every replica, since one
    /// may sign what another's page checks.
    pub connector: [u8; 32],
}

impl std::fmt::Debug for ApiSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiSecrets").finish_non_exhaustive()
    }
}

/// The rate limiters (design, "Security"): per IP for sign-in starts, two-step codes, the setup
/// code and registration; per account for failed password finishes.
#[derive(Debug)]
pub struct Limits {
    /// Password sign-in starts and two-step codes: 10 a minute per IP, then doubling delays.
    pub sign_in: Limiter,
    /// Wrong passwords per account and source address: 10 in 15 minutes, then doubling delays,
    /// reserved before the password is looked at. Per source, because the account's name comes
    /// from the request: counted per account alone, anyone could lock the owner out.
    pub account: Limiter,
    /// Sign-in starts per account and source address that no right password followed: the limit
    /// and window of `account` (the console sets both). In OPAQUE the client learns from the
    /// start's answer that a password is wrong and sends no finish, so this is the count that
    /// meets every guess. Per source as well: a stranger's starts are only ever theirs.
    pub guesses: Limiter,
    /// What every source's wrong passwords add up to for one account: 10 in 15 minutes, then
    /// doubling slowdowns of at most a few seconds. It never refuses a right password; the hard
    /// limit is `account`, per account and source. It runs out by time only, so nobody can tell
    /// from it that the owner signed in.
    pub account_slow: Limiter,
    /// What every source's password checks add up to for one account: 100 an hour, then doubling
    /// waits. Past it every password check for the account is held back a few seconds (at most),
    /// right ones too, but none is refused: many addresses must not be able to keep the owner
    /// out. Right passwords are given back, so only wrong ones add up. In memory, per replica.
    pub account_cap: Limiter,
    /// One password check at a time for an account, a second apart, from all sources together: the
    /// others wait their turn. A right password waits in a line of its own, which strangers can't
    /// fill (see `finish_gate`). In memory, per replica.
    pub finish_gate: crate::finish_gate::PasswordGate,
    /// How long, in milliseconds, a sign-in's start is held back once its address has many
    /// unfinished ones and the request shows no key of a device of its account. Nothing is refused
    /// for them.
    pub start_wait_ms: std::sync::atomic::AtomicU64,
    /// Second-step attempts per account, 5 in 15 minutes, then doubling delays, whichever address
    /// or challenge they come from. The limit and window the Klavidor API's second steps count
    /// under in the store (`SecondStepGuard`); the counts in this limiter's own memory are the
    /// admin console's step-up and mailed setup codes.
    pub second_step: Limiter,
    /// Step-up proofs per account (a code or a security key's answer that proves the owner before
    /// a sensitive change, and the admin console's step-up): the limit and window of `second_step`
    /// (the console sets both), counted in the store apart from it, so someone holding a session
    /// who guesses at proofs spends nothing of the owner's sign-in second step, and the owner's own
    /// sign-in spends nothing of the proofs.
    pub step_up: Limiter,
    /// DPoP proofs checked before anyone is authenticated, per IP: 120 a minute, then doubling
    /// delays. Honest devices make a handful; the limit only stops a flood.
    pub proof: Limiter,
    /// The first-run setup code: 5 a minute.
    pub setup: Limiter,
    /// Registration: 10 an hour.
    pub register: Limiter,
    /// Second-step challenges made per account: 10 in 5 minutes, so someone who holds the password
    /// can't pile up open challenges to guess codes on (one that lists mailed codes lives as long
    /// as the code; the guesses are counted per account whatever the number open).
    pub challenges: Limiter,
    /// Authenticated requests per device: 240 a minute, then a refusal until the minute ends
    /// (flat; counted once the session is found good, see `Authed`). Anyone who can
    /// register an account holds a token, and each request with one puts a proof in the replay
    /// set of authenticated proofs, so this bounds what one registration can put there.
    pub device_proof: Limiter,
    /// Authenticated requests per account, all its devices together: 600 a minute, then a refusal
    /// until the minute ends (flat, and counted only for requests that authenticate, so a token
    /// that is refused can't use up the owner's share). The replay set holds each authenticated proof for two minutes, so this bounds what
    /// one account's memory share can grow to (`dpop::MAX_ACCOUNT_JTIS`) however many devices it
    /// has, and there is no global cap left for a group of accounts to fill.
    pub account_proof: Limiter,
    /// The requests all of an account's agent runners may make together, apart from the account's
    /// own: a runner can't use up what its owner needs to stop it. 600 a minute, so two busy
    /// runners do not refuse each other's uploads.
    pub runner_account: Limiter,
    /// Asking to change the sign-in address: 3 an hour per account, whether or not the address is
    /// free. Each ask mails someone, and trying addresses is how an account would be probed.
    pub email_change: Limiter,
    /// Starts that ask about another address, per signed-in account: 10 an hour. Each such
    /// start tests one password of whoever has that address, and the change itself is already
    /// held to 3 an hour.
    pub email_asks: Limiter,
    /// Account lookups by email before an invitation, per caller: 10 in 10 minutes, then
    /// doubling delays. Whoever manages users in some space may look (anyone can make a space), so
    /// this slows one account harvesting which emails have accounts; inviting by email makes the
    /// answer part of the product (see `lookup_account`). An invitation takes a lookup or two.
    pub lookup: Limiter,
    /// Breached-account lookups of the whole server, under one key: 10 a minute
    /// (`reports::SERVER_LOOKUPS_PER_MINUTE`), so no number of accounts can drive the operator's
    /// key over its limit. In memory, per replica: a deployment of several replicas allows 10 a
    /// minute from each. (The per-account daily counts of the reports are in the store; see
    /// `ReportQuotas`.)
    pub breach_server: Limiter,
    /// "Not duplicates" answers an account sends.
    pub dedup_answers: Limiter,
    /// The breach lookups an account gets back in a day because the source could not be asked.
    pub breach_refunds: Limiter,
    /// Change-password requests made or cleared by one account: 120 an hour. Each new request
    /// nudges the item's editors, so this bounds what one manager can make their phones do.
    pub space_requests: Limiter,
    /// Inviting people to spaces by email, per caller: 30 in 10 minutes (an onboarding burst), then
    /// a refusal until the window ends (flat), counted apart from `lookup` (a client looks an account up, then invites it).
    /// The invitation says whether the address has an account, as the lookup does.
    pub invite: Limiter,
    /// Space invitations mailed to one account, from whichever caller and for whichever space:
    /// 10 a day. Anyone can make spaces and invite into them, so this is what stops one inbox
    /// being filled. An invitation over it is still made, and is seen at sign-in.
    pub invite_target: Limiter,
    /// "No account" answers to one caller, from the lookup and the invite route: 100 a day, far
    /// over what inviting a team meets, then a refusal until the window ends (flat). Inviting
    /// people who have accounts counts nothing.
    pub no_account: Limiter,
    /// Emergency-access contacts named by one account: 10 a day, counting each one that was
    /// mailed (the use case refuses more than ten at once, but a grant that is revoked frees its
    /// slot, so invite, revoke and invite again would mail without end). Counted by the
    /// account, so a revoked grant's slot stays used for the day.
    pub emergency_invite: Limiter,
    /// Emergency-access invitations mailed to one address, from whichever account: 5 a day. A
    /// stranger's address is mailed on a grantor's word alone, so this is what stops many
    /// accounts, or many invitations in turn, from filling one inbox.
    pub emergency_target: Limiter,
    /// Requests for access on one emergency grant: 3 a day. Each one mails the grantor; a
    /// contact whose request is refused and asks again would otherwise do it as often as it likes.
    pub emergency_initiate: Limiter,
    /// Sign-in log rows for failures that name no account, by source (IPv4, or IPv6 /48): 100 an
    /// hour. Past it such a failure is answered as ever and not logged.
    pub nameless_rows: Limiter,
    /// The same rows over every source: 600 an hour, which bounds what strangers can make the
    /// log hold.
    pub nameless_rows_all: Limiter,
    /// `GET /config` per address: 120 a minute. Clients read it before they sign in, and a
    /// device whose home is gone reads a vault's servers from a replica with no session, so
    /// the route stays open; the limit only stops a flood of those reads.
    pub config: Limiter,
}

impl Limits {
    /// The wait of [`Limits::start_wait_ms`].
    pub fn start_wait(&self) -> std::time::Duration {
        std::time::Duration::from_millis(
            self.start_wait_ms
                .load(std::sync::atomic::Ordering::Relaxed),
        )
    }

    /// Changes it (for tests that start many sign-ins).
    pub fn set_start_wait(&self, wait: std::time::Duration) {
        let millis = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX);
        self.start_wait_ms
            .store(millis, std::sync::atomic::Ordering::Relaxed);
    }
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            sign_in: Limiter::new(10, 60),
            account: Limiter::new(10, 900),
            guesses: Limiter::new(10, 900),
            account_slow: Limiter::new(10, 900),
            account_cap: Limiter::new(100, 3600),
            finish_gate: crate::finish_gate::PasswordGate::default(),
            start_wait_ms: std::sync::atomic::AtomicU64::new(
                crate::routes::attempts::MAX_SLOWDOWN_SECS * 1000,
            ),
            second_step: Limiter::new(5, 900),
            step_up: Limiter::new(5, 900),
            proof: Limiter::new(120, 60),
            setup: Limiter::new(5, 60),
            register: Limiter::new(10, 3600),
            challenges: Limiter::new(10, 300),
            device_proof: Limiter::new(240, 60),
            account_proof: Limiter::new(600, 60),
            runner_account: Limiter::new(600, 60),
            email_change: Limiter::new(3, 3600),
            email_asks: Limiter::new(10, 3600),
            lookup: Limiter::new(10, 600),
            breach_server: Limiter::new(SERVER_LOOKUPS_PER_MINUTE, 60),
            breach_refunds: Limiter::new(5, 86_400),
            dedup_answers: Limiter::new(120, 60),
            space_requests: Limiter::new(120, 3600),
            invite: Limiter::new(30, 600),
            invite_target: Limiter::new(10, 86_400),
            no_account: Limiter::new(100, 86_400),
            emergency_invite: Limiter::new(10, 86_400),
            emergency_target: Limiter::new(5, 86_400),
            emergency_initiate: Limiter::new(3, 86_400),
            nameless_rows: Limiter::new(100, 3600),
            nameless_rows_all: Limiter::new(600, 3600),
            config: Limiter::new(120, 60),
        }
    }
}

/// An invitation token that was accepted, with the gate that consumes it.
pub(crate) struct Invitation {
    gate: Arc<dyn InviteGate>,
    ticket: InviteTicket,
}

impl Invitation {
    /// Marks the invitation used, once the account exists. A failure is logged, not returned:
    /// the account is made, and the address is taken, so the token can't make another.
    pub(crate) async fn consume(self) {
        if let Err(error) = self.gate.consume(&self.ticket).await {
            tracing::warn!(%error, "couldn't mark an invitation as used");
        }
    }
}

/// Everything behind the router. Reached through [`Api`].
#[derive(Debug)]
pub struct Inner<S, P, K> {
    pub store: S,
    pub crypto: P,
    pub signer: K,
    pub hub: LiveHub,
    /// Mail and other work that outlives its request; the server drains it as it stops.
    pub background: Background,
    pub config: ApiConfig,
    pub secrets: ApiSecrets,
    pub setup: Arc<SetupState>,
    pub dpop: DpopVerifier,
    pub limits: Limits,
    /// The settings the console changes while the server runs: sign-ups, the invitation gate and
    /// the largest file. The server's settings watcher writes to it.
    pub live: Live,
    /// OPAQUE login states that were finished (rightly or wrongly) by a signed-in caller (the
    /// password check before an erase or a change, the admin console's step-up): each is good
    /// once, and not at all after a sign-in finished it (nor a sign-in after this), see
    /// [`Api::spend_state`]. Use `spend_state`, not this set alone. Each account may take only its
    /// share of the set.
    pub(crate) used_states: TimedSet,
    /// The same for the finishes nobody is signed in for (the password sign-in, a passkey sign-in),
    /// which anyone can start: a set of their own, so a flood of them can't refuse the other.
    pub used_states_open: TimedSet,
    /// Two-step sign-in challenges that have already succeeded, remembered for at least their
    /// lifetime so a consumed `Challenge` blob cannot be replayed across second-step endpoints.
    /// Each account may take only its share of the set.
    pub(crate) used_challenges: TimedSet,
    /// The `/live` sockets each account holds open, which are capped per account.
    pub(crate) live_sockets: crate::live::LiveSockets,
    /// Devices whose use of this API was recorded in the last minute, so an authenticated request
    /// costs the store a write at most once a minute per device.
    pub(crate) recorded_use: TimedSet,
    /// Members whose invitation was mailed again in the last 10 minutes: one resend each.
    pub(crate) resent_invitations: TimedSet,
    /// (Space, invitee) pairs whose invitation was mailed in the last 10 minutes, whichever way
    /// it was made: inviting, removing and inviting again mails once, as a resend does.
    pub(crate) invited_mails: TimedSet,
    /// Signs the creation options the connector page takes; its public half is on that page.
    pub(crate) options_key: kemlock_crypto::p256::SigningKey,
    /// The web pages' reload shares, in memory only.
    pub(crate) reload_shares: crate::routes::reload_share::ReloadShares,
    /// How the routes that live beside the main router's (the authenticator app's, the recovery
    /// code's) check a mailed proof: set by `two_step_router`, which holds the store of codes.
    /// Unset, only what needs no store proves it.
    pub(crate) proofs: std::sync::OnceLock<Arc<dyn crate::routes::two_step::MailedProof>>,
    /// How a proof by a security key or passkey is checked and its options made: set by
    /// `passkeys_router`, which holds the relying party and the stored keys. Unset, no such proof
    /// is accepted.
    pub(crate) assertions: std::sync::OnceLock<Arc<dyn crate::routes::two_step::AssertionChecker>>,
    /// The settings of the second-step methods (whether this server can mail),
    /// which decide the methods a password or single sign-on sign-in lists. Set once by the
    /// server (`set_two_step_settings`); unset, every method that is on is listed.
    pub(crate) two_step_settings: std::sync::OnceLock<TwoStepSettings>,
    /// Live WebSocket authenticator for `agent-runner` tokens on `/kem/v1/live`; set once by
    /// `agents_router`.
    pub(crate) runner_live_auth: std::sync::OnceLock<Arc<dyn RunnerLiveAuth>>,
    /// Fast-path push hook for Agent Access alerts and silent cancels; set once by the server or
    /// tests.
    pub(crate) agent_push: std::sync::OnceLock<Arc<dyn AgentPushHook>>,
}

/// The API's shared state: cheap to clone, handed to every handler. `S` is the store, `P` the
/// crypto and platform ports, `K` the access-token signer.
#[derive(Debug)]
pub struct Api<S, P, K>(Arc<Inner<S, P, K>>);

impl<S, P, K> Clone for Api<S, P, K> {
    fn clone(&self) -> Self {
        Api(Arc::clone(&self.0))
    }
}

impl<S, P, K> Api<S, P, K> {
    /// A handle that doesn't keep the state alive, for what the state itself holds.
    pub(crate) fn downgrade(&self) -> std::sync::Weak<Inner<S, P, K>> {
        Arc::downgrade(&self.0)
    }

    pub(crate) fn upgrade(weak: &std::sync::Weak<Inner<S, P, K>>) -> Option<Self> {
        weak.upgrade().map(Api)
    }

    /// Remembers a login state or passkey challenge finished by someone nobody is signed in for,
    /// on behalf of `ip`, which may take only its share of the set. `Ok(false)` for a state
    /// already spent, `Err(Full)` when the set or the address's share is full.
    pub(crate) fn spend_open_state(
        &self,
        ip: IpAddr,
        state: &[u8],
        now: i64,
    ) -> Result<bool, Full> {
        let fresh = self.used_states_open.insert_from(
            crate::ratelimit::ip_key_48(ip).as_bytes(),
            OPEN_USED_STATES_PER_SOURCE,
            state,
            now,
        )?;
        // A state that a signed-in caller spent as a proof is spent for the sign-in too, and the
        // other way round (see `spend_state`): one login state is good for one finish. Looked at
        // after the insert, so two finishes racing across the sets both lose rather than both win.
        Ok(fresh && !self.used_states.contains(state, now))
    }

    /// Remembers a login state finished by a signed-in caller of `account`, as the proof of the
    /// password before a sensitive change. `Ok(false)` for a state already spent, here or at a
    /// sign-in, and `Err(Full)` when the set or the account's share of it is full, so that no few
    /// accounts can fill it for everyone.
    pub fn spend_state(&self, account: UserId, state: &[u8], now: i64) -> Result<bool, Full> {
        let fresh = self.used_states.insert_from(
            account.as_bytes(),
            USED_STATES_PER_ACCOUNT,
            state,
            now,
        )?;
        Ok(fresh && !self.used_states_open.contains(state, now))
    }

    /// Whether a two-step `Challenge` blob has already completed a second step.
    pub(crate) fn challenge_consumed(&self, challenge: &[u8], now: i64) -> bool {
        self.used_challenges.contains(challenge, now)
    }

    /// Marks a two-step `Challenge` blob of `account` as taken. Called before the code is
    /// checked, so a full share refuses without spending the code or issuing a session.
    /// `Err(Full)` when the set or the account's share of it is full.
    pub fn consume_challenge(
        &self,
        account: UserId,
        challenge: &[u8],
        now: i64,
    ) -> Result<bool, Full> {
        self.used_challenges.insert_from(
            account.as_bytes(),
            used_challenges_per_account(self.used_challenges.ttl_secs()),
            challenge,
            now,
        )
    }

    /// Gives a challenge's place back after a wrong answer, so the same challenge can be
    /// answered again.
    pub(crate) fn release_challenge(&self, challenge: &[u8]) {
        self.used_challenges.forget(challenge);
    }

    /// Takes the challenge's place before its code is checked.
    pub(crate) fn take_challenge(
        &self,
        account: UserId,
        challenge: &[u8],
        now: i64,
    ) -> Result<(), Problem> {
        match self.consume_challenge(account, challenge, now) {
            Ok(true) => Ok(()),
            Ok(false) => Err(AppError::ChallengeExpired.into()),
            Err(Full) => Err(Problem::overloaded()),
        }
    }

    /// Raises `used_challenges`'s TTL so consumed challenges stay remembered for at least
    /// `2 * email_expiration_secs + 60` seconds (matching `StepFilter::challenge_ttl` plus a
    /// minute of margin) and never less than the initial floor.
    pub(crate) fn raise_challenge_replay_ttl(&self, email_expiration_secs: u32) {
        self.used_challenges
            .raise_ttl(challenge_replay_ttl(email_expiration_secs));
    }

    /// The retention TTL (in seconds) of `used_challenges`.
    pub fn challenge_replay_ttl_secs(&self) -> i64 {
        self.used_challenges.ttl_secs()
    }
}

/// Minimum replay-tracking TTL (seconds) for a two-step `Challenge` given `email_expiration_secs`.
fn challenge_replay_ttl(email_expiration_secs: u32) -> i64 {
    i64::from(email_expiration_secs)
        .saturating_mul(2)
        .saturating_add(60)
        .max(3660)
}

/// How many finished second-step challenges one account may hold: more than the challenge
/// limiter allows over the time they are remembered, with one extra window of room.
fn used_challenges_per_account(ttl_secs: i64) -> usize {
    let windows =
        ttl_secs.max(0).saturating_add(CHALLENGES_WINDOW_SECS - 1) / CHALLENGES_WINDOW_SECS;
    let allowed = windows
        .saturating_add(1)
        .saturating_mul(CHALLENGES_PER_WINDOW);
    usize::try_from(allowed).unwrap_or(usize::MAX)
}

impl<S, P, K> Deref for Api<S, P, K> {
    type Target = Inner<S, P, K>;
    fn deref(&self) -> &Inner<S, P, K> {
        &self.0
    }
}

impl<S: Store, P: Crypto, K: TokenSigner + Clone + 'static> Api<S, P, K> {
    /// Builds the state. Fails when `config.domain` isn't an http(s) URL.
    pub fn new(
        store: S,
        crypto: P,
        signer: K,
        hub: LiveHub,
        config: ApiConfig,
        secrets: ApiSecrets,
    ) -> Result<Self, String> {
        let options_key = kemlock_crypto::p256::SigningKey::from_seed(&secrets.connector);
        let dpop = DpopVerifier::new(&config.domain, secrets.dpop_nonce)?;
        // A state is remembered for as long as it could still be valid, and a minute more.
        let states_ttl = config.auth.challenge_ttl.whole_seconds() + 60;
        let live = Live::new(config.auth.signups_allowed);
        Ok(Api(Arc::new(Inner {
            store,
            crypto,
            signer,
            hub,
            background: Background::default(),
            config,
            secrets,
            setup: SetupState::new(),
            dpop,
            limits: Limits::default(),
            live,
            used_states: TimedSet::new(states_ttl, usize::MAX),
            used_states_open: TimedSet::new(states_ttl, MAX_OPEN_USED_STATES),
            used_challenges: TimedSet::new(states_ttl.max(3660), usize::MAX),
            live_sockets: crate::live::LiveSockets::default(),
            recorded_use: TimedSet::new(USE_GRANULARITY.whole_seconds(), MAX_USED_STATES),
            resent_invitations: TimedSet::new(RESEND_WINDOW_SECS, MAX_USED_STATES),
            invited_mails: TimedSet::new(RESEND_WINDOW_SECS, MAX_USED_STATES),
            options_key,
            reload_shares: Default::default(),
            proofs: std::sync::OnceLock::new(),
            assertions: std::sync::OnceLock::new(),
            two_step_settings: std::sync::OnceLock::new(),
            runner_live_auth: std::sync::OnceLock::new(),
            agent_push: std::sync::OnceLock::new(),
        })))
    }

    /// Registers the runner token authenticator for `/kem/v1/live`. Set once by `agents_router`.
    pub fn set_runner_live_auth(&self, auth: Arc<dyn RunnerLiveAuth>) {
        let _ = self.runner_live_auth.set(auth);
    }

    /// The registered runner live authenticator, if `agents_router` has been wired.
    pub(crate) fn runner_live_auth(&self) -> Option<Arc<dyn RunnerLiveAuth>> {
        self.runner_live_auth.get().cloned()
    }

    /// Registers the fast-path push notification hook for Agent Access alerts and silent cancels.
    pub fn set_agent_push(&self, push: Arc<dyn AgentPushHook>) {
        let _ = self.agent_push.set(push);
    }

    /// The fast-path push hook, if configured.
    pub(crate) fn agent_push(&self) -> Option<Arc<dyn AgentPushHook>> {
        self.agent_push.get().cloned()
    }

    /// The server's notices, sent behind whatever asks for one: nothing waits for the mail
    /// server, and a request that is dropped doesn't take its mail with it. For a mail nobody's
    /// answer depends on.
    pub fn background_notices(&self) -> Notices {
        Notices::with_outbox(Arc::new(Behind {
            api: self.clone(),
            notices: self.hub.notices(),
        }))
        .with_nudge({
            let hub = self.hub.clone();
            move |user, nudge| hub.wake_for(Owner::User(user), nudge)
        })
    }

    /// Runs a write to an account's keys, sign-in or Recovery Kit to its end: in a task of its
    /// own, which neither a dropped connection nor the time limit cancels. Half of such a write,
    /// or one whose devices are never told, is worse than a late answer. A stopping server waits
    /// for it with its other background work, up to 65 seconds after it was asked to stop. One
    /// still running then (an install can take minutes) is dropped: its transaction is whole or
    /// not there at all, but the mail, the event and the cleaning of device rows that follow a
    /// commit may be lost.
    pub(crate) async fn to_its_end<T: Send + 'static>(
        &self,
        name: &'static str,
        work: impl Future<Output = Result<T, Problem>> + Send + 'static,
    ) -> Result<T, Problem> {
        match self.background.finish_for_request(name, work).await {
            Some(answer) => answer,
            // It panicked, and the panic is already reported: the connection ends as it does
            // when a handler panics.
            None => std::panic::resume_unwind(Box::new(name)),
        }
    }

    /// `erasure`, run in the server's background tasks and only waited for: a request that is
    /// dropped (the console closed) doesn't stop it between its rows and its mail.
    pub fn erasing_to_its_end(&self, erasure: Arc<dyn AccountErasure>) -> Arc<dyn AccountErasure>
    where
        S: Send + Sync,
        P: Send + Sync,
        K: Send + Sync,
    {
        Arc::new(ToItsEnd {
            api: self.clone(),
            erasure,
        })
    }

    /// Tells the sign-in use cases what this server can answer as a second step, so the methods
    /// they list are only those. Call it once at start, with the settings `two_step_router`'s
    /// runtime has; a second call changes nothing.
    pub fn set_two_step_settings(&self, settings: TwoStepSettings) {
        self.raise_challenge_replay_ttl(settings.email_expiration_secs);
        let _ = self.two_step_settings.set(settings);
    }

    /// Which of an account's methods a sign-in lists: the ones this server can answer.
    pub(crate) fn step_filter(&self) -> StepFilter {
        self.two_step_settings
            .get()
            .cloned()
            .map_or_else(StepFilter::everything, StepFilter::new)
    }

    /// Called once at start: with no admin yet, opens setup and returns its code for the log.
    pub async fn start_setup(&self) -> Result<Option<SetupCode>, AppError> {
        self.first_run().start().await
    }

    /// The auth settings, with sign-ups as the console last set them.
    pub(crate) fn auth_config(&self) -> AuthConfig {
        AuthConfig {
            signups_allowed: self.live.signups_allowed(),
            signups_verify: self.live.signups_verify(),
            require_2skd: self.config.auth.require_2skd || self.live.require_2skd(),
            allow_web_vault: self.live.allow_web_vault(),
            max_session_age: self.live.max_session_age(),
            ..self.config.auth
        }
    }

    pub(crate) fn first_run(&self) -> FirstRun<S, P> {
        FirstRun {
            users: self.store.clone(),
            env: self.crypto.clone(),
            setup: self.setup.clone(),
            config: self.auth_config(),
        }
    }

    pub(crate) fn prelogin(&self) -> Prelogin<S, P> {
        Prelogin {
            users: self.store.clone(),
            hasher: self.crypto.clone(),
            secret: self.secrets.prelogin,
        }
    }

    /// Registration for `email`: open when sign-ups are on for its domain, or when `invited` (a
    /// valid invitation token came with it).
    pub(crate) fn register_for(&self, email: &str, invited: bool) -> Register<S, P, P> {
        let open =
            invited || Email::parse(email).is_ok_and(|email| self.live.signups_open_for(&email));
        Register {
            users: self.store.clone(),
            auth: self.crypto.clone(),
            env: self.crypto.clone(),
            setup: self.setup.clone(),
            config: AuthConfig {
                signups_allowed: open,
                ..self.auth_config()
            },
        }
    }

    /// Checks an invitation token for `email`. `Ok(None)` for no token, and for one that isn't
    /// good (unknown, used, expired, another address) or invitations being off: the caller then
    /// registers the address the ordinary way, which refuses it while sign-ups are closed.
    pub(crate) async fn accept_invitation(
        &self,
        email: &str,
        token: Option<&str>,
    ) -> Result<Option<Invitation>, AppError> {
        let (Some(token), Some(gate)) = (token, self.live.invites()) else {
            return Ok(None);
        };
        let Ok(email) = Email::parse(email) else {
            return Ok(None);
        };
        match gate.accept(token, &email).await {
            Ok(ticket) => Ok(Some(Invitation { gate, ticket })),
            Err(AppError::Forbidden) => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub(crate) fn enrol_totp(&self) -> EnrolTotp<S, S, P, P> {
        EnrolTotp {
            users: self.store.clone(),
            two_factor: self.store.clone(),
            seal: self.crypto.clone(),
            env: self.crypto.clone(),
        }
    }

    pub(crate) fn confirm_totp(&self) -> ConfirmTotp<S, P, P, P> {
        ConfirmTotp {
            two_factor: self.store.clone(),
            seal: self.crypto.clone(),
            totp: self.crypto.clone(),
            env: self.crypto.clone(),
        }
    }

    pub(crate) fn recovery_codes(&self) -> RecoveryCodes<S, S, P, P> {
        RecoveryCodes {
            recovery: self.store.clone(),
            two_factor: self.store.clone(),
            seal: self.crypto.clone(),
            env: self.crypto.clone(),
        }
    }

    pub(crate) fn recovery_sign_in(&self) -> RecoverySignIn<S, S, S, P, P, S, S, K, S> {
        RecoverySignIn {
            users: self.store.clone(),
            recovery: self.recovery_codes(),
            sessions: self.sessions(),
            notices: self.hub.notices(),
        }
    }

    pub(crate) fn finish_setup(&self) -> FinishSetup<S, S, P> {
        FinishSetup {
            users: self.store.clone(),
            two_factor: self.store.clone(),
            setup: self.setup.clone(),
            clock: self.crypto.clone(),
        }
    }

    pub(crate) fn sessions(&self) -> Sessions<S, S, K, P, S, S> {
        Sessions {
            devices: self.store.clone(),
            tokens: self.store.clone(),
            signer: self.signer.clone(),
            env: self.crypto.clone(),
            events: self.store.clone(),
            two_factor: self.store.clone(),
            config: self.auth_config(),
            second_key: None,
        }
    }

    pub(crate) fn sign_in(&self) -> SignIn<S, S, S, S, P, P, P, K, P, S, S> {
        SignIn {
            users: self.store.clone(),
            two_factor: self.store.clone(),
            auth: self.crypto.clone(),
            seal: self.crypto.clone(),
            totp: self.crypto.clone(),
            sessions: self.sessions(),
            sso: RequireSso {
                membership: self.store.clone(),
            },
            steps: self.step_filter(),
        }
    }

    pub(crate) fn refresh(&self) -> Refresh<S, S, S, K, P, S, S> {
        Refresh {
            users: self.store.clone(),
            sessions: self.sessions(),
        }
    }

    pub(crate) fn authenticate(&self) -> Authenticate<S, S, S, S, K, P> {
        Authenticate {
            users: self.store.clone(),
            devices: self.store.clone(),
            tokens: self.store.clone(),
            two_factor: self.store.clone(),
            signer: self.signer.clone(),
            clock: self.crypto.clone(),
            verify_email: self.live.signups_verify(),
        }
    }

    pub(crate) fn put_item(&self) -> PutItem<S, S, LiveHub, P, S> {
        PutItem {
            items: self.store.clone(),
            events: self.store.clone(),
            push: self.hub.clone(),
            clock: self.crypto.clone(),
            users: self.store.clone(),
            config: self.auth_config(),
        }
    }

    pub(crate) fn put_batch(&self) -> PutBatch<S, S, LiveHub, P, S> {
        PutBatch {
            items: self.store.clone(),
            events: self.store.clone(),
            push: self.hub.clone(),
            clock: self.crypto.clone(),
            users: self.store.clone(),
            config: self.auth_config(),
        }
    }

    pub(crate) fn put_space_item<R>(&self, spaces: R) -> PutSpaceItem<R, S, S, LiveHub, P> {
        PutSpaceItem {
            spaces,
            items: self.store.clone(),
            events: self.store.clone(),
            push: self.hub.clone(),
            clock: self.crypto.clone(),
            config: self.auth_config(),
        }
    }

    pub(crate) fn put_space_batch<R>(&self, spaces: R) -> PutSpaceBatch<R, S, S, LiveHub, P> {
        PutSpaceBatch {
            spaces,
            items: self.store.clone(),
            events: self.store.clone(),
            push: self.hub.clone(),
            clock: self.crypto.clone(),
            config: self.auth_config(),
        }
    }

    pub(crate) fn sign_in_methods(&self) -> SignInMethods<S> {
        SignInMethods {
            repos: self.store.clone(),
        }
    }

    /// Notes that `device` was used now, for the device list. Once a minute per
    /// device it reaches the store; it never fails, as the request it rides on has succeeded.
    pub(crate) async fn note_use(&self, device: DeviceId) {
        if matches!(
            self.recorded_use.insert(device.as_bytes(), self.now()),
            Ok(false)
        ) {
            return;
        }
        RecordDeviceUse {
            uses: self.store.clone(),
            clock: self.crypto.clone(),
        }
        .execute(device)
        .await;
    }

    pub(crate) fn sync_delta<R>(&self, spaces: R) -> SyncDelta<S, R> {
        SyncDelta {
            items: self.store.clone(),
            spaces,
        }
    }

    /// Whether the session behind an open connection still stands: the account exists with the
    /// security stamp its token carried, and the device is still registered with the token's DPoP
    /// key. Live sockets ask this every minute; a store failure counts as no.
    pub async fn session_is_live(
        &self,
        user: UserId,
        device: DeviceId,
        jkt: &str,
        security_stamp: Uuid,
    ) -> bool {
        let Ok(Some(account)) = UserRepo::by_id(&self.store, user).await else {
            return false;
        };
        if account.security_stamp != security_stamp {
            return false;
        }
        if !matches!(
            UserRepo::account_disabled(&self.store, user).await,
            Ok(false)
        ) {
            return false;
        }
        let Ok(Some(registered)) = DeviceRepo::get(&self.store, device).await else {
            return false;
        };
        registered.user == user && registered.dpop_jkt.as_deref() == Some(jkt)
    }

    /// Seconds since the Unix epoch, from the platform clock.
    pub(crate) fn now(&self) -> i64 {
        self.crypto.now().unix_timestamp()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_takes_hundreds_of_sources_to_fill_the_set_of_open_login_states() {
        const { assert!(MAX_OPEN_USED_STATES / OPEN_USED_STATES_PER_SOURCE >= 400) };
        // A client may finish as many as the sign-in limit lets one address start in the time a
        // state is kept.
        const { assert!(OPEN_USED_STATES_PER_SOURCE >= 240) };
    }

    #[test]
    fn the_open_login_states_are_counted_per_ipv6_48_so_a_host_has_one_share() {
        let set = TimedSet::new(300, MAX_OPEN_USED_STATES);
        let take = |ip: &str, n: usize| {
            let ip: IpAddr = ip.parse().expect("an address");
            set.insert_from(
                crate::ratelimit::ip_key_48(ip).as_bytes(),
                2,
                format!("state-{n}").as_bytes(),
                1_000,
            )
        };
        // Two /56s of one /48 share two places; another /48 has its own.
        assert_eq!(take("2001:db8:1:100::1", 1), Ok(true));
        assert_eq!(take("2001:db8:1:200::1", 2), Ok(true));
        assert_eq!(take("2001:db8:1:300::1", 3), Err(Full));
        assert_eq!(take("2001:db8:2::1", 4), Ok(true));
    }

    #[test]
    fn used_challenges_ttl_covers_configured_email_expiration() {
        assert_eq!(challenge_replay_ttl(600), 3660);
        assert_eq!(challenge_replay_ttl(1800), 3660);
        assert_eq!(challenge_replay_ttl(1831), 2 * 1831 + 60);
        assert_eq!(challenge_replay_ttl(3600), 2 * 3600 + 60);

        let used_challenges = TimedSet::new(3660, MAX_USED_STATES);
        let ttl = challenge_replay_ttl(3600);
        used_challenges.raise_ttl(ttl);
        assert_eq!(used_challenges.ttl_secs(), 7260);
        let now = 1_800_000_000;
        assert_eq!(used_challenges.insert(b"challenge-blob", now), Ok(true));
        // Still remembered well past the old 3660s floor and up through 2 * 3600 + 59s.
        assert!(used_challenges.contains(b"challenge-blob", now + 4000));
        assert!(used_challenges.contains(b"challenge-blob", now + 2 * 3600 + 59));
    }

    #[test]
    fn an_account_s_challenge_share_is_above_what_the_limiter_allows() {
        // Default retention is a little over an hour; the limiter allows 120 in that hour.
        assert!(used_challenges_per_account(3660) > 120);
        // A day-long mailed code is remembered for two days.
        let day = challenge_replay_ttl(86_400);
        assert!(used_challenges_per_account(day) > 120);
        assert!(used_challenges_per_account(day) > used_challenges_per_account(3660));
    }
}

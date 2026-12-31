//! Settings the running server reads on every request, kept apart from the start-up
//! configuration so that a change saved in the console takes effect without a restart.
//!
//! One [`Live`] handle is made with the API and cloned into everything that reads one of these
//! values: the registration routes (sign-ups, the invitation gate), the file routes (the largest
//! file). The server's settings watcher writes to it when
//! the effective settings change (environment, then the TOML file, then what the console saved).
//! Reads are lock-free or take a short read lock; nothing here waits on I/O.

use super::invites::InviteGate;
use crate::quota::StorageLimits;
use kemlock_domain::Email;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, PoisonError, RwLock};

/// What a quota holds when there is none: no number of bytes is that many.
const NO_QUOTA: u64 = u64::MAX;

fn quota(value: &AtomicU64) -> Option<u64> {
    match value.load(Ordering::Relaxed) {
        NO_QUOTA => None,
        bytes => Some(bytes),
    }
}

/// The setting `strong_sign_in`: who gets the stronger password sign-in (`opaque2`,
/// docs/opaque2-pq-spec.md 4.12). It says nothing about accounts that have it already: they keep
/// signing in, changing their password and moving epochs under every value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum StrongSignIn {
    /// Nobody new.
    #[default]
    Off,
    /// Accounts made from now on may have it.
    NewAccounts,
    /// New accounts, and existing ones move to it when they sign in.
    Everyone,
}

impl StrongSignIn {
    /// The setting's value; anything it doesn't name is [`StrongSignIn::Off`].
    pub fn parse(value: &str) -> StrongSignIn {
        match value.trim() {
            "new-accounts" => StrongSignIn::NewAccounts,
            "everyone" => StrongSignIn::Everyone,
            _ => StrongSignIn::Off,
        }
    }

    fn code(self) -> u8 {
        match self {
            StrongSignIn::Off => 0,
            StrongSignIn::NewAccounts => 1,
            StrongSignIn::Everyone => 2,
        }
    }

    fn from_code(code: u8) -> StrongSignIn {
        match code {
            1 => StrongSignIn::NewAccounts,
            2 => StrongSignIn::Everyone,
            _ => StrongSignIn::Off,
        }
    }
}

struct Shared {
    signups_allowed: AtomicBool,
    /// `KEMLOCK_SIGNUPS_VERIFY`: an address is proven by a mailed link before its account is made.
    signups_verify: AtomicBool,
    invitations_allowed: AtomicBool,
    /// Lower-case domains; empty means no whitelist.
    signup_domains: RwLock<Vec<String>>,
    /// Bytes; 0 means the value the file routes were built with.
    max_file_size: AtomicU64,
    /// Storage quotas in bytes, [`NO_QUOTA`] for none: personal attachments, space attachments
    /// and file Sends.
    user_attachment_limit: AtomicU64,
    space_attachment_limit: AtomicU64,
    send_limit: AtomicU64,
    /// Wrong second-step codes an account may try in a window (`rate_second_step_failures_per_15_minutes`).
    second_step_limit: AtomicU32,
    /// The limits on what one account keeps, in bytes, [`NO_QUOTA`] for none.
    storage_limit: AtomicU64,
    vault_limit: AtomicU64,
    /// The most spaces and Sends of one account, [`NO_QUOTA`] for none.
    space_count_limit: AtomicU64,
    send_count_limit: AtomicU64,
    /// Below this many free bytes on the server's disk nothing new is taken; 0 for no floor.
    free_floor: AtomicU64,
    storage_low: AtomicBool,
    /// Wrong passwords an account may have in a window before it slows down (`rate_password_failures_per_15_minutes`).
    password_limit: AtomicU32,
    /// Post-breach resilience policy toggles (`resilience-spec.md`, Pillars 2 & 4).
    require_2skd: AtomicBool,
    /// [`StrongSignIn`], as its code.
    strong_sign_in: AtomicU8,
    allow_web_vault: AtomicBool,
    /// `KEMLOCK_AGENT_ACCESS_1`: whether `/kem/v1/agents/*` is enabled on this server (default false).
    agent_access_1: AtomicBool,
    /// Days a sign-in lasts (`max_session_days`); 0 is no limit.
    max_session_days: AtomicU32,
    invites: OnceLock<Arc<dyn InviteGate>>,
}

/// The live, shared settings. Cheap to clone; every clone sees every change.
#[derive(Clone)]
pub struct Live(Arc<Shared>);

impl fmt::Debug for Live {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Live")
            .field("signups_allowed", &self.signups_allowed())
            .field("invitations_allowed", &self.invitations_allowed())
            .finish_non_exhaustive()
    }
}

/// Two handles are equal when they are the same handle.
impl PartialEq for Live {
    fn eq(&self, other: &Live) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for Live {}

impl Live {
    /// A handle with sign-ups as given, invitations on, no domain
    /// whitelist and the file routes' own size limit.
    pub fn new(signups_allowed: bool) -> Live {
        Live(Arc::new(Shared {
            signups_allowed: AtomicBool::new(signups_allowed),
            signups_verify: AtomicBool::new(false),
            invitations_allowed: AtomicBool::new(true),
            signup_domains: RwLock::new(Vec::new()),
            max_file_size: AtomicU64::new(0),
            user_attachment_limit: AtomicU64::new(NO_QUOTA),
            space_attachment_limit: AtomicU64::new(NO_QUOTA),
            send_limit: AtomicU64::new(NO_QUOTA),
            second_step_limit: AtomicU32::new(5),
            storage_limit: AtomicU64::new(NO_QUOTA),
            vault_limit: AtomicU64::new(NO_QUOTA),
            space_count_limit: AtomicU64::new(NO_QUOTA),
            send_count_limit: AtomicU64::new(NO_QUOTA),
            free_floor: AtomicU64::new(0),
            storage_low: AtomicBool::new(false),
            password_limit: AtomicU32::new(10),
            require_2skd: AtomicBool::new(false),
            strong_sign_in: AtomicU8::new(StrongSignIn::Off.code()),
            allow_web_vault: AtomicBool::new(true),
            agent_access_1: AtomicBool::new(false),
            max_session_days: AtomicU32::new(0),
            invites: OnceLock::new(),
        }))
    }

    pub fn require_2skd(&self) -> bool {
        self.0.require_2skd.load(Ordering::Relaxed)
    }

    pub fn set_require_2skd(&self, require: bool) {
        self.0.require_2skd.store(require, Ordering::Relaxed);
    }

    pub fn strong_sign_in(&self) -> StrongSignIn {
        StrongSignIn::from_code(self.0.strong_sign_in.load(Ordering::Relaxed))
    }

    pub fn set_strong_sign_in(&self, value: StrongSignIn) {
        self.0.strong_sign_in.store(value.code(), Ordering::Relaxed);
    }

    pub fn allow_web_vault(&self) -> bool {
        self.0.allow_web_vault.load(Ordering::Relaxed)
    }

    pub fn set_allow_web_vault(&self, allow: bool) {
        self.0.allow_web_vault.store(allow, Ordering::Relaxed);
    }

    pub fn agent_access_1(&self) -> bool {
        self.0.agent_access_1.load(Ordering::Relaxed)
    }

    pub fn set_agent_access_1(&self, enabled: bool) {
        self.0.agent_access_1.store(enabled, Ordering::Relaxed);
    }

    /// How long a sign-in lasts however much it is used, when there is a limit.
    pub fn max_session_age(&self) -> Option<time::Duration> {
        match self.0.max_session_days.load(Ordering::Relaxed) {
            0 => None,
            days => Some(time::Duration::days(i64::from(days))),
        }
    }

    pub fn set_max_session_days(&self, days: u32) {
        self.0.max_session_days.store(days, Ordering::Relaxed);
    }

    pub fn signups_allowed(&self) -> bool {
        self.0.signups_allowed.load(Ordering::Relaxed)
    }

    pub fn set_signups_allowed(&self, allowed: bool) {
        self.0.signups_allowed.store(allowed, Ordering::Relaxed);
    }

    /// Whether a new account must confirm its email first. The server sets it only while it can
    /// send mail.
    pub fn signups_verify(&self) -> bool {
        self.0.signups_verify.load(Ordering::Relaxed)
    }

    pub fn set_signups_verify(&self, verify: bool) {
        self.0.signups_verify.store(verify, Ordering::Relaxed);
    }

    /// How many second-step codes an account may try in a window before it has to wait.
    pub fn second_step_limit(&self) -> u32 {
        self.0.second_step_limit.load(Ordering::Relaxed).max(1)
    }

    pub fn set_second_step_limit(&self, limit: u32) {
        self.0.second_step_limit.store(limit, Ordering::Relaxed);
    }

    /// How many wrong passwords an account may have in a window before sign-ins for it slow down.
    pub fn password_limit(&self) -> u32 {
        self.0.password_limit.load(Ordering::Relaxed).max(1)
    }

    pub fn set_password_limit(&self, limit: u32) {
        self.0.password_limit.store(limit, Ordering::Relaxed);
    }

    pub fn invitations_allowed(&self) -> bool {
        self.0.invitations_allowed.load(Ordering::Relaxed)
    }

    pub fn set_invitations_allowed(&self, allowed: bool) {
        self.0.invitations_allowed.store(allowed, Ordering::Relaxed);
    }

    /// Replaces the domain whitelist; each domain is lower-cased.
    pub fn set_signup_domains<I, T>(&self, domains: I)
    where
        I: IntoIterator<Item = T>,
        T: AsRef<str>,
    {
        let domains = domains
            .into_iter()
            .map(|d| d.as_ref().trim().to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .collect();
        *self
            .0
            .signup_domains
            .write()
            .unwrap_or_else(PoisonError::into_inner) = domains;
    }

    /// Whether `email`'s domain is allowed by `KEMLOCK_SIGNUPS_DOMAINS_WHITELIST` (true when no whitelist
    /// is configured).
    pub fn domain_allowed(&self, email: &Email) -> bool {
        let domains = self
            .0
            .signup_domains
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        if domains.is_empty() {
            return true;
        }
        let address = email.as_str();
        address
            .rsplit_once('@')
            .is_some_and(|(_, domain)| domains.iter().any(|d| d.eq_ignore_ascii_case(domain)))
    }

    /// Whether anyone at all may register without an invitation: sign-ups are on, or a domain
    /// whitelist opens its domains. What the sign-in page offers a sign-up link by.
    pub fn signups_offered(&self) -> bool {
        self.signups_allowed()
            || !self
                .0
                .signup_domains
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .is_empty()
    }

    /// Whether `email` may register without an invitation. With a domain whitelist set, only
    /// its domains may, whatever `signups_allowed` says (the whitelist
    /// overrides the switch); with none, everyone may while sign-ups are on.
    pub fn signups_open_for(&self, email: &Email) -> bool {
        let domains = self
            .0
            .signup_domains
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        if domains.is_empty() {
            return self.signups_allowed();
        }
        let address = email.as_str();
        address
            .rsplit_once('@')
            .is_some_and(|(_, domain)| domains.iter().any(|d| d.eq_ignore_ascii_case(domain)))
    }

    /// The largest file in bytes, when the settings set one.
    pub fn max_file_size(&self) -> Option<u64> {
        match self.0.max_file_size.load(Ordering::Relaxed) {
            0 => None,
            bytes => Some(bytes),
        }
    }

    /// Sets the largest file; 0 goes back to the value the routes were built with.
    pub fn set_max_file_size(&self, bytes: u64) {
        self.0.max_file_size.store(bytes, Ordering::Relaxed);
    }

    /// The most bytes of attachments an account may keep (`KEMLOCK_USER_ATTACHMENT_LIMIT`),
    /// `None` for no limit; `Some(0)` switches personal attachments off.
    pub fn user_attachment_limit(&self) -> Option<u64> {
        quota(&self.0.user_attachment_limit)
    }

    pub fn set_user_attachment_limit(&self, bytes: Option<u64>) {
        self.0
            .user_attachment_limit
            .store(bytes.unwrap_or(NO_QUOTA), Ordering::Relaxed);
    }

    /// The most bytes of attachments a space may keep (`KEMLOCK_ORG_ATTACHMENT_LIMIT`).
    pub fn space_attachment_limit(&self) -> Option<u64> {
        quota(&self.0.space_attachment_limit)
    }

    pub fn set_space_attachment_limit(&self, bytes: Option<u64>) {
        self.0
            .space_attachment_limit
            .store(bytes.unwrap_or(NO_QUOTA), Ordering::Relaxed);
    }

    /// The most bytes of file Sends an account may keep (`KEMLOCK_USER_SEND_LIMIT`).
    pub fn send_limit(&self) -> Option<u64> {
        quota(&self.0.send_limit)
    }

    pub fn set_send_limit(&self, bytes: Option<u64>) {
        self.0
            .send_limit
            .store(bytes.unwrap_or(NO_QUOTA), Ordering::Relaxed);
    }

    /// The limits on what one account keeps.
    pub fn storage_limits(&self) -> StorageLimits {
        StorageLimits {
            total: quota(&self.0.storage_limit),
            vault: quota(&self.0.vault_limit),
        }
    }

    pub fn set_storage_limits(&self, limits: StorageLimits) {
        self.0
            .storage_limit
            .store(limits.total.unwrap_or(NO_QUOTA), Ordering::Relaxed);
        self.0
            .vault_limit
            .store(limits.vault.unwrap_or(NO_QUOTA), Ordering::Relaxed);
    }

    /// The most spaces one account may be in charge of (`KEMLOCK_USER_SPACE_LIMIT`).
    pub fn space_count_limit(&self) -> Option<u64> {
        quota(&self.0.space_count_limit)
    }

    pub fn set_space_count_limit(&self, limit: Option<u64>) {
        self.0
            .space_count_limit
            .store(limit.unwrap_or(NO_QUOTA), Ordering::Relaxed);
    }

    /// The most Sends one account may keep (`KEMLOCK_USER_SEND_COUNT_LIMIT`).
    pub fn send_count_limit(&self) -> Option<u64> {
        quota(&self.0.send_count_limit)
    }

    pub fn set_send_count_limit(&self, limit: Option<u64>) {
        self.0
            .send_count_limit
            .store(limit.unwrap_or(NO_QUOTA), Ordering::Relaxed);
    }

    /// The free space, in bytes, under which the server takes nothing new
    /// (`KEMLOCK_STORAGE_FREE_FLOOR_MIB`); 0 for no floor.
    pub fn free_floor(&self) -> u64 {
        self.0.free_floor.load(Ordering::Relaxed)
    }

    pub fn set_free_floor(&self, bytes: u64) {
        self.0.free_floor.store(bytes, Ordering::Relaxed);
    }

    /// Whether the server's disk was under the floor when last looked at.
    pub fn storage_low(&self) -> bool {
        self.0.storage_low.load(Ordering::Relaxed)
    }

    pub fn set_storage_low(&self, low: bool) {
        self.0.storage_low.store(low, Ordering::Relaxed);
    }

    /// Hands registration the gate that checks and consumes invitation tokens. Set once, at
    /// start; a second call is ignored.
    pub fn set_invites(&self, gate: Arc<dyn InviteGate>) {
        let _ = self.0.invites.set(gate);
    }

    /// The invitation gate, once the server has set one and while invitations are allowed.
    pub fn invites(&self) -> Option<Arc<dyn InviteGate>> {
        if !self.invitations_allowed() {
            return None;
        }
        self.0.invites.get().cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn email(text: &str) -> Email {
        Email::parse(text).expect("a valid email")
    }

    #[test]
    fn a_change_is_seen_by_every_clone() {
        let live = Live::new(false);
        let other = live.clone();
        assert!(!other.signups_allowed());
        live.set_signups_allowed(true);
        assert!(other.signups_allowed());
        assert_eq!(live, other);
        assert_ne!(live, Live::new(true));
    }

    #[test]
    fn verifying_sign_ups_is_off_until_set_and_every_clone_sees_it() {
        let live = Live::new(true);
        let other = live.clone();
        assert!(!other.signups_verify());
        live.set_signups_verify(true);
        assert!(other.signups_verify());
        live.set_signups_verify(false);
        assert!(!other.signups_verify());
    }

    #[test]
    fn without_a_whitelist_the_switch_decides() {
        let live = Live::new(false);
        assert!(!live.signups_open_for(&email("ada@example.org")));
        live.set_signups_allowed(true);
        assert!(live.signups_open_for(&email("ada@example.org")));
    }

    #[test]
    fn a_whitelist_overrides_the_switch() {
        let live = Live::new(false);
        live.set_signup_domains(["Example.org", " corp.example.com "]);
        assert!(live.signups_open_for(&email("ada@example.org")));
        assert!(live.signups_open_for(&email("bob@CORP.example.com")));
        assert!(!live.signups_open_for(&email("eve@evil.example")));
        // Even with sign-ups on, a whitelist keeps other domains out.
        live.set_signups_allowed(true);
        assert!(!live.signups_open_for(&email("eve@evil.example")));
        live.set_signup_domains(Vec::<String>::new());
        assert!(live.signups_open_for(&email("eve@evil.example")));
    }

    #[test]
    fn the_file_limit_falls_back_when_unset() {
        let live = Live::new(false);
        assert_eq!(live.max_file_size(), None);
        live.set_max_file_size(5 << 20);
        assert_eq!(live.max_file_size(), Some(5 << 20));
        live.set_max_file_size(0);
        assert_eq!(live.max_file_size(), None);
    }

    #[test]
    fn the_quotas_are_none_until_set_and_zero_is_a_limit_of_its_own() {
        let live = Live::new(false);
        assert_eq!(live.user_attachment_limit(), None);
        assert_eq!(live.space_attachment_limit(), None);
        assert_eq!(live.send_limit(), None);
        live.set_user_attachment_limit(Some(0));
        live.set_space_attachment_limit(Some(2048));
        live.set_send_limit(Some(1));
        assert_eq!(live.user_attachment_limit(), Some(0));
        assert_eq!(live.space_attachment_limit(), Some(2048));
        assert_eq!(live.send_limit(), Some(1));
        live.set_user_attachment_limit(None);
        assert_eq!(live.user_attachment_limit(), None);
    }

    #[test]
    fn the_invitation_switch_hides_the_gate() {
        use super::super::invites::InviteTicket;
        use crate::notices::BoxFuture;

        struct Never;
        impl InviteGate for Never {
            fn accept<'a>(
                &'a self,
                _token: &'a str,
                _email: &'a Email,
            ) -> BoxFuture<'a, Result<InviteTicket, crate::AppError>> {
                Box::pin(async { Err(crate::AppError::Forbidden) })
            }
            fn consume<'a>(
                &'a self,
                _ticket: &'a InviteTicket,
            ) -> BoxFuture<'a, Result<(), crate::AppError>> {
                Box::pin(async { Ok(()) })
            }
        }

        let live = Live::new(false);
        assert!(live.invites().is_none());
        live.set_invites(Arc::new(Never));
        assert!(live.invites().is_some());
        live.set_invitations_allowed(false);
        assert!(live.invites().is_none());
    }
}

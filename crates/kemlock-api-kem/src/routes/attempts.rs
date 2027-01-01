//! Counting the attempts that guess a secret: a second-step code, a security key's answer.
//!
//! An attempt is reserved *before* the answer is looked at, in one atomic step in the store, and
//! only a right answer gives it back (by clearing the account's count). Reading the count first and
//! counting the failure afterwards let every request that arrived before the first failure was
//! counted through, so a burst of parallel guesses got past the limit. The count is the store's, so
//! it holds across restarts and between replicas.

use crate::finish_gate::GateGuard;
use crate::problem::{Problem, rate_limited};
use crate::ratelimit::{ip_key, ip_key_64};
use crate::state::{Api, Crypto, Store};
use kemlock_app::AppError;
use kemlock_app::ports::{DeviceRepo, TokenSigner};
use kemlock_app::second_step_guard::{
    Reservation, START_CEILING, START_WINDOW_SECS, SecondStepGuard,
};
use kemlock_crypto::hash;
use kemlock_domain::{Email, UserId};
use std::sync::PoisonError;
use uuid::Uuid;

/// Reserves one second-step attempt for `user` under the limit the console sets (5 in 15 minutes
/// by default, then doubling waits, whichever challenge or address the attempt comes from). A 429
/// when the account waits; nothing is counted then.
pub async fn reserve_second_step<S, P, K>(
    api: &Api<S, P, K>,
    user: UserId,
    now: i64,
) -> Result<(), Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    let limit = &api.limits.second_step;
    match SecondStepGuard::reserve_second_step(
        &api.store,
        user,
        now,
        limit.limit(),
        limit.window_secs(),
    )
    .await
    .map_err(AppError::from)?
    {
        Reservation::Granted => Ok(()),
        Reservation::Wait(wait) => Err(rate_limited(wait)),
    }
}

/// Gives the account's count back after a right answer. Any other end leaves the reservation
/// counted as the failure it was, whatever the error: only a right answer earns it back.
pub(crate) async fn settle_second_step<S, P, K, T>(
    api: &Api<S, P, K>,
    user: UserId,
    finished: &Result<T, AppError>,
) where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    if finished.is_ok() {
        forget_second_step(api, user).await;
    }
}

/// Clears the account's count; a failure is logged, not returned, as the answer it follows was
/// right.
pub async fn forget_second_step<S, P, K>(api: &Api<S, P, K>, user: UserId)
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    if let Err(error) = SecondStepGuard::clear_second_step(&api.store, user).await {
        tracing::warn!(%error, "couldn't clear an account's second-step attempts");
    }
}

/// Reserves one step-up proof attempt for `user` (a code or a security key's answer that proves the
/// owner before a sensitive change, or the admin console's step-up), under the same limit as the
/// sign-in second step but on a count of its own. A 429 when the account waits; nothing is counted
/// then.
pub async fn reserve_step_up<S, P, K>(
    api: &Api<S, P, K>,
    user: UserId,
    now: i64,
) -> Result<(), Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    let limit = &api.limits.step_up;
    match SecondStepGuard::reserve_step_up(
        &api.store,
        user,
        now,
        limit.limit(),
        limit.window_secs(),
    )
    .await
    .map_err(AppError::from)?
    {
        Reservation::Granted => Ok(()),
        Reservation::Wait(wait) => Err(rate_limited(wait)),
    }
}

/// Clears the account's step-up count after a right proof; a failure is logged, not returned.
pub async fn forget_step_up<S, P, K>(api: &Api<S, P, K>, user: UserId)
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    if let Err(error) = SecondStepGuard::clear_step_up(&api.store, user).await {
        tracing::warn!(%error, "couldn't clear an account's step-up attempts");
    }
}

/// The longest a request is held back because its account has seen many wrong passwords, in
/// seconds. The slowdown never refuses anything.
pub(crate) const MAX_SLOWDOWN_SECS: u64 = 3;

/// A password attempt in progress: the counts it is under, and its turn at the account's gate.
#[derive(Debug)]
pub(crate) struct PasswordAttempt {
    /// The account as seen from one source: `scope:account|address`. The hard limit.
    source: String,
    /// The account from every source: `scope:account`. Slows it, and caps it far higher.
    account: String,
    /// What the store counts the account's unfinished sign-ins under.
    subject: String,
    /// Whether the soft cap counted this attempt. It doesn't while the account is over the cap
    /// (the attempt is held back instead) nor for a proven password, and then there is nothing
    /// to give back.
    counted: bool,
    /// The attempt's turn at the account's gate, until it ends (`None` once it has).
    turn: std::sync::Mutex<Option<GateGuard>>,
}

impl PasswordAttempt {
    /// Ends the attempt's turn: the next finish for the account may start a second from now.
    fn release(&self) {
        let turn = self
            .turn
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        drop(turn);
    }
}

/// The account as seen from one source, for the counts that only lock out whoever they count.
fn source_of(account: &str, ip: std::net::IpAddr) -> String {
    format!("{account}|{}", ip_key_64(ip))
}

/// What the store counts an address's unfinished sign-ins under.
fn subject_of(credential: &str) -> String {
    hash::sha256(credential.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Counts a sign-in's first message for the address `credential` across every source, and holds it
/// back a few seconds once the address has many unfinished ones in a day, unless `jkt`, the DPoP
/// key that signed the request, is one a device of its account signed in with. Nobody is refused:
/// whatever others start, the owner's sign-in from a new device is only later.
///
/// Only a key tells the owner apart. Where the request comes from doesn't: a stranger on the same
/// network would be answered at once for an address whose account had signed in there, and so
/// learn that it has one.
///
/// A count that can't be kept never stops a sign-in.
pub(crate) async fn count_start<S, P, K>(
    api: &Api<S, P, K>,
    credential: &str,
    jkt: Option<&str>,
) -> Result<(), Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    let user = match Email::parse(credential) {
        Ok(email) => api.store.by_email(&email).await.map_err(AppError::from)?,
        Err(_) => None,
    }
    .map(|user| user.id);
    let started = api
        .store
        .count_start(&subject_of(credential), user, api.now(), START_WINDOW_SECS)
        .await;
    let count = match started {
        Ok(count) => count,
        Err(error) => {
            tracing::warn!(%error, "couldn't count a sign-in's start");
            return Ok(());
        }
    };
    if count <= START_CEILING {
        return Ok(());
    }
    // Timed from here, so that the wait is the same whatever the reads below take.
    let until = tokio::time::Instant::now() + api.limits.start_wait();
    if let Some(jkt) = jkt {
        // Read for an address with no account too, for the same work.
        let id = user.unwrap_or(UserId(Uuid::nil()));
        let devices = DeviceRepo::list(&api.store, id)
            .await
            .map_err(AppError::from)?;
        if devices.iter().any(|d| d.dpop_jkt.as_deref() == Some(jkt)) {
            return Ok(());
        }
    }
    tokio::time::sleep_until(until).await;
    Ok(())
}

/// Gives back the start of a registration that was finished and stored: an account made, or new
/// password records taken. One left unfinished stays counted.
pub(crate) async fn give_start_back<S, P, K>(api: &Api<S, P, K>, credential: &str)
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    if let Err(error) = api.store.finish_start(&subject_of(credential)).await {
        tracing::warn!(%error, "couldn't give a finished registration's start back");
    }
}

/// Counts a request that lets its sender test one password of `credential` (as `credential_id` makes
/// it) from `ip`, before it is answered: a sign-in's first message, and a registration's for an
/// address that may have an account, whose answer comes from the same key. A client that finds the
/// password wrong in the answer sends no finish, so what [`begin_password_attempt`] counts never
/// meets it. A right password gives the count back ([`end_password_attempt`]); a start left
/// unfinished stays counted.
pub(crate) fn begin_guess<S, P, K>(
    api: &Api<S, P, K>,
    credential: &str,
    ip: std::net::IpAddr,
) -> Result<(), Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    api.limits
        .guesses
        .reserve(&source_of(&format!("acct:{credential}"), ip), api.now())
        .map_err(rate_limited)
}

/// Gives one guess back: the request that took it got no answer.
pub(crate) fn refund_guess<S, P, K>(api: &Api<S, P, K>, credential: &str, ip: std::net::IpAddr)
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    api.limits
        .guesses
        .refund(&source_of(&format!("acct:{credential}"), ip), api.now());
}

/// Gives a guess back when its request got no answer: nothing could be tested with it.
pub(crate) fn settle_guess<S, P, K, T, E>(
    api: &Api<S, P, K>,
    credential: &str,
    ip: std::net::IpAddr,
    answered: &Result<T, E>,
) where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    if answered.is_err() {
        refund_guess(api, credential, ip);
    }
}

/// Whether a password check ended with an error that is only told to whoever proved the password.
fn proved_the_password(error: &AppError) -> bool {
    matches!(
        error,
        AppError::AccountDisabled
            | AppError::AccountBeingDeleted
            | AppError::EmailNotConfirmed
            | AppError::SsoRequired { .. }
            | AppError::WebVaultDisabled
    )
}

/// Starts a password attempt on `credential` (the account's sign-in name as `credential_id`
/// makes it) from `ip`, under `scope` (`acct` for the account's password).
///
/// The hard limit (10 wrong in 15 minutes by default, then doubling waits) is kept per account
/// and source, and the attempt is reserved before the password is looked at, so parallel guesses
/// can't all pass it. The account's name comes from the request, and anyone can send wrong
/// passwords for any name, so a limit on the name alone would let anyone lock the real owner out;
/// per source, each stranger can only lock themselves out. What every source adds up to slows
/// the account: once it has seen many wrong passwords, or 100 in an hour, every request for it,
/// right or wrong, is held back a few seconds, which a right password rides out and a distributed
/// guesser pays for on every guess (OPAQUE already makes each guess cost a key stretch on the
/// client). Nothing here refuses a right password but the per-source limit, which a stranger's
/// guesses can only spend for themselves.
///
/// However many addresses the guesses come from, one account has at most one password check in
/// flight and a second between two of them ([`PasswordGate`](crate::finish_gate::PasswordGate)): the others wait their turn, in
/// order. Past [`MAX_WAITING`](crate::finish_gate::MAX_WAITING) waiting, or past one
/// source's share of the line ([`MAX_PER_SOURCE`](crate::finish_gate::MAX_PER_SOURCE)), a request is
/// answered 429 with a `Retry-After` of a few seconds, without running, so the number of password
/// checks for one account stays bounded however many requests arrive.
///
/// `proven` says that the request's finalization already proves the password
/// ([`SignIn::proves_password`](kemlock_app::SignIn::proves_password)), which costs one MAC and
/// tells the sender nothing they didn't know. Such a request waits in a line of its own, which
/// only whoever holds the password can join, and counts nothing under the account's cap:
/// strangers can fill the other line, and never refuse the owner.
///
/// Whoever calls this must spend the request's login state first, so that a replayed one is
/// refused before it takes a place in the line, and end the attempt with
/// [`end_password_attempt`].
pub(crate) async fn begin_password_attempt<S, P, K>(
    api: &Api<S, P, K>,
    scope: &str,
    credential: &str,
    ip: std::net::IpAddr,
    proven: bool,
) -> Result<PasswordAttempt, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    let now = api.now();
    let account = format!("{scope}:{credential}");
    let source = source_of(&account, ip);
    api.limits
        .account
        .reserve(&source, now)
        .map_err(rate_limited)?;
    let mut hold = 0;
    let cap = if proven {
        api.limits.account_cap.blocked(&account, now)
    } else {
        api.limits.account_cap.reserve(&account, now)
    };
    if let Err(wait) = cap {
        hold = wait.min(MAX_SLOWDOWN_SECS);
    }
    let counted = !proven && cap.is_ok();
    if let Err(wait) = api.limits.account_slow.blocked(&account, now) {
        hold = hold.max(wait.min(MAX_SLOWDOWN_SECS));
    }
    if hold > 0 {
        tokio::time::sleep(std::time::Duration::from_secs(hold)).await;
    }
    // Then the account's turn: one at a time, a second apart.
    let line = if proven {
        format!("proven:{account}")
    } else {
        account.clone()
    };
    let Some(turn) = api.limits.finish_gate.enter(&line, &ip_key(ip)).await else {
        // The line is full: the request is refused, not run beside the others, so the number of
        // password checks for one account stays bounded. It checked nothing, so what it reserved
        // goes back. The guess its start counted does not: the start was answered, and whoever
        // guesses could fill the line to be refused here and guess on for nothing.
        api.limits.account.refund(&source, now);
        if counted {
            api.limits.account_cap.refund(&account, now);
        }
        return Err(rate_limited(MAX_SLOWDOWN_SECS));
    };
    Ok(PasswordAttempt {
        source,
        account,
        subject: subject_of(credential),
        counted,
        turn: std::sync::Mutex::new(Some(turn)),
    })
}

/// Ends a password attempt: a right password clears the source's count; a wrong one stays
/// counted against its source (it was reserved) and the cap, and adds to the account's slowdown.
/// Either way the attempt's turn at the account's gate ends. A right password also finishes one of
/// the account's counted sign-in starts.
///
/// The account's slowdown, which every source's wrong passwords add up to, runs out by time only.
/// Were a right password to clear it, a stranger watching it end would learn that the address has
/// an account and that its owner has just typed the password.
pub(crate) async fn end_password_attempt<S, P, K, T>(
    api: &Api<S, P, K>,
    attempt: &PasswordAttempt,
    finished: &Result<T, AppError>,
) where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    let now = api.now();
    match finished {
        Ok(_) => {
            api.limits.account.clear(&attempt.source);
            api.limits.guesses.clear(&attempt.source);
            give_back_cap(api, attempt, now);
        }
        Err(AppError::Unauthorized) => api.limits.account_slow.fail(&attempt.account, now),
        // Not a wrong password: it doesn't add up toward the account's cap. Its start stays a guess
        // unless the password was proved: a state that ran out in the line says nothing of it.
        Err(error) => {
            if proved_the_password(error) {
                api.limits.guesses.refund(&attempt.source, now);
            }
            give_back_cap(api, attempt, now);
        }
    }
    attempt.release();
    let proved = match finished {
        Ok(_) => true,
        Err(error) => proved_the_password(error),
    };
    if proved && let Err(error) = api.store.finish_start(&attempt.subject).await {
        tracing::warn!(%error, "couldn't give a finished sign-in's start back");
    }
}

fn give_back_cap<S, P, K>(api: &Api<S, P, K>, attempt: &PasswordAttempt, now: i64)
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    if attempt.counted {
        api.limits.account_cap.refund(&attempt.account, now);
    }
}

//! Moving an account from `opaque1` to `opaque2`, or to a newer OPRF epoch, right after a password
//! sign-in proved it (docs/opaque2-pq-spec.md 4.10).
//!
//! The sign-in earns a **grant**. Three steps follow: the device registers a new record
//! ([`SignIn::move_start`]), signs in against it while nothing is stored yet
//! ([`SignIn::move_prove`]), and the server writes it once that sign-in finishes
//! ([`SignIn::move_commit`]). The server keeps no state: each step's state goes to the device
//! sealed, bound to the account, the device key and the account mark.

use crate::admin::StrongSignIn;
use crate::error::AppError;
use crate::platform::Platform;
use crate::ports::{
    DeviceRepo, EventLog, PasswordAuth, SecretSeal, StoreError, TokenRepo, TokenSigner, Totp,
    TwoFactorRepo, UserRepo, Zeroizing,
};
use crate::sealed::{
    MoveBound, MoveKeyed, MovePending, Mover, PURPOSE_MOVE, PURPOSE_MOVE_GRANT,
    PURPOSE_MOVE_TICKET, account_mark,
};
use crate::sign_in::{SignIn, credential_id};
use crate::sso::MembershipFacts;
use kemlock_crypto::sign_in as session;
use kemlock_domain::{Device, User, UserId};
use std::future::Future;
use subtle::ConstantTimeEq;
use time::{Duration, OffsetDateTime};

/// How long the whole move may take, from the grant.
pub const MOVE_TTL: Duration = Duration::minutes(5);

/// The feature a device reports when it can sign in with `opaque2`.
const FEATURE: &str = "opaque2";

/// What a move's commit writes, and what it was made against.
#[derive(Clone, Debug)]
pub struct MoveCommit {
    pub user: UserId,
    /// The [`account_mark`] the grant was given for.
    pub account_mark: [u8; 32],
    pub key_version: u32,
    /// The epoch of the new record.
    pub epoch: u32,
    /// The server's active epoch now.
    pub active_epoch: u32,
    pub record: Vec<u8>,
    pub wrapped_root_key: Vec<u8>,
    pub now: OffsetDateTime,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MoveOutcome {
    /// The record and the wrap are written.
    Written,
    /// They were already exactly these: a commit whose answer was lost, sent again.
    AlreadyDone,
    /// The account changed since the move began: nothing is written.
    Refused,
}

/// What a move reads and writes beside the account itself.
pub trait AccountMoveRepo: Send + Sync {
    /// Whether a change of the account's address waits for its link.
    fn email_change_waits(
        &self,
        user: UserId,
        now: OffsetDateTime,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// Whether this server is the home of the account and of its own vault.
    fn account_homed_here(
        &self,
        user: UserId,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// Writes the new record, wrap, protocol 2 and epoch in one transaction, under the lock that
    /// the install of new account keys takes. It answers [`MoveOutcome::AlreadyDone`] when those
    /// four are already so, and [`MoveOutcome::Refused`], writing nothing, unless the account's
    /// mark and key version are those of `commit`, no change of address waits, the account is at
    /// home here and neither disabled nor being deleted, the epoch is the active one, and the
    /// change goes up: from protocol 1, or to a higher epoch.
    fn commit_move(
        &self,
        commit: &MoveCommit,
    ) -> impl Future<Output = Result<MoveOutcome, StoreError>> + Send;
}

/// A grant or a ticket that opened for its caller. It is spent before it is used.
#[derive(Debug)]
pub struct MoveValue(MoveKeyed);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MoveStarted {
    pub epoch: u32,
    /// The registration response for the device's request.
    pub response: Vec<u8>,
    pub ticket: Vec<u8>,
}

/// What the device made: the new record, the root key wrapped under its export key, and a sign-in
/// to try against that record.
#[derive(Clone, Debug)]
pub struct MoveProof {
    pub upload: Vec<u8>,
    pub wrapped_root_key: Vec<u8>,
    pub key_version: u32,
    pub login_request: Vec<u8>,
    /// HMAC of the record and the wrap under the move key, so that nobody between the device and
    /// the server can put its own in their place.
    pub record_mac: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MoveProved {
    pub pending: Vec<u8>,
    pub login_response: Vec<u8>,
}

fn invalid() -> AppError {
    AppError::Invalid("the move can't go on")
}

impl<U, D, T, F, P, S, O, K, E, V, M> SignIn<U, D, T, F, P, S, O, K, E, V, M>
where
    U: UserRepo + AccountMoveRepo,
    D: DeviceRepo,
    T: TokenRepo,
    F: TwoFactorRepo,
    P: PasswordAuth,
    S: SecretSeal,
    O: Totp,
    K: TokenSigner,
    E: Platform,
    V: EventLog,
    M: MembershipFacts,
{
    /// The account, when a move of it may be offered now: its mark is still `mark`, it has a
    /// password record, is at home here and neither disabled nor being deleted, no change of
    /// address waits, and either it is on `opaque1`, the setting is `everyone` and all its devices
    /// can follow, or it is on `opaque2` under an older epoch.
    async fn movable(
        &self,
        id: UserId,
        mark: &[u8; 32],
        setting: StrongSignIn,
    ) -> Result<Option<User>, AppError> {
        let Some(user) = self.users.by_id(id).await? else {
            return Ok(None);
        };
        let now = self.sessions.env.now();
        if !bool::from(account_mark(&user).ct_eq(mark))
            || user.opaque_record.is_none()
            || self.users.account_disabled(id).await?
            || self.users.erasure_pending(id).await?.is_some()
            || !self.users.account_homed_here(id).await?
            || self.users.email_change_waits(id, now).await?
        {
            return Ok(None);
        }
        let active = self.auth.active_epoch();
        if !self.offered_epochs().contains(&active) {
            return Ok(None);
        }
        let resilience = self.users.resilience(id).await?;
        let allowed = if resilience.auth_protocol_version == 2 {
            // A renewal of the server's sign-in keys, whatever the setting says.
            resilience.opaque_epoch < active
        } else {
            setting == StrongSignIn::Everyone
                && self
                    .sessions
                    .devices
                    .all_support(id, FEATURE, now - Device::FEATURE_WINDOW)
                    .await?
        };
        Ok(allowed.then_some(user))
    }

    /// The grant of a move, for a password sign-in that has just ended in tokens for the key
    /// `jkt`. `None` when no move is to be offered. A failure here only costs the offer: the
    /// sign-in has succeeded.
    pub(crate) async fn move_grant(
        &self,
        user: UserId,
        jkt: &str,
        mover: &Mover,
        setting: StrongSignIn,
    ) -> Option<Vec<u8>> {
        match self.movable(user, &mover.account, setting).await {
            Ok(Some(_)) => {}
            Ok(None) => return None,
            Err(error) => {
                tracing::warn!(user = %user, %error, "couldn't offer a move of the sign-in");
                return None;
            }
        }
        let grant = MoveKeyed {
            bound: MoveBound {
                expires_at: (self.sessions.env.now() + MOVE_TTL).unix_timestamp(),
                user,
                jkt: jkt.to_owned(),
                account: mover.account,
            },
            random: self.sessions.env.bytes(),
            move_key: mover.move_key.clone(),
            epoch: None,
        };
        Some(self.seal.seal(PURPOSE_MOVE_GRANT, &grant.encode()))
    }

    /// [`SignIn::move_grant`] after the second step that finished `challenge`: only a challenge a
    /// password sign-in made carries what a move needs.
    pub async fn move_grant_after(
        &self,
        challenge: &[u8],
        jkt: &str,
        setting: StrongSignIn,
    ) -> Option<Vec<u8>> {
        let challenge = self.open_challenge(challenge).ok()?;
        let mover = challenge.mover?;
        self.move_grant(challenge.user, jkt, &mover, setting).await
    }

    /// Whether a move would be offered once the second step of `challenge` is done. A failure
    /// here counts as no.
    pub async fn move_due(&self, challenge: &[u8], setting: StrongSignIn) -> bool {
        let Ok(challenge) = self.open_challenge(challenge) else {
            return false;
        };
        let Some(mover) = challenge.mover else {
            return false;
        };
        matches!(
            self.movable(challenge.user, &mover.account, setting).await,
            Ok(Some(_))
        )
    }

    /// Whether `bound` is of this caller and still good.
    fn check_bound(&self, bound: &MoveBound, user: UserId, jkt: &str) -> Result<(), AppError> {
        if bound.user != user
            || !bool::from(bound.jkt.as_bytes().ct_eq(jkt.as_bytes()))
            || self.sessions.env.now().unix_timestamp() >= bound.expires_at
        {
            return Err(invalid());
        }
        Ok(())
    }

    fn open_keyed(
        &self,
        sealed: &[u8],
        ticket: bool,
        user: UserId,
        jkt: &str,
    ) -> Result<MoveValue, AppError> {
        let purpose = if ticket {
            PURPOSE_MOVE_TICKET
        } else {
            PURPOSE_MOVE_GRANT
        };
        let plain = self.seal.open(purpose, sealed).map_err(|_| invalid())?;
        let value = MoveKeyed::decode(&plain, ticket).ok_or_else(invalid)?;
        self.check_bound(&value.bound, user, jkt)?;
        Ok(MoveValue(value))
    }

    /// The grant `sealed`, when it is this caller's and still good.
    pub fn open_move_grant(
        &self,
        sealed: &[u8],
        user: UserId,
        jkt: &str,
    ) -> Result<MoveValue, AppError> {
        self.open_keyed(sealed, false, user, jkt)
    }

    /// The ticket `sealed`, when it is this caller's and still good.
    pub fn open_move_ticket(
        &self,
        sealed: &[u8],
        user: UserId,
        jkt: &str,
    ) -> Result<MoveValue, AppError> {
        self.open_keyed(sealed, true, user, jkt)
    }

    /// Registers the device's new password for the active epoch. Nothing is stored.
    pub async fn move_start(
        &self,
        grant: MoveValue,
        request: &[u8],
        setting: StrongSignIn,
    ) -> Result<MoveStarted, AppError> {
        let MoveValue(grant) = grant;
        let user = self
            .movable(grant.bound.user, &grant.bound.account, setting)
            .await?
            .ok_or(AppError::AccountChanged)?;
        let epoch = self.auth.active_epoch();
        if request.get(..4) != Some(&epoch.to_be_bytes()[..]) {
            return Err(AppError::Invalid("the request is not for the active epoch"));
        }
        let response = self.auth.opaque2_registration_response_at(
            epoch,
            credential_id(user.email.as_str()).as_bytes(),
            request,
        )?;
        let ticket = MoveKeyed {
            random: self.sessions.env.bytes(),
            epoch: Some(epoch),
            ..grant
        };
        Ok(MoveStarted {
            epoch,
            response,
            ticket: self.seal.seal(PURPOSE_MOVE_TICKET, &ticket.encode()),
        })
    }

    /// Answers a sign-in against the record the device uploaded, not against the stored one, so
    /// that the device sees it open the wrap before anything changes. Nothing is stored.
    pub async fn move_prove(
        &self,
        ticket: MoveValue,
        proof: MoveProof,
        setting: StrongSignIn,
    ) -> Result<MoveProved, AppError> {
        let MoveValue(ticket) = ticket;
        let epoch = ticket.epoch.ok_or_else(invalid)?;
        let expected = session::record_mac(
            &ticket.move_key,
            epoch,
            proof.key_version,
            &proof.upload,
            &proof.wrapped_root_key,
        )
        .map_err(|_| invalid())?;
        if !bool::from(expected.as_slice().ct_eq(proof.record_mac.as_slice())) {
            return Err(AppError::Invalid("the record's proof is wrong"));
        }
        let user = self
            .movable(ticket.bound.user, &ticket.bound.account, setting)
            .await?
            .ok_or(AppError::AccountChanged)?;
        if proof.key_version != user.key_version {
            return Err(AppError::Invalid("the key version is not the account's"));
        }
        let record = self.auth.opaque2_registration_record(&proof.upload)?;
        if epoch != self.auth.active_epoch()
            || proof.login_request.get(..4) != Some(&epoch.to_be_bytes()[..])
        {
            return Err(AppError::Invalid("the request is not for the active epoch"));
        }
        let (state, login_response) = self.auth.opaque2_login_start_at(
            epoch,
            credential_id(user.email.as_str()).as_bytes(),
            Some(&record),
            &proof.login_request,
        )?;
        let pending = MovePending {
            bound: ticket.bound,
            epoch,
            key_version: proof.key_version,
            record,
            wrapped_root_key: proof.wrapped_root_key,
            state: Zeroizing::new(state),
        };
        Ok(MoveProved {
            pending: self.seal.seal(PURPOSE_MOVE, &pending.encode()),
            login_response,
        })
    }

    /// Writes the new record and wrap, once the trial sign-in against them has finished. The same
    /// commit may be sent again when its answer was lost. A wrong finalization is not a wrong
    /// password: it is refused as a malformed request, so no client renews its tokens over it.
    pub async fn move_commit(
        &self,
        user: UserId,
        jkt: &str,
        pending: &[u8],
        finalization: &[u8],
    ) -> Result<MoveOutcome, AppError> {
        let plain = self
            .seal
            .open(PURPOSE_MOVE, pending)
            .map_err(|_| invalid())?;
        let pending = MovePending::decode(&plain).ok_or_else(invalid)?;
        self.check_bound(&pending.bound, user, jkt)?;
        self.auth
            .opaque2_login_finish(&pending.state, finalization)?;
        Ok(self
            .users
            .commit_move(&MoveCommit {
                user,
                account_mark: pending.bound.account,
                key_version: pending.key_version,
                epoch: pending.epoch,
                active_epoch: self.auth.active_epoch(),
                record: pending.record,
                wrapped_root_key: pending.wrapped_root_key,
                now: self.sessions.env.now(),
            })
            .await?)
    }
}

//! Sign in: OPAQUE login (two messages), an optional second step, then a device and tokens.
//!
//! The server keeps no login state. The OPAQUE state goes to the client sealed under `server.key`
//! (purpose `"opaque-login"`) with a 5-minute expiry, and comes back with the client's last
//! message. The same trick carries the account between the password and a second step (purpose
//! `"two-factor-challenge"`), bound to the DPoP key that passed the password.

use crate::account_move::AccountMoveRepo;
use crate::admin::StrongSignIn;
use crate::error::AppError;
use crate::platform::Platform;
use crate::ports::{
    DeviceRepo, EventLog, PasswordAuth, SecretSeal, TokenRepo, TokenSigner, Totp, TwoFactor,
    TwoFactorMethod, TwoFactorRepo, UserRepo, Zeroizing,
};
use crate::privacy::ensure_not_pending;
use crate::sealed::{
    BothPart, BothState, Challenge, LoginState, Mover, NO_ACCOUNT_MARK, PURPOSE_CHALLENGE,
    PURPOSE_LOGIN, PURPOSE_LOGIN_V2, PURPOSE_SIGN_IN_BOTH, PURPOSE_TOTP, account_mark, open_bound,
    seal_bound,
};
use crate::session::{DeviceInfo, Sessions, TokenPair};
use crate::sso::{MembershipFacts, RequireSso, SignInMethod};
use crate::two_step::StepFilter;
use kemlock_crypto::sign_in as session;
use kemlock_domain::{Device, DeviceKind, Email, User, UserId, UserResilience};
use subtle::ConstantTimeEq;

#[derive(Debug)]
/// `sso` is the Require SSO check: an account that a space requires to use single sign-on gets no
/// tokens here, once its password has proved to be right.
pub struct SignIn<U, D, T, F, P, S, O, K, E, V, M> {
    pub users: U,
    pub two_factor: F,
    pub auth: P,
    pub seal: S,
    pub totp: O,
    pub sessions: Sessions<D, T, K, E, V, F>,
    pub sso: RequireSso<M>,
    /// Which of an account's two-step methods the answer lists: the ones this server can answer.
    pub steps: StepFilter,
}

#[derive(Clone, Debug)]
pub struct OpaqueStartInput {
    pub email: String,
    /// OPAQUE's `CredentialRequest`.
    pub request: Vec<u8>,
    /// The thumbprint of the DPoP key that signed this request. The login state is bound to it:
    /// only the same key can finish the login.
    pub jkt: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpaqueStarted {
    /// OPAQUE's `CredentialResponse`, for the client.
    pub response: Vec<u8>,
    /// The sealed server state; the client sends it back unread with its last message.
    pub login_state: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct OpaqueFinishInput {
    pub email: String,
    pub login_state: Vec<u8>,
    /// OPAQUE's `CredentialFinalization`.
    pub finalization: Vec<u8>,
    pub device: DeviceInfo,
    /// The thumbprint of the DPoP key that signed this request.
    pub jkt: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecondStep {
    /// A sealed challenge to send back with the code.
    pub challenge: Vec<u8>,
    pub methods: Vec<TwoFactorMethod>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignedIn {
    Tokens(TokenPair),
    SecondStep(SecondStep),
}

#[derive(Clone, Debug)]
pub struct SecondStepInput {
    pub challenge: Vec<u8>,
    pub method: TwoFactorMethod,
    pub code: String,
    /// The thumbprint of the DPoP key that signed this request; must be the one that passed the
    /// password.
    pub jkt: String,
}

/// The most epochs a sign-in with either protocol answers for; a server with more offers the
/// newest ones (docs/opaque2-pq-spec.md 4.3).
pub const MAX_OFFERED_EPOCHS: usize = 8;

/// The first message of a sign-in with either protocol.
#[derive(Clone, Debug)]
pub struct StartBothInput {
    pub email: String,
    /// `opaque1`'s `CredentialRequest`, from a device that may still use it.
    pub opaque1: Option<Vec<u8>>,
    /// One `opaque2` login request (3,296 bytes) for each offered epoch, with its epoch.
    pub attempts: Vec<(u32, Vec<u8>)>,
    /// The thumbprint of the DPoP key that signed this request.
    pub jkt: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StartedBoth {
    /// `opaque1`'s `CredentialResponse`, present when the request was.
    pub opaque1: Option<Vec<u8>>,
    /// The `opaque2` login responses with their epochs, in the order asked.
    pub answers: Vec<(u32, Vec<u8>)>,
    pub login_state: Vec<u8>,
}

/// The last message of a sign-in with either protocol.
#[derive(Clone, Debug)]
pub struct FinishBothInput {
    pub email: String,
    pub login_state: Vec<u8>,
    /// The protocol of the exchange that finished, 1 or 2.
    pub protocol: u8,
    /// Its epoch, present exactly for protocol 2.
    pub epoch: Option<u32>,
    pub finalization: Vec<u8>,
    /// HMAC of the DPoP key's thumbprint under the session key, so that nobody between the device
    /// and the server can finish for a key of their own.
    pub device_mac: Vec<u8>,
    pub device: DeviceInfo,
    pub jkt: String,
    /// The setting `strong_sign_in`: with `everyone`, this sign-in may earn an `opaque1` account a
    /// move.
    pub strong_sign_in: StrongSignIn,
}

/// The server's identity key and its MAC under the session key: only a server that holds the
/// account's record can make it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityProof {
    pub public_key: Vec<u8>,
    pub mac: [u8; session::MAC_LEN],
}

/// What a password sign-in that proves the server answers.
#[derive(Debug)]
pub struct Finished {
    pub signed_in: SignedIn,
    pub identity: IdentityProof,
    /// The sealed grant of a move ([`SignIn::move_start`]), only with tokens and only from a
    /// sign-in with either protocol.
    pub move_grant: Option<Vec<u8>>,
}

/// The account a sign-in's start is for, if the address has one.
struct Found {
    user: Option<User>,
    resilience: UserResilience,
}

/// The credential identifier OPAQUE binds: the email, trimmed and lower-cased.
pub fn credential_id(email: &str) -> String {
    email.trim().to_lowercase()
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    bool::from(a.as_bytes().ct_eq(b.as_bytes()))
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
    /// What a sign-in's start reads of the account of `email`: the same reads for every address,
    /// one with no account included.
    async fn find(&self, email: &str) -> Result<Found, AppError> {
        let user = match Email::parse(email) {
            Ok(email) => self.users.by_email(&email).await?,
            Err(_) => None,
        };
        // An id no account has, new each time, so there is nothing to find under it.
        let id = user.as_ref().map_or_else(UserId::random, |user| user.id);
        let resilience = self.users.resilience(id).await?;
        Ok(Found { user, resilience })
    }

    /// The account's password record, as `(protocol, epoch, record)`, when a sign-in can use it:
    /// its epoch is one of `epochs` and the record reads. Anything else is answered with the
    /// stand-in, as an unknown address is, and said in the log.
    fn usable<'a>(&self, found: &'a Found, epochs: &[u32]) -> Option<(u8, u32, &'a [u8])> {
        let user = found.user.as_ref()?;
        let record = user.opaque_record.as_deref()?;
        let protocol = if found.resilience.auth_protocol_version == 2 {
            2
        } else {
            1
        };
        let epoch = found.resilience.opaque_epoch;
        if !epochs.contains(&epoch) {
            tracing::warn!(user = %user.id, epoch, "an account's sign-in keys are not offered");
            return None;
        }
        let read = if protocol == 2 {
            self.auth.opaque2_registration_record(record)
        } else {
            self.auth.registration_record(record)
        };
        if read.is_err() {
            tracing::warn!(user = %user.id, "an account's password record can't be read");
            return None;
        }
        Some((protocol, epoch, record))
    }

    /// OPAQUE login, first message. An unknown email gets a response that looks real.
    pub async fn start(&self, input: OpaqueStartInput) -> Result<OpaqueStarted, AppError> {
        if input.email.len() > Email::MAX_LEN * 2 {
            return Err(AppError::Invalid("the email is too long"));
        }
        let credential = credential_id(&input.email);
        let found = self.find(&input.email).await?;
        // An `opaque2` account can't sign in here: like every account with no record to use, it
        // gets the stand-in under the active epoch, so nothing about it shows before the finish.
        let (epoch, record) = match self.usable(&found, &self.auth.live_epochs()) {
            Some((1, epoch, record)) => (epoch, Some(record)),
            _ => (self.auth.active_epoch(), None),
        };
        let account = found.user.as_ref().map_or(NO_ACCOUNT_MARK, account_mark);
        let (state, response) =
            self.auth
                .login_start_at(epoch, credential.as_bytes(), record, &input.request)?;
        let expires_at =
            (self.sessions.env.now() + self.sessions.config.challenge_ttl).unix_timestamp();
        let login_state = self.seal.seal(
            PURPOSE_LOGIN,
            &LoginState {
                expires_at,
                credential_id: credential,
                jkt: input.jkt,
                account,
                opaque: Zeroizing::new(state),
            }
            .encode(),
        );
        Ok(OpaqueStarted {
            response,
            login_state,
        })
    }

    /// `opaque2` 3-KEM PQ login, first message (`POST /kem/v2/auth/login/start`).
    /// Unknown emails and `opaque1` accounts run the deterministic `fake_record_seed` dummy path.
    pub async fn start_v2(&self, input: OpaqueStartInput) -> Result<OpaqueStarted, AppError> {
        if input.email.len() > Email::MAX_LEN * 2 {
            return Err(AppError::Invalid("the email is too long"));
        }
        let credential = credential_id(&input.email);
        let asked = input
            .request
            .get(..4)
            .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
            .unwrap_or(0);
        let live = self.auth.live_epochs();
        let epoch = if live.contains(&asked) {
            asked
        } else {
            self.auth.active_epoch()
        };
        let found = self.find(&input.email).await?;
        // The record is used only under its own epoch: asked under another, the account is
        // answered as an unknown address is.
        let record = match self.usable(&found, &live) {
            Some((2, held, record)) if held == epoch => Some(record),
            _ => None,
        };
        let account = found.user.as_ref().map_or(NO_ACCOUNT_MARK, account_mark);
        let (state, response) = self.auth.opaque2_login_start_at(
            epoch,
            credential.as_bytes(),
            record,
            &input.request,
        )?;
        let expires_at =
            (self.sessions.env.now() + self.sessions.config.challenge_ttl).unix_timestamp();
        let login_state = self.seal.seal(
            PURPOSE_LOGIN_V2,
            &LoginState {
                expires_at,
                credential_id: credential,
                jkt: input.jkt,
                account,
                opaque: Zeroizing::new(state),
            }
            .encode(),
        );
        Ok(OpaqueStarted {
            response,
            login_state,
        })
    }

    /// OPAQUE login, last message. Tokens on success, or a second step the account requires.
    pub async fn finish(&self, input: OpaqueFinishInput) -> Result<SignedIn, AppError> {
        self.finish_protocol(input, 1).await
    }

    /// `opaque2` PQ login, last message (`POST /kem/v2/auth/login/finish`). `device_mac` binds it to
    /// the DPoP key, and the answer proves the server.
    pub async fn finish_v2(
        &self,
        input: OpaqueFinishInput,
        device_mac: &[u8],
    ) -> Result<Finished, AppError> {
        let state = self.open_login_state_with(&input.login_state, PURPOSE_LOGIN_V2)?;
        if !constant_time_eq(&state.credential_id, &credential_id(&input.email)) {
            return Err(AppError::Invalid(
                "the login state belongs to another email",
            ));
        }
        if !constant_time_eq(&state.jkt, &input.jkt) {
            return Err(AppError::Unauthorized);
        }
        let session_key = self
            .auth
            .opaque2_login_finish(&state.opaque, &input.finalization)
            .map_err(|_| AppError::Unauthorized)?;
        if !session::verify_device_mac(&session_key, &input.jkt, device_mac) {
            return Err(AppError::Unauthorized);
        }
        let (user, resilience) = self.proven(&input.email, 2, None, &state.account).await?;
        let identity = self.identity_proof(2, &session_key)?;
        let signed_in = self
            .after_password(user, resilience, input.device, input.jkt, None)
            .await?;
        Ok(Finished {
            signed_in,
            identity,
            move_grant: None,
        })
    }

    async fn finish_protocol(
        &self,
        input: OpaqueFinishInput,
        protocol: u8,
    ) -> Result<SignedIn, AppError> {
        let state = self.open_login_state_with(&input.login_state, PURPOSE_LOGIN)?;
        if !constant_time_eq(&state.credential_id, &credential_id(&input.email)) {
            return Err(AppError::Invalid(
                "the login state belongs to another email",
            ));
        }
        // A login state is bound to the DPoP key that asked for it: a state captured from one
        // device is no use to another key.
        if !constant_time_eq(&state.jkt, &input.jkt) {
            return Err(AppError::Unauthorized);
        }
        self.auth
            .login_finish(&state.opaque, &input.finalization)
            .map_err(|_| AppError::Unauthorized)?;
        let (user, resilience) = self
            .proven(&input.email, protocol, None, &state.account)
            .await?;
        self.after_password(user, resilience, input.device, input.jkt, None)
            .await
    }

    /// Whether `finalization` proves the password of the exchange sealed in `login_state`, a state
    /// of either protocol, for the DPoP key `jkt`, and `device_mac`, where the protocol has one,
    /// fits the session key. It reads no account and changes nothing: the API asks it before a
    /// finish waits anywhere, so that wrong ones can't keep the owner's right one out.
    pub fn proves_password(
        &self,
        login_state: &[u8],
        jkt: &str,
        finalization: &[u8],
        device_mac: Option<&[u8]>,
    ) -> bool {
        let session_key = match self.open_login_state_with(login_state, PURPOSE_LOGIN) {
            Ok(state) if constant_time_eq(&state.jkt, jkt) => {
                self.auth.login_finish(&state.opaque, finalization).ok()
            }
            Ok(_) => None,
            Err(_) => match self.open_login_state_with(login_state, PURPOSE_LOGIN_V2) {
                Ok(state) if constant_time_eq(&state.jkt, jkt) => self
                    .auth
                    .opaque2_login_finish(&state.opaque, finalization)
                    .ok(),
                _ => None,
            },
        };
        session_key.is_some_and(|key| {
            device_mac.is_none_or(|mac| session::verify_device_mac(&key, jkt, mac))
        })
    }

    /// [`SignIn::proves_password`] for a state of the sign-in with either protocol
    /// ([`SignIn::start_both`]).
    pub fn proves_password_both(&self, input: &FinishBothInput) -> bool {
        let Ok(state) = self.open_both_state(&input.login_state, &input.email) else {
            return false;
        };
        let Some(part) = state.part(input.protocol, input.epoch) else {
            return false;
        };
        if !constant_time_eq(&state.jkt, &input.jkt) {
            return false;
        }
        let session_key = if input.protocol == 2 {
            self.auth
                .opaque2_login_finish(&part.state, &input.finalization)
        } else {
            self.auth.login_finish(&part.state, &input.finalization)
        };
        session_key.is_ok_and(|key| session::verify_device_mac(&key, &input.jkt, &input.device_mac))
    }

    /// The epochs a sign-in with either protocol answers for: the loaded ones, newest first, at
    /// most [`MAX_OFFERED_EPOCHS`].
    pub fn offered_epochs(&self) -> Vec<u32> {
        let mut epochs = self.auth.live_epochs();
        epochs.truncate(MAX_OFFERED_EPOCHS);
        epochs
    }

    /// The first message of a sign-in with either protocol: every exchange asked for is answered,
    /// and only the one that fits the account's record uses it. Every other one gets the stand-in,
    /// so the answer has the same members, sizes and work for every address.
    pub async fn start_both(&self, input: StartBothInput) -> Result<StartedBoth, AppError> {
        if input.email.len() > Email::MAX_LEN * 2 {
            return Err(AppError::Invalid("the email is too long"));
        }
        let credential = credential_id(&input.email);
        let found = self.find(&input.email).await?;
        let usable = self.usable(&found, &self.offered_epochs());
        let account = match &found.user {
            Some(user) if user.opaque_record.is_some() => account_mark(user),
            _ => NO_ACCOUNT_MARK,
        };
        let mut parts = Vec::with_capacity(input.attempts.len() + 1);
        let opaque1 = match &input.opaque1 {
            Some(request) => {
                // Every stand-in of `opaque1` is under the active epoch.
                let (epoch, record) = match usable {
                    Some((1, epoch, record)) => (epoch, Some(record)),
                    _ => (self.auth.active_epoch(), None),
                };
                let (state, response) =
                    self.auth
                        .login_start_at(epoch, credential.as_bytes(), record, request)?;
                parts.push(BothPart {
                    protocol: 1,
                    epoch: 0,
                    state: Zeroizing::new(state),
                });
                Some(response)
            }
            None => None,
        };
        let mut answers = Vec::with_capacity(input.attempts.len());
        for (epoch, request) in &input.attempts {
            let record = match usable {
                Some((2, held, record)) if held == *epoch => Some(record),
                _ => None,
            };
            let (state, response) =
                self.auth
                    .opaque2_login_start_at(*epoch, credential.as_bytes(), record, request)?;
            parts.push(BothPart {
                protocol: 2,
                epoch: *epoch,
                state: Zeroizing::new(state),
            });
            answers.push((*epoch, response));
        }
        let expires_at =
            (self.sessions.env.now() + self.sessions.config.challenge_ttl).unix_timestamp();
        let login_state = self.seal.seal(
            PURPOSE_SIGN_IN_BOTH,
            &BothState {
                expires_at,
                credential_id: credential,
                jkt: input.jkt,
                account,
                parts,
            }
            .encode(),
        );
        Ok(StartedBoth {
            opaque1,
            answers,
            login_state,
        })
    }

    /// Whether `sealed` is a genuine, unexpired state of [`SignIn::start_both`] for `email`.
    pub fn check_both_state_for(&self, sealed: &[u8], email: &str) -> Result<(), AppError> {
        self.open_both_state(sealed, email).map(|_| ())
    }

    /// Whether the state holds an exchange of `protocol` under `epoch`.
    pub fn check_both_part(
        &self,
        sealed: &[u8],
        email: &str,
        protocol: u8,
        epoch: Option<u32>,
    ) -> Result<(), AppError> {
        let state = self.open_both_state(sealed, email)?;
        if state.part(protocol, epoch).is_none() {
            return Err(AppError::Invalid(
                "the sign-in did not ask for this protocol and epoch",
            ));
        }
        Ok(())
    }

    /// The last message of a sign-in with either protocol. Nothing is issued, and nothing about
    /// the account is said, before the finalization, the device's MAC and the account's protocol
    /// have all passed: each failure is the one `Unauthorized`.
    pub async fn finish_both(&self, input: FinishBothInput) -> Result<Finished, AppError> {
        let state = self.open_both_state(&input.login_state, &input.email)?;
        let part = state
            .part(input.protocol, input.epoch)
            .ok_or(AppError::Invalid(
                "the sign-in did not ask for this protocol and epoch",
            ))?;
        if !constant_time_eq(&state.jkt, &input.jkt) {
            return Err(AppError::Unauthorized);
        }
        let session_key = if input.protocol == 2 {
            self.auth
                .opaque2_login_finish(&part.state, &input.finalization)
        } else {
            self.auth.login_finish(&part.state, &input.finalization)
        }
        .map_err(|_| AppError::Unauthorized)?;
        if !session::verify_device_mac(&session_key, &input.jkt, &input.device_mac) {
            return Err(AppError::Unauthorized);
        }
        let (user, resilience) = self
            .proven(&input.email, input.protocol, input.epoch, &state.account)
            .await?;
        let identity = self.identity_proof(input.protocol, &session_key)?;
        // What a move of the account would need, kept in the challenge over a second step.
        let id = user.id;
        let mover = Mover {
            move_key: session::move_key(&session_key),
            account: account_mark(&user),
        };
        let signed_in = self
            .after_password(
                user,
                resilience,
                input.device,
                input.jkt.clone(),
                Some(mover.clone()),
            )
            .await?;
        let move_grant = match &signed_in {
            SignedIn::Tokens(_) => {
                self.move_grant(id, &input.jkt, &mover, input.strong_sign_in)
                    .await
            }
            SignedIn::SecondStep(_) => None,
        };
        Ok(Finished {
            signed_in,
            identity,
            move_grant,
        })
    }

    fn identity_proof(
        &self,
        protocol: u8,
        session_key: &[u8; session::SESSION_KEY_LEN],
    ) -> Result<IdentityProof, AppError> {
        let missing = || AppError::Store("the server has no identity key".to_owned());
        let public_key = self.auth.server_sig2_public().ok_or_else(missing)?;
        let mac =
            session::identity_mac(protocol, session_key, &public_key).map_err(|_| missing())?;
        Ok(IdentityProof { public_key, mac })
    }

    /// The account of `email`, once its password proved right: it must still be on the protocol
    /// (and for `opaque2`, when given, the epoch) that was proven, with the record and security
    /// stamp the sign-in started against.
    async fn proven(
        &self,
        email: &str,
        protocol: u8,
        epoch: Option<u32>,
        account: &[u8; 32],
    ) -> Result<(User, UserResilience), AppError> {
        let email = Email::parse(email).map_err(|_| AppError::Unauthorized)?;
        let user = self
            .users
            .by_email(&email)
            .await?
            .ok_or(AppError::Unauthorized)?;
        let resilience = self.users.resilience(user.id).await?;
        if resilience.auth_protocol_version.max(1) != protocol
            || epoch.is_some_and(|epoch| resilience.opaque_epoch != epoch)
        {
            return Err(AppError::Unauthorized);
        }
        // The password proved is the one the login was started with: it, or the account's
        // sessions, may have been replaced since.
        if *account != account_mark(&user) {
            return Err(AppError::Unauthorized);
        }
        Ok((user, resilience))
    }

    /// What follows a proven password: the checks of the account, then tokens or a second step.
    async fn after_password(
        &self,
        user: User,
        resilience: UserResilience,
        info: DeviceInfo,
        jkt: String,
        mover: Option<Mover>,
    ) -> Result<SignedIn, AppError> {
        // Also only now: an account that is disabled says so to whoever holds its password, and
        // to nobody else.
        if self.users.account_disabled(user.id).await? {
            return Err(AppError::AccountDisabled);
        }
        // Said only to whoever proved the password: a new account whose address isn't confirmed.
        if self.sessions.config.signups_verify && self.users.email_unconfirmed(user.id).await? {
            return Err(AppError::EmailNotConfirmed);
        }
        ensure_not_pending(&self.users, user.id).await?;
        // Only now, with the password proved: the answer never tells a stranger which accounts
        // a space has locked to single sign-on.
        self.sso.check(&user, SignInMethod::Password).await?;
        if info.kind == DeviceKind::KemlockWeb
            && (!self.sessions.config.allow_web_vault || !resilience.allow_web_vault)
        {
            return Err(AppError::WebVaultDisabled);
        }

        // Any method that is on makes a second step, even one this server can't answer (email with
        // no mailer, say): the list then comes out empty, and the recovery code is the way in.
        let rows: Vec<TwoFactor> = self
            .two_factor
            .list(user.id)
            .await?
            .into_iter()
            .filter(|t| t.enabled)
            .collect();
        if rows.is_empty() {
            let device = self.sessions.register_device(user.id, &info, &jkt).await?;
            return self
                .complete(&user, device, &jkt)
                .await
                .map(SignedIn::Tokens);
        }

        // The device is registered only after the second step, so a stolen password alone
        // leaves no trace on the account's device list.
        let id = info.resolve(&self.sessions.env);
        let methods = self.steps.methods(&self.seal, &rows);
        let ttl = self
            .steps
            .challenge_ttl(&methods, self.sessions.config.challenge_ttl);
        let challenge = Challenge {
            expires_at: (self.sessions.env.now() + ttl).unix_timestamp(),
            user: user.id,
            device: id,
            device_name: info.name,
            device_kind: info.kind,
            client_features: info.client_features,
            jkt,
            stamp: user.security_stamp,
            via_sso: false,
            sso: None,
            approval: None,
            mover,
        };
        Ok(SignedIn::SecondStep(SecondStep {
            challenge: self.seal.seal(PURPOSE_CHALLENGE, &challenge.encode()),
            methods,
        }))
    }

    /// The account a two-step challenge is for, if the challenge is genuine and fresh. The API
    /// uses it to count second-step failures per account before the code is looked at.
    pub fn challenge_user(&self, challenge: &[u8]) -> Result<UserId, AppError> {
        Ok(self.open_challenge(challenge)?.user)
    }

    /// What every finish of a second step must pass before its answer is looked at, whichever
    /// method it is: the account still exists, is not disabled, is not waiting out an erasure,
    /// and, for a challenge a password's first step made, no space it is an ordinary member of
    /// has turned Require SSO on since (the second step of an SSO sign-in is not held to it).
    /// [`SignIn::second_step`] runs the same checks for the authenticator app.
    pub async fn check_second_step_allowed(&self, challenge: &[u8]) -> Result<(), AppError> {
        let challenge = self.open_challenge(challenge)?;
        let user = self
            .users
            .by_id(challenge.user)
            .await?
            .ok_or(AppError::Unauthorized)?;
        challenge.require_current(&user)?;
        if self.users.account_disabled(user.id).await? {
            return Err(AppError::AccountDisabled);
        }
        ensure_not_pending(&self.users, user.id).await?;
        if self.sessions.config.signups_verify && self.users.email_unconfirmed(user.id).await? {
            return Err(AppError::EmailNotConfirmed);
        }
        if !challenge.via_sso {
            self.sso.check(&user, challenge.first_step()).await?;
        }
        if let Some(approval) = &challenge.approval {
            self.sessions.approver_holds(user.id, approval).await?;
        }
        if challenge.device_kind == DeviceKind::KemlockWeb {
            let resilience = self.users.resilience(user.id).await?;
            if !self.sessions.config.allow_web_vault || !resilience.allow_web_vault {
                return Err(AppError::WebVaultDisabled);
            }
        }
        Ok(())
    }

    /// Returns `Some(active_epoch)` when `user` has an `opaque1` record registered under an older
    /// OPRF epoch than the server's active epoch, prompting lazy client re-registration. An
    /// `opaque2` account moves epochs another way, and an account whose change of address waits is
    /// not asked: the write would cancel that change.
    pub async fn needed_opaque_rekey(&self, user: UserId) -> Result<Option<u32>, AppError> {
        let Some(account) = self.users.by_id(user).await? else {
            return Ok(None);
        };
        if account.opaque_record.is_none() {
            return Ok(None);
        }
        let resilience = self.users.resilience(user).await?;
        let active = self.auth.active_epoch();
        let stale = resilience.auth_protocol_version.max(1) == 1
            && resilience.opaque_epoch != active
            && !self
                .users
                .email_change_waits(user, self.sessions.env.now())
                .await?;
        Ok(stale.then_some(active))
    }

    pub(crate) fn open_challenge(&self, challenge: &[u8]) -> Result<Challenge, AppError> {
        let plain = self
            .seal
            .open(PURPOSE_CHALLENGE, challenge)
            .map_err(|_| AppError::Invalid("the challenge is invalid"))?;
        let challenge =
            Challenge::decode(&plain).ok_or(AppError::Invalid("the challenge is invalid"))?;
        if self.sessions.env.now().unix_timestamp() >= challenge.expires_at {
            return Err(AppError::ChallengeExpired);
        }
        Ok(challenge)
    }

    /// The second step: a code for one of the account's enabled methods.
    pub async fn second_step(&self, input: SecondStepInput) -> Result<TokenPair, AppError> {
        let challenge = self.open_challenge(&input.challenge)?;
        let now = self.sessions.env.now();
        if !constant_time_eq(&challenge.jkt, &input.jkt) {
            return Err(AppError::Unauthorized);
        }
        let user = self
            .users
            .by_id(challenge.user)
            .await?
            .ok_or(AppError::Unauthorized)?;
        challenge.require_current(&user)?;
        // The password was proved with the challenge, so saying why is safe; an account disabled
        // since then gets no code looked at.
        if self.users.account_disabled(user.id).await? {
            return Err(AppError::AccountDisabled);
        }
        ensure_not_pending(&self.users, user.id).await?;
        if self.sessions.config.signups_verify && self.users.email_unconfirmed(user.id).await? {
            return Err(AppError::EmailNotConfirmed);
        }
        // The second step of an SSO sign-in is not a way round Require SSO: only a password's and
        // an approval's are held to it.
        self.sso.check(&user, challenge.first_step()).await?;
        if let Some(approval) = &challenge.approval {
            self.sessions.approver_holds(user.id, approval).await?;
        }
        if challenge.device_kind == DeviceKind::KemlockWeb {
            let resilience = self.users.resilience(user.id).await?;
            if !self.sessions.config.allow_web_vault || !resilience.allow_web_vault {
                return Err(AppError::WebVaultDisabled);
            }
        }
        let factor = self
            .two_factor
            .list(user.id)
            .await?
            .into_iter()
            .find(|t| t.enabled && t.method == input.method)
            .ok_or(AppError::Unauthorized)?;
        match factor.method {
            TwoFactorMethod::Totp => {
                let opened = open_bound(&self.seal, PURPOSE_TOTP, user.id, &factor.sealed_secret)
                    .map_err(|_| {
                    AppError::Store("a stored TOTP secret doesn't open".to_owned())
                })?;
                let step = self
                    .totp
                    .verify_step(&opened.value, input.code.trim(), now)
                    .ok_or(AppError::CodeWrong)?;
                // The same step can be accepted once: a code seen over a shoulder or in a
                // proxy log is useless for the rest of its window.
                if !self.two_factor.accept_totp_step(user.id, step).await? {
                    return Err(AppError::CodeWrong);
                }
                if opened.legacy {
                    // Stored before secrets were bound to accounts: sealed again, bound, while the
                    // row still holds what was read (an enrolment removed or replaced meanwhile is
                    // not undone). Failing to write it back loses nothing, the next sign-in tries
                    // again.
                    let bound = TwoFactor {
                        sealed_secret: seal_bound(&self.seal, PURPOSE_TOTP, user.id, &opened.value),
                        ..factor.clone()
                    };
                    if let Err(error) = self
                        .two_factor
                        .replace_if_sealed(&factor.sealed_secret, &bound)
                        .await
                    {
                        tracing::warn!(%error, "couldn't seal a TOTP secret to its account");
                    }
                }
            }
            // These have their own calls: a security key answers a challenge of its own
            // (`SecurityKeyStep`), and an emailed code needs the mailer or
            // an outside service (`TwoStepSignIn`).
            TwoFactorMethod::WebAuthn
            | TwoFactorMethod::Email
            | TwoFactorMethod::YubiKey
            | TwoFactorMethod::Duo => {
                return Err(AppError::Invalid(
                    "this method is answered at its own endpoint",
                ));
            }
        }
        let device = self
            .sessions
            .register_device(
                user.id,
                &DeviceInfo {
                    id: Some(challenge.device),
                    name: challenge.device_name,
                    kind: challenge.device_kind,
                    client_features: challenge.client_features,
                },
                &input.jkt,
            )
            .await?;
        self.sessions
            .start_sso_session(challenge.sso.as_ref(), user.id, &device)
            .await?;
        if let Some(approval) = challenge.approval {
            return self
                .sessions
                .issue_approved(&user, &device, &input.jkt, approval)
                .await;
        }
        if challenge.via_sso {
            let tokens = self
                .sessions
                .issue_at(
                    &user,
                    &device,
                    &input.jkt,
                    crate::session::provider_sign_in(
                        challenge.sso.as_ref().and_then(|s| s.auth_time),
                        self.sessions.env.now(),
                    ),
                )
                .await?;
            self.sessions
                .record("auth.sign_in", user.id, Some(device.id))
                .await;
            return Ok(tokens);
        }
        self.complete(&user, device, &input.jkt).await
    }

    /// Whether `sealed` is a genuine, unexpired login state. The API checks this before it
    /// remembers the state as used, so made-up states take no room in that memory.
    pub fn check_login_state(&self, sealed: &[u8]) -> Result<(), AppError> {
        self.open_login_state(sealed).map(|_| ())
    }

    /// [`SignIn::check_login_state`], and the state must be the one started for `email`. The API
    /// checks this before it counts a try against the account, so a state made for another
    /// account (or for nobody) spends nobody's attempts.
    pub fn check_login_state_for(&self, sealed: &[u8], email: &str) -> Result<(), AppError> {
        let state = self.open_login_state(sealed)?;
        if !constant_time_eq(&state.credential_id, &credential_id(email)) {
            return Err(AppError::Invalid(
                "the login state belongs to another email",
            ));
        }
        Ok(())
    }

    /// Checks a `v1` (`opaque1`) login state specifically for `email`.
    pub fn check_login_state_v1_for(&self, sealed: &[u8], email: &str) -> Result<(), AppError> {
        let state = self.open_login_state_with(sealed, PURPOSE_LOGIN)?;
        if !constant_time_eq(&state.credential_id, &credential_id(email)) {
            return Err(AppError::Invalid(
                "the login state belongs to another email",
            ));
        }
        Ok(())
    }

    /// Checks a `v2` (`opaque2`) login state specifically for `email`.
    pub fn check_login_state_v2_for(&self, sealed: &[u8], email: &str) -> Result<(), AppError> {
        let state = self.open_login_state_with(sealed, PURPOSE_LOGIN_V2)?;
        if !constant_time_eq(&state.credential_id, &credential_id(email)) {
            return Err(AppError::Invalid(
                "the login state belongs to another email",
            ));
        }
        Ok(())
    }

    fn open_login_state(&self, sealed: &[u8]) -> Result<LoginState, AppError> {
        self.open_login_state_with(sealed, PURPOSE_LOGIN)
            .or_else(|_| self.open_login_state_with(sealed, PURPOSE_LOGIN_V2))
    }

    fn open_both_state(&self, sealed: &[u8], email: &str) -> Result<BothState, AppError> {
        let plain = self
            .seal
            .open(PURPOSE_SIGN_IN_BOTH, sealed)
            .map_err(|_| AppError::Invalid("the login state is invalid"))?;
        let state =
            BothState::decode(&plain).ok_or(AppError::Invalid("the login state is invalid"))?;
        if self.sessions.env.now().unix_timestamp() >= state.expires_at {
            return Err(AppError::Invalid("the login has expired"));
        }
        if !constant_time_eq(&state.credential_id, &credential_id(email)) {
            return Err(AppError::Invalid(
                "the login state belongs to another email",
            ));
        }
        Ok(state)
    }

    fn open_login_state_with(&self, sealed: &[u8], purpose: &str) -> Result<LoginState, AppError> {
        let plain = self
            .seal
            .open(purpose, sealed)
            .map_err(|_| AppError::Invalid("the login state is invalid"))?;
        let state =
            LoginState::decode(&plain).ok_or(AppError::Invalid("the login state is invalid"))?;
        if self.sessions.env.now().unix_timestamp() >= state.expires_at {
            return Err(AppError::Invalid("the login has expired"));
        }
        Ok(state)
    }

    async fn complete(
        &self,
        user: &User,
        device: Device,
        jkt: &str,
    ) -> Result<TokenPair, AppError> {
        let tokens = self.sessions.issue(user, &device, jkt, None).await?;
        self.sessions
            .record("auth.sign_in", user.id, Some(device.id))
            .await;
        Ok(tokens)
    }
}

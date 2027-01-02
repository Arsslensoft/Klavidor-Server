//! The two values the server hands to a client sealed instead of keeping state: the OPAQUE login
//! state and the two-step challenge. Each carries its own expiry, is sealed under `server.key`
//! with its own purpose, and is checked when it comes back.

use crate::error::AppError;
use crate::ports::{CryptoError, SecretSeal, Zeroizing};
use crate::sso::SignInMethod;
use crate::sso::model::{GroupAssignment, SpaceRole};
use kemlock_crypto::hash;
use kemlock_domain::{Device, DeviceId, DeviceKind, SpaceId, User, UserId};
use time::OffsetDateTime;
use uuid::Uuid;

/// `SecretSeal` purpose of the OPAQUE login state (`opaque1`).
pub const PURPOSE_LOGIN: &str = "opaque-login";
/// `SecretSeal` purpose of the `opaque2` PQ-KEM AKE login state.
pub const PURPOSE_LOGIN_V2: &str = "opaque2-login";
/// `SecretSeal` purpose of the login state of a sign-in with either protocol: no other finish and
/// no re-check opens it.
pub const PURPOSE_SIGN_IN_BOTH: &str = "sign-in-both";
/// `SecretSeal` purposes of the three values of a move (docs/opaque2-pq-spec.md 4.10).
pub const PURPOSE_MOVE_GRANT: &str = "account-move-grant";
pub const PURPOSE_MOVE_TICKET: &str = "account-move-ticket";
pub const PURPOSE_MOVE: &str = "account-move";
/// `SecretSeal` purpose of the two-step challenge.
pub const PURPOSE_CHALLENGE: &str = "two-factor-challenge";
/// `SecretSeal` purpose of a stored TOTP secret.
pub const PURPOSE_TOTP: &str = "totp";

/// The `settings` key that says the stored per-account secrets were sealed again, bound
/// ([`bound_purpose`]), by the start-up pass. The pass runs once, for the migration it exists for, and
/// does nothing once this is recorded: a bare-sealed blob that turns up later is not sealed to an
/// account.
pub const SECRETS_BOUND_KEY: &str = "secrets_bound";

/// Whether [`open_bound`] still falls back to the bare purpose. On until the server has sealed every
/// stored secret again, bound: a fallback that stays on for good lets someone who can write the
/// database keep a copy of a secret sealed the old way (their own, say) and paste it into any
/// account's row later.
static BARE_FALLBACK: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

/// Turns the fallback to the bare purpose on or off (the server turns it off once its start-up
/// pass has sealed every stored secret again, bound).
pub fn allow_bare_secrets(allowed: bool) {
    BARE_FALLBACK.store(allowed, std::sync::atomic::Ordering::Relaxed);
}

/// Whether [`open_bound`] falls back to the bare purpose now.
pub fn bare_secrets_allowed() -> bool {
    BARE_FALLBACK.load(std::sync::atomic::Ordering::Relaxed)
}

/// The purpose a per-account secret is sealed under: the secret's own purpose and the account's
/// id, so a sealed value copied into another account's row (by someone who can write the database
/// but doesn't hold `server.key`) doesn't open there. The purpose is the key's HKDF input and the
/// seal's associated data, so the binding needs no change to the seal.
pub fn bound_purpose(purpose: &str, user: UserId) -> String {
    format!("{purpose}:{user}")
}

/// Seals a per-account secret under [`bound_purpose`].
pub fn seal_bound<S: SecretSeal + ?Sized>(
    seal: &S,
    purpose: &str,
    user: UserId,
    value: &[u8],
) -> Vec<u8> {
    seal.seal(&bound_purpose(purpose, user), value)
}

/// A per-account secret as [`open_bound`] read it.
pub struct OpenedBound {
    pub value: Zeroizing<Vec<u8>>,
    /// Whether it was sealed the old way, under the bare purpose: the caller seals it again with
    /// [`seal_bound`] where it can write the row back.
    pub legacy: bool,
}

impl std::fmt::Debug for OpenedBound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The value is a secret.
        f.debug_struct("OpenedBound")
            .field("legacy", &self.legacy)
            .finish_non_exhaustive()
    }
}

/// Opens a per-account secret: sealed for this account, or, for what was stored before secrets
/// were bound to accounts, under the bare purpose (`legacy` is then set) while
/// [`bare_secrets_allowed`].
pub fn open_bound<S: SecretSeal + ?Sized>(
    seal: &S,
    purpose: &str,
    user: UserId,
    sealed: &[u8],
) -> Result<OpenedBound, CryptoError> {
    match seal.open(&bound_purpose(purpose, user), sealed) {
        Ok(value) => Ok(OpenedBound {
            value,
            legacy: false,
        }),
        Err(_) if bare_secrets_allowed() => seal.open(purpose, sealed).map(|value| OpenedBound {
            value,
            legacy: true,
        }),
        Err(error) => Err(error),
    }
}

struct Writer(Vec<u8>);

impl Writer {
    fn new() -> Self {
        Writer(Vec::new())
    }
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn raw(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes);
    }
    fn lp(&mut self, bytes: &[u8]) {
        // Values here are short (emails, names, one OPAQUE state), well inside u32.
        self.0
            .extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        self.0.extend_from_slice(bytes);
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Some(head)
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }
    fn u32(&mut self) -> Option<u32> {
        let b = self.take(4)?;
        let mut a = [0u8; 4];
        a.copy_from_slice(b);
        Some(u32::from_be_bytes(a))
    }
    fn u64(&mut self) -> Option<u64> {
        let b = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Some(u64::from_be_bytes(a))
    }
    fn lp(&mut self) -> Option<&'a [u8]> {
        let b = self.take(4)?;
        let mut a = [0u8; 4];
        a.copy_from_slice(b);
        let n = u32::from_be_bytes(a) as usize;
        self.take(n)
    }
    fn uuid(&mut self) -> Option<Uuid> {
        let b = self.take(16)?;
        let mut a = [0u8; 16];
        a.copy_from_slice(b);
        Some(Uuid::from_bytes(a))
    }
    fn done(&self) -> bool {
        self.0.is_empty()
    }
}

/// What a login is started against: the account's security stamp and password record. A new
/// password, or a sign-out of every device, changes it, and so ends the logins in progress.
pub fn account_mark(user: &User) -> [u8; 32] {
    let mut data = user.security_stamp.as_bytes().to_vec();
    data.extend_from_slice(user.opaque_record.as_deref().unwrap_or_default());
    hash::sha256(&data)
}

/// The mark of a login no account stands behind: it matches nothing.
pub(crate) const NO_ACCOUNT_MARK: [u8; 32] = [0; 32];

/// The server's half of an OPAQUE login between `start` and `finish`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct LoginState {
    pub(crate) expires_at: i64,
    pub(crate) credential_id: String,
    /// The thumbprint of the DPoP key that asked for this login; only that key may finish it.
    pub(crate) jkt: String,
    /// [`account_mark`] of the account the login was started for, [`NO_ACCOUNT_MARK`] for one
    /// with none: the same length either way, so a sealed state says nothing about the account.
    pub(crate) account: [u8; 32],
    /// The OPAQUE state: wiped when dropped, like the encoding made from it.
    pub(crate) opaque: Zeroizing<Vec<u8>>,
}

impl LoginState {
    pub(crate) fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut w = Writer::new();
        w.u8(2);
        w.u64(self.expires_at.max(0) as u64);
        w.lp(self.credential_id.as_bytes());
        w.lp(self.jkt.as_bytes());
        w.raw(&self.account);
        w.lp(&self.opaque);
        Zeroizing::new(w.0)
    }

    pub(crate) fn decode(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader(bytes);
        if r.u8()? != 2 {
            return None;
        }
        let expires_at = i64::try_from(r.u64()?).ok()?;
        let credential_id = String::from_utf8(r.lp()?.to_vec()).ok()?;
        let jkt = String::from_utf8(r.lp()?.to_vec()).ok()?;
        let account = r.take(32)?.try_into().ok()?;
        let opaque = Zeroizing::new(r.lp()?.to_vec());
        r.done().then_some(LoginState {
            expires_at,
            credential_id,
            jkt,
            account,
            opaque,
        })
    }
}

/// The most parts a [`BothState`] holds: one `opaque1` and one for each of 8 offered epochs.
const MAX_PARTS: usize = 9;

/// One exchange of a [`BothState`].
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct BothPart {
    pub(crate) protocol: u8,
    /// The `opaque2` epoch; 0 for `opaque1`, whose changes show in the account mark.
    pub(crate) epoch: u32,
    pub(crate) state: Zeroizing<Vec<u8>>,
}

/// The server's half of a sign-in with either protocol between `start` and `finish`
/// (docs/opaque2-pq-spec.md 4.5).
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct BothState {
    pub(crate) expires_at: i64,
    pub(crate) credential_id: String,
    pub(crate) jkt: String,
    /// [`account_mark`] of the account, [`NO_ACCOUNT_MARK`] with no account or no record.
    pub(crate) account: [u8; 32],
    pub(crate) parts: Vec<BothPart>,
}

impl BothState {
    pub(crate) fn encode(&self) -> Zeroizing<Vec<u8>> {
        // The capacity is for every part, so the buffer doesn't move and leave copies behind.
        let size = 128
            + self.credential_id.len()
            + self.jkt.len()
            + self
                .parts
                .iter()
                .map(|part| 9 + part.state.len())
                .sum::<usize>();
        let mut w = Writer(Vec::with_capacity(size));
        w.u8(1);
        w.u64(self.expires_at.max(0) as u64);
        w.lp(self.credential_id.as_bytes());
        w.lp(self.jkt.as_bytes());
        w.raw(&self.account);
        // At most [`MAX_PARTS`].
        w.u8(self.parts.len() as u8);
        for part in &self.parts {
            w.u8(part.protocol);
            w.u32(part.epoch);
            w.lp(&part.state);
        }
        Zeroizing::new(w.0)
    }

    pub(crate) fn decode(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader(bytes);
        if r.u8()? != 1 {
            return None;
        }
        let expires_at = i64::try_from(r.u64()?).ok()?;
        let credential_id = String::from_utf8(r.lp()?.to_vec()).ok()?;
        let jkt = String::from_utf8(r.lp()?.to_vec()).ok()?;
        let account = r.take(32)?.try_into().ok()?;
        let count = usize::from(r.u8()?);
        if count == 0 || count > MAX_PARTS {
            return None;
        }
        let mut parts = Vec::with_capacity(count);
        for _ in 0..count {
            let protocol = r.u8()?;
            let epoch = r.u32()?;
            let state = Zeroizing::new(r.lp()?.to_vec());
            parts.push(BothPart {
                protocol,
                epoch,
                state,
            });
        }
        r.done().then_some(BothState {
            expires_at,
            credential_id,
            jkt,
            account,
            parts,
        })
    }

    /// The exchange of `protocol`, under `epoch` for `opaque2`.
    pub(crate) fn part(&self, protocol: u8, epoch: Option<u32>) -> Option<&BothPart> {
        self.parts
            .iter()
            .find(|part| part.protocol == protocol && part.epoch == epoch.unwrap_or(0))
    }
}

/// The SSO identity whose sign-in a challenge belongs to. Sealed with the challenge, so the second
/// step that finishes it records the session under the issuer, subject and `sid` the ID token
/// had, and defers identity touch and group sync until after 2FA passes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SsoOrigin {
    pub(crate) issuer: String,
    pub(crate) subject: String,
    pub(crate) session_id: Option<String>,
    /// Verified email from the ID token to touch on the stored identity once 2FA completes.
    pub(crate) email: Option<String>,
    /// Group-to-space assignments computed at SSO finish, deferred until 2FA completes.
    /// `None` when no group rules were configured; `Some(vec![])` when rules exist and matched none.
    pub(crate) groups: Option<Vec<GroupAssignment>>,
    /// The ID token's `auth_time`: when the person signed in at the provider.
    pub(crate) auth_time: Option<i64>,
}

fn sso_role_code(role: SpaceRole) -> u8 {
    match role {
        SpaceRole::Member => 1,
        SpaceRole::Admin => 2,
        SpaceRole::Owner => 3,
    }
}

fn sso_role_from_code(code: u8) -> Option<SpaceRole> {
    Some(match code {
        1 => SpaceRole::Member,
        2 => SpaceRole::Admin,
        3 => SpaceRole::Owner,
        _ => return None,
    })
}

/// What a two-step challenge remembers: who passed the password (or the provider), on which device
/// and key.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Challenge {
    pub(crate) expires_at: i64,
    pub(crate) user: UserId,
    pub(crate) device: DeviceId,
    pub(crate) device_name: String,
    pub(crate) device_kind: DeviceKind,
    /// What the device said it supports, for the registration that follows this step; `None`
    /// when it didn't say, and for a challenge sealed before it was kept.
    pub(crate) client_features: Option<Vec<String>>,
    pub(crate) jkt: String,
    /// The account's security stamp when the first step passed; nil for a challenge sealed
    /// before it was kept, which is refused.
    pub(crate) stamp: Uuid,
    /// Whether the first step was the identity provider (SSO) and not the password: Require SSO
    /// blocks the other first steps, so the second step of an SSO sign-in is not held to it.
    pub(crate) via_sso: bool,
    /// The identity of that SSO sign-in, which the second step records its session under. Only
    /// ever set together with `via_sso`; a challenge sealed before the origin was kept has none.
    pub(crate) sso: Option<SsoOrigin>,
    /// Set when the first step was another device's approval of this sign-in.
    pub(crate) approval: Option<Approval>,
    /// Set when the first step was a password sign-in that may earn a move.
    pub(crate) mover: Option<Mover>,
}

/// What ties a new password record to the sign-in that earned the move: a key derived from its
/// session key, and the account's mark at that finish (docs/opaque2-pq-spec.md 4.10).
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Mover {
    pub(crate) move_key: Zeroizing<[u8; 64]>,
    pub(crate) account: [u8; 32],
}

impl std::fmt::Debug for Mover {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Mover").finish_non_exhaustive()
    }
}

/// The session that approved a sign-in: the new one is marked with its device and is no fresher.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Approval {
    pub(crate) device: DeviceId,
    pub(crate) signed_in_at: OffsetDateTime,
}

/// What each sealed value of a move is bound to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MoveBound {
    /// When the whole move ends, set when the grant is given.
    pub(crate) expires_at: i64,
    pub(crate) user: UserId,
    pub(crate) jkt: String,
    /// The account's [`account_mark`].
    pub(crate) account: [u8; 32],
}

impl MoveBound {
    fn write(&self, w: &mut Writer) {
        w.u8(1);
        w.u64(self.expires_at.max(0) as u64);
        w.raw(self.user.as_bytes());
        w.lp(self.jkt.as_bytes());
        w.raw(&self.account);
    }

    fn read(r: &mut Reader<'_>) -> Option<Self> {
        if r.u8()? != 1 {
            return None;
        }
        Some(MoveBound {
            expires_at: i64::try_from(r.u64()?).ok()?,
            user: UserId(r.uuid()?),
            jkt: String::from_utf8(r.lp()?.to_vec()).ok()?,
            account: r.array()?,
        })
    }
}

/// The grant of a move (`epoch` is `None`) and the ticket that follows it, which names the epoch
/// the new record is for. `random` makes each one its own, so that each is spent by itself.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct MoveKeyed {
    pub(crate) bound: MoveBound,
    pub(crate) random: [u8; 16],
    pub(crate) move_key: Zeroizing<[u8; 64]>,
    pub(crate) epoch: Option<u32>,
}

impl std::fmt::Debug for MoveKeyed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MoveKeyed")
            .field("bound", &self.bound)
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

impl MoveKeyed {
    pub(crate) fn encode(&self) -> Zeroizing<Vec<u8>> {
        // Room for every part, so the buffer doesn't move and leave copies of the key behind.
        let mut w = Writer(Vec::with_capacity(160 + self.bound.jkt.len()));
        self.bound.write(&mut w);
        w.raw(&self.random);
        w.raw(self.move_key.as_slice());
        if let Some(epoch) = self.epoch {
            w.u32(epoch);
        }
        Zeroizing::new(w.0)
    }

    /// `ticket` says which of the two is expected: only a ticket has an epoch.
    pub(crate) fn decode(bytes: &[u8], ticket: bool) -> Option<Self> {
        let mut r = Reader(bytes);
        let bound = MoveBound::read(&mut r)?;
        let random = r.array()?;
        let move_key = Zeroizing::new(r.array()?);
        let epoch = if ticket { Some(r.u32()?) } else { None };
        r.done().then_some(MoveKeyed {
            bound,
            random,
            move_key,
            epoch,
        })
    }
}

/// What a move's commit writes, once the trial sign-in against it has finished.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct MovePending {
    pub(crate) bound: MoveBound,
    pub(crate) epoch: u32,
    pub(crate) key_version: u32,
    pub(crate) record: Vec<u8>,
    pub(crate) wrapped_root_key: Vec<u8>,
    /// The server's state of the trial sign-in.
    pub(crate) state: Zeroizing<Vec<u8>>,
}

impl MovePending {
    pub(crate) fn encode(&self) -> Zeroizing<Vec<u8>> {
        let size = 128
            + self.bound.jkt.len()
            + self.record.len()
            + self.wrapped_root_key.len()
            + self.state.len();
        let mut w = Writer(Vec::with_capacity(size));
        self.bound.write(&mut w);
        w.u32(self.epoch);
        w.u32(self.key_version);
        w.lp(&self.record);
        w.lp(&self.wrapped_root_key);
        w.lp(&self.state);
        Zeroizing::new(w.0)
    }

    pub(crate) fn decode(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader(bytes);
        let bound = MoveBound::read(&mut r)?;
        let epoch = r.u32()?;
        let key_version = r.u32()?;
        let record = r.lp()?.to_vec();
        let wrapped_root_key = r.lp()?.to_vec();
        let state = Zeroizing::new(r.lp()?.to_vec());
        r.done().then_some(MovePending {
            bound,
            epoch,
            key_version,
            record,
            wrapped_root_key,
            state,
        })
    }
}

fn kind_code(kind: DeviceKind) -> u8 {
    match kind {
        DeviceKind::KemlockAndroid => 1,
        DeviceKind::KemlockIos => 2,
        DeviceKind::KemlockWeb => 3,
        DeviceKind::KemlockCli => 4,
        DeviceKind::Amethystora => 5,
        DeviceKind::Other => 7,
        DeviceKind::KemlockBrowser => 8,
    }
}

fn kind_from_code(code: u8) -> Option<DeviceKind> {
    Some(match code {
        1 => DeviceKind::KemlockAndroid,
        2 => DeviceKind::KemlockIos,
        3 => DeviceKind::KemlockWeb,
        4 => DeviceKind::KemlockCli,
        5 => DeviceKind::Amethystora,
        7 => DeviceKind::Other,
        8 => DeviceKind::KemlockBrowser,
        _ => return None,
    })
}

/// Version 6 of a sealed challenge: the device's features, then a challenge of an older version.
const CHALLENGE_WITH_FEATURES: u8 = 6;
/// Version 7: the move key and the account mark, then a challenge of an older version.
const CHALLENGE_WITH_MOVER: u8 = 7;

impl Challenge {
    pub(crate) fn encode(&self) -> Zeroizing<Vec<u8>> {
        let rest = self.encode_without_mover();
        let Some(mover) = &self.mover else {
            return Zeroizing::new(rest);
        };
        // The capacity is for every part, so the buffer doesn't move and leave copies behind.
        let size = 1 + mover.move_key.len() + mover.account.len() + rest.len();
        let mut w = Writer(Vec::with_capacity(size));
        w.u8(CHALLENGE_WITH_MOVER);
        w.raw(mover.move_key.as_slice());
        w.raw(&mover.account);
        w.raw(&rest);
        Zeroizing::new(w.0)
    }

    fn encode_without_mover(&self) -> Vec<u8> {
        let bare = self.encode_bare();
        let Some(features) = &self.client_features else {
            return bare;
        };
        let mut w = Writer::new();
        w.u8(CHALLENGE_WITH_FEATURES);
        w.lp(Device::features_text(features).as_bytes());
        w.raw(&bare);
        w.0
    }

    pub(crate) fn decode(bytes: &[u8]) -> Option<Self> {
        let Some((&CHALLENGE_WITH_MOVER, rest)) = bytes.split_first() else {
            return Self::decode_without_mover(bytes);
        };
        let mut r = Reader(rest);
        let mover = Mover {
            move_key: Zeroizing::new(r.array()?),
            account: r.array()?,
        };
        Some(Challenge {
            mover: Some(mover),
            ..Self::decode_without_mover(r.0)?
        })
    }

    fn decode_without_mover(bytes: &[u8]) -> Option<Self> {
        match bytes.split_first() {
            Some((&CHALLENGE_WITH_FEATURES, rest)) => {
                let mut r = Reader(rest);
                let text = std::str::from_utf8(r.lp()?).ok()?;
                let features = Device::features_of_text(text);
                Some(Challenge {
                    client_features: Some(features),
                    ..Self::decode_bare(r.0)?
                })
            }
            _ => Self::decode_bare(bytes),
        }
    }

    fn encode_bare(&self) -> Vec<u8> {
        let mut w = Writer::new();
        // Version 3 keeps the account's stamp after the key. Version 2 ends with whether the first step was SSO, and for an SSO sign-in the issuer,
        // subject and `sid` it came from; version 1 (a challenge sealed before that, good for five
        // minutes at most) has no such byte and is read as a password's. A version 2 challenge
        // that ends after the flag (sealed before the origin was kept) has no origin.
        // Version 4 is version 3 with the approving session at the end.
        // Version 5 carries deferred post-2FA SSO email and group assignments inside `SsoOrigin`.
        // Version 8 is version 5 with the provider's `auth_time` after them. Version 6 is the
        // features wrapper and version 7 the move wrapper, so the bare challenge does not use them.
        let has_deferred_sso = self
            .sso
            .as_ref()
            .is_some_and(|s| s.email.is_some() || s.groups.is_some());
        let auth_time = self.sso.as_ref().and_then(|s| s.auth_time);
        let version = if auth_time.is_some() {
            8
        } else if has_deferred_sso {
            5
        } else if self.approval.is_some() {
            4
        } else {
            3
        };
        w.u8(version);
        w.u64(self.expires_at.max(0) as u64);
        w.raw(self.user.as_bytes());
        w.raw(self.device.as_bytes());
        w.lp(self.device_name.as_bytes());
        w.u8(kind_code(self.device_kind));
        w.lp(self.jkt.as_bytes());
        w.raw(self.stamp.as_bytes());
        w.u8(u8::from(self.via_sso || self.sso.is_some()));
        if let Some(sso) = &self.sso {
            w.lp(sso.issuer.as_bytes());
            w.lp(sso.subject.as_bytes());
            match &sso.session_id {
                Some(sid) => {
                    w.u8(1);
                    w.lp(sid.as_bytes());
                }
                None => w.u8(0),
            }
            if version >= 5 {
                match &sso.email {
                    Some(email) => {
                        w.u8(1);
                        w.lp(email.as_bytes());
                    }
                    None => w.u8(0),
                }
                match &sso.groups {
                    Some(assignments) => {
                        w.u8(1);
                        w.u32(assignments.len() as u32);
                        for a in assignments {
                            w.raw(a.space.0.as_bytes());
                            w.u8(sso_role_code(a.role));
                            w.u32(a.collections.len() as u32);
                            for c in &a.collections {
                                w.raw(c.as_bytes());
                            }
                        }
                    }
                    None => w.u8(0),
                }
            }
            if let Some(at) = auth_time {
                w.u64(at.max(0) as u64);
            }
        }
        if let Some(approval) = &self.approval {
            w.raw(approval.device.as_bytes());
            w.u64(approval.signed_in_at.unix_timestamp().max(0) as u64);
        }
        w.0
    }

    fn decode_bare(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader(bytes);
        let version = r.u8()?;
        if !matches!(version, 1..=5 | 8) {
            return None;
        }
        let expires_at = i64::try_from(r.u64()?).ok()?;
        let user = UserId(r.uuid()?);
        let device = DeviceId(r.uuid()?);
        let device_name = String::from_utf8(r.lp()?.to_vec()).ok()?;
        let device_kind = kind_from_code(r.u8()?)?;
        let jkt = String::from_utf8(r.lp()?.to_vec()).ok()?;
        let stamp = if version >= 3 { r.uuid()? } else { Uuid::nil() };
        let via_sso = if version >= 2 {
            match r.u8()? {
                0 => false,
                1 => true,
                _ => return None,
            }
        } else {
            false
        };
        // The origin follows the flag when there is one; it never comes without the flag.
        let sso = if via_sso && !r.done() {
            let issuer = String::from_utf8(r.lp()?.to_vec()).ok()?;
            let subject = String::from_utf8(r.lp()?.to_vec()).ok()?;
            let session_id = match r.u8()? {
                0 => None,
                1 => Some(String::from_utf8(r.lp()?.to_vec()).ok()?),
                _ => return None,
            };
            let (email, groups) = if version >= 5 {
                let email = match r.u8()? {
                    0 => None,
                    1 => Some(String::from_utf8(r.lp()?.to_vec()).ok()?),
                    _ => return None,
                };
                let groups = match r.u8()? {
                    0 => None,
                    1 => {
                        let count = usize::try_from(r.u32()?).ok()?;
                        if count > crate::sso::rules::MAX_RULES {
                            return None;
                        }
                        let mut list = Vec::with_capacity(count);
                        for _ in 0..count {
                            let space = SpaceId(r.uuid()?);
                            let role = sso_role_from_code(r.u8()?)?;
                            let col_count = usize::try_from(r.u32()?).ok()?;
                            if col_count > 1000 {
                                return None;
                            }
                            let mut collections = Vec::with_capacity(col_count);
                            for _ in 0..col_count {
                                collections.push(r.uuid()?);
                            }
                            list.push(GroupAssignment {
                                space,
                                role,
                                collections,
                            });
                        }
                        Some(list)
                    }
                    _ => return None,
                };
                (email, groups)
            } else {
                (None, None)
            };
            let auth_time = if version >= 8 {
                Some(i64::try_from(r.u64()?).ok()?)
            } else {
                None
            };
            Some(SsoOrigin {
                issuer,
                subject,
                session_id,
                email,
                groups,
                auth_time,
            })
        } else {
            None
        };
        let approval = if version == 4 {
            let device = DeviceId(r.uuid()?);
            let at = i64::try_from(r.u64()?).ok()?;
            Some(Approval {
                device,
                signed_in_at: OffsetDateTime::from_unix_timestamp(at).ok()?,
            })
        } else {
            None
        };
        r.done().then_some(Challenge {
            mover: None,
            expires_at,
            user,
            device,
            device_name,
            device_kind,
            client_features: None,
            jkt,
            stamp,
            via_sso,
            sso,
            approval,
        })
    }

    /// The way the first step was made, for the checks Require SSO holds it to.
    pub(crate) fn first_step(&self) -> SignInMethod {
        if self.approval.is_some() {
            SignInMethod::PhoneApproval
        } else if self.via_sso {
            SignInMethod::Sso
        } else {
            SignInMethod::Password
        }
    }

    /// Refuses a challenge whose account has ended its sessions, or changed its password with
    /// "sign out my other devices", since the first step passed.
    pub(crate) fn require_current(&self, user: &User) -> Result<(), AppError> {
        if self.stamp != user.security_stamp {
            return Err(AppError::ChallengeExpired);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestSeal(kemlock_crypto::seal::ServerSeal);

    impl SecretSeal for TestSeal {
        fn seal(&self, purpose: &str, value: &[u8]) -> Vec<u8> {
            self.0.seal(purpose, value)
        }
        fn open(&self, purpose: &str, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
            self.0
                .open(purpose, sealed)
                .map_err(|_| CryptoError::Invalid)
        }
    }

    fn seal() -> TestSeal {
        TestSeal(kemlock_crypto::seal::ServerSeal::new(&[9u8; 32]))
    }

    #[test]
    fn a_bound_secret_opens_for_its_account_only() {
        let (sam, kim) = (UserId::random(), UserId::random());
        let sealed = seal_bound(&seal(), PURPOSE_TOTP, sam, b"seed");
        let opened = open_bound(&seal(), PURPOSE_TOTP, sam, &sealed).expect("opens");
        assert_eq!(opened.value.as_slice(), b"seed");
        assert!(!opened.legacy);
        // Copied into another account's row, it doesn't open there, bare or bound.
        assert!(open_bound(&seal(), PURPOSE_TOTP, kim, &sealed).is_err());
    }

    #[test]
    fn a_secret_sealed_under_the_bare_purpose_still_opens_and_says_so() {
        let sam = UserId::random();
        let sealed = seal().seal(PURPOSE_TOTP, b"seed");
        let opened = open_bound(&seal(), PURPOSE_TOTP, sam, &sealed).expect("opens");
        assert_eq!(opened.value.as_slice(), b"seed");
        assert!(opened.legacy);
    }

    #[test]
    fn login_state_round_trips_and_refuses_trailing_bytes() {
        let s = LoginState {
            expires_at: 1_700_000_000,
            credential_id: "a@b.co".into(),
            jkt: "thumbprint".into(),
            account: [7; 32],
            opaque: Zeroizing::new(vec![1, 2, 3]),
        };
        let mut bytes = s.encode();
        assert_eq!(LoginState::decode(&bytes), Some(s));
        bytes.push(0);
        assert_eq!(LoginState::decode(&bytes), None);
    }

    #[test]
    fn the_state_of_a_sign_in_with_either_protocol_round_trips() {
        let state = BothState {
            expires_at: 1_700_000_000,
            credential_id: "a@b.co".into(),
            jkt: "thumbprint".into(),
            account: [7; 32],
            parts: vec![
                BothPart {
                    protocol: 1,
                    epoch: 0,
                    state: Zeroizing::new(vec![1, 2, 3]),
                },
                BothPart {
                    protocol: 2,
                    epoch: 4,
                    state: Zeroizing::new(vec![5; 129]),
                },
            ],
        };
        let mut bytes = state.encode();
        let read = BothState::decode(&bytes).expect("reads");
        assert!(read.part(1, None).is_some());
        assert!(read.part(2, Some(4)).is_some());
        assert!(read.part(2, Some(5)).is_none());
        assert!(read.part(2, None).is_none());
        assert_eq!(read, state);
        bytes.push(0);
        assert_eq!(BothState::decode(&bytes), None);
    }

    #[test]
    fn a_browser_extensions_challenge_keeps_its_kind() {
        for kind in [DeviceKind::KemlockBrowser, DeviceKind::KemlockWeb] {
            let c = Challenge {
                expires_at: 5,
                user: UserId::random(),
                device: DeviceId::random(),
                device_name: "Klavidor for browsers, Chrome".into(),
                device_kind: kind,
                client_features: None,
                jkt: "abc".into(),
                stamp: Uuid::from_u128(5),
                via_sso: kind == DeviceKind::KemlockBrowser,
                sso: None,
                approval: None,
                mover: None,
            };
            assert_eq!(Challenge::decode(&c.encode()), Some(c));
        }
    }

    #[test]
    fn challenge_round_trips_and_refuses_truncation() {
        let c = Challenge {
            expires_at: 5,
            user: UserId::random(),
            device: DeviceId::random(),
            device_name: "Pixel".into(),
            device_kind: DeviceKind::KemlockAndroid,
            client_features: None,
            jkt: "abc".into(),
            stamp: Uuid::from_u128(5),
            via_sso: false,
            sso: None,
            approval: None,
            mover: None,
        };
        let bytes = c.encode();
        assert_eq!(Challenge::decode(&bytes), Some(c));
        assert_eq!(Challenge::decode(&bytes[..bytes.len() - 1]), None);
    }

    #[test]
    fn a_challenge_remembers_an_sso_first_step_and_still_reads_the_old_form() {
        let c = Challenge {
            expires_at: 5,
            user: UserId::random(),
            device: DeviceId::random(),
            device_name: "Pixel".into(),
            device_kind: DeviceKind::KemlockAndroid,
            client_features: None,
            jkt: "abc".into(),
            stamp: Uuid::from_u128(5),
            via_sso: true,
            sso: None,
            approval: None,
            mover: None,
        };
        assert_eq!(Challenge::decode(&c.encode()), Some(c));
        // A challenge sealed before the flag existed has version 1 and no last byte: a password's.
        let sso = Challenge {
            expires_at: 5,
            user: UserId::random(),
            device: DeviceId::random(),
            device_name: "Pixel".into(),
            device_kind: DeviceKind::KemlockAndroid,
            client_features: None,
            jkt: "abc".into(),
            stamp: Uuid::from_u128(5),
            via_sso: true,
            sso: None,
            approval: None,
            mover: None,
        };
        let mut old = sso.encode();
        old[0] = 1;
        old.pop();
        // Nor did it keep the account's stamp, the 16 bytes before the flag.
        let len = old.len();
        old.truncate(len - 16);
        let read = Challenge::decode(&old).expect("the old form reads");
        assert!(!read.via_sso);
        assert_eq!(read.jkt, "abc");
        // A flag that is neither 0 nor 1 is refused.
        let mut odd = sso.encode();
        let last = odd.len() - 1;
        odd[last] = 7;
        assert_eq!(Challenge::decode(&odd), None);
    }

    #[test]
    fn a_challenge_keeps_the_identity_of_its_sso_sign_in() {
        let with_sid = Challenge {
            expires_at: 5,
            user: UserId::random(),
            device: DeviceId::random(),
            device_name: "Pixel".into(),
            device_kind: DeviceKind::KemlockAndroid,
            client_features: None,
            jkt: "abc".into(),
            stamp: Uuid::from_u128(5),
            via_sso: true,
            sso: Some(SsoOrigin {
                issuer: "https://idp.example".into(),
                subject: "sub-1".into(),
                session_id: Some("sid-1".into()),
                email: None,
                groups: None,
                auth_time: None,
            }),
            approval: None,
            mover: None,
        };
        let bytes = with_sid.encode();
        assert_eq!(bytes[0], 3);
        assert_eq!(Challenge::decode(&bytes), Some(with_sid));
        assert_eq!(Challenge::decode(&bytes[..bytes.len() - 1]), None);

        let without_sid = Challenge {
            expires_at: 5,
            user: UserId::random(),
            device: DeviceId::random(),
            device_name: "Pixel".into(),
            device_kind: DeviceKind::KemlockAndroid,
            client_features: None,
            jkt: "abc".into(),
            stamp: Uuid::from_u128(5),
            via_sso: true,
            sso: Some(SsoOrigin {
                issuer: "https://idp.example".into(),
                subject: "sub-1".into(),
                session_id: None,
                email: None,
                groups: None,
                auth_time: None,
            }),
            approval: None,
            mover: None,
        };
        assert_eq!(Challenge::decode(&without_sid.encode()), Some(without_sid));

        // A challenge that ends after the flag has no origin but is still an SSO one.
        let flag_only = Challenge {
            expires_at: 5,
            user: UserId::random(),
            device: DeviceId::random(),
            device_name: "Pixel".into(),
            device_kind: DeviceKind::KemlockAndroid,
            client_features: None,
            jkt: "abc".into(),
            stamp: Uuid::from_u128(5),
            via_sso: true,
            sso: None,
            approval: None,
            mover: None,
        };
        assert_eq!(Challenge::decode(&flag_only.encode()), Some(flag_only));

        // Version 5 carries deferred SSO email and group assignments across the 2FA challenge.
        let deferred = Challenge {
            expires_at: 5,
            user: UserId::random(),
            device: DeviceId::random(),
            device_name: "Pixel".into(),
            device_kind: DeviceKind::KemlockAndroid,
            client_features: None,
            jkt: "abc".into(),
            stamp: Uuid::from_u128(5),
            via_sso: true,
            sso: Some(SsoOrigin {
                issuer: "https://idp.example".into(),
                subject: "sub-1".into(),
                session_id: Some("sid-1".into()),
                email: Some("ada@example.org".into()),
                groups: Some(vec![GroupAssignment {
                    space: SpaceId::random(),
                    role: SpaceRole::Admin,
                    collections: vec![Uuid::from_u128(9)],
                }]),
                auth_time: None,
            }),
            approval: None,
            mover: None,
        };
        let encoded = deferred.encode();
        assert_eq!(encoded[0], 5);
        assert_eq!(Challenge::decode(&encoded), Some(deferred));

        // Version 8 keeps when the person signed in at the provider. Version 6 is the features
        // wrapper, so the bare challenge does not use it.
        let mut timed = Challenge::decode(&encoded).expect("reads");
        if let Some(sso) = &mut timed.sso {
            sso.auth_time = Some(1_800_000_000);
        }
        let bytes = timed.encode();
        assert_eq!(bytes[0], 8);
        assert_eq!(Challenge::decode(&bytes), Some(timed));
        assert_eq!(Challenge::decode(&bytes[..bytes.len() - 1]), None);
    }

    #[test]
    fn a_challenge_keeps_the_devices_features_and_older_ones_still_read() {
        let approval = Approval {
            device: DeviceId::random(),
            signed_in_at: OffsetDateTime::UNIX_EPOCH,
        };
        for (features, approval) in [
            (Vec::new(), None),
            (vec!["opaque2".to_owned()], None),
            (
                vec!["opaque2".to_owned(), "passkey-mldsa".to_owned()],
                Some(approval),
            ),
        ] {
            let mut c = Challenge {
                expires_at: 5,
                user: UserId::random(),
                device: DeviceId::random(),
                device_name: "Pixel".into(),
                device_kind: DeviceKind::KemlockAndroid,
                client_features: Some(features),
                jkt: "abc".into(),
                stamp: Uuid::from_u128(5),
                via_sso: false,
                sso: None,
                approval,
                mover: None,
            };
            let bytes = c.encode();
            assert_eq!(bytes[0], CHALLENGE_WITH_FEATURES);
            assert_eq!(Challenge::decode(&bytes).as_ref(), Some(&c));
            assert_eq!(Challenge::decode(&bytes[..bytes.len() - 1]), None);
            // As it was sealed before features were kept.
            c.client_features = None;
            let old = c.encode();
            assert_ne!(old[0], CHALLENGE_WITH_FEATURES);
            assert_eq!(Challenge::decode(&old), Some(c));
        }
    }

    #[test]
    fn a_challenge_keeps_the_move_key_and_the_account_mark() {
        let plain = Challenge {
            expires_at: 5,
            user: UserId::random(),
            device: DeviceId::random(),
            device_name: "Pixel".into(),
            device_kind: DeviceKind::KemlockAndroid,
            client_features: Some(vec!["opaque2".to_owned()]),
            jkt: "abc".into(),
            stamp: Uuid::from_u128(5),
            via_sso: false,
            sso: None,
            approval: None,
            mover: None,
        };
        let old = plain.encode();
        let moving = Challenge {
            mover: Some(Mover {
                move_key: Zeroizing::new([7; 64]),
                account: [8; 32],
            }),
            ..plain
        };
        let bytes = moving.encode();
        assert_eq!(Challenge::decode(&bytes), Some(moving));
        assert_eq!(Challenge::decode(&bytes[..bytes.len() - 1]), None);
        assert_eq!(Challenge::decode(&old).and_then(|c| c.mover), None);
    }

    #[test]
    fn the_values_of_a_move_round_trip_and_keep_their_key_out_of_debug() {
        let bound = MoveBound {
            expires_at: 9,
            user: UserId::random(),
            jkt: "abc".into(),
            account: [3; 32],
        };
        let grant = MoveKeyed {
            bound: bound.clone(),
            random: [1; 16],
            move_key: Zeroizing::new([201; 64]),
            epoch: None,
        };
        let ticket = MoveKeyed {
            epoch: Some(4),
            ..grant.clone()
        };
        assert_eq!(
            MoveKeyed::decode(&grant.encode(), false),
            Some(grant.clone())
        );
        assert_eq!(
            MoveKeyed::decode(&ticket.encode(), true),
            Some(ticket.clone())
        );
        // One is never read as the other.
        assert_eq!(MoveKeyed::decode(&grant.encode(), true), None);
        assert_eq!(MoveKeyed::decode(&ticket.encode(), false), None);
        // The key is `[201; 64]`, so a leak would print `201, 201`. A random user id
        // can still contain the digits `201` on their own.
        assert!(!format!("{grant:?}").contains("201, 201"));
        let pending = MovePending {
            bound,
            epoch: 4,
            key_version: 2,
            record: vec![5; 10],
            wrapped_root_key: vec![6; 12],
            state: Zeroizing::new(vec![7; 14]),
        };
        let bytes = pending.encode();
        assert_eq!(MovePending::decode(&bytes), Some(pending));
        assert_eq!(MovePending::decode(&bytes[..bytes.len() - 1]), None);
    }
}

//! The second device key (`docs/crypto.md`, "Device proofs: DPoP and the second device key").
//!
//! A `deviceProof` is verified here, and what it means is decided by what the server holds for the
//! device: the hash of a public key, never the key.

use crate::error::AppError;
use crate::platform::Platform;
use crate::ports::{DeviceRepo, EventLog, TokenRepo, TokenSigner, TwoFactorRepo};
use crate::session::Sessions;
use kemlock_crypto::device_proof as wire;
use kemlock_domain::{Device, DeviceId, UserId};
use time::OffsetDateTime;
use uuid::Uuid;

pub use kemlock_crypto::device_proof::Purpose;

/// SHA3-256 of a second public key: all the server stores of it.
pub type KeyHash = [u8; 32];

/// A device's first second key was stored.
pub const EVENT_ENROLLED: &str = "auth.second_key_enrolled";
/// A device with a second key asked for tokens or an approval without proving it.
pub const EVENT_MISSING: &str = "auth.second_key_missing";
/// A proof was by another key than the device's.
pub const EVENT_MISMATCH: &str = "auth.second_key_mismatch";

/// A `deviceProof` member as sent, decoded: a public key and a signature of the right lengths.
#[derive(Clone)]
pub struct DeviceProof {
    public_key: Vec<u8>,
    signature: Vec<u8>,
}

impl DeviceProof {
    /// `None` when either has the wrong length.
    pub fn new(public_key: Vec<u8>, signature: Vec<u8>) -> Option<Self> {
        (public_key.len() == wire::PUBLIC_KEY_LEN && signature.len() == wire::SIGNATURE_LEN)
            .then_some(DeviceProof {
                public_key,
                signature,
            })
    }
}

impl std::fmt::Debug for DeviceProof {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceProof").finish_non_exhaustive()
    }
}

/// What a request showed of the second key: its proof, and the DPoP header it was sent with, as
/// the text it was sent as.
#[derive(Clone, Copy, Debug)]
pub struct Shown<'a> {
    pub proof: &'a DeviceProof,
    pub dpop: &'a str,
}

/// Verifies the proof a request showed for `purpose` over `subject`, the decoded bytes, and
/// answers the hash of its key; `None` when the request showed none. A proof that is there is
/// always checked, also where its key is then neither compared nor stored.
pub fn proven(
    shown: Option<Shown<'_>>,
    purpose: Purpose,
    subject: &[u8],
) -> Result<Option<KeyHash>, AppError> {
    let Some(Shown { proof, dpop }) = shown else {
        return Ok(None);
    };
    wire::verify(&proof.public_key, purpose, dpop, subject, &proof.signature)
        .map_err(|_| AppError::DeviceProofInvalid)?;
    Ok(Some(wire::key_hash(&proof.public_key)))
}

/// What a request that proved `proven` may do where the server holds `held` for the device.
pub fn compare(held: Option<&KeyHash>, proven: Option<&KeyHash>) -> Result<(), AppError> {
    match (held, proven) {
        (Some(_), None) => Err(AppError::DeviceProofRequired),
        (Some(held), Some(proven)) if held != proven => Err(AppError::DeviceProofMismatch),
        _ => Ok(()),
    }
}

/// The one write of a renewal that passed every check: the device is marked seen and, where none
/// is held and this server speaks for the account, `proven` is kept. Where the write matched
/// nothing the device is read again: another request may have got there first.
///
/// `false` when the device is gone or has another DPoP key, so the session is over.
pub(crate) async fn keep<D: DeviceRepo>(
    devices: &D,
    device: &Device,
    jkt: &str,
    proven: Option<KeyHash>,
    now: OffsetDateTime,
) -> Result<bool, AppError> {
    if devices
        .touch_seen_with_second_key(device.id, device.user, jkt, proven, now)
        .await?
    {
        return Ok(true);
    }
    let same = devices
        .get(device.id)
        .await?
        .is_some_and(|row| row.user == device.user && row.dpop_jkt.as_deref() == Some(jkt));
    if !same {
        return Ok(false);
    }
    let held = devices.second_key(device.id).await?;
    compare(held.as_ref(), proven.as_ref())?;
    Ok(true)
}

impl<D: DeviceRepo, T: TokenRepo, K: TokenSigner, E: Platform, V: EventLog, F: TwoFactorRepo>
    Sessions<D, T, K, E, V, F>
{
    /// Records a refusal the account's owner and admins should be able to see. A signature that
    /// does not verify is not one: it says nothing of which key the caller holds.
    pub(crate) async fn record_refused_proof(
        &self,
        error: &AppError,
        user: UserId,
        device: DeviceId,
    ) {
        let action = match error {
            AppError::DeviceProofRequired => EVENT_MISSING,
            AppError::DeviceProofMismatch => EVENT_MISMATCH,
            _ => return,
        };
        self.record(action, user, Some(device)).await;
    }

    /// Records the enrolment where a renewal that found no second key at the device left
    /// `proven` there.
    pub(crate) async fn record_enrolment(
        &self,
        held_before: Option<KeyHash>,
        proven: Option<KeyHash>,
        user: UserId,
        device: DeviceId,
    ) -> Result<(), AppError> {
        if held_before.is_none()
            && proven.is_some()
            && self.devices.second_key(device).await? == proven
        {
            self.record(EVENT_ENROLLED, user, Some(device)).await;
        }
        Ok(())
    }

    /// The device proof of an approval, checked before the person's fresh proof is used.
    /// `device` is the one the access token names, and `family` the session it names, which a
    /// proof by another key ends. Nothing is enrolled here.
    pub async fn check_approval_proof(
        &self,
        user: UserId,
        device: DeviceId,
        family: Option<Uuid>,
        request: Uuid,
        sealed_key: &[u8],
        shown: Option<Shown<'_>>,
    ) -> Result<(), AppError> {
        let held = self.devices.second_key(device).await?;
        let subject = [request.as_bytes().as_slice(), sealed_key].concat();
        let proven = proven(shown, Purpose::Approval, &subject)?;
        if let Err(error) = compare(held.as_ref(), proven.as_ref()) {
            if matches!(error, AppError::DeviceProofMismatch)
                && let Some(family) = family
            {
                self.tokens.revoke_family(family).await?;
            }
            self.record_refused_proof(&error, user, device).await;
            return Err(error);
        }
        Ok(())
    }
}

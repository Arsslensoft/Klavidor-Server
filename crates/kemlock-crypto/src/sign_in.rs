//! What both sides of a password sign-in make from its session key (`docs/opaque2-pq-spec.md`,
//! 4.6 and 4.10), whichever protocol it was: `opaque1`'s session key is RFC 9807's, `opaque2`'s is
//! the one of 4.2. Every value is an HMAC-SHA-512; labels are ASCII, joined to the data with no
//! length in front. `test-vectors/sign-in.json` pins them.

use zeroize::Zeroizing;

use crate::{
    Error,
    backend::{Active, Backend},
    hash,
};

/// The length of a session key, of either protocol.
pub const SESSION_KEY_LEN: usize = 64;

/// The length of every value made here.
pub const MAC_LEN: usize = 64;

/// The length of the move key.
pub const MOVE_KEY_LEN: usize = 64;

const DEVICE_LABEL: &[u8] = b"kemlock/v2/sign-in/device";
const IDENTITY_LABEL_OPAQUE1: &[u8] = b"kemlock/v2/opaque1/identity";
const IDENTITY_LABEL_OPAQUE2: &[u8] = b"kemlock/v2/opaque2/identity";
const MOVE_KEY_LABEL: &[u8] = b"kemlock/v2/account-move/key";
const RECORD_LABEL: &[u8] = b"kemlock/v2/account-move/record";

/// `deviceMac`: ties the sign-in to the DPoP key the tokens are for. `jkt` is that key's RFC 7638
/// thumbprint as base64url.
pub fn device_mac(session_key: &[u8; SESSION_KEY_LEN], jkt: &str) -> [u8; MAC_LEN] {
    device_mac_in::<Active>(session_key, jkt)
}

pub(crate) fn device_mac_in<B: Backend>(
    session_key: &[u8; SESSION_KEY_LEN],
    jkt: &str,
) -> [u8; MAC_LEN] {
    mac::<B>(session_key, &[DEVICE_LABEL, jkt.as_bytes()])
}

/// Whether `given` is [`device_mac`] of the session key and `jkt`, compared in constant time.
pub fn verify_device_mac(session_key: &[u8; SESSION_KEY_LEN], jkt: &str, given: &[u8]) -> bool {
    hash::ct_eq(&device_mac(session_key, jkt), given)
}

/// `identity.mac`: the server's proof of its long-term `sig2` public key, under the session key of
/// the sign-in over `protocol` (1 for `opaque1`, 2 for `opaque2`). Any other protocol is refused.
pub fn identity_mac(
    protocol: u8,
    session_key: &[u8; SESSION_KEY_LEN],
    identity: &[u8],
) -> Result<[u8; MAC_LEN], Error> {
    identity_mac_in::<Active>(protocol, session_key, identity)
}

pub(crate) fn identity_mac_in<B: Backend>(
    protocol: u8,
    session_key: &[u8; SESSION_KEY_LEN],
    identity: &[u8],
) -> Result<[u8; MAC_LEN], Error> {
    let label = match protocol {
        1 => IDENTITY_LABEL_OPAQUE1,
        2 => IDENTITY_LABEL_OPAQUE2,
        _ => return Err(Error::invalid()),
    };
    Ok(mac::<B>(session_key, &[label, identity]))
}

/// The move key, which ties a new password record to the sign-in that earned the move. Neither
/// side sends it.
pub fn move_key(session_key: &[u8; SESSION_KEY_LEN]) -> Zeroizing<[u8; MOVE_KEY_LEN]> {
    move_key_in::<Active>(session_key)
}

pub(crate) fn move_key_in<B: Backend>(
    session_key: &[u8; SESSION_KEY_LEN],
) -> Zeroizing<[u8; MOVE_KEY_LEN]> {
    Zeroizing::new(mac::<B>(session_key, &[MOVE_KEY_LABEL]))
}

/// `recordMac`: the client's proof that the record and the wrap an account moves to are its own,
/// under the move key: `label ‖ u32be(epoch) ‖ u32be(keyVersion) ‖ lp(upload) ‖ lp(wrap)`.
pub fn record_mac(
    move_key: &[u8; MOVE_KEY_LEN],
    epoch: u32,
    key_version: u32,
    upload: &[u8],
    wrapped_root_key: &[u8],
) -> Result<[u8; MAC_LEN], Error> {
    record_mac_in::<Active>(move_key, epoch, key_version, upload, wrapped_root_key)
}

pub(crate) fn record_mac_in<B: Backend>(
    move_key: &[u8; MOVE_KEY_LEN],
    epoch: u32,
    key_version: u32,
    upload: &[u8],
    wrapped_root_key: &[u8],
) -> Result<[u8; MAC_LEN], Error> {
    let upload_len = u32::try_from(upload.len()).map_err(|_| Error::invalid())?;
    let wrap_len = u32::try_from(wrapped_root_key.len()).map_err(|_| Error::invalid())?;
    Ok(mac::<B>(
        move_key,
        &[
            RECORD_LABEL,
            &epoch.to_be_bytes(),
            &key_version.to_be_bytes(),
            &upload_len.to_be_bytes(),
            upload,
            &wrap_len.to_be_bytes(),
            wrapped_root_key,
        ],
    ))
}

fn mac<B: Backend>(key: &[u8], parts: &[&[u8]]) -> [u8; MAC_LEN] {
    B::hmac_sha512(key, &parts.concat())
}

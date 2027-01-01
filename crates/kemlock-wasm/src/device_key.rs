//! The second device key (`docs/crypto.md`, "Device proofs: DPoP and the second device key").
//!
//! The web vault keeps only the key's 32-byte seed, sealed in IndexedDB by a key the page can't
//! export. The crypto worker opens it for one signature at a time, and every copy of it that comes
//! in here is wiped before the call returns.

use kemlock_crypto::device_proof::{self, Purpose, SEED_LEN};
use zeroize::{Zeroize, Zeroizing};

use crate::error::Error;

/// Takes the seed out of the caller's buffer and wipes that buffer, whatever its length.
fn seed_of(mut bytes: Vec<u8>) -> Result<Zeroizing<[u8; SEED_LEN]>, Error> {
    let seed = <[u8; SEED_LEN]>::try_from(bytes.as_slice()).map(Zeroizing::new);
    bytes.zeroize();
    seed.map_err(|_| Error::Invalid)
}

/// The public half of a seed, 2,592 bytes.
pub(crate) fn public_key(seed: Vec<u8>) -> Result<Vec<u8>, Error> {
    let seed = seed_of(seed)?;
    Ok(device_proof::public_key(&seed)?)
}

/// What the server stores of a second key, and what a session remembers: 32 bytes.
pub(crate) fn key_hash(public_key: &[u8]) -> Vec<u8> {
    device_proof::key_hash(public_key).to_vec()
}

/// Signs what a second key signs beside `dpop_proof`, for `purpose` over `subject`.
pub(crate) fn sign(
    seed: Vec<u8>,
    purpose: u8,
    dpop_proof: &str,
    subject: &[u8],
) -> Result<Vec<u8>, Error> {
    let seed = seed_of(seed)?;
    let purpose = match purpose {
        1 => Purpose::SignIn,
        2 => Purpose::Refresh,
        3 => Purpose::DeviceKeySignIn,
        4 => Purpose::Approval,
        _ => return Err(Error::Invalid),
    };
    Ok(device_proof::sign(&seed, purpose, dpop_proof, subject)?)
}

//! The second device key: what an ML-DSA-87 key signs beside a DPoP proof (`docs/crypto.md`,
//! "Device proofs: DPoP and the second device key").
//!
//! - Public key: the raw 2592 bytes of FIPS 204. Signature: 4627 bytes. Stored private key: the
//!   32-byte seed ξ.
//! - The signed message is `"kemlock/v1/device-proof" ‖ u8(purpose) ‖ SHA3-256(proof) ‖
//!   SHA3-256(subject)`, 88 bytes, given to pure ML-DSA-87 with an empty context. `proof` is the
//!   ASCII of the `DPoP` header of the very request; `subject` is raw bytes.
//! - The server keeps `SHA3-256(public key)`, never the key.

use crate::{
    Error,
    backend::{Active, Backend, MLDSA_SEED_LEN, MLDSA87_PUBLIC_LEN, MLDSA87_SIGNATURE_LEN},
    hash,
};

const LABEL: &[u8; 23] = b"kemlock/v1/device-proof";

/// The length of the seed ξ a second key is stored as (32 bytes).
pub const SEED_LEN: usize = MLDSA_SEED_LEN;
/// The length of a second key's public half (2,592 bytes).
pub const PUBLIC_KEY_LEN: usize = MLDSA87_PUBLIC_LEN;
/// The length of a signature (4,627 bytes).
pub const SIGNATURE_LEN: usize = MLDSA87_SIGNATURE_LEN;
/// The length of the signed message (88 bytes).
pub const MESSAGE_LEN: usize = 88;

/// What a signature is for. A signature for one purpose verifies for no other.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Purpose {
    /// Every request that ends a step of a sign-in.
    SignIn = 1,
    /// The refresh of a session, and of an agent runner's.
    Refresh = 2,
    /// A sign-in with the device key.
    DeviceKeySignIn = 3,
    /// The approval of a new device.
    Approval = 4,
}

/// The 88 bytes a second key signs.
pub fn message(purpose: Purpose, dpop_proof: &str, subject: &[u8]) -> [u8; MESSAGE_LEN] {
    let mut out = [0u8; MESSAGE_LEN];
    out[..23].copy_from_slice(LABEL);
    out[23] = purpose as u8;
    out[24..56].copy_from_slice(&hash::sha3_256(dpop_proof.as_bytes()));
    out[56..].copy_from_slice(&hash::sha3_256(subject));
    out
}

/// What the server stores of a second key: `SHA3-256(public key)`.
pub fn key_hash(public_key: &[u8]) -> [u8; 32] {
    hash::sha3_256(public_key)
}

/// The public key of the seed ξ.
pub fn public_key(seed: &[u8; SEED_LEN]) -> Result<Vec<u8>, Error> {
    public_key_in::<Active>(seed)
}

/// Signs the [`message`] with the key of the seed ξ.
pub fn sign(
    seed: &[u8; SEED_LEN],
    purpose: Purpose,
    dpop_proof: &str,
    subject: &[u8],
) -> Result<Vec<u8>, Error> {
    sign_in::<Active>(seed, purpose, dpop_proof, subject)
}

/// Whether `signature` is by `public_key` over this purpose, DPoP proof and subject. A public key
/// or a signature of another length fails.
pub fn verify(
    public_key: &[u8],
    purpose: Purpose,
    dpop_proof: &str,
    subject: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    verify_in::<Active>(public_key, purpose, dpop_proof, subject, signature)
}

pub(crate) fn public_key_in<B: Backend>(seed: &[u8; SEED_LEN]) -> Result<Vec<u8>, Error> {
    let public = B::mldsa87_public(seed)?;
    if public.len() != PUBLIC_KEY_LEN {
        return Err(Error::invalid());
    }
    Ok(public)
}

pub(crate) fn sign_in<B: Backend>(
    seed: &[u8; SEED_LEN],
    purpose: Purpose,
    dpop_proof: &str,
    subject: &[u8],
) -> Result<Vec<u8>, Error> {
    let signature = B::mldsa87_sign(seed, &message(purpose, dpop_proof, subject))?;
    if signature.len() != SIGNATURE_LEN {
        return Err(Error::invalid());
    }
    Ok(signature)
}

pub(crate) fn verify_in<B: Backend>(
    public_key: &[u8],
    purpose: Purpose,
    dpop_proof: &str,
    subject: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    if public_key.len() != PUBLIC_KEY_LEN || signature.len() != SIGNATURE_LEN {
        return Err(Error::invalid());
    }
    B::mldsa87_verify(
        public_key,
        &message(purpose, dpop_proof, subject),
        signature,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lengths_match_the_spec() {
        assert_eq!(SEED_LEN, 32);
        assert_eq!(PUBLIC_KEY_LEN, 2592);
        assert_eq!(SIGNATURE_LEN, 4627);
        assert_eq!(MESSAGE_LEN, 88);
        assert_eq!(LABEL.len(), 23);
    }

    #[test]
    fn message_layout() {
        let m = message(Purpose::Refresh, "a.b.c", b"token");
        assert_eq!(&m[..23], b"kemlock/v1/device-proof");
        assert_eq!(m[23], 2);
        assert_eq!(m[24..56], hash::sha3_256(b"a.b.c"));
        assert_eq!(m[56..], hash::sha3_256(b"token"));
    }

    #[test]
    fn purposes_are_the_specified_numbers() {
        for (purpose, number) in [
            (Purpose::SignIn, 1),
            (Purpose::Refresh, 2),
            (Purpose::DeviceKeySignIn, 3),
            (Purpose::Approval, 4),
        ] {
            assert_eq!(message(purpose, "p", b"s")[23], number);
        }
    }

    #[test]
    fn signing_and_verifying_round_trip_on_every_backend() {
        for_backends!(B => {
            let seed = [7u8; SEED_LEN];
            let public = public_key_in::<B>(&seed).expect("public key");
            let signature = sign_in::<B>(&seed, Purpose::SignIn, "a.b.c", b"s").expect("sign");
            verify_in::<B>(&public, Purpose::SignIn, "a.b.c", b"s", &signature).expect("verify");
        });
    }

    #[test]
    fn another_purpose_proof_subject_key_or_length_fails() {
        for_backends!(B => {
            let seed = [7u8; SEED_LEN];
            let public = public_key_in::<B>(&seed).expect("public key");
            let other = public_key_in::<B>(&[8u8; SEED_LEN]).expect("public key");
            let sig = sign_in::<B>(&seed, Purpose::Refresh, "a.b.c", b"s").expect("sign");
            let refused = |key: &[u8], purpose, proof: &str, subject: &[u8], sig: &[u8]| {
                verify_in::<B>(key, purpose, proof, subject, sig).is_err()
            };
            assert!(refused(&public, Purpose::Approval, "a.b.c", b"s", &sig));
            assert!(refused(&public, Purpose::Refresh, "a.b.d", b"s", &sig));
            assert!(refused(&public, Purpose::Refresh, "a.b.c", b"t", &sig));
            assert!(refused(&other, Purpose::Refresh, "a.b.c", b"s", &sig));
            assert!(refused(&public, Purpose::Refresh, "a.b.c", b"s", &sig[..SIGNATURE_LEN - 1]));
            assert!(refused(&public[..PUBLIC_KEY_LEN - 1], Purpose::Refresh, "a.b.c", b"s", &sig));
        });
    }
}

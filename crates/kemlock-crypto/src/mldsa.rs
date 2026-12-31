//! Verification of pure ML-DSA (FIPS 204) signatures with an empty context, at all three levels:
//! what a WebAuthn authenticator makes with the COSE algorithms -48, -49 and -50 (RFC 9964).
//! Nothing here signs.
//!
//! ML-DSA-65 and ML-DSA-87 as halves of an account's signature are `sig1` and `sig2`, not this.

use crate::{
    Error,
    backend::{
        Active, Backend, MLDSA_PUBLIC_LEN, MLDSA_SIGNATURE_LEN, MLDSA44_PUBLIC_LEN,
        MLDSA44_SIGNATURE_LEN, MLDSA87_PUBLIC_LEN, MLDSA87_SIGNATURE_LEN,
    },
};

/// The parameter set of a key and its signatures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

impl Level {
    /// The length of a public key, the only length [`verify`] takes.
    pub const fn public_key_len(self) -> usize {
        match self {
            Level::MlDsa44 => MLDSA44_PUBLIC_LEN,
            Level::MlDsa65 => MLDSA_PUBLIC_LEN,
            Level::MlDsa87 => MLDSA87_PUBLIC_LEN,
        }
    }

    /// The length of a signature, the only length [`verify`] takes.
    pub const fn signature_len(self) -> usize {
        match self {
            Level::MlDsa44 => MLDSA44_SIGNATURE_LEN,
            Level::MlDsa65 => MLDSA_SIGNATURE_LEN,
            Level::MlDsa87 => MLDSA87_SIGNATURE_LEN,
        }
    }
}

/// Checks `signature` over `message` under the raw public key `public`, with an empty context.
pub fn verify(level: Level, public: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Error> {
    verify_with::<Active>(level, public, message, signature)
}

fn verify_with<B: Backend>(
    level: Level,
    public: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    // Exact lengths first: a library may also take another encoding of a public key, such as
    // SubjectPublicKeyInfo, and here only the raw key is one.
    if public.len() != level.public_key_len() || signature.len() != level.signature_len() {
        return Err(Error::invalid());
    }
    match level {
        Level::MlDsa44 => B::mldsa44_verify(public, message, signature),
        Level::MlDsa65 => B::mldsa65_verify(public, message, signature),
        Level::MlDsa87 => B::mldsa87_verify(public, message, signature),
    }
}

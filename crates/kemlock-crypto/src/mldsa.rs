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

#[cfg(test)]
mod tests {
    use super::*;
    use ml_dsa::{
        Keypair as _, MlDsa44, MlDsa65, MlDsa87, Seed, Signature, Signer as _, SigningKey,
    };

    /// A public key and a signature over `message`, from RustCrypto's deterministic signer.
    macro_rules! signed {
        ($params:ty, $message:expr) => {{
            let key = SigningKey::<$params>::from_seed(&Seed::from([9u8; 32]));
            let signature: Signature<$params> = key.try_sign($message).expect("signs");
            (
                key.verifying_key().encode().as_slice().to_vec(),
                signature.encode().as_slice().to_vec(),
            )
        }};
    }

    #[test]
    fn every_level_verifies_its_own_signature_and_nothing_else() {
        let cases = [
            (Level::MlDsa44, signed!(MlDsa44, b"message")),
            (Level::MlDsa65, signed!(MlDsa65, b"message")),
            (Level::MlDsa87, signed!(MlDsa87, b"message")),
        ];
        for_backends!(B => {
            for (level, (public, signature)) in &cases {
                let level = *level;
                assert_eq!(public.len(), level.public_key_len(), "{level:?}");
                assert_eq!(signature.len(), level.signature_len(), "{level:?}");
                verify_with::<B>(level, public, b"message", signature).expect("verifies");
                assert!(verify_with::<B>(level, public, b"messagf", signature).is_err());

                let mut changed = signature.clone();
                changed[0] ^= 1;
                assert!(verify_with::<B>(level, public, b"message", &changed).is_err());

                let mut longer = signature.clone();
                longer.push(0);
                assert!(verify_with::<B>(level, public, b"message", &longer).is_err());
                assert!(
                    verify_with::<B>(level, public, b"message", &signature[..signature.len() - 1])
                        .is_err()
                );
                assert!(
                    verify_with::<B>(level, &public[..public.len() - 1], b"message", signature)
                        .is_err()
                );
                assert!(verify_with::<B>(level, &[], b"message", &[]).is_err());

                // A key and a signature of one level are nothing to another.
                for other in [Level::MlDsa44, Level::MlDsa65, Level::MlDsa87] {
                    if other != level {
                        assert!(verify_with::<B>(other, public, b"message", signature).is_err());
                    }
                }
            }
        });
    }
}

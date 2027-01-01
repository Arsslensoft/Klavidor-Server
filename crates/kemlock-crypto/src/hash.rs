//! SHA-256, SHA3-256, HMAC, HKDF-SHA-512 and a constant-time comparison.

use subtle::ConstantTimeEq as _;

use crate::backend::{Active, Backend};

/// SHA-256 of `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Active::sha256(data)
}

/// SHA3-256 (FIPS 202, not Keccak-256) of `data`.
pub fn sha3_256(data: &[u8]) -> [u8; 32] {
    Active::sha3_256(data)
}

/// HMAC-SHA-256 of `data` under `key` (any length).
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    Active::hmac_sha256(key, data)
}

/// HMAC-SHA-512 of `data` under `key` (any length).
pub fn hmac_sha512(key: &[u8], data: &[u8]) -> [u8; 64] {
    Active::hmac_sha512(key, data)
}

/// HKDF-SHA-512 (RFC 5869) of `ikm` into `out`. An absent salt is the hash length of zero bytes.
/// Fails only when `out` is longer than HKDF can give.
pub fn hkdf_sha512(
    ikm: &[u8],
    salt: Option<&[u8]>,
    info: &[u8],
    out: &mut [u8],
) -> Result<(), crate::Error> {
    Active::hkdf_sha512(ikm, salt, info, out)
}

/// Compares two byte strings in time that depends only on their lengths.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_known_answer() {
        assert_eq!(
            hex::encode(sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn sha3_256_known_answer() {
        assert_eq!(
            hex::encode(sha3_256(b"abc")),
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
        );
    }

    #[test]
    fn hmac_sha256_rfc4231_case_2() {
        assert_eq!(
            hex::encode(hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn hmac_sha512_rfc4231_case_2() {
        assert_eq!(
            hex::encode(hmac_sha512(b"Jefe", b"what do ya want for nothing?")),
            "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554\
             9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737"
        );
    }

    #[test]
    fn hkdf_sha512_takes_an_absent_salt_as_zeros() {
        let mut none = [0u8; 64];
        let mut zeros = [0u8; 64];
        hkdf_sha512(b"ikm", None, b"info", &mut none).expect("hkdf");
        hkdf_sha512(b"ikm", Some(&[0u8; 64]), b"info", &mut zeros).expect("hkdf");
        assert_eq!(none, zeros);
    }

    #[test]
    fn ct_eq_compares_lengths_and_bytes() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(ct_eq(b"", b""));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
        assert!(!ct_eq(b"ab", b"abc"));
    }
}

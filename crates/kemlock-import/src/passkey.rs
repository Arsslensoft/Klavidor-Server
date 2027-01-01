//! Reading passkey parts as formats write them: base64 in either alphabet, PEM, which COSE
//! algorithm a PKCS#8 key is for, and the private keys Klavidor keeps: ES256, and ML-DSA as its
//! 32-byte seed (RFC 9881).

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD},
};
use ml_dsa::{ExpandedSigningKey, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Seed};

use crate::model::{COSE_ES256, COSE_ML_DSA_44, COSE_ML_DSA_65, COSE_ML_DSA_87};

/// Bytes from base64 in the standard or the URL-safe alphabet, with or without padding.
pub fn decode_base64_any(text: &str) -> Option<Vec<u8>> {
    let cleaned: String = text
        .trim()
        .chars()
        .filter(|c| *c != '=')
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            other => other,
        })
        .collect();
    STANDARD_NO_PAD.decode(cleaned.as_bytes()).ok()
}

/// Base64url without padding.
pub fn encode_base64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Standard base64 with padding.
pub fn encode_base64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

/// The DER inside a PEM block (the first one in `pem`); `None` when there is none or its base64 is
/// damaged.
pub fn pem_to_der(pem: &str) -> Option<Vec<u8>> {
    let mut body = String::new();
    let mut inside = false;
    for line in pem.lines() {
        let line = line.trim();
        if line.starts_with("-----BEGIN") {
            inside = true;
        } else if line.starts_with("-----END") {
            break;
        } else if inside {
            body.push_str(line);
        }
    }
    if body.is_empty() {
        return None;
    }
    STANDARD.decode(body.as_bytes()).ok()
}

/// Whether Klavidor keeps a passkey of this COSE algorithm: ES256 (-7) and ML-DSA-44, -65 and -87
/// (-48, -49, -50).
pub fn is_supported_passkey(cose: i32) -> bool {
    matches!(
        cose,
        COSE_ES256 | COSE_ML_DSA_44 | COSE_ML_DSA_65 | COSE_ML_DSA_87
    )
}

/// The COSE algorithm of a PKCS#8 private key, from the algorithm identifier near its start:
/// -48, -49 or -50 for ML-DSA-44, -65 or -87, -7 (ES256) for a P-256 key, -8 (EdDSA) for Ed25519,
/// -257 (RS256) for RSA. `None` for any other key or for bytes that aren't PKCS#8.
pub fn cose_algorithm_of_pkcs8(der: &[u8]) -> Option<i32> {
    if der.first() != Some(&0x30) {
        return None;
    }
    // Read where it stands, not searched for: an ML-DSA key is mostly random bytes.
    if let Some(level) = mldsa_level(der) {
        return Some(level.cose);
    }
    let head = &der[..der.len().min(64)];
    let has = |needle: &[u8]| head.windows(needle.len()).any(|w| w == needle);
    // id-ecPublicKey with the prime256v1 curve.
    if has(&[0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]) {
        Some(COSE_ES256)
    } else if has(&[0x06, 0x03, 0x2B, 0x65, 0x70]) {
        Some(-8)
    } else if has(&[
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01,
    ]) {
        Some(-257)
    } else {
        None
    }
}

/// What a passkey's private key came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PasskeyKeyRead {
    /// A key Klavidor keeps: the PKCS#8 to store and its COSE algorithm.
    Kept {
        /// The key as Klavidor stores it: an ML-DSA key with its seed alone.
        der: Vec<u8>,
        /// Its COSE algorithm.
        algorithm: i32,
    },
    /// A key of an algorithm Klavidor doesn't keep.
    Unsupported,
    /// An ML-DSA key saved expanded, without the seed Klavidor signs from. The seed can't be
    /// worked out from it.
    NoSeed,
    /// Not a PKCS#8 key, or a damaged one: an ML-DSA key not laid out as RFC 9881 writes it, or
    /// whose seed and expanded key don't agree.
    Damaged,
}

/// Reads a passkey's PKCS#8 private key. An ES256 key is kept as it is. An ML-DSA key is kept as
/// its seed alone (54 bytes): one that also holds the expanded key only when the seed gives that
/// very expanded key.
pub fn read_passkey_key(der: &[u8]) -> PasskeyKeyRead {
    if let Some(level) = mldsa_level(der) {
        return level.read(der);
    }
    match cose_algorithm_of_pkcs8(der) {
        Some(COSE_ES256) => PasskeyKeyRead::Kept {
            der: der.to_vec(),
            algorithm: COSE_ES256,
        },
        Some(_) => PasskeyKeyRead::Unsupported,
        None => PasskeyKeyRead::Damaged,
    }
}

/// An ML-DSA AlgorithmIdentifier, `SEQUENCE { OID 2.16.840.1.101.3.4.3.x }`, up to the last byte
/// of the object identifier, which names the level.
const MLDSA_ALGORITHM: [u8; 12] = [
    0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
];

/// The length of an ML-DSA seed.
const SEED_LEN: usize = 32;

/// One level of ML-DSA.
struct Level {
    /// Its COSE algorithm.
    cose: i32,
    /// The last byte of its object identifier.
    oid: u8,
    /// The length of its expanded private key.
    expanded_len: u16,
    /// The expanded private key FIPS 204 derives from a seed.
    expand: fn(&[u8; SEED_LEN]) -> Vec<u8>,
}

static LEVELS: [Level; 3] = [
    Level {
        cose: COSE_ML_DSA_44,
        oid: 0x11,
        expanded_len: 2560,
        expand: expand::<MlDsa44>,
    },
    Level {
        cose: COSE_ML_DSA_65,
        oid: 0x12,
        expanded_len: 4032,
        expand: expand::<MlDsa65>,
    },
    Level {
        cose: COSE_ML_DSA_87,
        oid: 0x13,
        expanded_len: 4896,
        expand: expand::<MlDsa87>,
    },
];

// The expanded encoding is deprecated as a way to keep a key, which is not what it is used for
// here: it is compared with the one a file holds.
#[allow(deprecated)]
fn expand<P: MlDsaParams>(seed: &[u8; SEED_LEN]) -> Vec<u8> {
    ExpandedSigningKey::<P>::from_seed(&Seed::from(*seed))
        .to_expanded()
        .as_slice()
        .to_vec()
}

/// The ML-DSA level a PKCS#8 key names, read where its AlgorithmIdentifier stands: after the
/// outer SEQUENCE's header and the version.
fn mldsa_level(der: &[u8]) -> Option<&'static Level> {
    let rest = der.strip_prefix(&[0x30])?;
    let (&length, rest) = rest.split_first()?;
    // A long form says how many length bytes follow.
    let length_bytes = if length < 0x80 {
        0
    } else {
        usize::from(length & 0x7F)
    };
    let version = rest.get(length_bytes..)?.strip_prefix(&[0x02, 0x01])?;
    let algorithm = version.get(1..)?.strip_prefix(&MLDSA_ALGORITHM)?;
    let oid = *algorithm.first()?;
    LEVELS.iter().find(|level| level.oid == oid)
}

/// A DER tag with a length in two bytes.
fn long_header(tag: u8, length: u16) -> [u8; 4] {
    let [high, low] = length.to_be_bytes();
    [tag, 0x82, high, low]
}

impl Level {
    /// Version 1 and the AlgorithmIdentifier, which every form starts with inside its SEQUENCE.
    fn version_and_algorithm(&self) -> Vec<u8> {
        let mut out = vec![0x02, 0x01, 0x00];
        out.extend_from_slice(&MLDSA_ALGORITHM);
        out.push(self.oid);
        out
    }

    /// Everything before the seed in the seed-only form, the privateKey holding `[0] seed`.
    fn seed_only_head(&self) -> Vec<u8> {
        let mut out = vec![0x30, 0x34];
        out.extend(self.version_and_algorithm());
        out.extend_from_slice(&[0x04, 0x22, 0x80, 0x20]);
        out
    }

    /// Everything before the seed in the form with both, the privateKey holding
    /// `SEQUENCE { OCTET STRING seed, OCTET STRING expandedKey }`.
    fn both_head(&self) -> Vec<u8> {
        let mut out = long_header(0x30, self.expanded_len + 62).to_vec();
        out.extend(self.version_and_algorithm());
        out.extend(long_header(0x04, self.expanded_len + 42));
        out.extend(long_header(0x30, self.expanded_len + 38));
        out.extend_from_slice(&[0x04, 0x20]);
        out
    }

    /// Everything before the expanded key in the form that holds it alone.
    fn expanded_head(&self) -> Vec<u8> {
        let mut out = long_header(0x30, self.expanded_len + 24).to_vec();
        out.extend(self.version_and_algorithm());
        out.extend(long_header(0x04, self.expanded_len + 4));
        out.extend(long_header(0x04, self.expanded_len));
        out
    }

    /// [`read_passkey_key`] for a key that names this level. Each form has one DER encoding, so
    /// each is matched whole.
    fn read(&self, der: &[u8]) -> PasskeyKeyRead {
        if let Some(seed) = der.strip_prefix(self.seed_only_head().as_slice()) {
            return match <&[u8; SEED_LEN]>::try_from(seed) {
                Ok(seed) => self.kept(seed),
                Err(_) => PasskeyKeyRead::Damaged,
            };
        }
        if let Some(rest) = der.strip_prefix(self.both_head().as_slice()) {
            let expanded = rest
                .split_first_chunk::<SEED_LEN>()
                .and_then(|(seed, rest)| {
                    let expanded = rest.strip_prefix(&long_header(0x04, self.expanded_len))?;
                    Some((seed, expanded))
                });
            return match expanded {
                Some((seed, expanded)) if (self.expand)(seed) == expanded => self.kept(seed),
                _ => PasskeyKeyRead::Damaged,
            };
        }
        match der.strip_prefix(self.expanded_head().as_slice()) {
            Some(expanded) if expanded.len() == usize::from(self.expanded_len) => {
                PasskeyKeyRead::NoSeed
            }
            _ => PasskeyKeyRead::Damaged,
        }
    }

    fn kept(&self, seed: &[u8; SEED_LEN]) -> PasskeyKeyRead {
        let mut der = self.seed_only_head();
        der.extend_from_slice(seed);
        PasskeyKeyRead::Kept {
            der,
            algorithm: self.cose,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED_44: &[u8] = include_bytes!("../tests/fixtures/passkeys/mldsa44-seed.der");
    const BOTH_44: &[u8] = include_bytes!("../tests/fixtures/passkeys/mldsa44-both.der");
    const EXPANDED_44: &[u8] = include_bytes!("../tests/fixtures/passkeys/mldsa44-expanded.der");
    const SEED_65: &[u8] = include_bytes!("../tests/fixtures/passkeys/mldsa65-seed.der");
    const BOTH_65: &[u8] = include_bytes!("../tests/fixtures/passkeys/mldsa65-both.der");
    const EXPANDED_65: &[u8] = include_bytes!("../tests/fixtures/passkeys/mldsa65-expanded.der");
    const SEED_87: &[u8] = include_bytes!("../tests/fixtures/passkeys/mldsa87-seed.der");
    const BOTH_87: &[u8] = include_bytes!("../tests/fixtures/passkeys/mldsa87-both.der");
    const EXPANDED_87: &[u8] = include_bytes!("../tests/fixtures/passkeys/mldsa87-expanded.der");

    // PKCS#8 of a P-256 key: the fixed prefix every such key starts with, then a zeroed body.
    fn p256_pkcs8() -> Vec<u8> {
        let mut der = vec![
            0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE,
            0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07,
        ];
        der.extend_from_slice(&[0; 100]);
        der
    }

    #[test]
    fn base64_in_either_alphabet() {
        assert_eq!(decode_base64_any("+/8="), Some(vec![0xFB, 0xFF]));
        assert_eq!(decode_base64_any("-_8"), Some(vec![0xFB, 0xFF]));
        assert_eq!(decode_base64_any(" AQID "), Some(vec![1, 2, 3]));
        assert_eq!(decode_base64_any("!!"), None);
        assert_eq!(encode_base64url(&[0xFB, 0xFF]), "-_8");
        assert_eq!(encode_base64(&[0xFB, 0xFF]), "+/8=");
    }

    #[test]
    fn pem_is_unwrapped() {
        let pem = "-----BEGIN PRIVATE KEY-----\nAQID\nBAUG\n-----END PRIVATE KEY-----\n";
        assert_eq!(pem_to_der(pem), Some(vec![1, 2, 3, 4, 5, 6]));
        assert_eq!(pem_to_der("no pem here"), None);
        assert_eq!(pem_to_der("-----BEGIN X-----\n!!\n-----END X-----"), None);
    }

    #[test]
    fn the_algorithm_is_read_from_the_key() {
        assert_eq!(cose_algorithm_of_pkcs8(&p256_pkcs8()), Some(COSE_ES256));
        let mut ed = vec![
            0x30, 0x2E, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70,
        ];
        ed.extend_from_slice(&[0; 40]);
        assert_eq!(cose_algorithm_of_pkcs8(&ed), Some(-8));
        let mut rsa = vec![
            0x30, 0x82, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48,
            0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00,
        ];
        rsa.extend_from_slice(&[0; 40]);
        assert_eq!(cose_algorithm_of_pkcs8(&rsa), Some(-257));
        assert_eq!(cose_algorithm_of_pkcs8(b"not der"), None);
        assert_eq!(cose_algorithm_of_pkcs8(&[]), None);
        assert_eq!(
            cose_algorithm_of_pkcs8(&[0x30, 0x03, 0x01, 0x02, 0x03]),
            None
        );
    }

    type Level = (i32, &'static [u8], &'static [u8], &'static [u8]);

    /// Each level's COSE number with its keys: seed only, both, expanded only.
    const MLDSA: [Level; 3] = [
        (COSE_ML_DSA_44, SEED_44, BOTH_44, EXPANDED_44),
        (COSE_ML_DSA_65, SEED_65, BOTH_65, EXPANDED_65),
        (COSE_ML_DSA_87, SEED_87, BOTH_87, EXPANDED_87),
    ];

    #[test]
    fn es256_and_ml_dsa_are_the_passkeys_kept() {
        for cose in [-7, -48, -49, -50] {
            assert!(is_supported_passkey(cose), "{cose}");
        }
        for cose in [-8, -257, -47, -51, 0] {
            assert!(!is_supported_passkey(cose), "{cose}");
        }
    }

    #[test]
    fn an_ml_dsa_key_names_its_level_in_every_form() {
        for (cose, seed, both, expanded) in MLDSA {
            for der in [seed, both, expanded] {
                assert_eq!(cose_algorithm_of_pkcs8(der), Some(cose));
            }
        }
    }

    #[test]
    fn an_ml_dsa_key_is_kept_as_its_seed() {
        for (cose, seed, both, _) in MLDSA {
            assert_eq!(seed.len(), 54);
            let kept = PasskeyKeyRead::Kept {
                der: seed.to_vec(),
                algorithm: cose,
            };
            assert_eq!(read_passkey_key(seed), kept, "{cose} seed");
            // The expanded key OpenSSL derived is the one derived here.
            assert_eq!(read_passkey_key(both), kept, "{cose} both");
        }
    }

    #[test]
    fn an_expanded_ml_dsa_key_has_no_seed_to_keep() {
        for (cose, _, _, expanded) in MLDSA {
            assert_eq!(read_passkey_key(expanded), PasskeyKeyRead::NoSeed, "{cose}");
        }
    }

    #[test]
    fn halves_that_do_not_agree_are_damaged() {
        for (cose, _, both, _) in MLDSA {
            // The last byte is in the expanded key.
            let mut other = both.to_vec();
            *other.last_mut().expect("bytes") ^= 1;
            assert_eq!(read_passkey_key(&other), PasskeyKeyRead::Damaged, "{cose}");
            // The first byte of the seed, which follows the head.
            let mut other = both.to_vec();
            let at = other.len() - usize::from(expanded_len(cose)) - 4 - SEED_LEN;
            other[at] ^= 1;
            assert_eq!(read_passkey_key(&other), PasskeyKeyRead::Damaged, "{cose}");
        }
    }

    fn expanded_len(cose: i32) -> u16 {
        LEVELS
            .iter()
            .find(|level| level.cose == cose)
            .expect("level")
            .expanded_len
    }

    #[test]
    fn a_cut_or_longer_ml_dsa_key_is_damaged() {
        for (_, seed, both, expanded) in MLDSA {
            for der in [seed, both, expanded] {
                assert_eq!(
                    read_passkey_key(&der[..der.len() - 1]),
                    PasskeyKeyRead::Damaged
                );
                let mut longer = der.to_vec();
                longer.push(0);
                assert_eq!(read_passkey_key(&longer), PasskeyKeyRead::Damaged);
            }
        }
    }

    #[test]
    fn other_keys_are_read_as_before() {
        let der = p256_pkcs8();
        assert_eq!(
            read_passkey_key(&der),
            PasskeyKeyRead::Kept {
                der: der.clone(),
                algorithm: COSE_ES256
            }
        );
        let mut ed = vec![
            0x30, 0x2E, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70,
        ];
        ed.extend_from_slice(&[0; 40]);
        assert_eq!(read_passkey_key(&ed), PasskeyKeyRead::Unsupported);
        assert_eq!(read_passkey_key(b"not der"), PasskeyKeyRead::Damaged);
        assert_eq!(read_passkey_key(&[]), PasskeyKeyRead::Damaged);
    }
}

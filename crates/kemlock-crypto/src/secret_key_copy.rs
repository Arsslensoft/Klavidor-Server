//! The copy of the Secret Key the server keeps for the person's other devices
//! (`docs/crypto.md`, "The copy for the person's other devices").
//!
//! ```text
//! child key = HKDF(ikm = user key, salt = absent, info = "kemlock/v1/secret-key", L = 32)
//! aad       = "kemlock/v1/secret-key" ‖ account id (16) ‖ u32be(key version)
//! sealed    = AES-256-GCM(child key, nonce, Secret Key (32), aad)                (60 bytes)
//! ```
//!
//! Only a device that opened the account holds the user key, so the server can't read the copy or
//! make one.

use zeroize::Zeroizing;

use crate::{
    Error, aead,
    backend::{Active, Backend},
    keys::{RootKey, SecretKey},
    sk2::{ClientSecretKeyV2, SECRET_KEY_LEN},
};

/// The label of the user key's child that seals the copy, and of the copy's AAD.
pub const LABEL: &str = "kemlock/v1/secret-key";

/// The length of a sealed copy: nonce, 32 key bytes, tag.
pub const SEALED_LEN: usize = SECRET_KEY_LEN + aead::OVERHEAD;

/// The additional data the copy binds: the account and the key version.
pub fn aad(account_id: &[u8; 16], key_version: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(LABEL.len() + 20);
    out.extend_from_slice(LABEL.as_bytes());
    out.extend_from_slice(account_id);
    out.extend_from_slice(&key_version.to_be_bytes());
    out
}

/// The key the copy is sealed under: a child of the account's user key.
pub fn child_key(root: &RootKey) -> Result<SecretKey, Error> {
    child_key_in::<Active>(root)
}

pub(crate) fn child_key_in<B: Backend>(root: &RootKey) -> Result<SecretKey, Error> {
    root.user_key_in::<B>()?.child_in::<B>(LABEL)
}

/// Seals the Secret Key for the account whose root key is `root`: `nonce(12) ‖ ciphertext(32) ‖
/// tag(16)`.
pub fn seal(
    root: &RootKey,
    secret_key: &ClientSecretKeyV2,
    account_id: &[u8; 16],
    key_version: u32,
) -> Result<Vec<u8>, Error> {
    seal_in::<Active>(root, secret_key, account_id, key_version)
}

pub(crate) fn seal_in<B: Backend>(
    root: &RootKey,
    secret_key: &ClientSecretKeyV2,
    account_id: &[u8; 16],
    key_version: u32,
) -> Result<Vec<u8>, Error> {
    let key = child_key_in::<B>(root)?;
    aead::seal::<B>(
        key.as_bytes(),
        &aad(account_id, key_version),
        secret_key.as_bytes(),
    )
}

/// Opens a sealed copy. Fails for another account, key version or root key, and for any altered
/// byte.
pub fn open(
    root: &RootKey,
    sealed: &[u8],
    account_id: &[u8; 16],
    key_version: u32,
) -> Result<ClientSecretKeyV2, Error> {
    open_in::<Active>(root, sealed, account_id, key_version)
}

pub(crate) fn open_in<B: Backend>(
    root: &RootKey,
    sealed: &[u8],
    account_id: &[u8; 16],
    key_version: u32,
) -> Result<ClientSecretKeyV2, Error> {
    if sealed.len() != SEALED_LEN {
        return Err(Error::invalid());
    }
    let key = child_key_in::<B>(root)?;
    let plain = aead::open::<B>(key.as_bytes(), &aad(account_id, key_version), sealed)?;
    let mut bytes = Zeroizing::new([0u8; SECRET_KEY_LEN]);
    if plain.len() != bytes.len() {
        return Err(Error::invalid());
    }
    bytes.copy_from_slice(&plain);
    Ok(ClientSecretKeyV2::from_bytes(&bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACCOUNT: [u8; 16] = [3; 16];

    fn root() -> RootKey {
        RootKey::from_bytes(&[7; 64])
    }

    fn secret_key() -> ClientSecretKeyV2 {
        ClientSecretKeyV2::from_bytes(&[0x2a; SECRET_KEY_LEN])
    }

    #[test]
    fn round_trips_on_every_backend() {
        for_backends!(B => {
            let sealed = seal_in::<B>(&root(), &secret_key(), &ACCOUNT, 1).expect("seal");
            assert_eq!(sealed.len(), SEALED_LEN);
            let opened = open_in::<B>(&root(), &sealed, &ACCOUNT, 1).expect("open");
            assert_eq!(opened.as_bytes(), secret_key().as_bytes(), "{}", B::NAME);
        });
    }

    #[test]
    fn the_key_and_aad_are_the_documented_bytes() {
        for_backends!(B => {
            let user = root().user_key_in::<B>().expect("user key");
            let mut expected = [0u8; 32];
            B::hkdf_sha256(user.as_bytes(), None, b"kemlock/v1/secret-key", &mut expected)
                .expect("hkdf");
            assert_eq!(child_key_in::<B>(&root()).expect("child").as_bytes(), &expected);
        });
        let mut expected = b"kemlock/v1/secret-key".to_vec();
        expected.extend_from_slice(&ACCOUNT);
        expected.extend_from_slice(&[0, 0, 0, 2]);
        assert_eq!(aad(&ACCOUNT, 2), expected);
    }

    #[test]
    fn another_root_account_version_or_byte_fails() {
        for_backends!(B => {
            let sealed = seal_in::<B>(&root(), &secret_key(), &ACCOUNT, 1).expect("seal");
            let other = RootKey::from_bytes(&[8; 64]);
            assert!(open_in::<B>(&other, &sealed, &ACCOUNT, 1).is_err());
            assert!(open_in::<B>(&root(), &sealed, &[4; 16], 1).is_err());
            assert!(open_in::<B>(&root(), &sealed, &ACCOUNT, 2).is_err());
            let mut altered = sealed.clone();
            altered[20] ^= 1;
            assert!(open_in::<B>(&root(), &altered, &ACCOUNT, 1).is_err());
            assert!(open_in::<B>(&root(), &sealed[1..], &ACCOUNT, 1).is_err());
        });
    }
}

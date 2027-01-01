//! The signed-in account's key material, as the server holds it: what a new browser needs to
//! unlock the vault once it has the password.

use crate::error::AppError;
use crate::ports::{FirstCopy, UserRepo};
use crate::register::check_secret_key_copy;
use kemlock_domain::{KdfParams, SecretKeyCopy, User, UserId};

/// Everything the server keeps for the account's keys. Every value is ciphertext or public: the
/// root key is wrapped under the master key and the OPAQUE export key, the private keys under the
/// user key, and the bundle holds only public keys. An account made by single sign-on has no
/// keys until a device enrols them (the use case answers not-found until then, a 404); once
/// enrolled it has no password, so its `wrapped_root_key` is empty: its devices open the vault
/// with a trusted-device copy, a passkey's PRF wrap or an approval.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountKeysView {
    pub key_version: u32,
    pub kdf: KdfParams,
    pub wrapped_root_key: Vec<u8>,
    pub public_bundle: Vec<u8>,
    pub bundle_signature: Vec<u8>,
    pub sealed_private_keys: Vec<u8>,
    /// The client's sealed copy of the Secret Key, when one is stored for this key version.
    pub sealed_secret_key: Option<Vec<u8>>,
    /// The protocol and OPRF epoch of the account's password record, when it has one: a device
    /// that signed in with others learns that the wrap belongs to a newer record.
    pub password_record: Option<(u8, u32)>,
}

#[derive(Debug)]
pub struct AccountKeys<U> {
    pub users: U,
}

impl<U: UserRepo> AccountKeys<U> {
    /// The account's keys; `NotFound` for an account that has none yet (an SSO account whose device
    /// has not made its keys).
    pub async fn execute(&self, user: UserId) -> Result<AccountKeysView, AppError> {
        let account = self
            .users
            .by_id(user)
            .await?
            .ok_or(AppError::Unauthorized)?;
        if account.public_bundle.is_empty() {
            return Err(AppError::NotFound);
        }
        let sealed_secret_key = self.secret_key_copy(&account).await?;
        let password_record = match &account.opaque_record {
            Some(_) => {
                let resilience = self.users.resilience(user).await?;
                Some((
                    resilience.auth_protocol_version.max(1),
                    resilience.opaque_epoch,
                ))
            }
            None => None,
        };
        Ok(AccountKeysView {
            sealed_secret_key,
            password_record,
            key_version: account.key_version,
            kdf: account.kdf,
            wrapped_root_key: account.wrapped_root_key,
            public_bundle: account.public_bundle,
            bundle_signature: account.bundle_signature,
            sealed_private_keys: account.sealed_private_keys,
        })
    }

    /// The stored copy of the Secret Key, only for the account's current key version: one sealed
    /// for another opens with nothing.
    async fn secret_key_copy(&self, account: &User) -> Result<Option<Vec<u8>>, AppError> {
        Ok(self
            .users
            .sealed_secret_key(account.id)
            .await?
            .filter(|copy| copy.key_version == account.key_version)
            .map(|copy| copy.sealed))
    }

    /// Checks a copy to be stored on its own, and says whether it replaces another: that takes the
    /// owner's proof, the first copy does not. Nothing is written.
    pub async fn check_secret_key(
        &self,
        user: UserId,
        sealed: &[u8],
        key_version: u32,
    ) -> Result<bool, AppError> {
        let account = self
            .users
            .by_id(user)
            .await?
            .ok_or(AppError::Unauthorized)?;
        check_secret_key_copy(sealed)?;
        if account.public_bundle.is_empty() {
            return Err(AppError::NotFound);
        }
        if key_version != account.key_version {
            return Err(AppError::StaleKeyVersion {
                current: account.key_version,
            });
        }
        // An account with a password takes its Secret Key into the password's records, or the key
        // would be stored and protect nothing.
        if account.opaque_record.is_some()
            && self.users.resilience(user).await?.secret_key_version == 0
        {
            return Err(AppError::Invalid(
                "an account with a password gets its Secret Key with PUT /account/password",
            ));
        }
        Ok(self
            .secret_key_copy(&account)
            .await?
            .is_some_and(|held| held != sealed))
    }

    /// Stores a copy [`AccountKeys::check_secret_key`] passed as a first one, unless another was
    /// stored since: that one stays.
    pub async fn put_first_secret_key(
        &self,
        user: UserId,
        sealed: Vec<u8>,
        key_version: u32,
    ) -> Result<FirstCopy, AppError> {
        let copy = SecretKeyCopy {
            sealed,
            key_version,
        };
        Ok(self.users.set_first_sealed_secret_key(user, &copy).await?)
    }

    /// Replaces the copy, after the owner's proof.
    pub async fn put_secret_key(
        &self,
        user: UserId,
        sealed: Vec<u8>,
        key_version: u32,
    ) -> Result<(), AppError> {
        self.users
            .set_sealed_secret_key(
                user,
                &SecretKeyCopy {
                    sealed,
                    key_version,
                },
            )
            .await?;
        Ok(())
    }
}

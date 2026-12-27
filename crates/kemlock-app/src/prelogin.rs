//! Prelogin: the KDF settings and salt a client needs before it can make its master key.
//!
//! An unknown email gets settings and a salt derived from an HMAC of the email under a server
//! secret, so the answer is the same every time and looks like a real account's (docs/crypto.md,
//! "Master key"). An unknown account can't be told from a known one by asking.
//!
//! That goes for the versions too: every email is told the same Secret Key version (none), the same
//! protocol (`opaque1`) and the active OPRF epoch. With `opaque1` the server takes the account's own
//! epoch inside the exchange.

use crate::error::AppError;
use crate::platform::Hasher;
use crate::ports::UserRepo;
use kemlock_domain::{Email, KdfParams};

const FAKE_SALT_LABEL: &[u8] = b"kemlock/v1/prelogin-salt";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreloginInfo {
    pub kdf: KdfParams,
    pub secret_key_version: u8,
    pub opaque_epoch: u32,
    pub auth_protocol_version: u8,
}

#[derive(Debug)]
pub struct Prelogin<U, H> {
    pub users: U,
    pub hasher: H,
    /// A server secret for fake salts, derived from `server.key`.
    pub secret: [u8; 32],
}

impl<U: UserRepo, H: Hasher> Prelogin<U, H> {
    pub async fn execute(&self, email: &str) -> Result<KdfParams, AppError> {
        Ok(self.execute_full(email, 1).await?.kdf)
    }

    /// The account's KDF settings, or stable fake ones, beside versions that are the same for every
    /// email: no Secret Key, `opaque1` and the active epoch. Whether an account has a Secret Key is
    /// told only to its own signed-in sessions; a client decides for itself what to derive.
    pub async fn execute_full(
        &self,
        email: &str,
        active_epoch: u32,
    ) -> Result<PreloginInfo, AppError> {
        if email.len() > Email::MAX_LEN * 2 {
            return Err(AppError::Invalid("the email is too long"));
        }
        let mut kdf = None;
        if let Ok(parsed) = Email::parse(email)
            && let Some(user) = self.users.by_email(&parsed).await?
        {
            kdf = Some(user.kdf);
        }
        Ok(PreloginInfo {
            kdf: kdf.unwrap_or_else(|| self.fake(email)),
            secret_key_version: 0,
            opaque_epoch: active_epoch.max(1),
            auth_protocol_version: 1,
        })
    }

    /// Settings for an email with no account (or none that parses): the defaults and a salt that
    /// depends only on the email and the server secret.
    pub fn fake(&self, email: &str) -> KdfParams {
        let normalised = email.trim().to_lowercase();
        let mut data = Vec::with_capacity(FAKE_SALT_LABEL.len() + normalised.len());
        data.extend_from_slice(FAKE_SALT_LABEL);
        data.extend_from_slice(normalised.as_bytes());
        let mac = self.hasher.hmac_sha256(&self.secret, &data);
        let mut salt = [0u8; KdfParams::SALT_LEN];
        salt.copy_from_slice(&mac[..KdfParams::SALT_LEN]);
        KdfParams::new_account(salt)
    }
}

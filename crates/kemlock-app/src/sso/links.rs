//! The single sign-on links of an account: listed, and removed with the sessions they started.
//! The account page and the admin console both go through here.

use super::model::{RemovedIdentity, SsoIdentity};
use super::ports::SsoIdentityRepo;
use crate::b64url;
use crate::error::AppError;
use crate::ports::{DeviceRepo, TokenRepo};
use kemlock_crypto::hash;
use kemlock_domain::UserId;
use time::OffsetDateTime;

/// One link as shown to the account's owner or an admin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignInLink {
    /// What names the link in the routes.
    pub id: String,
    /// The provider's host.
    pub provider: String,
    /// The address the provider gave at the last sign-in.
    pub email: String,
    pub linked_at: OffsetDateTime,
    pub last_sign_in_at: OffsetDateTime,
}

/// One removed link, which the owner may allow again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemovedLink {
    /// What names it in the routes: the id the link had.
    pub id: String,
    /// The provider's host.
    pub provider: String,
    pub email: String,
    pub removed_at: OffsetDateTime,
}

/// A stable name for the link of `subject` at `issuer`.
pub fn link_id(issuer: &str, subject: &str) -> String {
    let mut named = Vec::with_capacity(issuer.len() + subject.len() + 1);
    named.extend_from_slice(issuer.as_bytes());
    named.push(0);
    named.extend_from_slice(subject.as_bytes());
    b64url::encode(&hash::sha256(&named)[..16])
}

/// The host of an issuer address, for people.
pub fn provider_of(issuer: &str) -> String {
    let rest = issuer.split_once("://").map_or(issuer, |(_, rest)| rest);
    rest.split('/').next().unwrap_or(rest).to_owned()
}

#[derive(Debug)]
pub struct SignInLinks<R, D, T> {
    pub repos: R,
    pub devices: D,
    pub tokens: T,
}

impl<R: SsoIdentityRepo, D: DeviceRepo, T: TokenRepo> SignInLinks<R, D, T> {
    pub async fn list(&self, user: UserId) -> Result<Vec<SignInLink>, AppError> {
        Ok(self
            .repos
            .identities_of(user)
            .await?
            .into_iter()
            .map(|identity| SignInLink {
                id: link_id(&identity.issuer, &identity.subject),
                provider: provider_of(&identity.issuer),
                email: identity.email,
                linked_at: identity.linked_at,
                last_sign_in_at: identity.last_login_at,
            })
            .collect())
    }

    /// The account's link named `id`; `NotFound` when it has none. Asked before a one-time proof
    /// is spent on removing it.
    pub async fn find(&self, user: UserId, id: &str) -> Result<SsoIdentity, AppError> {
        self.repos
            .identities_of(user)
            .await?
            .into_iter()
            .find(|identity| link_id(&identity.issuer, &identity.subject) == id)
            .ok_or(AppError::NotFound)
    }

    /// The links the account removed and hasn't allowed again.
    pub async fn removed(&self, user: UserId) -> Result<Vec<RemovedLink>, AppError> {
        Ok(self
            .repos
            .removed_identities(user)
            .await?
            .into_iter()
            .map(|identity| RemovedLink {
                id: link_id(&identity.issuer, &identity.subject),
                provider: provider_of(&identity.issuer),
                email: identity.email,
                removed_at: identity.removed_at,
            })
            .collect())
    }

    /// The removed link named `id`; `NotFound` when the account has none.
    pub async fn find_removed(&self, user: UserId, id: &str) -> Result<RemovedIdentity, AppError> {
        self.repos
            .removed_identities(user)
            .await?
            .into_iter()
            .find(|identity| link_id(&identity.issuer, &identity.subject) == id)
            .ok_or(AppError::NotFound)
    }

    /// Lets the removed link be made again, at the next sign-in with it.
    pub async fn allow_again(&self, user: UserId, id: &str) -> Result<(), AppError> {
        let identity = self.find_removed(user, id).await?;
        if !self
            .repos
            .allow_identity_again(user, &identity.issuer, &identity.subject)
            .await?
        {
            return Err(AppError::NotFound);
        }
        Ok(())
    }

    /// Removes the link and signs out the devices it signed in. `LastWayIn` when the account has
    /// no other way in. The link isn't made again until the account allows it.
    pub async fn remove(&self, user: UserId, id: &str, at: OffsetDateTime) -> Result<(), AppError> {
        let identity = self.find(user, id).await?;
        let started = self
            .repos
            .remove_identity(user, &identity.issuer, &identity.subject, at)
            .await?;
        for device in self.devices.list(user).await? {
            if !started.contains(&device.id) {
                continue;
            }
            self.tokens.revoke_device(device.id).await?;
            if let Some(key) = device.dpop_jkt.as_deref() {
                self.devices.clear_key(device.id, key).await?;
            }
        }
        Ok(())
    }
}

//! Look an account up by email before inviting it. An admin's app needs the account's id and
//! public-key bundle to build the chain's `invite` record, and to show the fingerprint it will
//! compare at confirmation.

use super::error::SpacesError;
use super::ports::SpaceRepo;
use super::support::{load_state_for, record};
use crate::authenticate::Actor;
use crate::ports::{Clock, EventLog, UserRepo};
use kemlock_domain::spaces::SpaceError;
use kemlock_domain::{Email, SpaceId, UserId};

#[derive(Debug)]
pub struct LookupAccount<R, U, V, C> {
    pub spaces: R,
    pub users: U,
    pub events: V,
    pub clock: C,
}

/// An account an admin may invite: its id and its public-key bundle, which is public.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountLookup {
    pub account: UserId,
    pub public_bundle: Vec<u8>,
    pub bundle_signature: Vec<u8>,
    pub key_version: u32,
}

impl<R: SpaceRepo, U: UserRepo, V: EventLog, C: Clock> LookupAccount<R, U, V, C> {
    /// The account with this email, for a confirmed Owner, Admin or Custom member with Manage
    /// users of the space (the space may have a chain: this only reads). `None` when there is no
    /// such account, or it has no keys yet. The caller's right is checked first, so only those
    /// who may invite learn whether an email has an account.
    ///
    /// Any account can make a space and so may invite, which makes this answer the same for
    /// everyone. Each lookup is therefore in the event log, with the account found and never the
    /// address asked about, so that an administrator sees who tries addresses.
    pub async fn execute(
        &self,
        actor: &Actor,
        space: SpaceId,
        email: &str,
    ) -> Result<Option<AccountLookup>, SpacesError> {
        let state = load_state_for(&self.spaces, space, actor.user).await?;
        state.authorize_manage_users(actor.user)?;
        let email = Email::parse(email)
            .map_err(|_| SpacesError::Rule(SpaceError::Invalid("not an email address")))?;
        let found = self
            .users
            .by_email(&email)
            .await?
            .filter(|user| !user.public_bundle.is_empty())
            .map(|user| AccountLookup {
                account: user.id,
                public_bundle: user.public_bundle,
                bundle_signature: user.bundle_signature,
                key_version: user.key_version,
            });
        let target = found
            .as_ref()
            .map_or_else(|| space.to_string(), |f| format!("{space}/{}", f.account));
        record(
            &self.events,
            actor,
            "space.member.lookup",
            target,
            self.clock.now(),
        )
        .await;
        Ok(found)
    }
}

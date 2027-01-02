//! Deleting a space for good: one of its Owners' own choice, or a server admin's. The rows go in
//! one transaction ([`SpaceRemoval`]), which also queues the erasure for every server that keeps a
//! copy of the space and the files for deletion. Some of the files are deleted at once; the rest,
//! and any that fail, stay queued for the file job.

use super::error::SpacesError;
use super::ports::SpaceRepo;
use super::support::{load_state_for, record};
use crate::authenticate::Actor;
use crate::notices::BoxFuture;
use crate::ports::{Clock, EventLog, StoreError};
use crate::privacy::{DELETED_AT_ONCE, ErasureFiles};
use kemlock_domain::spaces::{MemberState, SpaceError, SpaceRole};
use kemlock_domain::{BlobId, SpaceId, UserId};
use std::collections::BTreeSet;

/// What deleting a space removed: who must be told, and the files that now have no row.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeletedSpace {
    /// Every member the space had who was not revoked, the invited included.
    pub members: BTreeSet<UserId>,
    pub blobs: Vec<BlobId>,
}

/// The removal of a space as a store does it, in one transaction.
pub trait SpaceRemoval: Send + Sync {
    /// Removes `space` and everything of it, and queues its erasure for the servers that keep a
    /// copy. `NotFound` when there is no such space. With `as_owner`, only while that account is a
    /// confirmed Owner (on a chained space, by what the chain says), read in the same
    /// transaction; otherwise `Backend` with [`NOT_AN_OWNER`](super::NOT_AN_OWNER). Refused, in
    /// that transaction too, when the space is federated and another server is its home
    /// (`Backend` with [`HOME_ELSEWHERE`](super::HOME_ELSEWHERE)) or a change of its home waits
    /// for a server admin ([`HOME_UNSETTLED`](super::HOME_UNSETTLED)).
    fn remove_space(
        &self,
        space: SpaceId,
        as_owner: Option<UserId>,
    ) -> impl Future<Output = Result<DeletedSpace, StoreError>> + Send;
}

#[derive(Debug)]
pub struct DeleteSpace<R, F, V, C> {
    pub spaces: R,
    pub files: F,
    pub events: V,
    pub clock: C,
}

impl<R, F, V, C> DeleteSpace<R, F, V, C>
where
    R: SpaceRepo + SpaceRemoval,
    F: ErasureFiles,
    V: EventLog,
    C: Clock,
{
    /// Whether `actor` may delete `space`: `NotFound` for someone outside it (a revoked member
    /// included), forbidden for a member who is no confirmed Owner. A space whose keys wait for
    /// replacement, or one with a chain, is deleted like any other. Ask this before a proof is
    /// spent; [`execute`](Self::execute) checks again in the transaction that deletes.
    pub async fn may_delete(&self, actor: &Actor, space: SpaceId) -> Result<(), SpacesError> {
        let state = load_state_for(&self.spaces, space, actor.user).await?;
        let member = state
            .member(actor.user)
            .filter(|m| m.state != MemberState::Revoked)
            .ok_or(SpacesError::NotFound)?;
        let refused = SpacesError::Rule(SpaceError::Forbidden(super::ports::NOT_AN_OWNER));
        if !member.is_confirmed() || member.role != SpaceRole::Owner {
            return Err(refused);
        }
        let chained = self.spaces.chain_confirmed_members(space).await?;
        if chained.is_some_and(|confirmed| !confirmed.contains(&actor.user)) {
            return Err(refused);
        }
        Ok(())
    }

    /// Deletes `space` for everyone, on its Owner's word, and records `space.delete`. Answers who
    /// must be told.
    pub async fn execute(
        &self,
        actor: &Actor,
        space: SpaceId,
    ) -> Result<BTreeSet<UserId>, SpacesError> {
        self.may_delete(actor, space).await?;
        let members = self.remove(space, Some(actor.user)).await?;
        record(
            &self.events,
            actor,
            "space.delete",
            space.to_string(),
            self.clock.now(),
        )
        .await;
        Ok(members)
    }

    async fn remove(
        &self,
        space: SpaceId,
        as_owner: Option<UserId>,
    ) -> Result<BTreeSet<UserId>, SpacesError> {
        let removed = self.spaces.remove_space(space, as_owner).await?;
        for blob in removed.blobs.iter().take(DELETED_AT_ONCE) {
            if let Err(e) = self.files.delete_blob(*blob).await {
                tracing::warn!(error = %e, "couldn't delete a file of a deleted space");
            }
        }
        Ok(removed.members)
    }
}

/// Deletes any space, for the admin console, which holds this without knowing the store. Object
/// safe; [`DeleteSpace`] implements it. Recording the action is the caller's
/// ([`AdminSpaces::delete`](crate::admin::AdminSpaces::delete)).
pub trait SpaceErasure: Send + Sync {
    /// Deletes `space`, whoever owns it, and answers who must be told.
    fn erase(&self, space: SpaceId) -> BoxFuture<'_, Result<BTreeSet<UserId>, SpacesError>>;
}

impl<R, F, V, C> SpaceErasure for DeleteSpace<R, F, V, C>
where
    R: SpaceRepo + SpaceRemoval,
    F: ErasureFiles,
    V: EventLog,
    C: Clock,
{
    fn erase(&self, space: SpaceId) -> BoxFuture<'_, Result<BTreeSet<UserId>, SpacesError>> {
        Box::pin(self.remove(space, None))
    }
}

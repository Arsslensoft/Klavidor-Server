//! The owner's view of their Sends: list, read one, delete one.
//!
//! Deleting is allowed even where a policy forbids making Sends ("you may only delete an existing
//! Send").

use super::ports::SendRepo;
use super::{SendsError, own_send, record};
use crate::authenticate::Actor;
use crate::files::{BlobError, BlobStore};
use crate::ports::{Clock, EventLog};
use kemlock_domain::sends::{SendId, SendRecord};

/// The most Sends one page of the list holds.
pub const MAX_SEND_PAGE: u32 = 100;

/// About the most one page weighs as the route answers it: past this it holds one Send only.
pub const MAX_SEND_PAGE_BYTES: usize = 4 * 1024 * 1024;

/// How many Sends are read from the store at a time.
pub const SEND_READ_BATCH: usize = 16;

/// One page of the list, and where the next one starts when Sends follow it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SendPage {
    pub sends: Vec<SendRecord>,
    pub next: Option<SendId>,
}

/// About what a Send weighs in an answer: its sealed parts in base64, and the JSON around them.
fn answer_size(send: &SendRecord) -> usize {
    (send.meta.len() + send.sealed_key.len() + send.payload.len()) / 3 * 4 + 512
}

#[derive(Debug)]
pub struct ListSends<S> {
    pub sends: S,
}

impl<S: SendRepo> ListSends<S> {
    /// The account's Sends, newest first, deleted-by-date ones included until the job removes them
    /// (they are closed, and the owner may still see that they were).
    pub async fn execute(&self, actor: &Actor) -> Result<Vec<SendRecord>, SendsError> {
        Ok(self.sends.sends_of(actor.user).await?)
    }

    /// The same list as ids only, to be read a few at a time with [`load`](ListSends::load).
    pub async fn ids(&self, actor: &Actor) -> Result<Vec<SendId>, SendsError> {
        Ok(self.sends.send_ids_of(actor.user).await?)
    }

    pub async fn load(&self, actor: &Actor, ids: &[SendId]) -> Result<Vec<SendRecord>, SendsError> {
        Ok(self.sends.sends_by_ids(actor.user, ids).await?)
    }

    /// One page in the order of the ids: at most `limit` Sends after `after` and about
    /// [`MAX_SEND_PAGE_BYTES`], and at least one while any are left.
    pub async fn page(
        &self,
        actor: &Actor,
        after: Option<SendId>,
        limit: u32,
    ) -> Result<SendPage, SendsError> {
        let limit = limit.clamp(1, MAX_SEND_PAGE) as usize;
        // One more than the page holds, to know whether any follow.
        let ids = self
            .sends
            .send_ids_after(actor.user, after, limit as u32 + 1)
            .await?;
        let mut sends: Vec<SendRecord> = Vec::new();
        let mut size = 0;
        let mut more = ids.len() > limit;
        // The last id read: the next page starts after it, even when the Sends read were gone.
        let mut read = None;
        'read: for chunk in ids[..ids.len().min(limit)].chunks(SEND_READ_BATCH) {
            for send in self.sends.sends_by_ids(actor.user, chunk).await? {
                size += answer_size(&send);
                if size > MAX_SEND_PAGE_BYTES && !sends.is_empty() {
                    more = true;
                    break 'read;
                }
                read = Some(send.id);
                sends.push(send);
            }
            read = chunk.last().copied();
        }
        let next = if more { read } else { None };
        Ok(SendPage { sends, next })
    }
}

#[derive(Debug)]
pub struct GetSend<S> {
    pub sends: S,
}

impl<S: SendRepo> GetSend<S> {
    pub async fn execute(&self, actor: &Actor, id: SendId) -> Result<SendRecord, SendsError> {
        own_send(&self.sends, actor, id).await
    }
}

#[derive(Debug)]
pub struct DeleteSend<S, B, V, C> {
    pub sends: S,
    pub blobs: B,
    pub events: V,
    pub clock: C,
}

impl<S: SendRepo, B: BlobStore, V: EventLog, C: Clock> DeleteSend<S, B, V, C> {
    /// Deletes the Send and, for a file Send, its bytes (bytes first, so a blob that can't be
    /// deleted leaves the row for a retry). The bytes are deleted once more after the row, for an
    /// upload that finished in between.
    pub async fn execute(&self, actor: &Actor, id: SendId) -> Result<(), SendsError> {
        let send = own_send(&self.sends, actor, id).await?;
        if let Some(file) = send.file {
            match self.blobs.delete(file.blob).await {
                Ok(()) | Err(BlobError::NotFound) => {}
                Err(e) => return Err(e.into()),
            }
        }
        self.sends.remove_send_for_good(id).await?;
        if let Some(file) = send.file {
            match self.blobs.delete(file.blob).await {
                Ok(()) | Err(BlobError::NotFound) => {}
                Err(e) => tracing::warn!(error = %e, "couldn't delete the file of a deleted Send"),
            }
        }
        record(&self.events, actor, "send.delete", id, self.clock.now()).await;
        Ok(())
    }
}

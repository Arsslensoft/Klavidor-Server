//! The ports the Send use cases call. `kemlock-store-sql` implements [`SendRepo`] and
//! `kemlock-blob` implements [`crate::files::BlobStore`] for the file bytes; tests use in-memory fakes.
//! Methods have names no other port has, so one store implements them all without disambiguation.

use crate::ports::StoreError;
use crate::quota::{QuotaRefusal, check};
use kemlock_domain::sends::{SendId, SendRecord};
use kemlock_domain::{BlobId, UserId};
use std::future::Future;
use time::OffsetDateTime;

/// What these Sends' files announced, in bytes: what the file Send quota counts.
pub fn file_send_bytes(sends: &[SendRecord]) -> u64 {
    sends
        .iter()
        .filter_map(|s| s.file)
        .fold(0u64, |total, file| total.saturating_add(file.size))
}

/// The `sends` table.
pub trait SendRepo: Send + Sync {
    /// Stores a new Send; `Duplicate` when the id is taken, by a Send stored now or by one that
    /// is gone (a link must never start opening another Send), `NotFound` when the owner is gone.
    fn add_send(&self, send: &SendRecord) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// Stores a new Send, as [`add_send`](SendRepo::add_send), when the bytes the owner's file Sends
    /// announced, plus this Send's file, fit `quota` (see [`check`]); otherwise stores nothing and
    /// says why. A store makes the sum and the insert one step, so two Sends made together can't
    /// each see room that only one of them may take. The provided method does them one after the
    /// other, which only a store with no concurrent callers may use.
    fn add_send_within_quota(
        &self,
        send: &SendRecord,
        quota: Option<u64>,
    ) -> impl Future<Output = Result<Result<(), QuotaRefusal>, StoreError>> + Send {
        async move {
            if let (Some(_), Some(file)) = (quota, send.file) {
                let used = self.file_send_total(send.owner).await?;
                if let Err(refusal) = check(quota, used, file.size) {
                    return Ok(Err(refusal));
                }
            }
            self.add_send(send).await?;
            Ok(Ok(()))
        }
    }

    /// [`add_send_within_quota`](SendRepo::add_send_within_quota) for a Send whose sealed key is
    /// for `key_version`: a store that can read the owner's account refuses (`StaleKeyVersion`)
    /// when that is no longer the account's, so a Send can't be made after a rotation with a key
    /// of the old root key. `None` checks nothing. Every store implements the check.
    fn add_send_within_quota_at(
        &self,
        send: &SendRecord,
        quota: Option<u64>,
        key_version: Option<u32>,
    ) -> impl Future<Output = Result<Result<(), QuotaRefusal>, StoreError>> + Send;

    fn send_by_id(
        &self,
        id: SendId,
    ) -> impl Future<Output = Result<Option<SendRecord>, StoreError>> + Send;

    /// An account's Sends, newest first.
    fn sends_of(
        &self,
        owner: UserId,
    ) -> impl Future<Output = Result<Vec<SendRecord>, StoreError>> + Send;

    /// What the owner's file Sends announced (see [`file_send_bytes`]). A store that can sum
    /// without reading every Send does; the provided method reads them all.
    fn file_send_total(
        &self,
        owner: UserId,
    ) -> impl Future<Output = Result<u64, StoreError>> + Send {
        async move { Ok(file_send_bytes(&self.sends_of(owner).await?)) }
    }

    /// The ids of an account's Sends, newest first.
    fn send_ids_of(
        &self,
        owner: UserId,
    ) -> impl Future<Output = Result<Vec<SendId>, StoreError>> + Send {
        async move { Ok(self.sends_of(owner).await?.iter().map(|s| s.id).collect()) }
    }

    /// At most `limit` ids of an account's Sends after `after`, in the order of the ids, which
    /// does not move when a Send is edited or made between two pages.
    fn send_ids_after(
        &self,
        owner: UserId,
        after: Option<SendId>,
        limit: u32,
    ) -> impl Future<Output = Result<Vec<SendId>, StoreError>> + Send {
        async move {
            let mut ids: Vec<SendId> = self.sends_of(owner).await?.iter().map(|s| s.id).collect();
            ids.sort_by_key(|id| id.0);
            ids.retain(|id| after.is_none_or(|after| id.0 > after.0));
            ids.truncate(limit as usize);
            Ok(ids)
        }
    }

    /// The owner's Sends among `ids`, in that order; one that is gone, or another's, is left out.
    fn sends_by_ids(
        &self,
        owner: UserId,
        ids: &[SendId],
    ) -> impl Future<Output = Result<Vec<SendRecord>, StoreError>> + Send {
        async move {
            let mut found = Vec::with_capacity(ids.len());
            for id in ids {
                if let Some(send) = self.send_by_id(*id).await?
                    && send.owner == owner
                {
                    found.push(send);
                }
            }
            Ok(found)
        }
    }

    /// Writes what an owner may change: the name and notes, the content of a note, the password,
    /// the view limit, the two dates and the two switches, and the revision time. Never the owner,
    /// the key, the file or the view count. `NotFound` when the Send is gone.
    fn update_send(&self, send: &SendRecord)
    -> impl Future<Output = Result<(), StoreError>> + Send;

    /// [`update_send`](SendRepo::update_send) for a change sealed for `key_version` (the account's
    /// key version the client made `meta` and the content with): a store that can read the
    /// owner's account refuses (`StaleKeyVersion`) when that is no longer the account's. `None`
    /// checks nothing. Every store implements the check.
    fn update_send_at(
        &self,
        send: &SendRecord,
        key_version: Option<u32>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// Marks a file Send's bytes, stored as `blob`, as arrived. `false` when the Send is gone,
    /// was ready already (which is how two uploads of one file are told apart) or has another
    /// file.
    fn mark_send_file_ready(
        &self,
        id: SendId,
        blob: BlobId,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// Counts one view, in one conditional statement, so two openers racing for the last view
    /// can't both win. `false` when the view limit was already used up or the Send is gone. Never
    /// moves the revision time: a view is not a change of the owner's.
    fn count_send_view(
        &self,
        id: SendId,
        at: OffsetDateTime,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// Deletes the row. A row that is already gone is not an error.
    fn remove_send(&self, id: SendId) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// [`remove_send`](Self::remove_send) for a Send its owner deleted: no other server of the
    /// vault brings it back.
    fn remove_send_for_good(
        &self,
        id: SendId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.remove_send(id)
    }

    /// Sends whose deletion date is at or before `now`, and file Sends whose bytes never arrived
    /// and that were made before `abandoned_before`. At most `limit`, oldest first.
    fn sends_to_delete(
        &self,
        now: OffsetDateTime,
        abandoned_before: OffsetDateTime,
        limit: u32,
    ) -> impl Future<Output = Result<Vec<SendRecord>, StoreError>> + Send;
}

/// What a person's space policies let them do with Sends.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SendRules {
    /// A space they belong to forbids making or editing Sends ("Remove Send"). They may still
    /// delete one.
    pub disabled: bool,
    /// A space they belong to requires Sends to show the sender's email.
    pub force_email: bool,
}

/// Looks up the [`SendRules`] of an account. The policies area implements it over the spaces and
/// their policies.
pub trait SendPolicies: Send + Sync {
    fn send_rules(
        &self,
        user: UserId,
    ) -> impl Future<Output = Result<SendRules, StoreError>> + Send;
}

/// No policies: every account may make any Send. For a server or a test without spaces.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoSendPolicies;

impl SendPolicies for NoSendPolicies {
    async fn send_rules(&self, _user: UserId) -> Result<SendRules, StoreError> {
        Ok(SendRules::default())
    }
}

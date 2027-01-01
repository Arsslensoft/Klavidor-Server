//! `ApprovalRepo` on `auth_requests`.

use crate::convert::utc;
use crate::error::StoreResult;
use crate::owner_lock::{begin_locked, lock_account_row};
use crate::store::SqlStore;
use crate::tables::auth_requests::{self, mail_str, state_str};
use kemlock_app::devices::{ApprovalRepo, MailClaim, RecentRequest};
use kemlock_app::ports::StoreError;
use kemlock_domain::UserId;
use kemlock_domain::unlock::{ApprovalId, ApprovalState, AuthRequest, request_to_drop};
use sea_orm::ActiveValue::{NotSet, Set};
use sea_orm::{
    ColumnTrait, EntityTrait, PaginatorTrait, QueryFilter, QueryOrder, TransactionTrait,
};
use time::OffsetDateTime;

impl ApprovalRepo for SqlStore {
    async fn insert_request(&self, request: &AuthRequest) -> Result<(), StoreError> {
        auth_requests::Entity::insert(auth_requests::active(request))
            .exec(self.writer())
            .await
            .store()?;
        Ok(())
    }

    /// Counts and inserts under the account's lock, in one transaction.
    async fn insert_request_within(
        &self,
        request: &AuthRequest,
        since: OffsetDateTime,
        max_recent: usize,
        claim: Option<MailClaim>,
    ) -> Result<Option<bool>, StoreError> {
        let txn = begin_locked(self, request.user).await?;
        let of_the_hour = auth_requests::Entity::find()
            .filter(auth_requests::Column::UserId.eq(request.user.0))
            .filter(auth_requests::Column::CreatedAt.gt(utc(since)));
        let recent = of_the_hour.clone().count(&txn).await.store()?;
        if usize::try_from(recent).unwrap_or(usize::MAX) >= max_recent {
            let held = of_the_hour
                .clone()
                .filter(auth_requests::Column::Mail.is_null())
                .all(&txn)
                .await
                .store()?
                .into_iter()
                .map(auth_requests::Model::into_domain)
                .collect::<Result<Vec<_>, _>>()?;
            let Some(dropped) = request_to_drop(&held, request.created_at) else {
                txn.rollback().await.store()?;
                return Ok(None);
            };
            auth_requests::Entity::delete_by_id(dropped.0)
                .exec(&txn)
                .await
                .store()?;
        }
        let mail = match claim {
            Some(claim) => {
                let sent = of_the_hour
                    .filter(auth_requests::Column::Mail.eq(mail_str(claim.mail)))
                    .count(&txn)
                    .await
                    .store()?;
                (usize::try_from(sent).unwrap_or(usize::MAX) < claim.limit)
                    .then(|| mail_str(claim.mail).to_owned())
            }
            None => None,
        };
        let mails = mail.is_some();
        let mut row = auth_requests::active(request);
        row.mail = Set(mail);
        auth_requests::Entity::insert(row)
            .exec(&txn)
            .await
            .store()?;
        txn.commit().await.store()?;
        Ok(Some(mails))
    }

    async fn request(&self, id: ApprovalId) -> Result<Option<AuthRequest>, StoreError> {
        auth_requests::Entity::find_by_id(id.0)
            .one(self.reader())
            .await
            .store()?
            .map(auth_requests::Model::into_domain)
            .transpose()
    }

    async fn pending_requests(
        &self,
        user: UserId,
        now: OffsetDateTime,
    ) -> Result<Vec<AuthRequest>, StoreError> {
        auth_requests::Entity::find()
            .filter(auth_requests::Column::UserId.eq(user.0))
            .filter(auth_requests::Column::State.eq(state_str(ApprovalState::Pending)))
            .filter(auth_requests::Column::ExpiresAt.gt(utc(now)))
            .order_by_desc(auth_requests::Column::CreatedAt)
            .order_by_asc(auth_requests::Column::Id)
            .all(self.reader())
            .await
            .store()?
            .into_iter()
            .map(auth_requests::Model::into_domain)
            .collect()
    }

    /// `UPDATE … WHERE id = ? AND state = ?`: of two racing answers, the update that finds the
    /// old state wins and the other changes no row.
    async fn save_request(
        &self,
        request: &AuthRequest,
        from: ApprovalState,
    ) -> Result<bool, StoreError> {
        let answer = auth_requests::ActiveModel {
            id: NotSet,
            user_id: NotSet,
            device_id: NotSet,
            device_name: NotSet,
            device_kind: NotSet,
            public_key: NotSet,
            jkt: NotSet,
            ip: NotSet,
            client_features: NotSet,
            mail: NotSet,
            state: Set(state_str(request.state).to_owned()),
            sealed_key: Set(request.sealed_key.clone()),
            answered_at: Set(request.answered_at.map(utc)),
            approver_auth_time: Set(request.approver_auth_time.map(utc)),
            approver_device: Set(request.approver_device.map(|device| device.0)),
            approver_stamp: Set(request.approver_stamp),
            created_at: NotSet,
            expires_at: NotSet,
        };
        // An approval holds the root key sealed to the new device: written under the lock, and
        // only while the account has the stamp of the session that approved. A refusal drops the
        // transaction, which rolls it back.
        let txn = self.writer().begin().await.store()?;
        let account = lock_account_row(&txn, request.user).await?;
        if request.state == ApprovalState::Approved
            && let Some(stamp) = request.approver_stamp
            && account.map(|row| row.security_stamp) != Some(stamp)
        {
            return Ok(false);
        }
        let result = auth_requests::Entity::update_many()
            .set(answer)
            .filter(auth_requests::Column::Id.eq(request.id.0))
            .filter(auth_requests::Column::State.eq(state_str(from)))
            .exec(&txn)
            .await
            .store()?;
        txn.commit().await.store()?;
        Ok(result.rows_affected == 1)
    }

    async fn requests_since(
        &self,
        user: UserId,
        since: OffsetDateTime,
    ) -> Result<Vec<RecentRequest>, StoreError> {
        auth_requests::Entity::find()
            .filter(auth_requests::Column::UserId.eq(user.0))
            .filter(auth_requests::Column::CreatedAt.gt(utc(since)))
            .order_by_asc(auth_requests::Column::CreatedAt)
            .all(self.reader())
            .await
            .store()?
            .into_iter()
            .map(|row| {
                row.into_domain().map(|r| RecentRequest {
                    created_at: r.created_at,
                    ip: r.ip,
                    state: r.state,
                })
            })
            .collect()
    }

    async fn purge_requests(&self, before: OffsetDateTime) -> Result<u64, StoreError> {
        let result = auth_requests::Entity::delete_many()
            .filter(auth_requests::Column::ExpiresAt.lt(utc(before)))
            .exec(self.writer())
            .await
            .store()?;
        Ok(result.rows_affected)
    }
}

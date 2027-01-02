//! The SSO ports on `sso_settings`, `sso_identities` and `verified_domains`.

use crate::convert::utc;
use crate::error::{StoreResult, is_unique_violation, map_db};
use crate::owner_lock::begin_locked;
use crate::repo::passkeys::has_password;
use crate::repo::federation_spaces::refuse_named_id;
use crate::repo::users::{insert_account, release_address};
use crate::store::SqlStore;
use crate::tables::space_chain::pending;
use crate::tables::sso::{domains, identities, removed, sessions, settings};
use crate::tables::{auth_requests, devices, passkeys, refresh_tokens, users};
use kemlock_app::admin::SettingsRepo;
use kemlock_app::ports::{StoreError, UserRepo};
use kemlock_app::spaces::ExternalSource;
use kemlock_app::sso::{
    MembershipFacts, RemovedIdentity, SignInMethod, SsoIdentity, SsoIdentityRepo, SsoSession,
    SsoSettings, SsoSettingsRepo, VerifiedDomain, VerifiedDomainRepo, blocking_space,
};
use kemlock_domain::{DeviceId, User, UserId};
use sea_orm::ActiveValue::{NotSet, Set};
use sea_orm::sea_query::{Expr, OnConflict};
use sea_orm::{
    ColumnTrait, Condition, DatabaseTransaction, EntityTrait, QueryFilter, QueryOrder,
    TransactionTrait,
};
use time::{Duration, OffsetDateTime};

impl SsoSettingsRepo for SqlStore {
    async fn sso_settings(&self) -> Result<Option<SsoSettings>, StoreError> {
        settings::Entity::find_by_id(settings::ROW_ID)
            .one(self.reader())
            .await
            .store()?
            .map(settings::Model::into_domain)
            .transpose()
    }

    async fn put_sso_settings(&self, value: &SsoSettings) -> Result<(), StoreError> {
        let conflict = OnConflict::column(settings::Column::Id)
            .update_columns([
                settings::Column::Enabled,
                settings::Column::DisplayName,
                settings::Column::Issuer,
                settings::Column::ClientId,
                settings::Column::SealedClientSecret,
                settings::Column::Scopes,
                settings::Column::AllowUnknownEmailVerification,
                settings::Column::LinkByEmail,
                settings::Column::CreateAccounts,
                settings::Column::RequireVerifiedDomain,
                settings::Column::GroupRules,
                settings::Column::UpdatedAt,
            ])
            .to_owned();
        let row = settings::active(value);
        let held = settings::Entity::find_by_id(settings::ROW_ID)
            .one(self.reader())
            .await
            .store()?;
        // New rules are new questions: what the old ones asked, and an admin dismissed or
        // answered, may be asked again. Dropped first, so a failed save loses nothing that can't
        // be queued again.
        let changed = held.is_some_and(
            |held| !matches!(&row.group_rules, Set(rules) if *rules == held.group_rules),
        );
        if changed {
            pending::Entity::delete_many()
                .filter(pending::Column::Source.eq(ExternalSource::Sso.as_str()))
                .filter(pending::Column::Status.ne("pending"))
                .exec(self.writer())
                .await
                .store()?;
        }
        let written = settings::Entity::insert(row)
            .on_conflict(conflict)
            .exec(self.writer())
            .await;
        match written {
            Ok(_) => Ok(()),
            // MySQL counts a replaced row with identical values as zero rows affected.
            Err(sea_orm::DbErr::RecordNotInserted) => Ok(()),
            Err(err) if is_unique_violation(&err) => Err(StoreError::Duplicate),
            Err(err) => Err(map_db(err)),
        }
    }
}

impl SsoIdentityRepo for SqlStore {
    async fn find_identity(
        &self,
        issuer: &str,
        subject: &str,
    ) -> Result<Option<SsoIdentity>, StoreError> {
        Ok(
            identities::Entity::find_by_id((issuer.to_owned(), subject.to_owned()))
                .one(self.reader())
                .await
                .store()?
                .map(identities::Model::into_domain),
        )
    }

    async fn insert_identity(&self, identity: &SsoIdentity) -> Result<(), StoreError> {
        identities::Entity::insert(identities::active(identity))
            .exec(self.writer())
            .await
            .store()?;
        Ok(())
    }

    async fn insert_account_with_identity<U: UserRepo>(
        &self,
        _users: &U,
        user: &User,
        identity: &SsoIdentity,
    ) -> Result<(), StoreError> {
        let txn = self.writer().begin().await.store()?;
        refuse_named_id(&txn, user.id).await?;
        release_address(&txn, self.origin(), &user.email, user.id).await?;
        insert_account(&txn, user, self.columns()).await?;
        identities::Entity::insert(identities::active(identity))
            .exec(&txn)
            .await
            .store()?;
        txn.commit().await.store()
    }

    async fn identities_of(&self, user: UserId) -> Result<Vec<SsoIdentity>, StoreError> {
        Ok(identities::Entity::find()
            .filter(identities::Column::UserId.eq(user.0))
            .order_by_asc(identities::Column::LinkedAt)
            .order_by_asc(identities::Column::Issuer)
            .order_by_asc(identities::Column::Subject)
            .all(self.reader())
            .await
            .store()?
            .into_iter()
            .map(identities::Model::into_domain)
            .collect())
    }

    async fn remove_identity(
        &self,
        user: UserId,
        issuer: &str,
        subject: &str,
        at: OffsetDateTime,
    ) -> Result<Vec<DeviceId>, StoreError> {
        // What Require SSO closes to this account: its spaces' rules, read as a sign-in reads
        // them.
        let spaces = self.spaces_of(user).await?;
        let sso_only = blocking_space(&spaces, SignInMethod::Password).is_some();
        // The account's row is locked, so the password or passkey that makes this removal safe
        // can't be taken away beside it.
        let txn = begin_locked(self, user).await?;
        let account = users::Entity::find_by_id(user.0)
            .one(&txn)
            .await
            .store()?
            .ok_or(StoreError::NotFound)?;
        let has_password = has_password(&account);
        let links = identities::Entity::find()
            .filter(identities::Column::UserId.eq(user.0))
            .all(&txn)
            .await
            .store()?;
        let Some(email) = (links.iter())
            .find(|link| link.issuer == issuer && link.subject == subject)
            .map(|link| link.email.clone())
        else {
            return Err(StoreError::NotFound);
        };
        // A password or a passkey is a way in only where the account may sign in with it: under
        // Require SSO neither is, and the link stays. Server admins are exempt, as at sign-in.
        if links.len() == 1 {
            if sso_only && account.role != users::ROLE_ADMIN {
                return Err(StoreError::LastWayIn);
            }
            if !has_password {
                let passkey = passkeys::Entity::find()
                    .filter(passkeys::Column::UserId.eq(user.0))
                    .one(&txn)
                    .await
                    .store()?;
                if passkey.is_none() {
                    return Err(StoreError::LastWayIn);
                }
            }
        }
        let of_link = sessions::Entity::find()
            .filter(sessions::Column::UserId.eq(user.0))
            .filter(sessions::Column::Issuer.eq(issuer))
            .filter(sessions::Column::Subject.eq(subject));
        let mut ended: Vec<_> = of_link
            .all(&txn)
            .await
            .store()?
            .into_iter()
            .map(|session| session.device_id)
            .collect();
        // A device whose sign-in one of these approved goes with them, and so on down.
        let approved = devices::Entity::find()
            .filter(devices::Column::UserId.eq(user.0))
            .filter(devices::Column::ApprovedBy.is_not_null())
            .all(&txn)
            .await
            .store()?;
        loop {
            let next: Vec<_> = (approved.iter())
                .filter(|d| {
                    d.approved_by.is_some_and(|by| ended.contains(&by)) && !ended.contains(&d.id)
                })
                .map(|d| d.id)
                .collect();
            if next.is_empty() {
                break;
            }
            ended.extend(next);
        }
        // They are signed out here, with the link: a removal that stops half way would leave
        // sessions no second removal could find.
        refresh_tokens::Entity::delete_many()
            .filter(refresh_tokens::Column::DeviceId.is_in(ended.clone()))
            .exec(&txn)
            .await
            .store()?;
        devices::Entity::update_many()
            .col_expr(
                devices::Column::DpopJkt,
                Expr::value(Option::<String>::None),
            )
            .filter(devices::Column::Id.is_in(ended.clone()))
            .exec(&txn)
            .await
            .store()?;
        auth_requests::Entity::delete_many()
            .filter(auth_requests::Column::ApproverDevice.is_in(ended.clone()))
            .exec(&txn)
            .await
            .store()?;
        sessions::Entity::delete_many()
            .filter(sessions::Column::UserId.eq(user.0))
            .filter(sessions::Column::Issuer.eq(issuer))
            .filter(sessions::Column::Subject.eq(subject))
            .exec(&txn)
            .await
            .store()?;
        identities::Entity::delete_many()
            .filter(identities::Column::UserId.eq(user.0))
            .filter(identities::Column::Issuer.eq(issuer))
            .filter(identities::Column::Subject.eq(subject))
            .exec(&txn)
            .await
            .store()?;
        let removal = removed::ActiveModel {
            user_id: Set(user.0),
            issuer: Set(issuer.to_owned()),
            subject: Set(subject.to_owned()),
            email: Set(email),
            removed_at: Set(utc(at)),
            told_at: Set(None),
            allowed_at: Set(None),
        };
        let again = OnConflict::columns([
            removed::Column::UserId,
            removed::Column::Issuer,
            removed::Column::Subject,
        ])
        .update_columns([
            removed::Column::Email,
            removed::Column::RemovedAt,
            removed::Column::ToldAt,
            removed::Column::AllowedAt,
        ])
        .to_owned();
        removed::Entity::insert(removal)
            .on_conflict(again)
            .exec_without_returning(&txn)
            .await
            .store()?;
        txn.commit().await.store()?;
        Ok(ended.into_iter().map(DeviceId).collect())
    }

    async fn removed_identities(&self, user: UserId) -> Result<Vec<RemovedIdentity>, StoreError> {
        Ok(removed::Entity::find()
            .filter(removed::Column::UserId.eq(user.0))
            .filter(removed::Column::AllowedAt.is_null())
            .order_by_asc(removed::Column::RemovedAt)
            .order_by_asc(removed::Column::Issuer)
            .order_by_asc(removed::Column::Subject)
            .all(self.reader())
            .await
            .store()?
            .into_iter()
            .map(removed::Model::into_domain)
            .collect())
    }

    async fn allow_identity_again(
        &self,
        user: UserId,
        issuer: &str,
        subject: &str,
    ) -> Result<bool, StoreError> {
        let allowed = removed::Entity::update_many()
            .col_expr(
                removed::Column::AllowedAt,
                Expr::value(utc(OffsetDateTime::now_utc())),
            )
            .filter(removed::Column::UserId.eq(user.0))
            .filter(removed::Column::Issuer.eq(issuer))
            .filter(removed::Column::Subject.eq(subject))
            .filter(removed::Column::AllowedAt.is_null())
            .exec(self.writer())
            .await
            .store()?;
        Ok(allowed.rows_affected > 0)
    }

    async fn removed_issuer_tried(
        &self,
        user: UserId,
        issuer: &str,
        subject: &str,
        at: OffsetDateTime,
    ) -> Result<Option<bool>, StoreError> {
        // Read where it is written: a removal of a moment ago must count.
        let rows = removed::Entity::find()
            .filter(removed::Column::UserId.eq(user.0))
            .filter(removed::Column::Issuer.eq(issuer))
            .all(self.writer())
            .await
            .store()?;
        let allowed = rows
            .iter()
            .any(|row| row.subject == subject && row.allowed_at.is_some());
        if allowed || rows.is_empty() {
            return Ok(None);
        }
        // Once a day, whichever of the provider's identities tries.
        let told = removed::Entity::update_many()
            .col_expr(removed::Column::ToldAt, Expr::value(utc(at)))
            .filter(removed::Column::UserId.eq(user.0))
            .filter(removed::Column::Issuer.eq(issuer))
            .filter(
                Condition::any()
                    .add(removed::Column::ToldAt.is_null())
                    .add(removed::Column::ToldAt.lte(utc(at - Duration::DAY))),
            )
            .exec(self.writer())
            .await
            .store()?;
        Ok(Some(told.rows_affected > 0))
    }

    async fn touch_identity(
        &self,
        issuer: &str,
        subject: &str,
        email: &str,
        at: OffsetDateTime,
    ) -> Result<(), StoreError> {
        let row = identities::ActiveModel {
            issuer: NotSet,
            subject: NotSet,
            user_id: NotSet,
            email: Set(email.to_owned()),
            linked_at: NotSet,
            last_login_at: Set(utc(at)),
            confirmed: NotSet,
        };
        let result = identities::Entity::update_many()
            .set(row)
            .filter(identities::Column::Issuer.eq(issuer))
            .filter(identities::Column::Subject.eq(subject))
            .exec(self.writer())
            .await
            .store()?;
        if result.rows_affected == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    async fn record_sso_session(&self, session: &SsoSession) -> Result<(), StoreError> {
        self.put_sso_session(session).await
    }

    async fn sso_sessions(
        &self,
        issuer: &str,
        subject: Option<&str>,
        session_id: Option<&str>,
    ) -> Result<Vec<SsoSession>, StoreError> {
        self.find_sso_sessions(issuer, subject, session_id).await
    }
}

/// Whether a removal stands against this session: the account removed this identity and hasn't
/// allowed it again, or holds a removal of its provider and this one is neither linked to it nor
/// the one allowed again.
pub(super) async fn removed_refuses(
    txn: &DatabaseTransaction,
    user: UserId,
    issuer: &str,
    subject: &str,
) -> Result<bool, StoreError> {
    let removed = removed::Entity::find()
        .filter(removed::Column::UserId.eq(user.0))
        .filter(removed::Column::Issuer.eq(issuer))
        .all(txn)
        .await
        .store()?;
    if let Some(own) = removed.iter().find(|row| row.subject == subject) {
        return Ok(own.allowed_at.is_none());
    }
    if removed.is_empty() {
        return Ok(false);
    }
    let linked = identities::Entity::find_by_id((issuer.to_owned(), subject.to_owned()))
        .one(txn)
        .await
        .store()?;
    Ok(!linked.is_some_and(|link| link.user_id == user.0))
}

impl SqlStore {
    /// One row per device: a later sign-in of the same device replaces it. Both `DeviceRepo` and
    /// `SsoIdentityRepo` write through here (a second step signs the device in through the first).
    ///
    /// Written under the account's lock, as a removal is: a sign-in that was under way when its
    /// link was removed finds it so and is refused with `SignInRemoved`.
    pub(crate) async fn put_sso_session(&self, session: &SsoSession) -> Result<(), StoreError> {
        let txn = begin_locked(self, session.user).await?;
        if removed_refuses(&txn, session.user, &session.issuer, &session.subject).await? {
            return Err(StoreError::SignInRemoved);
        }
        // The identity the account allowed again has signed in: its removal is settled.
        removed::Entity::delete_many()
            .filter(removed::Column::UserId.eq(session.user.0))
            .filter(removed::Column::Issuer.eq(session.issuer.as_str()))
            .filter(removed::Column::Subject.eq(session.subject.as_str()))
            .filter(removed::Column::AllowedAt.is_not_null())
            .exec(&txn)
            .await
            .store()?;
        let conflict = OnConflict::column(sessions::Column::DeviceId)
            .update_columns([
                sessions::Column::UserId,
                sessions::Column::Issuer,
                sessions::Column::Subject,
                sessions::Column::SessionId,
                sessions::Column::StartedAt,
            ])
            .to_owned();
        let written = sessions::Entity::insert(sessions::active(session))
            .on_conflict(conflict)
            .exec(&txn)
            .await;
        match written {
            Ok(_) => {}
            // MySQL counts a replaced row with identical values as zero rows affected.
            Err(sea_orm::DbErr::RecordNotInserted) => {}
            Err(err) if is_unique_violation(&err) => return Err(StoreError::Duplicate),
            Err(err) => return Err(map_db(err)),
        }
        txn.commit().await.store()
    }

    pub(crate) async fn find_sso_sessions(
        &self,
        issuer: &str,
        subject: Option<&str>,
        session_id: Option<&str>,
    ) -> Result<Vec<SsoSession>, StoreError> {
        // A token that names neither a subject nor a session names no one.
        if subject.is_none() && session_id.is_none() {
            return Ok(Vec::new());
        }
        let mut query = sessions::Entity::find().filter(sessions::Column::Issuer.eq(issuer));
        if let Some(subject) = subject {
            query = query.filter(sessions::Column::Subject.eq(subject));
        }
        if let Some(session_id) = session_id {
            // With a subject too: that session, or a device recorded with no session id (a provider
            // that sent none then). With a session id alone: only that session.
            query = if subject.is_some() {
                query.filter(
                    sea_orm::Condition::any()
                        .add(sessions::Column::SessionId.eq(session_id))
                        .add(sessions::Column::SessionId.is_null()),
                )
            } else {
                query.filter(sessions::Column::SessionId.eq(session_id))
            };
        }
        Ok(query
            .all(self.writer())
            .await
            .store()?
            .into_iter()
            .map(sessions::Model::into_domain)
            .collect())
    }
}

/// The settings row that remembers a missed proof. By token, not domain: a domain can be longer
/// than the key column, and a claim made again starts over.
fn missing_key(token: &str) -> String {
    format!("sso.domain_missing.{token}")
}

impl VerifiedDomainRepo for SqlStore {
    async fn domain_claim(&self, domain: &str) -> Result<Option<VerifiedDomain>, StoreError> {
        Ok(domains::Entity::find_by_id(domain.to_owned())
            .one(self.reader())
            .await
            .store()?
            .map(domains::Model::into_domain))
    }

    async fn domain_claims(&self) -> Result<Vec<VerifiedDomain>, StoreError> {
        Ok(domains::Entity::find()
            .order_by_asc(domains::Column::Domain)
            .all(self.reader())
            .await
            .store()?
            .into_iter()
            .map(domains::Model::into_domain)
            .collect())
    }

    async fn put_domain_claim(&self, claim: &VerifiedDomain) -> Result<(), StoreError> {
        let conflict = OnConflict::column(domains::Column::Domain)
            .update_columns([
                domains::Column::Token,
                domains::Column::CreatedAt,
                domains::Column::VerifiedAt,
            ])
            .to_owned();
        let written = domains::Entity::insert(domains::active(claim))
            .on_conflict(conflict)
            .exec(self.writer())
            .await;
        match written {
            Ok(_) => Ok(()),
            Err(sea_orm::DbErr::RecordNotInserted) => Ok(()),
            Err(err) if is_unique_violation(&err) => Err(StoreError::Duplicate),
            Err(err) => Err(map_db(err)),
        }
    }

    async fn update_domain_claim(&self, claim: &VerifiedDomain) -> Result<bool, StoreError> {
        let done = domains::Entity::update_many()
            .set(domains::ActiveModel {
                verified_at: Set(claim.verified_at.map(utc)),
                ..Default::default()
            })
            .filter(domains::Column::Domain.eq(claim.domain.as_str()))
            .filter(domains::Column::Token.eq(claim.token.as_str()))
            .exec(self.writer())
            .await
            .store()?;
        Ok(done.rows_affected > 0)
    }

    async fn domain_proof_missing_since(
        &self,
        token: &str,
    ) -> Result<Option<OffsetDateTime>, StoreError> {
        Ok(self
            .setting(&missing_key(token))
            .await?
            .and_then(|value| value.parse().ok())
            .and_then(|seconds| OffsetDateTime::from_unix_timestamp(seconds).ok()))
    }

    async fn set_domain_proof_missing_since(
        &self,
        token: &str,
        since: Option<OffsetDateTime>,
    ) -> Result<(), StoreError> {
        let key = missing_key(token);
        match since {
            Some(since) => {
                self.put_setting(&key, &since.unix_timestamp().to_string())
                    .await
            }
            None => self.delete_setting(&key).await,
        }
    }

    async fn remove_domain_claim(&self, domain: &str) -> Result<(), StoreError> {
        domains::Entity::delete_many()
            .filter(domains::Column::Domain.eq(domain))
            .exec(self.writer())
            .await
            .store()?;
        Ok(())
    }
}

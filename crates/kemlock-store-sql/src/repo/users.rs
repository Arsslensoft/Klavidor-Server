//! `UserRepo` on `users`.

use super::federation_spaces::refuse_named_id;
use super::items::{lock_meta, mark_signed_only};
use crate::column_seal::{Column as Sealed, Columns, is_unopened};
use crate::convert::{from_i64_u32, utc};
use crate::error::{StoreResult, is_unique_violation, map_db};
use crate::owner_lock::{begin_locked, begin_locked_at};
use crate::store::SqlStore;
use crate::tables::admin::user_state;
use crate::tables::federation::vault_federation;
use crate::tables::federation_wiring::{erased_accounts, replicated_accounts};
use crate::tables::space_tables::members;
use crate::tables::sso::identities;
use crate::tables::{
    account_bundles, email_changes, email_confirmations, erased_owners, passkeys, pending_erasures,
    recovery_kits, users,
};
use kemlock_app::ports::{EmailConfirmation, FirstCopy, StoreError, StoredBundle, UserRepo};
use kemlock_domain::{
    Email, Owner, Role, SPACE_COPY_DOMAIN, SecretKeyCopy, ServerId, User, UserId, UserResilience,
};
use kemlock_federation::home::Policy;
use sea_orm::ActiveValue::{NotSet, Set};
use sea_orm::sea_query::OnConflict;
use sea_orm::{
    ColumnTrait, Condition, DatabaseTransaction, EntityTrait, PaginatorTrait, QueryFilter,
    QuerySelect, TransactionTrait,
};
use time::OffsetDateTime;
use uuid::Uuid;

impl SqlStore {
    /// Gives every space copy that holds another address than its set-aside one that one: a copy
    /// stored by 0.5.2 holds the address its space's home claimed for it. Also drops the bundles
    /// of a copy above the key version of its row. For the server to run before it takes
    /// requests: one transaction, and running it again changes nothing that is right already.
    /// Returns how many addresses it replaced.
    pub async fn set_aside_space_copy_addresses(&self) -> Result<u64, StoreError> {
        let txn = self.writer().begin().await.store()?;
        match set_aside_in(&txn, self.origin()).await {
            Ok(moved) => {
                txn.commit().await.store()?;
                Ok(moved)
            }
            Err(err) => {
                if let Err(rollback) = txn.rollback().await {
                    tracing::warn!(%rollback, "rollback after setting addresses aside failed");
                }
                Err(err)
            }
        }
    }
}

async fn write_address(
    txn: &DatabaseTransaction,
    id: Uuid,
    address: String,
) -> Result<(), StoreError> {
    users::Entity::update_many()
        .col_expr(
            users::Column::Email,
            sea_orm::sea_query::Expr::value(address),
        )
        .filter(users::Column::Id.eq(id))
        .exec(txn)
        .await
        .store()?;
    Ok(())
}

async fn set_aside_in(txn: &DatabaseTransaction, me: ServerId) -> Result<u64, StoreError> {
    lock_meta(txn).await?;
    let copies: Vec<Uuid> = replicated_accounts::Entity::find()
        .filter(replicated_accounts::Column::Home.ne(me.0))
        .select_only()
        .column(replicated_accounts::Column::UserId)
        .into_tuple()
        .all(txn)
        .await
        .store()?;
    let mut moving = Vec::new();
    for id in copies {
        let Some(row) = users::Entity::find_by_id(id).one(txn).await.store()? else {
            continue;
        };
        account_bundles::Entity::delete_many()
            .filter(account_bundles::Column::UserId.eq(id))
            .filter(account_bundles::Column::KeyVersion.gt(row.key_version))
            .exec(txn)
            .await
            .store()?;
        // A copy of an account's own vault holds the address its own server gave it.
        if row.email != set_aside_address(id) && is_space_copy(txn, me, id).await? {
            moving.push(id);
        }
    }
    // Two steps, so that copies holding each other's set-aside addresses don't clash: first one
    // nobody can have claimed.
    for id in &moving {
        let meanwhile = format!("moving-{}@{SPACE_COPY_DOMAIN}", Uuid::new_v4().simple());
        write_address(txn, *id, meanwhile).await?;
    }
    for id in &moving {
        let address = set_aside_address(*id);
        let taken = users::Entity::find()
            .filter(users::Column::Email.eq(address.as_str()))
            .count(txn)
            .await
            .store()?;
        // An account that is no space copy holds it: this one keeps the other it can't be mailed
        // or signed in at.
        if taken == 0 {
            write_address(txn, *id, address).await?;
        }
    }
    Ok(u64::try_from(moving.len()).unwrap_or(u64::MAX))
}

/// Keeps the account's current bundle in its history.
async fn keep_bundle<C: sea_orm::ConnectionTrait>(conn: &C, user: &User) -> Result<(), StoreError> {
    account_bundles::record(
        conn,
        user.id.0,
        i64::from(user.key_version),
        &user.public_bundle,
        &user.bundle_signature,
        user.updated_at,
    )
    .await
}

/// A new account that registered with a Secret Key takes signed writes only for its own vault
/// from the start (docs/crypto.md, "The signed-only flag"): every client that can sign in to it
/// signs. In the caller's transaction, which makes the account.
pub(super) async fn sign_from_the_start(
    txn: &DatabaseTransaction,
    user: &User,
    resilience: UserResilience,
) -> Result<(), StoreError> {
    if resilience.secret_key_version >= 2 {
        mark_signed_only(txn, Owner::User(user.id), user.created_at).await?;
    }
    Ok(())
}

/// Whether the account `id` is a copy that came to this server only as a member of a shared
/// space: another server's account, whose own vault this server does not hold. Such a copy holds
/// no email address here: the address stays free for an account of this server.
pub(super) async fn is_space_copy<C: sea_orm::ConnectionTrait>(
    conn: &C,
    me: ServerId,
    id: Uuid,
) -> Result<bool, StoreError> {
    let Some(copy) = replicated_accounts::Entity::find_by_id(id)
        .one(conn)
        .await
        .store()?
    else {
        return Ok(false);
    };
    if copy.home == me.0 {
        return Ok(false);
    }
    let own = vault_federation::Entity::find_by_id((i16::from(Owner::TYPE_USER), id))
        .one(conn)
        .await
        .store()?;
    Ok(own.is_none_or(|row| row.policy != Policy::Federated.as_str()))
}

/// The address a space copy is given when an account of this server takes its own: no mail
/// reaches it and nobody signs in with it.
pub(super) fn set_aside_address(id: Uuid) -> String {
    format!("{}@{SPACE_COPY_DOMAIN}", id.simple())
}

/// Frees `email` for the account `keeper` when a space copy has it. An account that holds the
/// address for good keeps it, and the write that follows is refused as a duplicate. So is one
/// that would take an address of [`SPACE_COPY_DOMAIN`] other than its own set-aside one.
pub(super) async fn release_address<C: sea_orm::ConnectionTrait>(
    conn: &C,
    me: ServerId,
    email: &Email,
    keeper: UserId,
) -> Result<(), StoreError> {
    if email.is_reserved() && email.as_str() != set_aside_address(keeper.0) {
        return Err(StoreError::Duplicate);
    }
    let Some(holder) = users::Entity::find()
        .filter(users::Column::Email.eq(email.as_str()))
        .one(conn)
        .await
        .store()?
    else {
        return Ok(());
    };
    if holder.id == keeper.0 || !is_space_copy(conn, me, holder.id).await? {
        return Ok(());
    }
    users::Entity::update_many()
        .col_expr(
            users::Column::Email,
            sea_orm::sea_query::Expr::value(set_aside_address(holder.id)),
        )
        .filter(users::Column::Id.eq(holder.id))
        .exec(conn)
        .await
        .store()?;
    Ok(())
}

/// Refuses a registration under an id this server still holds something for: an account or a
/// vault erased here, another server's account or personal vault, or a place in a space. The
/// person who registers chooses the id, and the new account would get what it names. Call after
/// the row is written, and after [`lock_meta`], so that an erasure that was removing the id's
/// old row has committed and this transaction sees the mark it left.
pub(super) async fn refuse_used_id<C: sea_orm::ConnectionTrait>(
    conn: &C,
    id: UserId,
) -> Result<(), StoreError> {
    let vault = (i16::from(Owner::TYPE_USER), id.0);
    let used = erased_accounts::Entity::find_by_id(id.0)
        .one(conn)
        .await
        .store()?
        .is_some()
        || erased_owners::Entity::find_by_id(vault)
            .one(conn)
            .await
            .store()?
            .is_some()
        || vault_federation::Entity::find_by_id(vault)
            .one(conn)
            .await
            .store()?
            .is_some()
        || replicated_accounts::Entity::find_by_id(id.0)
            .one(conn)
            .await
            .store()?
            .is_some()
        || members::Entity::find()
            .filter(members::Column::UserId.eq(id.0))
            .count(conn)
            .await
            .store()?
            > 0;
    if used {
        return Err(StoreError::Duplicate);
    }
    Ok(())
}

/// The account's row and its first bundle, in the caller's transaction.
pub(crate) async fn insert_account(
    txn: &DatabaseTransaction,
    user: &User,
    columns: &Columns,
) -> Result<(), StoreError> {
    users::Entity::insert(users::active(user, columns)?)
        .exec(txn)
        .await
        .store()?;
    keep_bundle(txn, user).await
}

/// An account's first keys, in the caller's transaction. One conditional UPDATE: it matches only
/// while the account has no keys, so of two enrolments at once the database lets one through, and
/// only these columns change.
pub(crate) async fn write_first_keys(
    txn: &DatabaseTransaction,
    user: &User,
) -> Result<(), StoreError> {
    let row = users::ActiveModel {
        public_bundle: Set(user.public_bundle.clone()),
        bundle_signature: Set(user.bundle_signature.clone()),
        sealed_private_keys: Set(user.sealed_private_keys.clone()),
        key_version: Set(i64::from(user.key_version)),
        updated_at: Set(utc(user.updated_at)),
        ..Default::default()
    };
    let result = users::Entity::update_many()
        .set(row)
        .filter(users::Column::Id.eq(user.id.0))
        .filter(users::Column::KeyVersion.eq(0))
        .exec(txn)
        .await
        .store()?;
    if result.rows_affected > 0 {
        return keep_bundle(txn, user).await;
    }
    // Nothing matched: no such account, or it has keys already.
    let exists = users::Entity::find_by_id(user.id.0)
        .one(txn)
        .await
        .store()?
        .is_some();
    Err(if exists {
        StoreError::Duplicate
    } else {
        StoreError::NotFound
    })
}

/// Writes the columns `row` sets, and no other, to the account `id`.
async fn update_row(
    store: &SqlStore,
    id: UserId,
    row: users::ActiveModel,
) -> Result<(), StoreError> {
    let result = users::Entity::update_many()
        .set(row)
        .filter(users::Column::Id.eq(id.0))
        .exec(store.writer())
        .await
        .store()?;
    if result.rows_affected == 0 {
        return Err(StoreError::NotFound);
    }
    Ok(())
}

/// Writes an account's row over the one held, on the caller's connection, which must be one
/// transaction: the bundle replaced and the new one are kept with it.
pub(super) async fn update_in<C: sea_orm::ConnectionTrait>(
    conn: &C,
    user: &User,
    columns: &Columns,
) -> Result<(), StoreError> {
    // The bundle this replaces is kept first, so a key replacement never loses the version
    // before it: whatever path makes the replacement, it comes through here.
    if let Some(old) = users::Entity::find_by_id(user.id.0)
        .one(conn)
        .await
        .store()?
    {
        account_bundles::record(
            conn,
            old.id,
            old.key_version,
            &old.public_bundle,
            &old.bundle_signature,
            old.updated_at,
        )
        .await?;
    }
    let mut row = users::ActiveModel {
        id: NotSet,
        secret_key_version: NotSet,
        opaque_epoch: NotSet,
        allow_web_vault: NotSet,
        auth_protocol_version: NotSet,
        ..users::active(user, columns)?
    };
    // A record that didn't open would be taken for one of the other protocol: leave it be.
    if is_unopened(&user.opaque_record) {
        row.opaque_record = NotSet;
        row.opaque2_record = NotSet;
    }
    let result = users::Entity::update_many()
        .set(row)
        .filter(users::Column::Id.eq(user.id.0))
        .exec(conn)
        .await
        .store()?;
    if result.rows_affected == 0 {
        return Err(StoreError::NotFound);
    }
    keep_bundle(conn, user).await
}

impl UserRepo for SqlStore {
    async fn key_write_running(&self, user: UserId) -> Result<bool, StoreError> {
        self.key_write_marked(user).await
    }

    async fn by_id(&self, id: UserId) -> Result<Option<User>, StoreError> {
        users::Entity::find_by_id(id.0)
            .one(self.reader())
            .await
            .store()?
            .map(|row| row.into_domain(self.columns()))
            .transpose()
    }

    /// The account that holds `email` here: never a space copy, which holds no address.
    async fn by_email(&self, email: &Email) -> Result<Option<User>, StoreError> {
        let row = users::Entity::find()
            .filter(users::Column::Email.eq(email.as_str()))
            .one(self.reader())
            .await
            .store()?;
        // Asked for an address with no account too, under an id nothing has: sign-in answers alike
        // for both, and one query more for an account would tell them apart by time.
        let id = row.as_ref().map_or_else(Uuid::nil, |row| row.id);
        let copy = is_space_copy(self.reader(), self.origin(), id).await?;
        match row {
            Some(row) if !copy => row.into_domain(self.columns()).map(Some),
            _ => Ok(None),
        }
    }

    async fn bundle_at(
        &self,
        id: UserId,
        key_version: u32,
    ) -> Result<Option<StoredBundle>, StoreError> {
        // The account's row is what a write is checked against now, so the current version is its
        // row, whatever the history holds; the history answers for the versions before it.
        if let Some(user) = self.by_id(id).await?
            && user.key_version == key_version
        {
            return Ok((!user.public_bundle.is_empty()).then_some(StoredBundle {
                key_version: user.key_version,
                public_bundle: user.public_bundle,
                bundle_signature: user.bundle_signature,
            }));
        }
        account_bundles::Entity::find_by_id((id.0, i64::from(key_version)))
            .one(self.reader())
            .await
            .store()?
            .map(account_bundles::Model::into_stored)
            .transpose()
    }

    async fn bundle_retired_at(
        &self,
        id: UserId,
        key_version: u32,
    ) -> Result<Option<i64>, StoreError> {
        account_bundles::retired_at(self.reader(), id.0, i64::from(key_version)).await
    }

    async fn bundles_of(&self, id: UserId) -> Result<Vec<StoredBundle>, StoreError> {
        let mut all = account_bundles::all_of(self.reader(), id.0).await?;
        // The current one is the account's row, as in `bundle_at`.
        if let Some(current) = self
            .bundle_at(id, self.by_id(id).await?.map_or(0, |u| u.key_version))
            .await?
        {
            all.retain(|b| b.key_version != current.key_version);
            all.push(current);
            all.sort_by_key(|b| b.key_version);
        }
        Ok(all)
    }

    async fn insert(&self, user: &User) -> Result<(), StoreError> {
        let txn = self.writer().begin().await.store()?;
        // First, so a later read sees an erasure that committed while this insert waited.
        lock_meta(&txn).await?;
        refuse_named_id(&txn, user.id).await?;
        release_address(&txn, self.origin(), &user.email, user.id).await?;
        insert_account(&txn, user, self.columns()).await?;
        refuse_used_id(&txn, user.id).await?;
        // A failure above drops the transaction, which rolls it back.
        txn.commit().await.store()
    }

    async fn insert_with_resilience(
        &self,
        user: &User,
        resilience: UserResilience,
        copy: Option<&SecretKeyCopy>,
    ) -> Result<(), StoreError> {
        let txn = self.writer().begin().await.store()?;
        // First, so a later read sees an erasure that committed while this insert waited.
        lock_meta(&txn).await?;
        refuse_named_id(&txn, user.id).await?;
        release_address(&txn, self.origin(), &user.email, user.id).await?;
        users::Entity::insert(users::active_with_resilience(
            user,
            resilience,
            copy,
            self.columns(),
        )?)
        .exec(&txn)
        .await
        .store()?;
        keep_bundle(&txn, user).await?;
        refuse_used_id(&txn, user.id).await?;
        sign_from_the_start(&txn, user, resilience).await?;
        txn.commit().await.store()
    }

    async fn update(&self, user: &User) -> Result<(), StoreError> {
        let txn = self.writer().begin().await.store()?;
        update_in(&txn, user, self.columns()).await?;
        txn.commit().await.store()
    }

    async fn set_security_stamp(
        &self,
        id: UserId,
        stamp: Uuid,
        at: OffsetDateTime,
    ) -> Result<(), StoreError> {
        let row = users::ActiveModel {
            security_stamp: Set(stamp),
            updated_at: Set(utc(at)),
            ..Default::default()
        };
        update_row(self, id, row).await
    }

    async fn set_role(&self, id: UserId, role: Role, at: OffsetDateTime) -> Result<(), StoreError> {
        let row = users::ActiveModel {
            role: Set(users::role_str(role).to_owned()),
            updated_at: Set(utc(at)),
            ..Default::default()
        };
        update_row(self, id, row).await
    }

    async fn set_first_keys(&self, user: &User) -> Result<(), StoreError> {
        let txn = self.writer().begin().await.store()?;
        write_first_keys(&txn, user).await?;
        txn.commit().await.store()
    }

    async fn count_admins(&self) -> Result<u64, StoreError> {
        users::Entity::find()
            .filter(users::Column::Role.eq(users::ROLE_ADMIN))
            .count(self.reader())
            .await
            .store()
    }

    async fn account_disabled(&self, id: UserId) -> Result<bool, StoreError> {
        Ok(user_state::Entity::find_by_id(id.0)
            .one(self.reader())
            .await
            .store()?
            .is_some())
    }

    async fn awaits_admin(&self, id: UserId) -> Result<bool, StoreError> {
        let me = self.origin();
        Ok(replicated_accounts::Entity::find_by_id(id.0)
            .one(self.writer())
            .await
            .store()?
            .is_some_and(|copy| copy.home == me.0 && copy.origin.is_some()))
    }

    async fn copy_of_another_server(&self, id: UserId) -> Result<bool, StoreError> {
        let me = self.origin();
        Ok(replicated_accounts::Entity::find_by_id(id.0)
            .one(self.writer())
            .await
            .store()?
            .is_some_and(|copy| {
                // Another server still speaks for it, or this one kept it after that server
                // was unpaired and no admin has allowed it yet: the address is still that
                // server's word.
                copy.home != me.0 || copy.origin.is_some()
            }))
    }

    async fn has_confirmed_sso(&self, id: UserId) -> Result<bool, StoreError> {
        Ok(identities::Entity::find()
            .filter(identities::Column::UserId.eq(id.0))
            .filter(identities::Column::Confirmed.eq(true))
            .count(self.writer())
            .await
            .store()?
            > 0)
    }

    async fn erasure_pending(&self, id: UserId) -> Result<Option<OffsetDateTime>, StoreError> {
        Ok(pending_erasures::Entity::find_by_id(id.0)
            .one(self.reader())
            .await
            .store()?
            .map(|row| row.due_at))
    }

    /// The account and its hold in one transaction.
    async fn insert_held(
        &self,
        user: &User,
        token_hash: [u8; 32],
        requested_at: OffsetDateTime,
        expires_at: OffsetDateTime,
    ) -> Result<(), StoreError> {
        let txn = self.writer().begin().await.store()?;
        // First, so a later read sees an erasure that committed while this insert waited.
        lock_meta(&txn).await?;
        refuse_named_id(&txn, user.id).await?;
        release_address(&txn, self.origin(), &user.email, user.id).await?;
        users::Entity::insert(users::active(user, self.columns())?)
            .exec(&txn)
            .await
            .store()?;
        keep_bundle(&txn, user).await?;
        refuse_used_id(&txn, user.id).await?;
        email_confirmations::Entity::insert(email_confirmations::ActiveModel {
            user_id: Set(user.id.0),
            token_hash: Set(token_hash.to_vec()),
            requested_at: Set(utc(requested_at)),
            expires_at: Set(utc(expires_at)),
        })
        .exec(&txn)
        .await
        .store()?;
        // A failure above drops the transaction, which rolls it back.
        txn.commit().await.store()?;
        Ok(())
    }

    async fn insert_held_with_resilience(
        &self,
        user: &User,
        resilience: UserResilience,
        copy: Option<&SecretKeyCopy>,
        token_hash: [u8; 32],
        requested_at: OffsetDateTime,
        expires_at: OffsetDateTime,
    ) -> Result<(), StoreError> {
        let txn = self.writer().begin().await.store()?;
        // First, so a later read sees an erasure that committed while this insert waited.
        lock_meta(&txn).await?;
        refuse_named_id(&txn, user.id).await?;
        release_address(&txn, self.origin(), &user.email, user.id).await?;
        users::Entity::insert(users::active_with_resilience(
            user,
            resilience,
            copy,
            self.columns(),
        )?)
        .exec(&txn)
        .await
        .store()?;
        keep_bundle(&txn, user).await?;
        refuse_used_id(&txn, user.id).await?;
        sign_from_the_start(&txn, user, resilience).await?;
        email_confirmations::Entity::insert(email_confirmations::ActiveModel {
            user_id: Set(user.id.0),
            token_hash: Set(token_hash.to_vec()),
            requested_at: Set(utc(requested_at)),
            expires_at: Set(utc(expires_at)),
        })
        .exec(&txn)
        .await
        .store()?;
        txn.commit().await.store()?;
        Ok(())
    }

    /// Read from the writer: a hold made a moment ago must be seen, or a stale read would let an
    /// unconfirmed account in.
    async fn email_unconfirmed(&self, id: UserId) -> Result<bool, StoreError> {
        Ok(email_confirmations::Entity::find_by_id(id.0)
            .one(self.writer())
            .await
            .store()?
            .is_some())
    }

    /// An upsert on the account: a new link replaces the one before, which stops working.
    async fn hold_unconfirmed(
        &self,
        id: UserId,
        token_hash: [u8; 32],
        requested_at: OffsetDateTime,
        expires_at: OffsetDateTime,
    ) -> Result<(), StoreError> {
        let row = email_confirmations::ActiveModel {
            user_id: Set(id.0),
            token_hash: Set(token_hash.to_vec()),
            requested_at: Set(utc(requested_at)),
            expires_at: Set(utc(expires_at)),
        };
        let conflict = OnConflict::column(email_confirmations::Column::UserId)
            .update_columns([
                email_confirmations::Column::TokenHash,
                email_confirmations::Column::RequestedAt,
                email_confirmations::Column::ExpiresAt,
            ])
            .to_owned();
        let written = email_confirmations::Entity::insert(row)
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

    async fn confirmation_of(&self, id: UserId) -> Result<Option<EmailConfirmation>, StoreError> {
        Ok(email_confirmations::Entity::find_by_id(id.0)
            .one(self.writer())
            .await
            .store()?
            .map(email_confirmations::Model::into_domain))
    }

    /// The delete is the claim: of two openings of one link, one finds the row to remove.
    async fn spend_confirmation(
        &self,
        token_hash: [u8; 32],
        now: OffsetDateTime,
    ) -> Result<Option<UserId>, StoreError> {
        let Some(row) = email_confirmations::Entity::find()
            .filter(email_confirmations::Column::TokenHash.eq(token_hash.to_vec()))
            .one(self.writer())
            .await
            .store()?
        else {
            return Ok(None);
        };
        if row.expires_at <= now {
            return Ok(None);
        }
        let spent = email_confirmations::Entity::delete_many()
            .filter(email_confirmations::Column::UserId.eq(row.user_id))
            .filter(email_confirmations::Column::TokenHash.eq(token_hash.to_vec()))
            .exec(self.writer())
            .await
            .store()?
            .rows_affected;
        Ok((spent == 1).then_some(UserId(row.user_id)))
    }

    async fn resilience(&self, id: UserId) -> Result<UserResilience, StoreError> {
        let Some(row) = users::Entity::find_by_id(id.0)
            .one(self.reader())
            .await
            .store()?
        else {
            return Ok(UserResilience::default());
        };
        row.resilience()
    }

    async fn set_resilience(
        &self,
        id: UserId,
        resilience: UserResilience,
    ) -> Result<(), StoreError> {
        // Never write `allow_web_vault` here: only its own toggle (`set_allow_web_vault`) writes
        // it, so credential updates cannot race and clobber a concurrent web-vault policy change.
        let row = users::ActiveModel {
            secret_key_version: Set(i64::from(resilience.secret_key_version)),
            opaque_epoch: Set(i64::from(resilience.opaque_epoch.max(1))),
            auth_protocol_version: Set(i64::from(resilience.auth_protocol_version.max(1))),
            ..Default::default()
        };
        users::Entity::update_many()
            .set(row)
            .filter(users::Column::Id.eq(id.0))
            .exec(self.writer())
            .await
            .store()?;
        Ok(())
    }

    async fn opaque2_record(&self, id: UserId) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(users::Entity::find_by_id(id.0)
            .one(self.reader())
            .await
            .store()?
            .and_then(|row| {
                self.columns()
                    .open_optional(Sealed::Opaque2Record, id.0, row.opaque2_record)
            }))
    }

    async fn allow_device_requests(&self, id: UserId) -> Result<bool, StoreError> {
        Ok(users::Entity::find_by_id(id.0)
            .one(self.reader())
            .await
            .store()?
            .is_none_or(|row| row.allow_device_requests != Some(false)))
    }

    async fn set_allow_device_requests(&self, id: UserId, allow: bool) -> Result<(), StoreError> {
        let row = users::ActiveModel {
            allow_device_requests: Set(Some(allow)),
            ..Default::default()
        };
        users::Entity::update_many()
            .set(row)
            .filter(users::Column::Id.eq(id.0))
            .exec(self.writer())
            .await
            .store()?;
        Ok(())
    }

    async fn change_allow_device_requests(
        &self,
        id: UserId,
        allow: bool,
    ) -> Result<bool, StoreError> {
        let row = users::ActiveModel {
            allow_device_requests: Set(Some(allow)),
            ..Default::default()
        };
        // Null is yes, so it counts among the values that turning off changes.
        let other = if allow {
            Condition::all().add(users::Column::AllowDeviceRequests.eq(false))
        } else {
            Condition::any()
                .add(users::Column::AllowDeviceRequests.is_null())
                .add(users::Column::AllowDeviceRequests.eq(true))
        };
        let res = users::Entity::update_many()
            .set(row)
            .filter(users::Column::Id.eq(id.0))
            .filter(other)
            .exec(self.writer())
            .await
            .store()?;
        Ok(res.rows_affected > 0)
    }

    async fn change_allow_web_vault(&self, id: UserId, allow: bool) -> Result<bool, StoreError> {
        let row = users::ActiveModel {
            allow_web_vault: Set(allow),
            ..Default::default()
        };
        let res = users::Entity::update_many()
            .set(row)
            .filter(users::Column::Id.eq(id.0))
            .filter(users::Column::AllowWebVault.eq(!allow))
            .exec(self.writer())
            .await
            .store()?;
        Ok(res.rows_affected > 0)
    }

    async fn sealed_secret_key(&self, id: UserId) -> Result<Option<SecretKeyCopy>, StoreError> {
        let Some(row) = users::Entity::find_by_id(id.0)
            .one(self.reader())
            .await
            .store()?
        else {
            return Ok(None);
        };
        let (Some(sealed), Some(key_version)) =
            (row.sealed_secret_key, row.sealed_secret_key_version)
        else {
            return Ok(None);
        };
        Ok(Some(SecretKeyCopy {
            sealed: self.columns().open(Sealed::SealedSecretKey, id.0, sealed),
            key_version: from_i64_u32(key_version, "secret key copy version")?,
        }))
    }

    async fn set_first_sealed_secret_key(
        &self,
        id: UserId,
        copy: &SecretKeyCopy,
    ) -> Result<FirstCopy, StoreError> {
        // Not for a key version the account has left: a rotation's own copy stays.
        let txn = begin_locked_at(self, id, Some(copy.key_version)).await?;
        let row = users::Entity::find_by_id(id.0)
            .one(&txn)
            .await
            .store()?
            .ok_or(StoreError::NotFound)?;
        if let (Some(sealed), Some(version)) =
            (row.sealed_secret_key, row.sealed_secret_key_version)
            && version == i64::from(copy.key_version)
        {
            let held = SecretKeyCopy {
                sealed: self.columns().open(Sealed::SealedSecretKey, id.0, sealed),
                key_version: copy.key_version,
            };
            return Ok(FirstCopy::of_held(&held, copy));
        }
        let written = users::ActiveModel {
            sealed_secret_key: Set(Some(self.columns().seal(
                Sealed::SealedSecretKey,
                id.0,
                copy.sealed.clone(),
            )?)),
            sealed_secret_key_version: Set(Some(i64::from(copy.key_version))),
            ..Default::default()
        };
        users::Entity::update_many()
            .set(written)
            .filter(users::Column::Id.eq(id.0))
            .exec(&txn)
            .await
            .store()?;
        txn.commit().await.store()?;
        Ok(FirstCopy::Stored)
    }

    async fn set_sealed_secret_key(
        &self,
        id: UserId,
        copy: &SecretKeyCopy,
    ) -> Result<(), StoreError> {
        let txn = begin_locked_at(self, id, Some(copy.key_version)).await?;
        let row = users::ActiveModel {
            sealed_secret_key: Set(Some(self.columns().seal(
                Sealed::SealedSecretKey,
                id.0,
                copy.sealed.clone(),
            )?)),
            sealed_secret_key_version: Set(Some(i64::from(copy.key_version))),
            ..Default::default()
        };
        users::Entity::update_many()
            .set(row)
            .filter(users::Column::Id.eq(id.0))
            .exec(&txn)
            .await
            .store()?;
        txn.commit().await.store()
    }

    async fn set_allow_web_vault(&self, id: UserId, allow: bool) -> Result<bool, StoreError> {
        let row = users::ActiveModel {
            allow_web_vault: Set(allow),
            ..Default::default()
        };
        let res = users::Entity::update_many()
            .set(row)
            .filter(users::Column::Id.eq(id.0))
            .exec(self.writer())
            .await
            .store()?;
        Ok(res.rows_affected > 0)
    }

    async fn remove_password(&self, before: &User, after: &User) -> Result<bool, StoreError> {
        let txn = begin_locked(self, before.id).await?;
        // Re-check passwordless prerequisites under the user row lock so a concurrent passkey
        // deletion cannot race past the count check and leave the account with zero ways in.
        let prf_count = passkeys::Entity::find()
            .filter(passkeys::Column::UserId.eq(before.id.0))
            .all(&txn)
            .await
            .store()?
            .into_iter()
            .filter(|pk| {
                pk.prf_key_version == Some(i64::from(before.key_version))
                    && pk
                        .prf_wrapped_key
                        .as_ref()
                        .is_some_and(|w| w.len() == kemlock_domain::PrfWrap::WRAPPED_KEY_LEN)
            })
            .count();
        let has_current_kit = recovery_kits::Entity::find_by_id(before.id.0)
            .one(&txn)
            .await
            .store()?
            .is_some_and(|kit| kit.key_version == i64::from(before.key_version));
        if prf_count < 2 || !has_current_kit {
            return Err(StoreError::PasswordlessNotReady);
        }
        let row = users::ActiveModel {
            opaque_record: Set(None),
            opaque2_record: Set(None),
            wrapped_root_key: Set(Vec::new()),
            security_stamp: Set(after.security_stamp),
            updated_at: Set(utc(after.updated_at)),
            secret_key_version: Set(0),
            ..Default::default()
        };
        let updated = users::Entity::update_many()
            .set(row)
            .filter(users::Column::Id.eq(before.id.0))
            .filter(users::Column::UpdatedAt.eq(utc(before.updated_at)))
            .filter(users::Column::SecurityStamp.eq(before.security_stamp))
            .exec(&txn)
            .await
            .store()?
            .rows_affected;
        if updated == 0 {
            return Ok(false);
        }
        email_changes::Entity::delete_many()
            .filter(email_changes::Column::UserId.eq(before.id.0))
            .exec(&txn)
            .await
            .store()?;
        txn.commit().await.store()?;
        Ok(true)
    }
}

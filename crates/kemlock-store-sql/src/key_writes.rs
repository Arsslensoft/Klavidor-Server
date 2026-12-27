//! The marks of running writes to accounts' keys and sign-ins ([`KeyWriteMarks`]): a row of
//! `job_leases` for each, which every process on the database sees, and a copy in this process.
//! The copy counts from the moment the write is marked, also while the row waits for the one
//! writer connection of SQLite.

use crate::convert::utc;
use crate::error::StoreResult;
use crate::lease;
use crate::store::SqlStore;
use crate::tables::job_leases;
use kemlock_app::ports::{KeyWriteMarks, StoreError};
use kemlock_domain::UserId;
use sea_orm::ActiveValue::{NotSet, Set};
use sea_orm::{ColumnTrait, EntityTrait, PaginatorTrait, QueryFilter};
use std::sync::PoisonError;
use time::{Duration, OffsetDateTime};

/// What the names of the marks' rows start with.
const KEYS: &str = "keys/";
/// How long a row stands after it was last kept.
const LASTS: Duration = Duration::seconds(60);

/// What the names of an account's rows start with.
fn prefix(user: UserId) -> String {
    format!("{KEYS}{}/", user.0.simple())
}

impl SqlStore {
    /// Whether a write of the account is marked as running, here or by another process.
    pub(crate) async fn key_write_marked(&self, user: UserId) -> Result<bool, StoreError> {
        let here = self
            .key_writes()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .any(|(of, _)| *of == user);
        if here {
            return Ok(true);
        }
        let rows = job_leases::Entity::find()
            .filter(job_leases::Column::Name.starts_with(prefix(user)))
            .filter(job_leases::Column::ExpiresAt.gt(utc(OffsetDateTime::now_utc())))
            .count(self.reader())
            .await
            .store()?;
        Ok(rows > 0)
    }
}

impl KeyWriteMarks for SqlStore {
    async fn mark_key_write(&self, user: UserId, write: &str) -> Result<(), StoreError> {
        self.key_writes()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert((user, write.to_owned()));
        let row = async {
            // What processes that stopped left of this account.
            job_leases::Entity::delete_many()
                .filter(job_leases::Column::Name.starts_with(prefix(user)))
                .filter(job_leases::Column::ExpiresAt.lt(utc(OffsetDateTime::now_utc())))
                .exec(self.writer())
                .await
                .store()?;
            let name = format!("{}{write}", prefix(user));
            lease::try_acquire(self.writer(), &name, write, LASTS).await?;
            Ok::<(), StoreError>(())
        }
        .await;
        if row.is_err() {
            self.forget_key_write(user, write);
        }
        row
    }

    async fn keep_key_write(&self, user: UserId, write: &str) -> Result<(), StoreError> {
        let kept = job_leases::ActiveModel {
            name: NotSet,
            holder: NotSet,
            expires_at: Set(utc(OffsetDateTime::now_utc()) + LASTS),
        };
        job_leases::Entity::update_many()
            .set(kept)
            .filter(job_leases::Column::Name.eq(format!("{}{write}", prefix(user))))
            .exec(self.writer())
            .await
            .store()?;
        Ok(())
    }

    async fn unmark_key_write(&self, user: UserId, write: &str) -> Result<(), StoreError> {
        let name = format!("{}{write}", prefix(user));
        let taken_back = lease::release(self.writer(), &name, write).await;
        self.forget_key_write(user, write);
        taken_back
    }

    fn forget_key_write(&self, user: UserId, write: &str) {
        self.key_writes()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&(user, write.to_owned()));
    }
}

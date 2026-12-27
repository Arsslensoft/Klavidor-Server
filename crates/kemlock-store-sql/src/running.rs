//! Which server processes run on the database, and whether its server key is being replaced.
//!
//! Both are rows of `job_leases`. A server says it is running and keeps saying so; a key rotation
//! takes its claim and then looks for those rows. A server says first and looks for the claim
//! after, so of a server and a rotation that start together, one sees the other.

use crate::convert::utc;
use crate::error::StoreResult;
use crate::lease;
use crate::store::SqlStore;
use crate::tables::job_leases;
use kemlock_app::ports::StoreError;
use sea_orm::ActiveValue::{NotSet, Set};
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
use time::{Duration, OffsetDateTime};

/// What the names of running servers' rows start with.
const RUNNING: &str = "running/";
/// The claim of a server key rotation.
const ROTATION: &str = "server-key-rotation";

impl SqlStore {
    /// Records that the server process `process` runs, and counts as running for `lasting` from
    /// now unless it says so again. `false` when it did not count until now: it is new, or it was
    /// quiet for so long that something may have gone ahead without it.
    pub async fn say_running(
        &self,
        process: &str,
        holder: &str,
        lasting: Duration,
    ) -> Result<bool, StoreError> {
        let name = format!("{RUNNING}{process}");
        let now = utc(OffsetDateTime::now_utc());
        let renewed = || job_leases::ActiveModel {
            name: NotSet,
            holder: Set(holder.to_owned()),
            expires_at: Set(now + lasting),
        };
        let counted = job_leases::Entity::update_many()
            .set(renewed())
            .filter(job_leases::Column::Name.eq(name.as_str()))
            .filter(job_leases::Column::ExpiresAt.gt(now))
            .exec(self.writer())
            .await
            .store()?
            .rows_affected;
        if counted > 0 {
            return Ok(true);
        }
        let lapsed = job_leases::Entity::update_many()
            .set(renewed())
            .filter(job_leases::Column::Name.eq(name.as_str()))
            .exec(self.writer())
            .await
            .store()?
            .rows_affected;
        if lapsed == 0 {
            lease::try_acquire(self.writer(), &name, holder, lasting).await?;
        }
        Ok(false)
    }

    /// Removes the rows of servers that ended without taking their word back.
    pub async fn forget_stopped(&self) -> Result<(), StoreError> {
        job_leases::Entity::delete_many()
            .filter(job_leases::Column::Name.starts_with(RUNNING))
            .filter(job_leases::Column::ExpiresAt.lt(utc(OffsetDateTime::now_utc())))
            .exec(self.writer())
            .await
            .store()?;
        Ok(())
    }

    /// The server process `process` has stopped.
    pub async fn say_stopped(&self, process: &str) -> Result<(), StoreError> {
        job_leases::Entity::delete_many()
            .filter(job_leases::Column::Name.eq(format!("{RUNNING}{process}")))
            .exec(self.writer())
            .await
            .store()?;
        Ok(())
    }

    /// What each server process that counts as running said it is.
    pub async fn running_servers(&self) -> Result<Vec<String>, StoreError> {
        let rows = job_leases::Entity::find()
            .filter(job_leases::Column::Name.starts_with(RUNNING))
            .filter(job_leases::Column::ExpiresAt.gt(utc(OffsetDateTime::now_utc())))
            .all(self.writer())
            .await
            .store()?;
        Ok(rows.into_iter().map(|row| row.holder).collect())
    }

    /// Who holds the claim of a server key rotation, if anyone does.
    pub async fn rotation_claim(&self) -> Result<Option<String>, StoreError> {
        let claim = job_leases::Entity::find()
            .filter(job_leases::Column::Name.eq(ROTATION))
            .filter(job_leases::Column::ExpiresAt.gt(utc(OffsetDateTime::now_utc())))
            .one(self.writer())
            .await
            .store()?;
        Ok(claim.map(|row| row.holder))
    }

    /// Whether a server key rotation holds its claim.
    pub async fn rotation_under_way(&self) -> Result<bool, StoreError> {
        Ok(self.rotation_claim().await?.is_some())
    }

    /// Gives the claim `from` holds the name `to`, for `lasting` from now. `false` when `from`
    /// holds it no longer: of two that started from one name, one gets its own.
    pub async fn rename_rotation(
        &self,
        from: &str,
        to: &str,
        lasting: Duration,
    ) -> Result<bool, StoreError> {
        let renamed = job_leases::ActiveModel {
            name: NotSet,
            holder: Set(to.to_owned()),
            expires_at: Set(utc(OffsetDateTime::now_utc()) + lasting),
        };
        let found = job_leases::Entity::update_many()
            .set(renamed)
            .filter(job_leases::Column::Name.eq(ROTATION))
            .filter(job_leases::Column::Holder.eq(from))
            .exec(self.writer())
            .await
            .store()?
            .rows_affected;
        Ok(found == 1)
    }

    /// Takes the rotation's claim for `holder`; a run with the same `holder` that stopped keeps it
    /// for the next. `Ok(false)` when another holds it, unless `force` takes it from them.
    pub async fn claim_rotation(
        &self,
        holder: &str,
        lasting: Duration,
        force: bool,
    ) -> Result<bool, StoreError> {
        let dropped =
            job_leases::Entity::delete_many().filter(job_leases::Column::Name.eq(ROTATION));
        let dropped = if force {
            dropped
        } else {
            dropped.filter(job_leases::Column::Holder.eq(holder))
        };
        dropped.exec(self.writer()).await.store()?;
        lease::try_acquire(self.writer(), ROTATION, holder, lasting).await
    }

    /// Gives the rotation's claim back, if `holder` has it.
    pub async fn release_rotation(&self, holder: &str) -> Result<(), StoreError> {
        lease::release(self.writer(), ROTATION, holder).await
    }
}

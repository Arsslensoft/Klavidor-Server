//! Moving everything the database keeps sealed from one `server.key` to another, in one
//! transaction: the sealed columns, the second-step secrets and recovery codes, the single
//! sign-on client secret, the secret settings, the push installation key, the copies of the data
//! folder's key files and the server setups of each epoch.
//!
//! A value that opens with the new key is left alone, so running it again is harmless. A value
//! keeps the purpose it opens under. What opens with neither key is reported and left as it is,
//! except the key files and setups: without those no password works, so the whole transaction is
//! given up.

use crate::column_seal::{Column, Columns, Rewrite, is_sealed, rewrite};
use crate::error::StoreResult;
use crate::repo::push::{INSTALLATION_KEY, from_hex, to_hex};
use crate::store::SqlStore;
use crate::tables::sso::settings as sso_settings;
use crate::tables::{opaque_epochs, settings, two_factor, two_factor_recovery};
use kemlock_app::admin::settings::{DEFINITIONS, KEY_PREFIX, Kind, purpose as setting_purpose};
use kemlock_app::b64url;
use kemlock_app::passkeys::PURPOSE_WEBAUTHN;
use kemlock_app::ports::{StoreError, TwoFactorMethod};
use kemlock_app::push::PURPOSE_PUSH_INSTALLATION_KEY;
use kemlock_app::sealed::{PURPOSE_TOTP, bound_purpose};
use kemlock_app::sso::model::PURPOSE_CLIENT_SECRET;
use kemlock_app::two_step::{PURPOSE_DUO, PURPOSE_EMAIL, PURPOSE_RECOVERY, PURPOSE_YUBIKEY};
use kemlock_crypto::seal::ServerSeal;
use kemlock_domain::UserId;
use sea_orm::sea_query::Expr;
use sea_orm::{ColumnTrait, DatabaseTransaction, EntityTrait, QueryFilter, TransactionTrait};

/// The names of the database's copies of the data folder's files.
const FILE_PREFIX: &str = "server.file.";

/// What the server knows about what it sealed and the store doesn't.
#[derive(Debug)]
pub struct ResealPurposes {
    /// The data folder's sealed files by name, with the purpose of each.
    pub files: Vec<(String, String)>,
    pub opaque_epoch: fn(u32) -> String,
    pub opaque2_epoch: fn(u32) -> String,
    /// Sealed values of the server's own in the settings table, as base64url, with the purpose
    /// of each.
    pub settings: Vec<(String, String)>,
    /// Files whose copy gets a value of its own, sealed under the new key, in place of the old
    /// one resealed: a key that is made anew.
    pub renewed: Vec<(String, Vec<u8>)>,
}

/// What a resealing did, or would do.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResealReport {
    /// Values sealed under the new key.
    pub resealed: u64,
    /// Values that were under the new key already.
    pub already: u64,
    /// What opens with neither key, named, and left as it is.
    pub unreadable: Vec<String>,
}

/// Why a resealing failed.
#[derive(Debug)]
pub struct ResealError {
    pub error: StoreError,
    /// The commit was tried and its outcome is not known: the values may be under the new key.
    pub may_have_moved: bool,
}

enum Outcome {
    Already,
    Resealed(Vec<u8>),
    Unreadable,
}

struct Keys<'a> {
    old: &'a ServerSeal,
    new: &'a ServerSeal,
}

impl Keys<'_> {
    /// `value`, sealed under one of `purposes`, moved to the new key under the same purpose.
    fn reseal(&self, purposes: &[&str], value: &[u8]) -> Result<Outcome, StoreError> {
        if purposes.iter().any(|p| self.new.open(p, value).is_ok()) {
            return Ok(Outcome::Already);
        }
        for purpose in purposes {
            if let Ok(plain) = self.old.open(purpose, value) {
                let sealed = self.new.try_seal(purpose, &plain).map_err(|_| {
                    StoreError::Backend("couldn't seal under the new server key".to_owned())
                })?;
                return Ok(Outcome::Resealed(sealed));
            }
        }
        Ok(Outcome::Unreadable)
    }
}

impl ResealReport {
    /// Counts `outcome` and returns the value to write, if one is.
    fn take(&mut self, outcome: Outcome, what: impl FnOnce() -> String) -> Option<Vec<u8>> {
        match outcome {
            Outcome::Already => {
                self.already += 1;
                None
            }
            Outcome::Resealed(value) => {
                self.resealed += 1;
                Some(value)
            }
            Outcome::Unreadable => {
                self.unreadable.push(what());
                None
            }
        }
    }
}

/// A key file or setup that opens with neither key ends the whole resealing.
fn essential(outcome: Outcome, what: &str) -> Result<Outcome, StoreError> {
    match outcome {
        Outcome::Unreadable => Err(StoreError::Backend(format!(
            "{what} opens with neither server key: is the current one the one this database was \
             used with? Nothing was changed"
        ))),
        other => Ok(other),
    }
}

impl SqlStore {
    /// Moves everything sealed in the database from `old` to `new`, all of it or nothing. With
    /// `dry_run` it does the work, reports it and keeps nothing. Every server on the database
    /// has to be stopped. The error says whether the database may have moved all the same.
    pub async fn reseal(
        &self,
        old: &ServerSeal,
        new: &ServerSeal,
        purposes: &ResealPurposes,
        dry_run: bool,
    ) -> Result<ResealReport, ResealError> {
        let unchanged = |error| ResealError {
            error,
            may_have_moved: false,
        };
        let txn = self.writer().begin().await.store().map_err(unchanged)?;
        let outcome = reseal_in(&txn, &Keys { old, new }, purposes).await;
        match outcome {
            Ok(report) if !dry_run => {
                // A commit whose answer is lost may have happened.
                txn.commit().await.store().map_err(|error| ResealError {
                    error,
                    may_have_moved: true,
                })?;
                Ok(report)
            }
            outcome => {
                if let Err(e) = txn.rollback().await {
                    tracing::warn!(error = %e, "rollback after a resealing failed");
                }
                outcome.map_err(unchanged)
            }
        }
    }
}

async fn reseal_in(
    txn: &DatabaseTransaction,
    keys: &Keys<'_>,
    purposes: &ResealPurposes,
) -> Result<ResealReport, StoreError> {
    let mut report = ResealReport::default();
    files_and_setups(txn, keys, purposes, &mut report).await?;
    columns(txn, keys, &mut report).await?;
    second_steps(txn, keys, &mut report).await?;
    secrets(txn, keys, &purposes.settings, &mut report).await?;
    Ok(report)
}

async fn files_and_setups(
    txn: &DatabaseTransaction,
    keys: &Keys<'_>,
    purposes: &ResealPurposes,
    report: &mut ResealReport,
) -> Result<(), StoreError> {
    for (name, purpose) in &purposes.files {
        let key = format!("{FILE_PREFIX}{name}");
        let Some(row) = settings::Entity::find_by_id(key.clone())
            .one(txn)
            .await
            .store()?
        else {
            continue;
        };
        let value = b64url::decode(&row.value)
            .ok_or_else(|| StoreError::Backend(format!("the stored copy of {name} is damaged")))?;
        let outcome = essential(keys.reseal(&[purpose], &value)?, name)?;
        let Some(resealed) = report.take(outcome, || name.clone()) else {
            continue;
        };
        let written = purposes
            .renewed
            .iter()
            .find(|(renewed, _)| renewed == name)
            .map_or(resealed, |(_, value)| value.clone());
        put_setting(txn, &key, b64url::encode(&written)).await?;
    }

    for row in opaque_epochs::Entity::find().all(txn).await.store()? {
        let epoch = u32::try_from(row.epoch)
            .map_err(|_| StoreError::Backend("an epoch is out of range".to_owned()))?;
        let what = format!("the password setup of epoch {epoch}");
        let purpose = (purposes.opaque_epoch)(epoch);
        let outcome = essential(keys.reseal(&[&purpose], &row.sealed_setup)?, &what)?;
        if let Some(value) = report.take(outcome, || what.clone()) {
            opaque_epochs::Entity::update_many()
                .col_expr(opaque_epochs::Column::SealedSetup, Expr::value(value))
                .filter(opaque_epochs::Column::Epoch.eq(row.epoch))
                .exec(txn)
                .await
                .store()?;
        }
        let Some(sealed) = &row.sealed_opaque2_setup else {
            continue;
        };
        let purpose = (purposes.opaque2_epoch)(epoch);
        let outcome = essential(keys.reseal(&[&purpose], sealed)?, &what)?;
        if let Some(value) = report.take(outcome, || what.clone()) {
            opaque_epochs::Entity::update_many()
                .col_expr(
                    opaque_epochs::Column::SealedOpaque2Setup,
                    Expr::value(value),
                )
                .filter(opaque_epochs::Column::Epoch.eq(row.epoch))
                .exec(txn)
                .await
                .store()?;
        }
    }
    Ok(())
}

async fn columns(
    txn: &DatabaseTransaction,
    keys: &Keys<'_>,
    report: &mut ResealReport,
) -> Result<(), StoreError> {
    let old = Columns::new(keys.old.clone());
    let new = Columns::new(keys.new.clone());
    for column in Column::ALL {
        rewrite(txn, column, |account, value| {
            if value.is_empty() {
                return Ok(Rewrite::Keep);
            }
            if is_sealed(&value) && new.try_open(column, account, &value).is_some() {
                report.already += 1;
                return Ok(Rewrite::Keep);
            }
            let Some(plain) = old.try_open(column, account, &value) else {
                report.unreadable.push(format!(
                    "{}.{} of account {account}",
                    column.table(),
                    column.name()
                ));
                return Ok(Rewrite::Keep);
            };
            report.resealed += 1;
            new.seal(column, account, plain).map(Rewrite::Write)
        })
        .await?;
    }
    Ok(())
}

async fn second_steps(
    txn: &DatabaseTransaction,
    keys: &Keys<'_>,
    report: &mut ResealReport,
) -> Result<(), StoreError> {
    for row in two_factor::Entity::find().all(txn).await.store()? {
        let what = || format!("the {} second step of account {}", row.method, row.user_id);
        let Some(method) = TwoFactorMethod::parse(&row.method) else {
            report.unreadable.push(what());
            continue;
        };
        let bare = match method {
            TwoFactorMethod::Totp => PURPOSE_TOTP,
            TwoFactorMethod::WebAuthn => PURPOSE_WEBAUTHN,
            TwoFactorMethod::Email => PURPOSE_EMAIL,
            TwoFactorMethod::YubiKey => PURPOSE_YUBIKEY,
            TwoFactorMethod::Duo => PURPOSE_DUO,
        };
        let bound = bound_purpose(bare, UserId(row.user_id));
        let outcome = keys.reseal(&[&bound, bare], &row.sealed_secret)?;
        if let Some(value) = report.take(outcome, what) {
            two_factor::Entity::update_many()
                .col_expr(two_factor::Column::SealedSecret, Expr::value(value))
                .filter(two_factor::Column::UserId.eq(row.user_id))
                .filter(two_factor::Column::Method.eq(row.method.clone()))
                .exec(txn)
                .await
                .store()?;
        }
    }

    for row in two_factor_recovery::Entity::find().all(txn).await.store()? {
        let bound = bound_purpose(PURPOSE_RECOVERY, UserId(row.user_id));
        let outcome = keys.reseal(&[&bound, PURPOSE_RECOVERY], &row.sealed_code)?;
        let what = || format!("the recovery code of account {}", row.user_id);
        if let Some(value) = report.take(outcome, what) {
            two_factor_recovery::Entity::update_many()
                .col_expr(two_factor_recovery::Column::SealedCode, Expr::value(value))
                .filter(two_factor_recovery::Column::UserId.eq(row.user_id))
                .filter(two_factor_recovery::Column::SealedCode.eq(row.sealed_code.clone()))
                .exec(txn)
                .await
                .store()?;
        }
    }
    Ok(())
}

async fn secrets(
    txn: &DatabaseTransaction,
    keys: &Keys<'_>,
    server_settings: &[(String, String)],
    report: &mut ResealReport,
) -> Result<(), StoreError> {
    for row in sso_settings::Entity::find().all(txn).await.store()? {
        let Some(sealed) = row.sealed_client_secret else {
            continue;
        };
        let outcome = keys.reseal(&[PURPOSE_CLIENT_SECRET], &sealed)?;
        let what = || "the single sign-on client secret".to_owned();
        if let Some(value) = report.take(outcome, what) {
            sso_settings::Entity::update_many()
                .col_expr(
                    sso_settings::Column::SealedClientSecret,
                    Expr::value(Some(value)),
                )
                .filter(sso_settings::Column::Id.eq(row.id))
                .exec(txn)
                .await
                .store()?;
        }
    }

    let console = DEFINITIONS
        .iter()
        .filter(|d| d.kind == Kind::Secret)
        .map(|d| (format!("{KEY_PREFIX}{}", d.key), setting_purpose(d.key)));
    for (key, purpose) in console.chain(server_settings.iter().cloned()) {
        let Some(row) = settings::Entity::find_by_id(key.clone())
            .one(txn)
            .await
            .store()?
        else {
            continue;
        };
        if row.value.is_empty() {
            continue;
        }
        let what = || format!("the setting {key}");
        let Some(sealed) = b64url::decode(&row.value) else {
            report.unreadable.push(what());
            continue;
        };
        let outcome = keys.reseal(&[&purpose], &sealed)?;
        if let Some(value) = report.take(outcome, what) {
            put_setting(txn, &key, b64url::encode(&value)).await?;
        }
    }

    if let Some(row) = settings::Entity::find_by_id(INSTALLATION_KEY.to_owned())
        .one(txn)
        .await
        .store()?
    {
        let what = || "the push installation key".to_owned();
        match from_hex(&row.value) {
            Some(sealed) => {
                let outcome = keys.reseal(&[PURPOSE_PUSH_INSTALLATION_KEY], &sealed)?;
                if let Some(value) = report.take(outcome, what) {
                    put_setting(txn, INSTALLATION_KEY, to_hex(&value)).await?;
                }
            }
            None => report.unreadable.push(what()),
        }
    }
    Ok(())
}

async fn put_setting(
    txn: &DatabaseTransaction,
    key: &str,
    value: String,
) -> Result<(), StoreError> {
    settings::Entity::update_many()
        .col_expr(settings::Column::Value, Expr::value(value))
        .filter(settings::Column::Key.eq(key))
        .exec(txn)
        .await
        .store()?;
    Ok(())
}

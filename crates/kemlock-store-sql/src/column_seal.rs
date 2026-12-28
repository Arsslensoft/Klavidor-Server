//! The password records and wrapped keys of accounts, sealed under `server.key` at rest, so that
//! the rows alone say nothing about anyone's master password. Copies made of a value before it was
//! sealed, and the old row versions a database keeps, are as they were (`docs/backups.md`).
//!
//! Each value is sealed under a purpose naming its column and its account, so it doesn't open in
//! another row or another column. The stored form is [`MARKER`] followed by
//! [`ServerSeal`]'s output. A value without the marker is one written before values were sealed
//! and is read as it is, so every value is readable in one form or the other at any moment: while
//! [`SqlStore::seal_columns`] runs, after it was interrupted, and after an older backup is
//! restored. Empty values (an account with no password has an empty wrap) stay empty.
//!
//! Only this crate sees the stored form: domain values are plain.

use crate::error::StoreResult;
use crate::store::SqlStore;
use kemlock_app::ports::StoreError;
use kemlock_crypto::seal::ServerSeal;
use sea_orm::ConnectionTrait;
use sea_orm::sea_query::{Alias, Expr, ExprTrait, Order, Query};
use std::sync::Arc;
use uuid::Uuid;

/// What a sealed value starts with. No value written before sealing does.
const MARKER: &[u8] = b"\0KLSEAL1";
/// How many rows one read of [`rewrite`] takes.
const BATCH: u64 = 200;

/// Whether a value read from a sealed column is still in its stored form, because it didn't
/// open. Which column it came from can't be told from it, so it is never written to another.
pub(crate) fn is_unopened(value: &Option<Vec<u8>>) -> bool {
    value.as_ref().is_some_and(|v| v.starts_with(MARKER))
}

/// A column that is kept sealed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Column {
    OpaqueRecord,
    Opaque2Record,
    WrappedRootKey,
    SealedSecretKey,
    ChangeOpaqueRecord,
    ChangeWrappedRootKey,
    ChangeSealedSecretKey,
}

impl Column {
    pub(crate) const ALL: [Column; 7] = [
        Column::OpaqueRecord,
        Column::Opaque2Record,
        Column::WrappedRootKey,
        Column::SealedSecretKey,
        Column::ChangeOpaqueRecord,
        Column::ChangeWrappedRootKey,
        Column::ChangeSealedSecretKey,
    ];

    pub(crate) fn table(self) -> &'static str {
        match self {
            Column::OpaqueRecord
            | Column::Opaque2Record
            | Column::WrappedRootKey
            | Column::SealedSecretKey => "users",
            Column::ChangeOpaqueRecord
            | Column::ChangeWrappedRootKey
            | Column::ChangeSealedSecretKey => "email_changes",
        }
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Column::OpaqueRecord | Column::ChangeOpaqueRecord => "opaque_record",
            Column::Opaque2Record => "opaque2_record",
            Column::WrappedRootKey | Column::ChangeWrappedRootKey => "wrapped_root_key",
            Column::SealedSecretKey | Column::ChangeSealedSecretKey => "sealed_secret_key",
        }
    }

    /// The column that names the row's account.
    pub(crate) fn key(self) -> &'static str {
        match self.table() {
            "users" => "id",
            _ => "user_id",
        }
    }

    fn purpose(self, account: Uuid) -> String {
        format!("column:{}.{}:{account}", self.table(), self.name())
    }
}

/// Seals and opens the columns, with the server's seal once the server has given it.
#[derive(Clone, Default)]
pub(crate) struct Columns(Option<Arc<ServerSeal>>);

impl std::fmt::Debug for Columns {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Columns").finish_non_exhaustive()
    }
}

/// What a store without a seal reads and writes with: values pass as they are.
pub(crate) static UNSEALED: Columns = Columns(None);

impl Columns {
    pub(crate) fn new(seal: ServerSeal) -> Columns {
        Columns(Some(Arc::new(seal)))
    }

    /// The form `value` of `account`'s `column` is stored in. An empty value and one that is
    /// sealed already (one that couldn't be opened, written back) stay as they are.
    pub(crate) fn seal(
        &self,
        column: Column,
        account: Uuid,
        value: Vec<u8>,
    ) -> Result<Vec<u8>, StoreError> {
        let Some(seal) = &self.0 else {
            return Ok(value);
        };
        if value.is_empty() || value.starts_with(MARKER) {
            return Ok(value);
        }
        let sealed = seal
            .try_seal(&column.purpose(account), &value)
            .map_err(|_| StoreError::Backend("couldn't seal a stored value".to_owned()))?;
        let mut out = Vec::with_capacity(MARKER.len() + sealed.len());
        out.extend_from_slice(MARKER);
        out.extend_from_slice(&sealed);
        Ok(out)
    }

    /// The value behind what is stored, or `None` for a sealed one that doesn't open.
    pub(crate) fn try_open(&self, column: Column, account: Uuid, value: &[u8]) -> Option<Vec<u8>> {
        if !value.starts_with(MARKER) {
            return Some(value.to_vec());
        }
        let seal = self.0.as_ref()?;
        seal.open(&column.purpose(account), &value[MARKER.len()..])
            .ok()
            .map(|plain| plain.to_vec())
    }

    /// The value behind what is stored. A sealed value that doesn't open (another `server.key`,
    /// or a row moved to another account) is returned as stored and logged: the account's other
    /// ways in still work, and writing the row back loses nothing.
    pub(crate) fn open(&self, column: Column, account: Uuid, value: Vec<u8>) -> Vec<u8> {
        match self.try_open(column, account, &value) {
            Some(plain) => plain,
            None => {
                tracing::error!(
                    table = column.table(),
                    column = column.name(),
                    %account,
                    "a sealed value doesn't open: is server.key the one this database was used with?"
                );
                value
            }
        }
    }

    /// [`open`](Self::open) for a column that may be NULL.
    pub(crate) fn open_optional(
        &self,
        column: Column,
        account: Uuid,
        value: Option<Vec<u8>>,
    ) -> Option<Vec<u8>> {
        value.map(|value| self.open(column, account, value))
    }

    /// [`seal`](Self::seal) for a column that may be NULL.
    pub(crate) fn seal_optional(
        &self,
        column: Column,
        account: Uuid,
        value: Option<Vec<u8>>,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        value
            .map(|value| self.seal(column, account, value))
            .transpose()
    }

    /// Seals an ephemeral secret column under `server.key` using an explicit domain-separated
    /// `purpose` (for tables whose rows are not keyed by a single user `Uuid`). When no seal is
    /// configured (e.g., standalone unit tests), returns `value` unchanged.
    pub(crate) fn seal_secret(&self, purpose: &str, value: Vec<u8>) -> Result<Vec<u8>, StoreError> {
        let Some(seal) = &self.0 else {
            return Ok(value);
        };
        if value.is_empty() || value.starts_with(MARKER) {
            return Ok(value);
        }
        let sealed = seal
            .try_seal(purpose, &value)
            .map_err(|_| StoreError::Backend("couldn't seal a stored secret".to_owned()))?;
        let mut out = Vec::with_capacity(MARKER.len() + sealed.len());
        out.extend_from_slice(MARKER);
        out.extend_from_slice(&sealed);
        Ok(out)
    }

    /// Opens an ephemeral secret previously sealed with [`seal_secret`](Self::seal_secret).
    pub(crate) fn open_secret(&self, purpose: &str, value: &[u8]) -> Result<Vec<u8>, StoreError> {
        if !value.starts_with(MARKER) {
            return Ok(value.to_vec());
        }
        let Some(seal) = &self.0 else {
            return Err(StoreError::Backend(
                "stored secret is sealed but server.key is not loaded".to_owned(),
            ));
        };
        seal.open(purpose, &value[MARKER.len()..])
            .map(|plain| plain.to_vec())
            .map_err(|_| StoreError::Backend("couldn't open a sealed secret".to_owned()))
    }
}

/// Whether `value` is in the sealed form.
pub(crate) fn is_sealed(value: &[u8]) -> bool {
    value.starts_with(MARKER)
}

/// What a walk over the sealed columns decided for one value.
pub(crate) enum Rewrite {
    Keep,
    Write(Vec<u8>),
}

/// Walks the values of `column` by account and writes what `change` answers over each, only where
/// the row still holds the value that was read. Returns how many were written.
pub(crate) async fn rewrite<C: ConnectionTrait>(
    conn: &C,
    column: Column,
    mut change: impl FnMut(Uuid, Vec<u8>) -> Result<Rewrite, StoreError>,
) -> Result<u64, StoreError> {
    let table = || Alias::new(column.table());
    let name = || Alias::new(column.name());
    let key = || Alias::new(column.key());
    let mut last: Option<Uuid> = None;
    let mut written = 0;
    loop {
        let mut query = Query::select();
        query
            .column(key())
            .column(name())
            .from(table())
            .and_where(Expr::col(name()).is_not_null())
            .order_by(key(), Order::Asc)
            .limit(BATCH);
        if let Some(last) = last {
            query.and_where(Expr::col(key()).gt(last));
        }
        let rows = conn.query_all(&query).await.store()?;
        let full = rows.len() as u64 == BATCH;
        for row in rows {
            let account: Uuid = row.try_get("", column.key()).store()?;
            let value: Vec<u8> = row.try_get("", column.name()).store()?;
            last = Some(account);
            let Rewrite::Write(new) = change(account, value.clone())? else {
                continue;
            };
            let update = Query::update()
                .table(table())
                .value(name(), new)
                .and_where(Expr::col(key()).eq(account))
                .and_where(Expr::col(name()).eq(value))
                .to_owned();
            written += conn.execute(&update).await.store()?.rows_affected();
        }
        if !full {
            return Ok(written);
        }
    }
}

impl SqlStore {
    /// Gives the store the server's seal: from now on the password records and wrapped keys of
    /// accounts are written sealed, and sealed ones are opened. The server calls it right after
    /// connecting, before anything reads or writes an account. The first call counts.
    pub fn set_column_seal(&self, seal: ServerSeal) {
        self.keep_columns(Columns::new(seal));
    }

    /// Seals every value of the sealed columns that is still plain, row by row, and returns how
    /// many it sealed. It may be interrupted and run again at any moment, so the server runs it
    /// at every start: a database restored from an older backup is sealed by the next one.
    pub async fn seal_columns(&self) -> Result<u64, StoreError> {
        let columns = self.columns().clone();
        if columns.0.is_none() {
            return Ok(0);
        }
        let mut sealed = 0;
        for column in Column::ALL {
            sealed += rewrite(self.writer(), column, |account, value| {
                if value.is_empty() || value.starts_with(MARKER) {
                    Ok(Rewrite::Keep)
                } else {
                    columns.seal(column, account, value).map(Rewrite::Write)
                }
            })
            .await?;
        }
        Ok(sealed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn columns(fill: u8) -> Columns {
        Columns::new(ServerSeal::new(&[fill; 32]))
    }

    #[test]
    fn a_value_opens_only_in_its_own_column_and_account() {
        let (account, other) = (Uuid::new_v4(), Uuid::new_v4());
        let c = columns(1);
        let stored = c
            .seal(Column::WrappedRootKey, account, vec![7; 60])
            .expect("sealed");
        assert!(stored.starts_with(MARKER));
        assert_eq!(
            c.open(Column::WrappedRootKey, account, stored.clone()),
            vec![7; 60]
        );
        for (column, who) in [
            (Column::OpaqueRecord, account),
            (Column::ChangeWrappedRootKey, account),
            (Column::WrappedRootKey, other),
        ] {
            assert_eq!(c.open(column, who, stored.clone()), stored);
        }
        assert_eq!(
            columns(2).open(Column::WrappedRootKey, account, stored.clone()),
            stored
        );
    }

    #[test]
    fn plain_and_empty_values_pass_and_nothing_is_sealed_twice() {
        let account = Uuid::new_v4();
        let c = columns(1);
        assert_eq!(
            c.open(Column::OpaqueRecord, account, vec![1, 2]),
            vec![1, 2]
        );
        let empty = c.seal(Column::WrappedRootKey, account, Vec::new());
        assert_eq!(empty, Ok(Vec::new()));
        let once = c
            .seal(Column::OpaqueRecord, account, vec![3; 192])
            .expect("sealed");
        assert_eq!(
            c.seal(Column::OpaqueRecord, account, once.clone()),
            Ok(once)
        );
        // With no seal the store reads and writes values as they are.
        assert_eq!(
            UNSEALED.seal(Column::OpaqueRecord, account, vec![9]),
            Ok(vec![9])
        );
    }
}

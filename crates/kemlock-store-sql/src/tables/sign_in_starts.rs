//! `sign_in_starts`: per address asked for (by its hash), how many password sign-ins were begun
//! and not finished in the current day. No row means none.

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "sign_in_starts")]
pub struct Model {
    /// SHA-256 of the address, in hex: addresses with no account are counted alike.
    #[sea_orm(primary_key, auto_increment = false)]
    pub subject: String,
    /// The account of the address, when there is one.
    pub user_id: Option<Uuid>,
    /// When the current window began (Unix seconds).
    pub window_start: i64,
    /// Starts of the window that no right password finished.
    pub count: i64,
    /// When the owner and the admins were last told (Unix seconds).
    pub alerted_at: Option<i64>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}

//! `attachment_origins`: which peer an attachment row was listed by, or that it was deleted here.

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "attachment_origins")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub attachment_id: Uuid,
    pub owner_type: i16,
    pub owner_id: Uuid,
    /// The server whose listing the row was made from.
    pub peer: Option<Uuid>,
    /// Unix seconds the file was deleted here.
    pub removed_at: Option<i64>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}

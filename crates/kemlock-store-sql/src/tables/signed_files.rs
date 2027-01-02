//! `signed_files`: the digest and signature of an attachment, kept beside the row so a peer
//! that asks for signed files can be answered, and so a fetched file is checked against the
//! digest its signer hashed.

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "signed_files")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub attachment_id: Uuid,
    pub owner_type: i16,
    pub owner_id: Uuid,
    pub digest: Vec<u8>,
    pub signer: Uuid,
    pub envelope: Vec<u8>,
    pub deleted: bool,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}

//! `sso_removed_identities`: the identities an account removed, with those it has allowed again
//! since (`allowed_at`).

use kemlock_app::sso::RemovedIdentity;
use kemlock_domain::UserId;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "sso_removed_identities")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub user_id: Uuid,
    #[sea_orm(primary_key, auto_increment = false)]
    pub issuer: String,
    #[sea_orm(primary_key, auto_increment = false)]
    pub subject: String,
    pub email: String,
    pub removed_at: TimeDateTimeWithTimeZone,
    /// When the owner was last told of a sign-in tried with it.
    pub told_at: Option<TimeDateTimeWithTimeZone>,
    pub allowed_at: Option<TimeDateTimeWithTimeZone>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}

impl Model {
    pub(crate) fn into_domain(self) -> RemovedIdentity {
        RemovedIdentity {
            issuer: self.issuer,
            subject: self.subject,
            user: UserId(self.user_id),
            email: self.email,
            removed_at: self.removed_at,
        }
    }
}

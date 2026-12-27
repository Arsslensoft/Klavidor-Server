//! `devices.approved_by`: the device that approved this one's sign-in.
//! `users.allow_device_requests`: whether new devices may ask the account to approve them; null is
//! yes.

use sea_orm_migration::prelude::*;
use sea_orm_migration::schema as c;

#[derive(DeriveMigrationName)]
pub(crate) struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        if !manager.has_column("devices", "approved_by").await? {
            manager
                .alter_table(
                    Table::alter()
                        .table("devices")
                        .add_column(c::uuid_null("approved_by"))
                        .to_owned(),
                )
                .await?;
        }
        if !manager.has_column("users", "allow_device_requests").await? {
            manager
                .alter_table(
                    Table::alter()
                        .table("users")
                        .add_column(ColumnDef::new("allow_device_requests").boolean().null())
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }
}

//! `used_send_ids`: every Send id this server has stored, and for which account. A Send's link names
//! its id and carries the key that seals it, and nothing in either names the owner, so an id stays
//! taken after its Send is gone. The Sends stored already are recorded; one deleted before this
//! can't be.

use sea_orm_migration::prelude::*;
use sea_orm_migration::schema as c;

const TABLE: &str = "used_send_ids";

#[derive(DeriveMigrationName)]
pub(crate) struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table(TABLE)
                    .if_not_exists()
                    .col(c::uuid("send_id").primary_key().take())
                    .col(c::uuid("owner_id"))
                    .to_owned(),
            )
            .await?;
        let db = manager.get_connection();
        // Emptied first, so a run that stopped half way can be made again.
        db.execute(&Query::delete().from_table(Alias::new(TABLE)).to_owned())
            .await?;
        let stored = Query::select()
            .columns(["id", "owner_id"].map(Alias::new))
            .from(Alias::new("sends"))
            .to_owned();
        let record = Query::insert()
            .into_table(Alias::new(TABLE))
            .columns(["send_id", "owner_id"].map(Alias::new))
            .select_from(stored)
            .map_err(|e| DbErr::Custom(e.to_string()))?
            .to_owned();
        db.execute(&record).await?;
        Ok(())
    }
}

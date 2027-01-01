//! The change log, its lineages and signatures, the siblings and the heads' (origin, sequence)
//! index are kept for each vault. Before, one (origin, sequence) number was one change for the whole
//! server, so a record of one vault could take the numbers a server had yet to use in another,
//! and the real changes there were then passed over as applied.
//!
//! No database can change a primary key the same way (SQLite can't at all), so each table is made
//! again. A migration that stopped half way (MySQL commits each statement) can run again: the new
//! table is filled from the old one while that is there, and takes its name once it is gone.

use super::cols::{big_blob, time_col};
use sea_orm_migration::prelude::*;
use sea_orm_migration::schema as c;
use sea_orm_migration::sea_orm::{ConnectionTrait, DbBackend};

#[derive(DeriveMigrationName)]
pub(crate) struct Migration;

const CHANGES: [&str; 9] = [
    "origin",
    "seq",
    "hlc",
    "item_id",
    "owner_type",
    "owner_id",
    "revision",
    "deleted",
    "at",
];
const SIBLINGS: [&str; 15] = [
    "origin",
    "seq",
    "item_id",
    "owner_type",
    "owner_id",
    "kind",
    "format",
    "revision",
    "key_version",
    "ciphertext",
    "item_key",
    "deleted",
    "updated_at_ms",
    "hlc",
    "write_sig",
];

/// The key of a row in a vault's log.
fn key_in_vault() -> IndexCreateStatement {
    Index::create()
        .col("owner_type")
        .col("owner_id")
        .col("origin")
        .col("seq")
        .to_owned()
}

fn changes(backend: DbBackend, name: &'static str) -> TableCreateStatement {
    Table::create()
        .table(name)
        .col(c::uuid("origin"))
        .col(c::big_integer("seq"))
        .col(c::big_integer("hlc"))
        .col(c::uuid("item_id"))
        .col(c::small_integer("owner_type"))
        .col(c::uuid("owner_id"))
        .col(c::big_integer("revision"))
        .col(c::boolean("deleted"))
        .col(time_col(backend, "at", false))
        .primary_key(&mut key_in_vault())
        .to_owned()
}

fn siblings(backend: DbBackend, name: &'static str) -> TableCreateStatement {
    Table::create()
        .table(name)
        .col(c::uuid("origin"))
        .col(c::big_integer("seq"))
        .col(c::uuid("item_id"))
        .col(c::small_integer("owner_type"))
        .col(c::uuid("owner_id"))
        .col(c::string_len("kind", 64))
        .col(c::string_len("format", 16))
        .col(c::big_integer("revision"))
        .col(c::big_integer("key_version"))
        .col(big_blob(backend, "ciphertext", true))
        .col(c::blob_null("item_key"))
        .col(c::boolean("deleted"))
        .col(c::big_integer("updated_at_ms"))
        .col(c::big_integer("hlc"))
        .col(big_blob(backend, "write_sig", true))
        .primary_key(&mut key_in_vault())
        .to_owned()
}

/// Makes `table` again as `create` says (under the name `made_again`), with the same rows.
async fn again(
    manager: &SchemaManager<'_>,
    table: &'static str,
    made_again: &'static str,
    create: TableCreateStatement,
    columns: &[&'static str],
) -> Result<(), DbErr> {
    if manager.has_table(table).await? {
        manager
            .drop_table(Table::drop().table(made_again).if_exists().to_owned())
            .await?;
        manager.create_table(create).await?;
        let columns: Vec<Alias> = columns.iter().map(|name| Alias::new(*name)).collect();
        let copy = Query::insert()
            .into_table(made_again)
            .columns(columns.clone())
            .select_from(Query::select().columns(columns).from(table).to_owned())
            .map_err(|e| DbErr::Custom(e.to_string()))?
            .to_owned();
        manager.get_connection().execute(&copy).await?;
        manager
            .drop_table(Table::drop().table(table).to_owned())
            .await?;
    }
    manager
        .rename_table(Table::rename().table(made_again, table).to_owned())
        .await
}

/// `change_meta` takes the vault its change is logged under. A row whose change is in no log
/// (left behind by an erased account) is let go.
async fn lineages(manager: &SchemaManager<'_>) -> Result<(), DbErr> {
    const TABLE: &str = "change_meta";
    const MADE_AGAIN: &str = "change_meta_made_again";
    if manager.has_table(TABLE).await? {
        if manager.has_column(TABLE, "owner_type").await? {
            return Ok(());
        }
        manager
            .drop_table(Table::drop().table(MADE_AGAIN).if_exists().to_owned())
            .await?;
        manager
            .create_table(
                Table::create()
                    .table(MADE_AGAIN)
                    .col(c::small_integer("owner_type"))
                    .col(c::uuid("owner_id"))
                    .col(c::uuid("origin"))
                    .col(c::big_integer("seq"))
                    .col(c::blob("lineage"))
                    .col(c::blob_null("signature"))
                    .primary_key(&mut key_in_vault())
                    .to_owned(),
            )
            .await?;
        manager
            .get_connection()
            .execute_unprepared(
                "INSERT INTO change_meta_made_again \
                 (owner_type, owner_id, origin, seq, lineage, signature) \
                 SELECT c.owner_type, c.owner_id, m.origin, m.seq, m.lineage, m.signature \
                 FROM change_meta m \
                 INNER JOIN changes c ON c.origin = m.origin AND c.seq = m.seq",
            )
            .await?;
        manager
            .drop_table(Table::drop().table(TABLE).to_owned())
            .await?;
    }
    manager
        .rename_table(Table::rename().table(MADE_AGAIN, TABLE).to_owned())
        .await
}

async fn index(
    manager: &SchemaManager<'_>,
    table: &'static str,
    name: &'static str,
    columns: &[&'static str],
    unique: bool,
) -> Result<(), DbErr> {
    if manager.has_index(table, name).await? {
        return Ok(());
    }
    let mut index = Index::create();
    index.name(name).table(table);
    for column in columns {
        index.col(*column);
    }
    if unique {
        index.unique();
    }
    manager.create_index(index.to_owned()).await
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let backend = manager.get_database_backend();

        again(
            manager,
            "changes",
            "changes_made_again",
            changes(backend, "changes_made_again"),
            &CHANGES,
        )
        .await?;
        lineages(manager).await?;
        again(
            manager,
            "item_siblings",
            "item_siblings_made_again",
            siblings(backend, "item_siblings_made_again"),
            &SIBLINGS,
        )
        .await?;

        // The indexes that went with the old tables.
        index(
            manager,
            "changes",
            "idx_changes_item_hlc",
            &["item_id", "hlc"],
            false,
        )
        .await?;
        index(
            manager,
            "changes",
            "idx_changes_origin_seq",
            &["origin", "seq"],
            false,
        )
        .await?;
        index(
            manager,
            "item_siblings",
            "idx_item_siblings_item",
            &["item_id"],
            false,
        )
        .await?;

        // A head's change is one of its vault's log, so its numbers are unique there only.
        index(
            manager,
            "items",
            "uq_items_owner_origin_seq",
            &["owner_type", "owner_id", "origin", "seq"],
            true,
        )
        .await?;
        if manager.has_index("items", "uq_items_origin_seq").await? {
            manager
                .drop_index(
                    Index::drop()
                        .name("uq_items_origin_seq")
                        .table("items")
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }
}

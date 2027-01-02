//! The change log, its lineages and signatures, the content digests, the siblings and the heads'
//! (origin, sequence) index are kept for each vault. Before, one (origin, sequence) number was one
//! change for the whole server, so a record of one vault could take the numbers a server had yet
//! to use in another, and the real changes there were then passed over as applied.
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

/// `change_contents` takes the vault its change is logged under, as `change_meta` does.
async fn contents(manager: &SchemaManager<'_>) -> Result<(), DbErr> {
    const TABLE: &str = "change_contents";
    const MADE_AGAIN: &str = "change_contents_made_again";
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
                    .col(c::uuid("item_id"))
                    .col(c::binary_len("digest", 32))
                    .primary_key(&mut key_in_vault())
                    .to_owned(),
            )
            .await?;
        manager
            .get_connection()
            .execute_unprepared(
                "INSERT INTO change_contents_made_again \
                 (owner_type, owner_id, origin, seq, item_id, digest) \
                 SELECT c.owner_type, c.owner_id, m.origin, m.seq, m.item_id, m.digest \
                 FROM change_contents m \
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
        contents(manager).await?;
        again(
            manager,
            "item_siblings",
            "item_siblings_made_again",
            siblings(backend, "item_siblings_made_again"),
            &SIBLINGS,
        )
        .await?;
        index(
            manager,
            "change_contents",
            "idx_change_contents_item",
            &["item_id"],
            false,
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migration::Migrator;
    use sea_orm_migration::sea_orm::{ConnectionTrait, Database};
    use uuid::Uuid;

    fn id(n: u8) -> Uuid {
        Uuid::from_bytes([n; 16])
    }

    async fn migrate_to_before(db: &sea_orm_migration::sea_orm::DatabaseConnection) {
        let me = MigrationName::name(&Migration);
        loop {
            let pending = Migrator::get_pending_migrations(db).await.expect("pending");
            let next = pending.first().expect("this migration is pending");
            if next.name() == me {
                break;
            }
            Migrator::up(db, Some(1))
                .await
                .expect("an earlier migration");
        }
    }

    async fn fill_old_rows(db: &sea_orm_migration::sea_orm::DatabaseConnection) {
        let manager = SchemaManager::new(db);
        let at = time::OffsetDateTime::from_unix_timestamp(1_780_315_200).expect("a time");
        manager
            .exec_stmt(
                Query::insert()
                    .into_table(Alias::new("changes"))
                    .columns([
                        Alias::new("origin"),
                        Alias::new("seq"),
                        Alias::new("hlc"),
                        Alias::new("item_id"),
                        Alias::new("owner_type"),
                        Alias::new("owner_id"),
                        Alias::new("revision"),
                        Alias::new("deleted"),
                        Alias::new("at"),
                    ])
                    .values_panic([
                        id(1).into(),
                        1i64.into(),
                        1i64.into(),
                        id(2).into(),
                        1i16.into(),
                        id(3).into(),
                        1i64.into(),
                        false.into(),
                        at.into(),
                    ])
                    .to_owned(),
            )
            .await
            .expect("a change");
        manager
            .exec_stmt(
                Query::insert()
                    .into_table(Alias::new("change_meta"))
                    .columns([
                        Alias::new("origin"),
                        Alias::new("seq"),
                        Alias::new("lineage"),
                        Alias::new("signature"),
                    ])
                    .values_panic([
                        id(1).into(),
                        1i64.into(),
                        vec![9u8; 24].into(),
                        vec![8u8; 8].into(),
                    ])
                    .to_owned(),
            )
            .await
            .expect("a lineage");
        manager
            .exec_stmt(
                Query::insert()
                    .into_table(Alias::new("change_meta"))
                    .columns([
                        Alias::new("origin"),
                        Alias::new("seq"),
                        Alias::new("lineage"),
                        Alias::new("signature"),
                    ])
                    .values_panic([
                        id(1).into(),
                        9i64.into(),
                        vec![7u8; 24].into(),
                        Option::<Vec<u8>>::None.into(),
                    ])
                    .to_owned(),
            )
            .await
            .expect("an orphan lineage");
        manager
            .exec_stmt(
                Query::insert()
                    .into_table(Alias::new("item_siblings"))
                    .columns([
                        Alias::new("origin"),
                        Alias::new("seq"),
                        Alias::new("item_id"),
                        Alias::new("owner_type"),
                        Alias::new("owner_id"),
                        Alias::new("kind"),
                        Alias::new("format"),
                        Alias::new("revision"),
                        Alias::new("key_version"),
                        Alias::new("ciphertext"),
                        Alias::new("item_key"),
                        Alias::new("deleted"),
                        Alias::new("updated_at_ms"),
                        Alias::new("hlc"),
                        Alias::new("write_sig"),
                    ])
                    .values_panic([
                        id(1).into(),
                        2i64.into(),
                        id(2).into(),
                        1i16.into(),
                        id(3).into(),
                        "login".into(),
                        "kem1".into(),
                        1i64.into(),
                        1i64.into(),
                        vec![1u8; 4].into(),
                        vec![2u8; 4].into(),
                        false.into(),
                        1i64.into(),
                        1i64.into(),
                        Option::<Vec<u8>>::None.into(),
                    ])
                    .to_owned(),
            )
            .await
            .expect("a sibling");
    }

    async fn assert_migrated(db: &sea_orm_migration::sea_orm::DatabaseConnection) {
        let meta = db
            .query_all(
                &Query::select()
                    .columns([
                        Alias::new("owner_type"),
                        Alias::new("owner_id"),
                        Alias::new("origin"),
                        Alias::new("seq"),
                    ])
                    .from(Alias::new("change_meta"))
                    .to_owned(),
            )
            .await
            .expect("lineages");
        assert_eq!(meta.len(), 1, "the orphan lineage is let go");
        let siblings = db
            .query_all(
                &Query::select()
                    .columns([Alias::new("owner_id"), Alias::new("seq")])
                    .from(Alias::new("item_siblings"))
                    .to_owned(),
            )
            .await
            .expect("siblings");
        assert_eq!(siblings.len(), 1);
        let changes = db
            .query_all(
                &Query::select()
                    .columns([Alias::new("owner_id"), Alias::new("seq")])
                    .from(Alias::new("changes"))
                    .to_owned(),
            )
            .await
            .expect("changes");
        assert_eq!(changes.len(), 1);
    }

    /// `url` with its database replaced by `name`, its parameters kept.
    fn with_database(url: &str, name: &str) -> String {
        let (base, query) = url
            .split_once('?')
            .map_or((url, None), |(b, q)| (b, Some(q)));
        let host = base.find("://").map_or(0, |i| i + 3);
        let end = base[host..].find('/').map_or(base.len(), |i| host + i);
        let mut out = format!("{}/{name}", &base[..end]);
        if let Some(query) = query {
            out.push('?');
            out.push_str(query);
        }
        out
    }

    /// A URL on a new empty database of the server `url` names. SQLite stays as it is.
    /// Other tests fully migrate the shared CI databases, so this one needs its own.
    async fn fresh_url(url: &str) -> String {
        if url.starts_with("sqlite:") {
            return url.to_owned();
        }
        let name = format!("kemlock_mig_{}", Uuid::new_v4().simple());
        let server = Database::connect(url.to_owned())
            .await
            .expect("the external server connects");
        server
            .execute_unprepared(&format!("CREATE DATABASE {name}"))
            .await
            .expect("the user may create a database");
        server.close().await.expect("closed");
        with_database(url, &name)
    }

    async fn run_on(url: &str) {
        let url = fresh_url(url).await;
        let mut options = sea_orm_migration::sea_orm::ConnectOptions::new(url);
        options
            .max_connections(1)
            .min_connections(1)
            .sqlx_logging(false);
        let db = Database::connect(options).await.expect("a database");
        migrate_to_before(&db).await;
        fill_old_rows(&db).await;
        Migrator::up(&db, Some(1)).await.expect("this migration");
        assert_migrated(&db).await;
        Migration
            .up(&SchemaManager::new(&db))
            .await
            .expect("run again");
        assert_migrated(&db).await;
    }

    #[tokio::test]
    async fn the_log_is_kept_for_each_vault_on_existing_rows() {
        run_on("sqlite::memory:").await;
    }

    #[tokio::test]
    async fn the_log_is_kept_for_each_vault_on_postgres_when_configured() {
        if let Ok(url) = std::env::var("KEMLOCK_TEST_POSTGRES_URL")
            && !url.is_empty()
        {
            run_on(&url).await;
        }
    }

    #[tokio::test]
    async fn the_log_is_kept_for_each_vault_on_mysql_when_configured() {
        if let Ok(url) = std::env::var("KEMLOCK_TEST_MYSQL_URL")
            && !url.is_empty()
        {
            run_on(&url).await;
        }
    }
}

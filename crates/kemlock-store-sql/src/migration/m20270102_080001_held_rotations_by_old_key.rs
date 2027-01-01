//! `peer_held_rotations` is keyed by the key a rotation replaces too. Keyed by the new key alone,
//! a rotation of one key took the place of another key's to the same new one.
//!
//! No database can change a primary key the same way, so the table is made again and the waiting
//! rows copied, each with the fingerprint of the old key its signed envelope names.

use kemlock_federation::keyrecs::{fingerprint_of, rotation_old_key};
use sea_orm_migration::prelude::*;
use sea_orm_migration::schema as c;
use sea_orm_migration::sea_orm::ConnectionTrait;
use uuid::Uuid;

#[derive(DeriveMigrationName)]
pub(crate) struct Migration;

fn custom(error: impl std::fmt::Debug) -> DbErr {
    DbErr::Custom(format!("{error:?}"))
}

const COLUMNS: [&str; 5] = [
    "server",
    "fingerprint",
    "issued_at",
    "received_at",
    "envelope",
];

/// A rotation as the old table held it.
struct Old {
    server: Uuid,
    fingerprint: String,
    issued_at: i64,
    received_at: i64,
    envelope: Vec<u8>,
}

async fn old_rows(manager: &SchemaManager<'_>) -> Result<Vec<Old>, DbErr> {
    if !manager.has_table("peer_held_rotations").await? {
        return Ok(Vec::new());
    }
    let rows = manager
        .get_connection()
        .query_all(
            &Query::select()
                .columns(COLUMNS.map(Alias::new))
                .from(Alias::new("peer_held_rotations"))
                .to_owned(),
        )
        .await?;
    let mut out = Vec::new();
    for row in rows {
        out.push(Old {
            server: row.try_get("", "server").map_err(custom)?,
            fingerprint: row.try_get("", "fingerprint").map_err(custom)?,
            issued_at: row.try_get("", "issued_at").map_err(custom)?,
            received_at: row.try_get("", "received_at").map_err(custom)?,
            envelope: row.try_get("", "envelope").map_err(custom)?,
        });
    }
    Ok(out)
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        // Made already, by a run that stopped after it (MySQL commits each statement).
        if manager
            .has_column("peer_held_rotations", "old_fingerprint")
            .await?
        {
            return Ok(());
        }
        let old = old_rows(manager).await?;
        manager
            .drop_table(
                Table::drop()
                    .table("peer_held_rotations")
                    .if_exists()
                    .to_owned(),
            )
            .await?;
        manager
            .create_table(
                Table::create()
                    .table("peer_held_rotations")
                    .if_not_exists()
                    .col(c::uuid("server"))
                    // SHA-256 of the key the rotation replaces, in hex.
                    .col(c::string_len("old_fingerprint", 64))
                    // SHA-256 of the new identity key, in hex.
                    .col(c::string_len("fingerprint", 64))
                    .col(c::big_integer("issued_at"))
                    .col(c::big_integer("received_at"))
                    .col(c::blob("envelope"))
                    .primary_key(
                        Index::create()
                            .col("server")
                            .col("old_fingerprint")
                            .col("fingerprint"),
                    )
                    .to_owned(),
            )
            .await?;
        for row in old {
            // Only rotations were ever held; anything else could not be confirmed anyway.
            let Some(replaced) = rotation_old_key(&row.envelope) else {
                continue;
            };
            manager
                .exec_stmt(
                    Query::insert()
                        .into_table(Alias::new("peer_held_rotations"))
                        .columns(COLUMNS.into_iter().chain(["old_fingerprint"]).map(Alias::new))
                        .values_panic([
                            row.server.into(),
                            row.fingerprint.into(),
                            row.issued_at.into(),
                            row.received_at.into(),
                            row.envelope.into(),
                            fingerprint_of(&replaced).into(),
                        ])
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
    use kemlock_federation::keyrecs::rotation_record;
    use kemlock_federation::suite::Suite;
    use kemlock_federation::testing::identity;
    use sea_orm_migration::sea_orm::Database;

    #[tokio::test]
    async fn a_waiting_rotation_is_carried_over_under_the_key_it_replaces() {
        let mut options = sea_orm_migration::sea_orm::ConnectOptions::new("sqlite::memory:");
        options
            .max_connections(1)
            .min_connections(1)
            .sqlx_logging(false);
        let db = Database::connect(options).await.expect("a database");
        let me = MigrationName::name(&Migration);
        loop {
            let pending = Migrator::get_pending_migrations(&db)
                .await
                .expect("pending");
            let next = pending.first().expect("this migration is pending");
            if next.name() == me {
                break;
            }
            Migrator::up(&db, Some(1))
                .await
                .expect("an earlier migration");
        }
        let old = identity(1, 1_800_000_000, &Suite::IMPLEMENTED);
        let new = identity(2, 1_800_000_000, &Suite::IMPLEMENTED);
        let (_, rotation) = rotation_record(&old, &new, 1_800_000_000).expect("a record");
        let manager = SchemaManager::new(&db);
        manager
            .exec_stmt(
                Query::insert()
                    .into_table(Alias::new("peer_held_rotations"))
                    .columns(COLUMNS.map(Alias::new))
                    .values_panic([
                        old.server.0.into(),
                        fingerprint_of(new.public.as_bytes()).into(),
                        1i64.into(),
                        2i64.into(),
                        rotation.encode().into(),
                    ])
                    .to_owned(),
            )
            .await
            .expect("a waiting rotation");
        Migrator::up(&db, Some(1)).await.expect("this migration");

        let rows = db
            .query_all(
                &Query::select()
                    .columns([Alias::new("old_fingerprint"), Alias::new("fingerprint")])
                    .from(Alias::new("peer_held_rotations"))
                    .to_owned(),
            )
            .await
            .expect("the rows");
        let held: Vec<(String, String)> = rows
            .iter()
            .map(|row| {
                (
                    row.try_get("", "old_fingerprint").expect("the old key"),
                    row.try_get("", "fingerprint").expect("the new key"),
                )
            })
            .collect();
        assert_eq!(
            held,
            vec![(
                fingerprint_of(old.public.as_bytes()),
                fingerprint_of(new.public.as_bytes())
            )]
        );
    }
}

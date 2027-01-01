//! What one account keeps, for the storage limits: its own vault, Sends and files, and those of
//! each space where it is the longest-standing Owner, the chain of such a space with its sealed
//! key copies and names among them. Sizes are summed by the database; no item, Send, file or
//! record is read.

use crate::error::StoreResult;
use crate::store::SqlStore;
use crate::tables::space_chain::{names, records, seals};
use crate::tables::space_tables::members;
use crate::tables::{attachments, items, sends};
use kemlock_app::ports::StoreError;
use kemlock_app::quota::StorageUse;
use kemlock_domain::Owner;
use kemlock_domain::spaces::{MemberState, SpaceRole};
use sea_orm::sea_query::Expr;
use sea_orm::{
    ColumnTrait, Condition, DatabaseConnection, DbBackend, EntityTrait, PaginatorTrait,
    QueryFilter, QueryOrder, QuerySelect, Select,
};
use std::collections::{BTreeSet, HashMap};
use uuid::Uuid;

/// The kind numbers of a Send (`sends.kind`).
const TEXT_SEND: i16 = 0;
const FILE_SEND: i16 = 1;

/// The confirmed Owners' rows, the longest-standing first.
fn owners() -> Select<members::Entity> {
    members::Entity::find()
        .filter(members::Column::Role.eq(SpaceRole::Owner.as_str()))
        .filter(members::Column::State.eq(MemberState::Confirmed.as_str()))
        .order_by_asc(members::Column::InvitedAt)
        .order_by_asc(members::Column::UserId)
}

/// The sum of `expression` over the rows of `query`.
async fn total<E: EntityTrait>(
    db: &DatabaseConnection,
    query: Select<E>,
    expression: &str,
) -> Result<u64, StoreError> {
    // MySQL casts to SIGNED and rejects BIGINT; the others are the other way round.
    let integer = if db.get_database_backend() == DbBackend::MySql {
        "SIGNED"
    } else {
        "BIGINT"
    };
    let sum: Option<i64> = query
        .select_only()
        .column_as(
            Expr::cust(format!("CAST(COALESCE(SUM({expression}), 0) AS {integer})")),
            "total",
        )
        .into_tuple()
        .one(db)
        .await
        .store()?;
    Ok(sum.and_then(|n| u64::try_from(n).ok()).unwrap_or(0))
}

/// The bytes the chains of `spaces` keep: records with their signatures, sealed keys and names.
pub(super) async fn chain_bytes_of(
    db: &DatabaseConnection,
    spaces: &[Uuid],
) -> Result<u64, StoreError> {
    let in_spaces = || spaces.iter().copied();
    let chain_records = total(
        db,
        records::Entity::find().filter(records::Column::SpaceId.is_in(in_spaces())),
        "LENGTH(entry) + LENGTH(signature) + COALESCE(LENGTH(cosignature), 0)",
    )
    .await?;
    let chain_seals = total(
        db,
        seals::Entity::find().filter(seals::Column::SpaceId.is_in(in_spaces())),
        "LENGTH(sealed)",
    )
    .await?;
    let chain_names = total(
        db,
        names::Entity::find().filter(names::Column::SpaceId.is_in(in_spaces())),
        "LENGTH(sealed)",
    )
    .await?;
    Ok(chain_records
        .saturating_add(chain_seals)
        .saturating_add(chain_names))
}

/// The spaces `account` answers for.
async fn spaces_of(db: &DatabaseConnection, account: Uuid) -> Result<Vec<Uuid>, StoreError> {
    let owned: Vec<Uuid> = owners()
        .select_only()
        .column(members::Column::SpaceId)
        .filter(members::Column::UserId.eq(account))
        .into_tuple()
        .all(db)
        .await
        .store()?;
    if owned.is_empty() {
        return Ok(owned);
    }
    let rows = owners()
        .filter(members::Column::SpaceId.is_in(owned))
        .all(db)
        .await
        .store()?;
    // The first row of each space is its longest-standing Owner.
    let mut first: HashMap<Uuid, Uuid> = HashMap::new();
    for row in rows {
        first.entry(row.space_id).or_insert(row.user_id);
    }
    let spaces: BTreeSet<Uuid> = first
        .into_iter()
        .filter_map(|(space, owner)| (owner == account).then_some(space))
        .collect();
    Ok(spaces.into_iter().collect())
}

/// The rows of `owner_type`/`owner_id` columns that belong to `account` or one of `spaces`.
fn held_by<C: ColumnTrait>(kind: C, id: C, account: Uuid, spaces: &[Uuid]) -> Condition {
    Condition::any()
        .add(
            Condition::all()
                .add(kind.eq(i16::from(Owner::TYPE_USER)))
                .add(id.eq(account)),
        )
        .add(
            Condition::all()
                .add(kind.eq(i16::from(Owner::TYPE_SPACE)))
                .add(id.is_in(spaces.iter().copied())),
        )
}

impl SqlStore {
    pub(crate) async fn count_storage(
        &self,
        owner: Owner,
    ) -> Result<Option<StorageUse>, StoreError> {
        let db = self.reader();
        let account = match owner {
            Owner::User(user) => user.0,
            Owner::Space(space) => {
                let first = owners()
                    .filter(members::Column::SpaceId.eq(space.0))
                    .one(db)
                    .await
                    .store()?;
                match first {
                    Some(row) => row.user_id,
                    None => return Ok(None),
                }
            }
        };
        let spaces = spaces_of(db, account).await?;
        let items = total(
            db,
            items::Entity::find().filter(held_by(
                items::Column::OwnerType,
                items::Column::OwnerId,
                account,
                &spaces,
            )),
            "COALESCE(LENGTH(ciphertext), 0) + COALESCE(LENGTH(item_key), 0)",
        )
        .await?;
        let files = total(
            db,
            attachments::Entity::find().filter(held_by(
                attachments::Column::OwnerType,
                attachments::Column::OwnerId,
                account,
                &spaces,
            )),
            "size",
        )
        .await?;
        let chain = chain_bytes_of(db, &spaces).await?;
        let mine = || sends::Entity::find().filter(sends::Column::OwnerId.eq(account));
        let text = total(
            db,
            mine().filter(sends::Column::Kind.eq(TEXT_SEND)),
            "LENGTH(meta) + LENGTH(payload)",
        )
        .await?;
        let file_sends = total(
            db,
            mine().filter(sends::Column::Kind.eq(FILE_SEND)),
            "LENGTH(meta) + LENGTH(payload) + COALESCE(file_size, 0)",
        )
        .await?;
        let count = mine().count(db).await.store()?;
        Ok(Some(StorageUse {
            vault_bytes: items.saturating_add(text).saturating_add(chain),
            file_bytes: files.saturating_add(file_sends),
            sends: count,
            spaces: spaces.len() as u64,
        }))
    }
}

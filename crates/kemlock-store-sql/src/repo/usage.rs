//! What one account keeps, for the storage limits: its own vault, Sends and files, and those of
//! each space where it is the longest-standing Owner, with the duplicate cleaner's tags and answers
//! and what Agent Access holds for it. Sizes are summed by the database; no item,
//! Send or file is read.

use crate::error::StoreResult;
use crate::store::SqlStore;
use crate::tables::agents::{approver_boxes, controls, manifests, notices, requests};
use crate::tables::space_tables::members;
use crate::tables::{attachments, duplicate_dismissals, item_tags, items, sends};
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

/// What Agent Access keeps for `account`: requests, notices, controls, approver sets and
/// capability manifests.
async fn agent_bytes(db: &DatabaseConnection, account: Uuid) -> Result<u64, StoreError> {
    let requests = total(
        db,
        requests::Entity::find().filter(requests::Column::UserId.eq(account)),
        "LENGTH(body_ct) + LENGTH(key_boxes) + COALESCE(LENGTH(release_box), 0)",
    )
    .await?;
    let notices = total(
        db,
        notices::Entity::find().filter(notices::Column::UserId.eq(account)),
        "byte_size",
    )
    .await?;
    let controls = total(
        db,
        controls::Entity::find().filter(controls::Column::UserId.eq(account)),
        "LENGTH(control_box)",
    )
    .await?;
    let approver_sets = total(
        db,
        approver_boxes::Entity::find().filter(approver_boxes::Column::UserId.eq(account)),
        "LENGTH(box_bytes)",
    )
    .await?;
    let manifests = total(
        db,
        manifests::Entity::find().filter(manifests::Column::UserId.eq(account)),
        "LENGTH(box_bytes)",
    )
    .await?;
    Ok([requests, notices, controls, approver_sets, manifests]
        .into_iter()
        .fold(0, u64::saturating_add))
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
        // What the duplicate cleaner keeps of the same vaults: tags and "Not duplicates" answers.
        let tags = total(
            db,
            item_tags::Entity::find().filter(held_by(
                item_tags::Column::OwnerType,
                item_tags::Column::OwnerId,
                account,
                &spaces,
            )),
            "LENGTH(tag)",
        )
        .await?;
        let answers = total(
            db,
            duplicate_dismissals::Entity::find().filter(held_by(
                duplicate_dismissals::Column::OwnerType,
                duplicate_dismissals::Column::OwnerId,
                account,
                &spaces,
            )),
            "LENGTH(item_ids)",
        )
        .await?;
        let agents = agent_bytes(db, account).await?;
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
            vault_bytes: items
                .saturating_add(text)
                .saturating_add(tags)
                .saturating_add(answers)
                .saturating_add(agents),
            file_bytes: files.saturating_add(file_sends),
            sends: count,
            spaces: spaces.len() as u64,
        }))
    }
}

//! What one account keeps, for the storage limits: its own vault, Sends and files, and those of
//! each space where it is the longest-standing Owner, the chain of such a space with its sealed
//! key copies and names among them, the duplicate cleaner's tags and answers, and what Agent
//! Access holds for it. Sizes are summed by the database; no item, Send, file or record is read.

use crate::error::StoreResult;
use crate::store::SqlStore;
use crate::tables::agents::{approver_boxes, controls, manifests, notices, requests};
use crate::tables::space_chain::{names, records, seals};
use crate::tables::space_tables::members;
use crate::tables::{attachments, changes, duplicate_dismissals, item_tags, items, sends};
use kemlock_app::ports::StoreError;
use kemlock_app::quota::{CHANGE_ROW_BYTES, FILE_ROW_BYTES, ITEM_ROW_BYTES, StorageUse};
use kemlock_domain::Owner;
use kemlock_domain::spaces::{MemberState, SpaceRole};
use sea_orm::sea_query::{Expr, Query, SelectStatement};
use sea_orm::{
    ColumnTrait, Condition, ConnectionTrait, DatabaseConnection, DbBackend, EntityTrait,
    PaginatorTrait, QueryFilter, QueryOrder, QuerySelect, Select,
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

/// `SELECT 1 FROM items WHERE items.id = changes.item_id AND items.deleted_at IS NULL`: the live
/// item of the entry at hand is there.
fn live_item_of_change() -> SelectStatement {
    // Only here: with `ExprTrait` in scope, `Column::eq` would be ambiguous.
    use sea_orm::sea_query::ExprTrait;
    Query::select()
        .expr(Expr::val(1))
        .from(items::Entity)
        .and_where(
            Expr::col((items::Entity, items::Column::Id))
                .equals((changes::Entity, changes::Column::ItemId)),
        )
        .and_where(Expr::col((items::Entity, items::Column::DeletedAt)).is_null())
        .take()
}

/// The sum of `expression` over the rows of `query`.
pub(super) async fn total<C: ConnectionTrait, E: EntityTrait>(
    db: &C,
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
    /// The account that answers for `owner`; `None` for a space with no confirmed Owner.
    pub(crate) async fn account_charged(&self, owner: Owner) -> Result<Option<Uuid>, StoreError> {
        Ok(match owner {
            Owner::User(user) => Some(user.0),
            Owner::Space(space) => owners()
                .filter(members::Column::SpaceId.eq(space.0))
                .one(self.reader())
                .await
                .store()?
                .map(|row| row.user_id),
        })
    }

    pub(crate) async fn count_storage(
        &self,
        owner: Owner,
    ) -> Result<Option<StorageUse>, StoreError> {
        let db = self.reader();
        let Some(account) = self.account_charged(owner).await? else {
            return Ok(None);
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
            // Everything a row keeps, and a charge for the row itself: a tombstone counts too.
            &format!(
                "COALESCE(LENGTH(ciphertext), 0) + COALESCE(LENGTH(item_key), 0) \
                 + COALESCE(LENGTH(write_sig), 0) + {ITEM_ROW_BYTES}"
            ),
        )
        .await?;
        let history = changes::Entity::find()
            .filter(held_by(
                changes::Column::OwnerType,
                changes::Column::OwnerId,
                account,
                &spaces,
            ))
            // The entries of a purged item stay, so that no old change of it is taken again;
            // nothing the account does can remove them, so they don't count against it. Those of
            // a tombstone don't count either: deleting is what the bound tells the account to do.
            .filter(Expr::exists(live_item_of_change()))
            .count(db)
            .await
            .store()?;
        let files = total(
            db,
            attachments::Entity::find().filter(held_by(
                attachments::Column::OwnerType,
                attachments::Column::OwnerId,
                account,
                &spaces,
            )),
            // Each file is charged for its row too, so that tiny files are not free.
            &format!("size + {FILE_ROW_BYTES}"),
        )
        .await?;
        let chain = chain_bytes_of(db, &spaces).await?;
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
        let own_items = total(
            db,
            items::Entity::find()
                .filter(items::Column::OwnerType.eq(i16::from(Owner::TYPE_USER)))
                .filter(items::Column::OwnerId.eq(account)),
            &format!(
                "COALESCE(LENGTH(ciphertext), 0) + COALESCE(LENGTH(item_key), 0) \
                 + COALESCE(LENGTH(write_sig), 0) + {ITEM_ROW_BYTES}"
            ),
        )
        .await?;
        let own_files = total(
            db,
            attachments::Entity::find()
                .filter(attachments::Column::OwnerType.eq(i16::from(Owner::TYPE_USER)))
                .filter(attachments::Column::OwnerId.eq(account)),
            &format!("size + {FILE_ROW_BYTES}"),
        )
        .await?;
        let count = mine().count(db).await.store()?;
        Ok(Some(StorageUse {
            vault_bytes: items
                .saturating_add(text)
                .saturating_add(chain)
                .saturating_add(tags)
                .saturating_add(answers)
                .saturating_add(agents),
            file_bytes: files.saturating_add(file_sends),
            own_vault_bytes: own_items.saturating_add(text),
            own_file_bytes: own_files.saturating_add(file_sends),
            history_bytes: history.saturating_mul(CHANGE_ROW_BYTES),
            sends: count,
            spaces: spaces.len() as u64,
        }))
    }
}

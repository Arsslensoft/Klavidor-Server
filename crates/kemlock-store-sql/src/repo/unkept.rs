//! Versions of a personal vault made under keys its account has since replaced: a server that had
//! not got the new ones accepted them, and nobody can open them (docs/federation.md, "Replacing
//! the vault key"). At the vault's home one is let go where a version the current keys open is
//! held. A server that holds a copy keeps it aside, served to no device, so the home still gets it
//! and tells the person there too. What is left is deleted [`HELD_FOR`] after it was noted. Its
//! line in the change log stays, so it is not taken again. Each is noted as an event of the
//! person's, which is where they are told from.

use super::federation::{held_versions, is_home, siblings_of};
use super::items::raise_horizon;
use crate::convert::{corrupt, utc};
use crate::error::StoreResult;
use crate::store::SqlStore;
use crate::tables::federation::{item_siblings, vault_federation};
use crate::tables::federation_wiring::replicated_accounts;
use crate::tables::items::{self, owner_parts};
use crate::tables::{account_bundles, events, users};
use kemlock_app::federation_view::NotKept;
use kemlock_app::ports::{Event, StoreError};
use kemlock_domain::{Item, ItemId, Owner, ServerId, UserId};
use kemlock_federation::wire::ChangeKey;
use sea_orm::ActiveValue::NotSet;
use sea_orm::{
    ColumnTrait, DatabaseTransaction, EntityTrait, PaginatorTrait, QueryFilter, QueryOrder,
    QuerySelect,
};
use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

/// The event that records a change this server could not keep. Its actor is the person, its
/// target `item:<id> server:<id> key:<version>`: the item, the server that accepted the change,
/// and the key version the change was made under.
const NOT_KEPT: &str = "vault.change_not_kept";

/// How long a version that nobody can open stays after it was noted.
pub(super) const HELD_FOR: Duration = Duration::days(30);

/// The most notes read at once.
const MAX_NOTES: u64 = 1_000;

/// The most ids one statement names.
const CHUNK: usize = 500;

fn target_of(item: ItemId, origin: ServerId, key_version: i64) -> String {
    format!("item:{} server:{} key:{key_version}", item.0, origin.0)
}

async fn insert_note(
    txn: &DatabaseTransaction,
    user: UserId,
    target: String,
) -> Result<(), StoreError> {
    events::Entity::insert(events::active_with_ip(
        Event {
            actor: Some(user),
            device: None,
            action: NOT_KEPT,
            target: Some(target),
            at: OffsetDateTime::now_utc(),
        },
        None,
    ))
    .exec(txn)
    .await
    .store()?;
    Ok(())
}

/// Notes a change that can't be kept, once for an item, the server that accepted it and the key
/// it was made under.
pub(super) async fn note_not_kept(
    txn: &DatabaseTransaction,
    user: UserId,
    item: ItemId,
    origin: ServerId,
    key_version: u32,
) -> Result<(), StoreError> {
    let target = target_of(item, origin, i64::from(key_version));
    let noted = events::Entity::find()
        .filter(events::Column::Actor.eq(user.0))
        .filter(events::Column::Action.eq(NOT_KEPT))
        .filter(events::Column::Target.eq(target.as_str()))
        .count(txn)
        .await
        .store()?;
    if noted == 0 {
        insert_note(txn, user, target).await?;
    }
    Ok(())
}

fn named(target: &str) -> Option<(ItemId, ServerId)> {
    let (item, rest) = target.strip_prefix("item:")?.split_once(" server:")?;
    let server = rest.split_once(" key:").map_or(rest, |(server, _)| server);
    Some((
        ItemId(Uuid::parse_str(item).ok()?),
        ServerId(Uuid::parse_str(server).ok()?),
    ))
}

/// Once the keys of `user` have been replaced, to version `current`, settles the versions under
/// older ones that stand beside one the current keys open: a replica can have taken both before
/// it got the new keys. The home lets the old ones go. `me`, where it holds a copy, keeps them
/// aside for the home. The caller holds the `server_meta` lock.
pub(super) async fn settle_unkept(
    txn: &DatabaseTransaction,
    me: ServerId,
    user: UserId,
    current: u32,
) -> Result<(), StoreError> {
    let home = is_home(txn, me, Owner::User(user)).await?;
    let ids: Vec<Uuid> = item_siblings::Entity::find()
        .filter(siblings_of(Owner::User(user)))
        .select_only()
        .column(item_siblings::Column::ItemId)
        .distinct()
        .into_tuple()
        .all(txn)
        .await
        .store()?;
    for id in ids {
        let id = ItemId(id);
        let (Some(head), siblings) = held_versions(txn, id).await? else {
            continue;
        };
        let head_key = ChangeKey::of(&head.change);
        let mut all = vec![head];
        all.extend(siblings);
        let (lost, mut kept): (Vec<Item>, Vec<Item>) = all
            .into_iter()
            .partition(|v| v.ciphertext.is_some() && v.key_version < current);
        if lost.is_empty() || kept.is_empty() {
            continue;
        }
        // The head stays where it is one of those that open; else the latest revision takes it.
        kept.sort_by_key(|v| {
            (
                ChangeKey::of(&v.change) != head_key,
                Reverse((v.revision, v.change.hlc, ChangeKey::of(&v.change))),
            )
        });
        let new_head = kept.remove(0);
        for version in &lost {
            note_not_kept(txn, user, id, version.change.origin, version.key_version).await?;
        }
        if !home {
            kept.extend(lost);
        }
        if ChangeKey::of(&new_head.change) != head_key {
            items::Entity::update_many()
                .set(items::ActiveModel {
                    id: NotSet,
                    ..items::active(&new_head)?
                })
                .filter(items::Column::Id.eq(id.0))
                .exec(txn)
                .await
                .store()?;
        }
        item_siblings::Entity::delete_many()
            .filter(item_siblings::Column::ItemId.eq(id.0))
            .exec(txn)
            .await
            .store()?;
        for sibling in &kept {
            item_siblings::Entity::insert(item_siblings::active(sibling)?)
                .exec(txn)
                .await
                .store()?;
        }
    }
    Ok(())
}

/// The key version everything under older keys of `user` can be judged against: the latest the
/// account's row has reached that began before `before`. None where what is held can't be judged:
/// the row holds what another server than the vault's home said the keys were, or nothing of the
/// vault opens with the keys held, so they may never have been its own.
async fn settled_version(
    txn: &DatabaseTransaction,
    user: Uuid,
    before: OffsetDateTime,
) -> Result<Option<i64>, StoreError> {
    let current: Option<i64> = users::Entity::find_by_id(user)
        .select_only()
        .column(users::Column::KeyVersion)
        .into_tuple()
        .one(txn)
        .await
        .store()?;
    let Some(current) = current else {
        return Ok(None);
    };
    let copy = replicated_accounts::Entity::find_by_id(user)
        .one(txn)
        .await
        .store()?;
    if let Some(copy) = copy {
        let vault = vault_federation::Entity::find_by_id((i16::from(Owner::TYPE_USER), user))
            .one(txn)
            .await
            .store()?;
        if vault.is_some_and(|vault| vault.home != copy.home) {
            return Ok(None);
        }
    }
    let version: Option<i64> = account_bundles::Entity::find()
        .select_only()
        .column(account_bundles::Column::KeyVersion)
        .filter(account_bundles::Column::UserId.eq(user))
        .filter(account_bundles::Column::KeyVersion.lte(current))
        .filter(account_bundles::Column::RecordedAt.lt(utc(before)))
        .order_by_desc(account_bundles::Column::KeyVersion)
        .into_tuple()
        .one(txn)
        .await
        .store()?;
    let (owner_type, owner_id) = owner_parts(Owner::User(UserId(user)));
    let opens = items::Entity::find()
        .filter(items::Column::OwnerType.eq(owner_type))
        .filter(items::Column::OwnerId.eq(owner_id))
        .filter(items::Column::Ciphertext.is_not_null())
        .filter(items::Column::KeyVersion.eq(current))
        .count(txn)
        .await
        .store()?;
    Ok(version.filter(|_| opens > 0))
}

/// When each loss of `user` was first noted, by the note's target.
async fn noted_of(
    txn: &DatabaseTransaction,
    user: UserId,
) -> Result<HashMap<String, OffsetDateTime>, StoreError> {
    let rows: Vec<(Option<String>, OffsetDateTime)> = events::Entity::find()
        .select_only()
        .column(events::Column::Target)
        .column(events::Column::At)
        .filter(events::Column::Actor.eq(user.0))
        .filter(events::Column::Action.eq(NOT_KEPT))
        .into_tuple()
        .all(txn)
        .await
        .store()?;
    let mut noted = HashMap::new();
    for (target, at) in rows {
        if let Some(target) = target {
            let first = noted.entry(target).or_insert(at);
            *first = at.min(*first);
        }
    }
    Ok(noted)
}

/// Whether the loss `target` was told of before `before`, noting it now where it was not: a
/// version that has only just arrived here is told of first, and goes [`HELD_FOR`] after that.
async fn told_before(
    txn: &DatabaseTransaction,
    noted: &mut HashMap<String, OffsetDateTime>,
    user: UserId,
    target: String,
    before: OffsetDateTime,
) -> Result<bool, StoreError> {
    if let Some(at) = noted.get(&target) {
        return Ok(*at < before);
    }
    insert_note(txn, user, target.clone()).await?;
    noted.insert(target, OffsetDateTime::now_utc());
    Ok(false)
}

/// Deletes the versions under replaced keys that have waited their time: the keys were replaced,
/// and the version was noted, before `before`. The head of an item goes only where it is all
/// there is that the current keys don't open, with what stands beside it. The caller holds the
/// `server_meta` lock. Returns how many items went.
pub(super) async fn purge_unkept(
    txn: &DatabaseTransaction,
    before: OffsetDateTime,
) -> Result<u64, StoreError> {
    let rotated: Vec<Uuid> = account_bundles::Entity::find()
        .select_only()
        .column(account_bundles::Column::UserId)
        .filter(account_bundles::Column::KeyVersion.gt(1))
        .filter(account_bundles::Column::RecordedAt.lt(utc(before)))
        .distinct()
        .into_tuple()
        .all(txn)
        .await
        .store()?;
    let mut purged = 0;
    for user in rotated {
        let Some(version) = settled_version(txn, user, before).await? else {
            continue;
        };
        let (owner_type, owner_id) = owner_parts(Owner::User(UserId(user)));
        let heads: Vec<(Uuid, Uuid, i64, i64)> = items::Entity::find()
            .select_only()
            .column(items::Column::Id)
            .column(items::Column::Origin)
            .column(items::Column::Seq)
            .column(items::Column::KeyVersion)
            .filter(items::Column::OwnerType.eq(owner_type))
            .filter(items::Column::OwnerId.eq(owner_id))
            .filter(items::Column::Ciphertext.is_not_null())
            .filter(items::Column::KeyVersion.lt(version))
            .into_tuple()
            .all(txn)
            .await
            .store()?;
        let siblings: Vec<(Uuid, Uuid, i64, i64)> = item_siblings::Entity::find()
            .select_only()
            .column(item_siblings::Column::ItemId)
            .column(item_siblings::Column::Origin)
            .column(item_siblings::Column::Seq)
            .column(item_siblings::Column::KeyVersion)
            .filter(siblings_of(Owner::User(UserId(user))))
            .filter(item_siblings::Column::Ciphertext.is_not_null())
            .filter(item_siblings::Column::KeyVersion.lt(version))
            .into_tuple()
            .all(txn)
            .await
            .store()?;
        if heads.is_empty() && siblings.is_empty() {
            continue;
        }
        let mut noted = noted_of(txn, UserId(user)).await?;
        let mut gone = Vec::new();
        let mut highest: BTreeMap<Uuid, i64> = BTreeMap::new();
        for (id, origin, seq, key_version) in heads {
            let target = target_of(ItemId(id), ServerId(origin), key_version);
            if told_before(txn, &mut noted, UserId(user), target, before).await? {
                gone.push(id);
                let max = highest.entry(origin).or_insert(seq);
                *max = (*max).max(seq);
            }
        }
        for (id, origin, seq, key_version) in siblings {
            let target = target_of(ItemId(id), ServerId(origin), key_version);
            if told_before(txn, &mut noted, UserId(user), target, before).await? {
                item_siblings::Entity::delete_many()
                    .filter(item_siblings::Column::Origin.eq(origin))
                    .filter(item_siblings::Column::Seq.eq(seq))
                    .exec(txn)
                    .await
                    .store()?;
            }
        }
        // As for a purged deletion: a cursor older than what went starts over.
        for (origin, seq) in highest {
            raise_horizon(txn, owner_type, owner_id, origin, seq).await?;
        }
        for chunk in gone.chunks(CHUNK) {
            item_siblings::Entity::delete_many()
                .filter(item_siblings::Column::ItemId.is_in(chunk.iter().copied()))
                .filter(item_siblings::Column::Ciphertext.is_not_null())
                .filter(item_siblings::Column::KeyVersion.lt(version))
                .exec(txn)
                .await
                .store()?;
            purged += items::Entity::delete_many()
                .filter(items::Column::Id.is_in(chunk.iter().copied()))
                .exec(txn)
                .await
                .store()?
                .rows_affected;
            super::dedup::clear_in(txn, chunk).await?;
        }
    }
    Ok(purged)
}

impl SqlStore {
    /// The changes of the vault of `user` noted as not kept since `since`, latest first, at most
    /// 1,000, with no server address.
    pub async fn changes_not_kept(
        &self,
        user: UserId,
        since: OffsetDateTime,
    ) -> Result<Vec<NotKept>, StoreError> {
        let rows = events::Entity::find()
            .filter(events::Column::Actor.eq(user.0))
            .filter(events::Column::Action.eq(NOT_KEPT))
            .filter(events::Column::At.gte(utc(since)))
            .order_by_desc(events::Column::At)
            .limit(MAX_NOTES)
            .all(self.reader())
            .await
            .store()?;
        rows.into_iter()
            .map(|row| {
                let (item, server) = row
                    .target
                    .as_deref()
                    .and_then(named)
                    .ok_or_else(|| corrupt("a note of a change not kept"))?;
                Ok(NotKept {
                    server,
                    address: None,
                    item,
                    at: row.at,
                })
            })
            .collect()
    }
}

//! `SpaceChainRepo` on the chain tables, and the `SpaceRepo` parts that belong with them: whether a
//! space has a chain, the external-changes setting, the queue of changes kept for admins, and the
//! items a key replacement held.
//!
//! An append is one transaction: it checks the stored head is the one the records follow, inserts
//! the records, their boxes and names, then applies the space tables the chain derives (the same
//! `apply_in` every other space change goes through). Of two racing appends one wins; the other
//! finds the head moved, or loses the unique key of `(space, seq)`, and is `Stale`.

use super::items::{lock_meta, mark_signed_only, release_written, write_in};
use super::spaces::{
    apply_in, ensure_collections_empty, ensure_items_of, finish, link_item, lock_live_space,
};
use crate::error::StoreResult;
use crate::store::SqlStore;
use crate::tables::federation::vault_federation;
use crate::tables::federation_wiring::vault_offers;
use crate::tables::items::owner_parts;
use crate::tables::settings;
use crate::tables::space_chain::{held, names, pending, records, seals};
use kemlock_app::ports::StoreError;
use kemlock_app::spaces::{
    AppendOutcome, ChainAppend, ChainHead, ChainUsage, EarlierPromotion, ExternalChangeMode,
    ExternalSource, HomeGate, PendingChange, PendingExternal, SpaceChainRepo, StoredRecord,
    StoredSeal, confirmed_of, pending_from_changes, replay_from, replay_records,
};
use kemlock_crypto::space_chain::State;
use kemlock_crypto::space_chain::{self as sc, KeyRef};
use kemlock_domain::spaces::{CollectionId, CollectionPermission, CustomPermissions, SpaceRole};
use kemlock_domain::{ItemDraft, ItemId, Owner, ServerId, SpaceId, UserId};
use kemlock_federation::chain::{ChainWire, WireName, WireSeal};
use kemlock_federation::home::{Policy, peek_promotion};
use kemlock_federation::message::OfferState;
use kemlock_federation::ports::{ReplicaStore, VaultRepo};
use sea_orm::ActiveValue::Set;
use sea_orm::sea_query::{Alias, Expr, Query, SelectStatement};
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseTransaction, EntityTrait, PaginatorTrait, QueryFilter,
    QueryOrder, QuerySelect, TransactionTrait,
};
use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex, PoisonError};
use time::OffsetDateTime;
use tokio::sync::Semaphore;
use uuid::Uuid;

/// The saved setting that says what happens to a change from outside Klavidor clients.
const MODE_SETTING: &str = "setting.space_chain_external_changes";
/// The environment variable that sets it, which wins over the saved value.
const MODE_ENV: &str = "KEMLOCK_SPACE_CHAIN_EXTERNAL_CHANGES";

fn bad(what: &str) -> StoreError {
    StoreError::Backend(format!("a stored space chain row is malformed: {what}"))
}

fn to_i64(value: u64, what: &str) -> Result<i64, StoreError> {
    i64::try_from(value).map_err(|_| bad(what))
}

fn head_from(seq: i64, link: &[u8], epoch: i64) -> Result<ChainHead, StoreError> {
    Ok(ChainHead {
        seq: u64::try_from(seq).map_err(|_| bad("seq"))?,
        link: <[u8; 32]>::try_from(link).map_err(|_| bad("link"))?,
        epoch: u32::try_from(epoch).map_err(|_| bad("epoch"))?,
    })
}

fn head_of(row: &records::Model) -> Result<ChainHead, StoreError> {
    head_from(row.seq, &row.link, row.epoch)
}

fn record_of(row: records::Model) -> Result<StoredRecord, StoreError> {
    let head = head_of(&row)?;
    Ok(StoredRecord {
        seq: head.seq,
        link: head.link,
        epoch: head.epoch,
        by: UserId(row.signer),
        at: u64::try_from(row.at).map_err(|_| bad("at"))?,
        entry: row.entry,
        signature: row.signature,
        cosignature: row.cosignature,
    })
}

fn seal_of(row: seals::Model) -> Result<StoredSeal, StoreError> {
    Ok(StoredSeal {
        seq: u64::try_from(row.seq).map_err(|_| bad("seq"))?,
        key: KeyRef::parse(&row.key_ref).ok_or_else(|| bad("key ref"))?,
        version: u32::try_from(row.version).map_err(|_| bad("version"))?,
        member: UserId(row.member),
        bundle_version: u32::try_from(row.bundle_version).map_err(|_| bad("bundle version"))?,
        sealed: row.sealed,
    })
}

async fn head_in<C: ConnectionTrait>(
    db: &C,
    space: SpaceId,
) -> Result<Option<ChainHead>, StoreError> {
    records::Entity::find()
        .filter(records::Column::SpaceId.eq(space.0))
        .order_by_desc(records::Column::Seq)
        .one(db)
        .await
        .store()?
        .map(|row| head_of(&row))
        .transpose()
}

/// Whether a server other than `me` is the home of a vault federated here under this space id, or
/// has offered one that the admin has not declined.
async fn shared_from_elsewhere<C: ConnectionTrait>(
    db: &C,
    space: SpaceId,
    me: ServerId,
) -> Result<bool, StoreError> {
    let (owner_type, owner_id) = owner_parts(Owner::Space(space));
    let homed = vault_federation::Entity::find_by_id((owner_type, owner_id))
        .one(db)
        .await
        .store()?
        .is_some_and(|row| row.home != me.0);
    Ok(homed
        || vault_offers::Entity::find_by_id((owner_type, owner_id))
            .one(db)
            .await
            .store()?
            .is_some_and(|row| row.state != OfferState::Declined.as_str()))
}

/// The last `seq` of the chain the row of the outer query belongs to.
fn last_seq() -> SelectStatement {
    // Only here: with `ExprTrait` in scope, `Column::eq` would be ambiguous.
    use sea_orm::sea_query::ExprTrait;
    let other = Alias::new("other");
    Query::select()
        .expr(Expr::col((other.clone(), records::Column::Seq)).max())
        .from_as(records::Entity, other.clone())
        .and_where(
            Expr::col((other, records::Column::SpaceId))
                .equals((records::Entity, records::Column::SpaceId)),
        )
        .to_owned()
}

/// The head of the chain of each of `spaces` that has one. The records themselves are not read: an
/// entry may be long, and this is asked for each time a device lists its spaces.
pub(super) async fn heads_in<C: ConnectionTrait>(
    db: &C,
    spaces: &[SpaceId],
) -> Result<Vec<(SpaceId, ChainHead)>, StoreError> {
    if spaces.is_empty() {
        return Ok(Vec::new());
    }
    let last = last_seq();
    records::Entity::find()
        .select_only()
        .column(records::Column::SpaceId)
        .column(records::Column::Seq)
        .column(records::Column::Link)
        .column(records::Column::Epoch)
        .filter(records::Column::SpaceId.is_in(spaces.iter().map(|s| s.0)))
        .filter(records::Column::Seq.in_subquery(last))
        .into_tuple::<(Uuid, i64, Vec<u8>, i64)>()
        .all(db)
        .await
        .store()?
        .into_iter()
        .map(|(space, seq, link, epoch)| Ok((SpaceId(space), head_from(seq, &link, epoch)?)))
        .collect()
}

/// The most spaces whose chain state is kept: past it the one used longest ago makes room, which
/// only means the next read of that space replays its chain again.
const MAX_CACHED_CHAINS: usize = 1024;

/// How many chains are replayed at once: a replay reads every record of a chain and holds a core.
static REPLAYING: Semaphore = Semaphore::const_new(2);

/// What [`SqlStore::chain_confirmed_in`] fails with when the head moved past the state it was
/// handed: the caller reads the chain again, outside the transaction.
pub(super) const CHAIN_MOVED: &str = "the space's chain moved during the change";

/// The longest chain replayed on the async runtime itself.
const INLINE_REPLAY_RECORDS: usize = 64;

/// The verified state at the head of each chain used lately, under the head's link. A link is the
/// hash chain over every record before it, so a state kept under a link is the state of exactly
/// that chain: a head that has moved on, or a record a replica took, simply doesn't match and the
/// chain is replayed.
#[derive(Default)]
pub(crate) struct ChainStates {
    kept: Mutex<CachedChains>,
    /// The spaces whose state is being brought up to date, each with the lock the others wait on.
    turns: Mutex<HashMap<SpaceId, Arc<tokio::sync::Mutex<()>>>>,
}

#[derive(Default)]
struct CachedChains {
    /// Each space's state, and the number of the use it was last read or kept at.
    spaces: HashMap<SpaceId, (u64, ChainHead, Arc<State>)>,
    uses: u64,
}

impl std::fmt::Debug for ChainStates {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChainStates").finish_non_exhaustive()
    }
}

impl ChainStates {
    fn get(&self, space: SpaceId, head: &ChainHead) -> Option<Arc<State>> {
        let mut kept = self.kept.lock().unwrap_or_else(PoisonError::into_inner);
        kept.uses += 1;
        let now = kept.uses;
        let (used, held, state) = kept.spaces.get_mut(&space)?;
        if held.link != head.link || held.seq != head.seq {
            return None;
        }
        *used = now;
        Some(Arc::clone(state))
    }

    /// The kept state of `space`, whether or not it is still at the head.
    fn latest(&self, space: SpaceId) -> Option<(ChainHead, Arc<State>)> {
        let kept = self.kept.lock().unwrap_or_else(PoisonError::into_inner);
        let (_, head, state) = kept.spaces.get(&space)?;
        Some((*head, Arc::clone(state)))
    }

    /// The lock that whoever brings the state of `space` up to date holds.
    fn turn_of(&self, space: SpaceId) -> Arc<tokio::sync::Mutex<()>> {
        let mut turns = self.turns.lock().unwrap_or_else(PoisonError::into_inner);
        turns.retain(|_, turn| Arc::strong_count(turn) > 1);
        Arc::clone(turns.entry(space).or_default())
    }

    fn put(&self, space: SpaceId, head: ChainHead, state: Arc<State>) {
        let mut kept = self.kept.lock().unwrap_or_else(PoisonError::into_inner);
        if kept.spaces.len() >= MAX_CACHED_CHAINS
            && !kept.spaces.contains_key(&space)
            && let Some(oldest) = kept
                .spaces
                .iter()
                .min_by_key(|(_, (used, _, _))| *used)
                .map(|(space, _)| *space)
        {
            kept.spaces.remove(&oldest);
        }
        kept.uses += 1;
        let now = kept.uses;
        kept.spaces.insert(space, (now, head, state));
    }
}

impl SqlStore {
    /// Brings the kept state of `space` up to its head. One request at a time does it for a space
    /// and the others take what it made; it applies only the records past the kept state, when
    /// that state is of this chain.
    async fn catch_up(self, space: SpaceId) -> Result<Option<(ChainHead, Arc<State>)>, StoreError> {
        let turn = self.chain_states().turn_of(space);
        let _turn = turn.lock().await;
        let Some(head) = head_in(self.reader(), space).await? else {
            return Ok(None);
        };
        if let Some(state) = self.chain_states().get(space, &head) {
            return Ok(Some((head, state)));
        }
        let _slot = REPLAYING
            .acquire()
            .await
            .map_err(|e| StoreError::Backend(format!("replaying a chain: {e}")))?;
        let mut kept = None;
        if let Some((at, state)) = self.chain_states().latest(space) {
            let mut records = self.chain_records(space, at.seq).await?;
            if records.len() > 1 && records[0].link == at.link {
                records.remove(0);
                kept = Some((state, records));
            }
        }
        let (from, records) = match kept {
            Some((state, records)) => (Some(state), records),
            None => (None, self.chain_records(space, 0).await?),
        };
        // A kept state can be large, and applying even a few records on top of it copies that
        // state. Only a replay that starts from nothing and stays short runs here.
        let long = from.is_some() || records.len() > INLINE_REPLAY_RECORDS;
        let replay = move || match from {
            Some(state) => replay_from(space, Arc::unwrap_or_clone(state), &records),
            None => replay_records(space, &records),
        };
        // Applying a long chain takes long enough to hold up everything else on this thread.
        let replayed = if long {
            tokio::task::spawn_blocking(replay)
                .await
                .map_err(|e| StoreError::Backend(format!("replaying a chain: {e}")))??
        } else {
            replay()?
        };
        let Some((head, state)) = replayed else {
            return Ok(None);
        };
        self.chain_states().put(space, head, Arc::clone(&state));
        Ok(Some((head, state)))
    }
}

impl SpaceChainRepo for SqlStore {
    async fn chain_state(
        &self,
        space: SpaceId,
    ) -> Result<Option<(ChainHead, Arc<State>)>, StoreError> {
        let Some(head) = head_in(self.reader(), space).await? else {
            return Ok(None);
        };
        if let Some(state) = self.chain_states().get(space, &head) {
            return Ok(Some((head, state)));
        }
        // A task of its own: a replay a caller gave up on still finishes and is kept, so that
        // asking again and again doesn't start it again and again.
        tokio::spawn(self.clone().catch_up(space))
            .await
            .map_err(|e| StoreError::Backend(format!("replaying a chain: {e}")))?
    }

    async fn chain_head(&self, space: SpaceId) -> Result<Option<ChainHead>, StoreError> {
        head_in(self.reader(), space).await
    }

    async fn chain_records(
        &self,
        space: SpaceId,
        from: u64,
    ) -> Result<Vec<StoredRecord>, StoreError> {
        let Ok(from) = i64::try_from(from) else {
            return Ok(Vec::new());
        };
        records::Entity::find()
            .filter(records::Column::SpaceId.eq(space.0))
            .filter(records::Column::Seq.gte(from))
            .order_by_asc(records::Column::Seq)
            .all(self.reader())
            .await
            .store()?
            .into_iter()
            .map(record_of)
            .collect()
    }

    async fn chain_records_up_to(
        &self,
        space: SpaceId,
        from: u64,
        limit: u32,
    ) -> Result<Vec<StoredRecord>, StoreError> {
        let Ok(from) = i64::try_from(from) else {
            return Ok(Vec::new());
        };
        records::Entity::find()
            .filter(records::Column::SpaceId.eq(space.0))
            .filter(records::Column::Seq.gte(from))
            .order_by_asc(records::Column::Seq)
            .limit(u64::from(limit))
            .all(self.reader())
            .await
            .store()?
            .into_iter()
            .map(record_of)
            .collect()
    }

    async fn chain_seals(&self, space: SpaceId, seq: u64) -> Result<Vec<StoredSeal>, StoreError> {
        let Ok(seq) = i64::try_from(seq) else {
            return Ok(Vec::new());
        };
        seals::Entity::find()
            .filter(seals::Column::SpaceId.eq(space.0))
            .filter(seals::Column::Seq.eq(seq))
            .all(self.reader())
            .await
            .store()?
            .into_iter()
            .map(seal_of)
            .collect()
    }

    async fn chain_stored_bytes(&self, space: SpaceId) -> Result<u64, StoreError> {
        super::usage::chain_bytes_of(self.reader(), &[space.0]).await
    }

    async fn chain_append(
        &self,
        space: SpaceId,
        append: ChainAppend,
    ) -> Result<AppendOutcome, StoreError> {
        let kept_state = append.state.clone();
        let expected = append.expected;
        let txn = self.writer().begin().await.store()?;
        let outcome = async {
            // Item writes take this lock too: what an append checks about the space's items stays
            // true until it commits. Taken before any plain read: on MySQL a transaction reads, ever
            // after, what was there at its first one, and `write_in` must see the next sequence number.
            lock_meta(&txn).await?;
            let stored = head_in(&txn, space).await?;
            if stored != append.expected {
                return Ok(AppendOutcome::Stale(stored));
            }
            // An id another server shares, or has offered to, is not free for a new space here.
            if append.creating && shared_from_elsewhere(&txn, space, self.origin()).await? {
                return Err(StoreError::Duplicate);
            }
            let mut last = stored;
            for record in &append.records {
                records::Entity::insert(records::ActiveModel {
                    space_id: Set(space.0),
                    seq: Set(to_i64(record.seq, "seq")?),
                    link: Set(record.link.to_vec()),
                    epoch: Set(i64::from(record.epoch)),
                    signer: Set(record.by.0),
                    at: Set(to_i64(record.at, "at")?),
                    entry: Set(record.entry.clone()),
                    signature: Set(record.signature.clone()),
                    cosignature: Set(record.cosignature.clone()),
                })
                .exec(&txn)
                .await
                .store()?;
                last = Some(ChainHead {
                    seq: record.seq,
                    link: record.link,
                    epoch: record.epoch,
                });
            }
            for seal in &append.seals {
                seals::Entity::insert(seals::ActiveModel {
                    space_id: Set(space.0),
                    seq: Set(to_i64(seal.seq, "seq")?),
                    key_ref: Set(seal.key.text()),
                    version: Set(i64::from(seal.version)),
                    member: Set(seal.member.0),
                    bundle_version: Set(i64::from(seal.bundle_version)),
                    sealed: Set(seal.sealed.clone()),
                })
                .exec(&txn)
                .await
                .store()?;
            }
            for name in &append.names {
                names::Entity::insert(names::ActiveModel {
                    space_id: Set(space.0),
                    seq: Set(to_i64(name.seq, "seq")?),
                    target: Set(name.target.text()),
                    version: Set(i64::from(name.version)),
                    name_hash: Set(name.hash.to_vec()),
                    sealed: Set(name.sealed.clone()),
                })
                .exec(&txn)
                .await
                .store()?;
            }
            ensure_items_of(&txn, Owner::Space(space), &append.held).await?;
            for item in &append.held {
                held::Entity::delete_many()
                    .filter(held::Column::ItemId.eq(item.0))
                    .exec(&txn)
                    .await
                    .store()?;
                held::Entity::insert(held::ActiveModel {
                    item_id: Set(item.0),
                    space_id: Set(space.0),
                })
                .exec(&txn)
                .await
                .store()?;
            }
            if let Some(answered) = append.answers {
                pending::Entity::update_many()
                    .col_expr(pending::Column::Status, Expr::value("done"))
                    .col_expr(
                        pending::Column::DoneAt,
                        Expr::value(OffsetDateTime::now_utc().unix_timestamp()),
                    )
                    .filter(pending::Column::Id.eq(answered))
                    .filter(pending::Column::SpaceId.eq(space.0))
                    .exec(&txn)
                    .await
                    .store()?;
            }
            ensure_collections_empty(&txn, space.0, &append.changes.collections_removed).await?;
            apply_in(&txn, append.changes, append.creating).await?;
            // A space made now takes signed writes only from the start (docs/crypto.md, "The
            // signed-only flag"): every client that can make or join a chained space signs.
            if append.creating {
                mark_signed_only(&txn, Owner::Space(space), OffsetDateTime::now_utc()).await?;
            }
            // The items a key replacement re-wrote, stored with the records as a replacement's are.
            if !append.writes.is_empty() {
                let (drafts, collections): (Vec<ItemDraft>, Vec<CollectionId>) =
                    append.writes.into_iter().unzip();
                let stored = write_in(&txn, self.origin(), drafts).await?;
                for (item, collection) in stored.iter().zip(collections) {
                    link_item(&txn, item.id, space, collection).await?;
                    // An item an earlier replacement held, written under the current key
                    // version, is live again (I4), as any item write makes it.
                    release_written(&txn, item, Some(collection)).await?;
                }
            }
            let head = last.ok_or_else(|| bad("an append with no records"))?;
            Ok::<AppendOutcome, StoreError>(AppendOutcome::Appended(head))
        }
        .await;
        let outcome = finish(txn, outcome, "a failed chain append").await;
        // Only once the append has committed: the state is the one at the head it made.
        if let (Ok(AppendOutcome::Appended(head)), Some(state)) = (&outcome, kept_state) {
            self.chain_states().put(space, *head, state);
        }
        match outcome {
            // The `(space, seq)` key says another append got there first, when the head has moved.
            // A duplicate with the head where the records were checked is something else, such as
            // a collection or group id another space holds, and is the caller's to answer: it is
            // not a lost race to retry.
            Err(StoreError::Duplicate) => {
                let current = head_in(self.writer(), space).await?;
                if current == expected {
                    Err(StoreError::Duplicate)
                } else {
                    Ok(AppendOutcome::Stale(current))
                }
            }
            other => other,
        }
    }

    async fn chain_usage(
        &self,
        space: SpaceId,
        member: UserId,
        since_hour: u64,
        since_day: u64,
    ) -> Result<ChainUsage, StoreError> {
        let db = self.reader();
        Ok(ChainUsage {
            by_member_hour: signed_since(db, space, member, since_hour).await?,
            by_member_day: signed_since(db, space, member, since_day).await?,
            by_member_hour_bytes: signed_bytes_since(db, space, member, since_hour).await?,
            by_member_day_bytes: signed_bytes_since(db, space, member, since_day).await?,
        })
    }

    async fn chain_home_gate(&self, space: SpaceId) -> Result<Option<HomeGate>, StoreError> {
        let Some(vault) = VaultRepo::get_vault(self, Owner::Space(space)).await? else {
            return Ok(None);
        };
        // A space no server was ever promoted for, and that isn't copied, has no gate. One that
        // was promoted keeps it after copying stops: its chain may still wait for the `fence`.
        let federated = vault.policy == Policy::Federated;
        if !federated && vault.promotion.is_none() {
            return Ok(None);
        }
        let me = ReplicaStore::server_id(self);
        let mut earlier = Vec::new();
        for envelope in VaultRepo::earlier_promotions(self, Owner::Space(space)).await? {
            // Its signature was checked when it was applied.
            let record = peek_promotion(&envelope).map_err(|_| bad("earlier promotion"))?;
            earlier.push(EarlierPromotion {
                epoch: u32::try_from(record.epoch).map_err(|_| bad("promotion epoch"))?,
                home: *record.new_home.as_bytes(),
                promotion: kemlock_crypto::hash::sha256(&envelope),
            });
        }
        Ok(Some(HomeGate {
            federated,
            is_home: vault.home == me,
            epoch: u32::try_from(vault.epoch).unwrap_or(u32::MAX),
            server: *me.as_bytes(),
            promotion: vault.promotion.as_deref().map(kemlock_crypto::hash::sha256),
            earlier,
        }))
    }

    async fn pending_external(&self, space: SpaceId) -> Result<Vec<PendingExternal>, StoreError> {
        pending::Entity::find()
            .filter(pending::Column::SpaceId.eq(space.0))
            .filter(pending::Column::Status.eq("pending"))
            .order_by_asc(pending::Column::QueuedAt)
            .order_by_asc(pending::Column::Id)
            .all(self.reader())
            .await
            .store()?
            .into_iter()
            .map(pending_of)
            .collect()
    }

    async fn pending_external_one(
        &self,
        space: SpaceId,
        id: Uuid,
    ) -> Result<Option<PendingExternal>, StoreError> {
        pending::Entity::find_by_id(id)
            .filter(pending::Column::SpaceId.eq(space.0))
            .filter(pending::Column::Status.eq("pending"))
            .one(self.reader())
            .await
            .store()?
            .map(pending_of)
            .transpose()
    }

    async fn dismiss_external(&self, space: SpaceId, id: Uuid) -> Result<bool, StoreError> {
        // Kept, not deleted, so that a provider's rule doesn't ask for it again at the next sign-in.
        let result = pending::Entity::update_many()
            .col_expr(pending::Column::Status, Expr::value("dismissed"))
            .filter(pending::Column::SpaceId.eq(space.0))
            .filter(pending::Column::Id.eq(id))
            .filter(pending::Column::Status.eq("pending"))
            .exec(self.writer())
            .await
            .store()?;
        Ok(result.rows_affected > 0)
    }
}

/// How many records `member` signed in the chain at or after `since` (Unix seconds, by `at`). A count
/// over `(space_id, signer, at)`, which an index serves.
async fn signed_since<C: ConnectionTrait>(
    db: &C,
    space: SpaceId,
    member: UserId,
    since: u64,
) -> Result<u64, StoreError> {
    records::Entity::find()
        .filter(records::Column::SpaceId.eq(space.0))
        .filter(records::Column::Signer.eq(member.0))
        .filter(records::Column::At.gte(i64::try_from(since).unwrap_or(i64::MAX)))
        .count(db)
        .await
        .store()
}

/// The entry bytes of the records [`signed_since`] counts.
async fn signed_bytes_since<C: ConnectionTrait>(
    db: &C,
    space: SpaceId,
    member: UserId,
    since: u64,
) -> Result<u64, StoreError> {
    // MySQL casts to SIGNED and rejects BIGINT; the others are the other way round.
    let integer = if db.get_database_backend() == sea_orm::DbBackend::MySql {
        "SIGNED"
    } else {
        "BIGINT"
    };
    let sum: Option<i64> = records::Entity::find()
        .select_only()
        .column_as(
            Expr::cust(format!(
                "CAST(COALESCE(SUM(LENGTH(entry)), 0) AS {integer})"
            )),
            "total",
        )
        .filter(records::Column::SpaceId.eq(space.0))
        .filter(records::Column::Signer.eq(member.0))
        .filter(records::Column::At.gte(i64::try_from(since).unwrap_or(i64::MAX)))
        .into_tuple()
        .one(db)
        .await
        .store()?;
    Ok(sum.and_then(|n| u64::try_from(n).ok()).unwrap_or(0))
}

fn grants_text(grants: &[(CollectionId, CollectionPermission)]) -> String {
    grants
        .iter()
        .map(|(c, p)| format!("{}:{}", c.0, p.as_str()))
        .collect::<Vec<_>>()
        .join(",")
}

fn grants_of(text: &str) -> Result<Vec<(CollectionId, CollectionPermission)>, StoreError> {
    text.split(',')
        .filter(|part| !part.is_empty())
        .map(|part| {
            let (id, permission) = part.split_once(':').ok_or_else(|| bad("grants"))?;
            Ok((
                CollectionId(Uuid::parse_str(id).map_err(|_| bad("grants"))?),
                CollectionPermission::parse(permission).ok_or_else(|| bad("grants"))?,
            ))
        })
        .collect()
}

fn pending_model(change: &PendingExternal) -> pending::ActiveModel {
    let (role, custom, collection, permission, grants) = match &change.change {
        PendingChange::AddMember {
            role,
            custom,
            grants,
        } => (
            Some(role.as_str().to_owned()),
            i64::from(custom.bits()),
            None,
            None,
            grants_text(grants),
        ),
        PendingChange::RemoveMember => (None, 0, None, None, String::new()),
        PendingChange::Role { role, custom } => (
            Some(role.as_str().to_owned()),
            i64::from(custom.bits()),
            None,
            None,
            String::new(),
        ),
        PendingChange::GrantSet {
            collection,
            permission,
        } => (
            None,
            0,
            Some(collection.0),
            Some(permission.as_str().to_owned()),
            String::new(),
        ),
        PendingChange::GrantRemove { collection } => {
            (None, 0, Some(collection.0), None, String::new())
        }
    };
    pending::ActiveModel {
        id: Set(change.id),
        space_id: Set(change.space.0),
        source: Set(change.source.as_str().to_owned()),
        queued_at: Set(change.queued_at.unix_timestamp()),
        requested_by: Set(change.requested_by.map(|u| u.0)),
        via: Set(change.via.clone()),
        account: Set(change.account.0),
        kind: Set(change.change.kind().to_owned()),
        role: Set(role),
        custom: Set(custom),
        collection: Set(collection),
        permission: Set(permission),
        grants: Set(grants),
        status: Set("pending".to_owned()),
        done_at: Set(None),
    }
}

fn pending_of(row: pending::Model) -> Result<PendingExternal, StoreError> {
    let role = || {
        row.role
            .as_deref()
            .and_then(SpaceRole::parse)
            .ok_or_else(|| bad("pending role"))
    };
    let custom = u16::try_from(row.custom)
        .ok()
        .and_then(CustomPermissions::from_bits)
        .ok_or_else(|| bad("pending custom"))?;
    let collection = || {
        row.collection
            .map(CollectionId)
            .ok_or_else(|| bad("pending collection"))
    };
    let change = match row.kind.as_str() {
        "add-member" => PendingChange::AddMember {
            role: role()?,
            custom,
            grants: grants_of(&row.grants)?,
        },
        "remove-member" => PendingChange::RemoveMember,
        "role" => PendingChange::Role {
            role: role()?,
            custom,
        },
        "grant-set" => PendingChange::GrantSet {
            collection: collection()?,
            permission: row
                .permission
                .as_deref()
                .and_then(CollectionPermission::parse)
                .ok_or_else(|| bad("pending permission"))?,
        },
        "grant-remove" => PendingChange::GrantRemove {
            collection: collection()?,
        },
        _ => return Err(bad("pending kind")),
    };
    Ok(PendingExternal {
        id: row.id,
        space: SpaceId(row.space_id),
        source: ExternalSource::parse(&row.source).ok_or_else(|| bad("pending source"))?,
        queued_at: OffsetDateTime::from_unix_timestamp(row.queued_at)
            .map_err(|_| bad("pending time"))?,
        requested_by: row.requested_by.map(UserId),
        via: row.via,
        account: UserId(row.account),
        email: None,
        change,
    })
}

/// The setting that says the one-time pass of `project_chain_policies` was done.
const POLICIES_PROJECTED_KEY: &str = "chain_policies_projected_v1";

impl SqlStore {
    /// Writes the policy settings the chain of `space` signs into `space_policy_settings`, which
    /// is what the server enforces: the chain is the one place they are set on a chained space.
    /// `false` when the space has no chain.
    pub(crate) async fn project_policies_of(&self, space: SpaceId) -> Result<bool, StoreError> {
        let Some((_, state)) = SpaceChainRepo::chain_state(self, space).await? else {
            return Ok(false);
        };
        let creator = records::Entity::find_by_id((space.0, 0i64))
            .one(self.reader())
            .await
            .store()?
            .map(|row| UserId(row.signer))
            .ok_or_else(|| bad("a chain with no first record"))?;
        super::policies::upsert_policies(
            self.writer(),
            space,
            &kemlock_app::spaces::chain_project::policies_of(&state.policies),
            creator,
            OffsetDateTime::now_utc(),
        )
        .await?;
        Ok(true)
    }

    /// Once, at the first start of a server that enforces the policies a chain signs: projects the
    /// policies of every chained space into `space_policy_settings`. Spaces chained before then
    /// kept the settings their route (now refused on a chained space) had last set, which the
    /// chain does not say. Returns how many spaces it wrote; cheap when it was done already.
    pub async fn project_chain_policies(&self) -> Result<u64, StoreError> {
        use kemlock_app::admin::SettingsRepo;
        let done = SettingsRepo::settings_with_prefix(self, POLICIES_PROJECTED_KEY).await?;
        if done.iter().any(|(key, _)| key == POLICIES_PROJECTED_KEY) {
            return Ok(0);
        }
        let spaces: Vec<Uuid> = records::Entity::find()
            .select_only()
            .column(records::Column::SpaceId)
            .filter(records::Column::Seq.eq(0i64))
            .into_tuple()
            .all(self.reader())
            .await
            .store()?;
        let mut written = 0;
        for space in spaces {
            if self.project_policies_of(SpaceId(space)).await? {
                written += 1;
            }
        }
        SettingsRepo::put_setting(self, POLICIES_PROJECTED_KEY, "1").await?;
        Ok(written)
    }

    /// Whether the space has any record of a chain.
    pub(crate) async fn space_has_chain(&self, space: SpaceId) -> Result<bool, StoreError> {
        Ok(records::Entity::find()
            .filter(records::Column::SpaceId.eq(space.0))
            .one(self.reader())
            .await
            .store()?
            .is_some())
    }

    /// The setting `space_chain_external_changes`: the environment, then what the console saved,
    /// then `queue`.
    pub(crate) async fn read_external_mode(&self) -> Result<ExternalChangeMode, StoreError> {
        // The server's layered value (environment, `kemlock.toml`, saved) when it gave one.
        if let Some(value) = self.overlaid_setting("space_chain_external_changes") {
            return Ok(ExternalChangeMode::parse(&value));
        }
        if let Ok(value) = std::env::var(MODE_ENV)
            && !value.trim().is_empty()
        {
            return Ok(ExternalChangeMode::parse(&value));
        }
        let saved = settings::Entity::find_by_id(MODE_SETTING.to_owned())
            .one(self.reader())
            .await
            .store()?;
        Ok(saved.map_or(ExternalChangeMode::Queue, |row| {
            ExternalChangeMode::parse(&row.value)
        }))
    }

    /// Keeps a change for an Admin's app to sign. A provider's group rule is applied again at every
    /// sign-in, so what it asked once for an account is not asked again while that entry is waiting,
    /// dismissed or done (until the rules change, which drops the last two).
    pub(crate) async fn write_pending(&self, change: PendingExternal) -> Result<(), StoreError> {
        let txn = self.writer().begin().await.store()?;
        let outcome = async {
            // A space deleted meanwhile takes no entry. The lock also keeps two sign-ins at once
            // from both finding nothing below.
            lock_live_space(&txn, change.space).await?;
            if change.source == ExternalSource::Sso {
                let asked = pending::Entity::find()
                    .filter(pending::Column::SpaceId.eq(change.space.0))
                    .filter(pending::Column::Account.eq(change.account.0))
                    .filter(pending::Column::Source.eq(ExternalSource::Sso.as_str()))
                    .one(&txn)
                    .await
                    .store()?;
                if asked.is_some() {
                    return Ok(());
                }
            }
            pending::Entity::insert(pending_model(&change))
                .exec(&txn)
                .await
                .store()?;
            Ok::<(), StoreError>(())
        }
        .await;
        finish(txn, outcome, "a failed queued change").await
    }

    /// A change to a space that is not a chain append, as `SpaceRepo::apply` meets it. A space
    /// with no chain applies it. A chained space applies nothing the chain didn't sign: a change
    /// to its members, roles or grants is queued for an Admin's app to sign when a server admin
    /// asked for it (`asked_by`) and the setting says `queue`, and refused otherwise; a change to
    /// its groups, collections or keys is refused. Steps of the server's own (a member accepting)
    /// go through.
    pub(crate) async fn apply_outside_chain(
        &self,
        changes: kemlock_app::spaces::SpaceChanges,
        creating: bool,
    ) -> Result<(), StoreError> {
        let space = changes.space_id;
        if creating {
            return self.write_changes(changes, true).await;
        }
        if !self.space_has_chain(space).await? {
            return self.write_changes_keeping_owner(changes).await;
        }
        let Some(state) = kemlock_app::spaces::SpaceRepo::load(self, space).await? else {
            return Err(StoreError::NotFound);
        };
        let (queued, other) = pending_from_changes(&state, &changes);
        if queued.is_empty() && !other {
            return self.write_changes_keeping_owner(changes).await;
        }
        let Some(asked_by) = changes.asked_by else {
            return Err(StoreError::Backend(
                kemlock_app::spaces::CHAIN_REQUIRED.to_owned(),
            ));
        };
        if self.read_external_mode().await? != ExternalChangeMode::Queue {
            return Err(StoreError::Backend(
                kemlock_app::spaces::CHAIN_REQUIRED.to_owned(),
            ));
        }
        if other {
            tracing::warn!(%space, "an admin's change to groups, collections or keys of a chained space was not applied");
        }
        let now = OffsetDateTime::now_utc();
        for (account, change) in queued {
            self.write_pending(PendingExternal {
                id: Uuid::new_v4(),
                space,
                source: ExternalSource::Admin,
                queued_at: now,
                requested_by: Some(asked_by),
                via: "server admin".to_owned(),
                account,
                email: None,
                change,
            })
            .await?;
        }
        Ok(())
    }

    /// Who the chain of `space` holds as confirmed, as `txn` reads it (`None` without a chain):
    /// for a check made inside a write's transaction. The chain is not replayed here, which would
    /// hold every other write for as long: `known` is the state the caller read before it began,
    /// and [`CHAIN_MOVED`] says to read it again.
    pub(super) async fn chain_confirmed_in(
        &self,
        txn: &DatabaseTransaction,
        space: SpaceId,
        known: Option<&(ChainHead, Arc<State>)>,
    ) -> Result<Option<BTreeSet<UserId>>, StoreError> {
        let Some(head) = head_in(txn, space).await? else {
            return Ok(None);
        };
        if let Some((at, state)) = known
            && at.seq == head.seq
            && at.link == head.link
        {
            return Ok(Some(confirmed_of(state)));
        }
        match self.chain_states().get(space, &head) {
            Some(state) => Ok(Some(confirmed_of(&state))),
            None => Err(StoreError::Backend(CHAIN_MOVED.to_owned())),
        }
    }

    pub(crate) async fn write_held(
        &self,
        space: SpaceId,
        items: &[ItemId],
    ) -> Result<(), StoreError> {
        let txn = self.writer().begin().await.store()?;
        let outcome = async {
            ensure_items_of(&txn, Owner::Space(space), items).await?;
            for item in items {
                held::Entity::delete_many()
                    .filter(held::Column::ItemId.eq(item.0))
                    .exec(&txn)
                    .await
                    .store()?;
                held::Entity::insert(held::ActiveModel {
                    item_id: Set(item.0),
                    space_id: Set(space.0),
                })
                .exec(&txn)
                .await
                .store()?;
            }
            Ok::<(), StoreError>(())
        }
        .await;
        finish(txn, outcome, "a failed hold of items").await
    }

    /// Makes `items` exactly the space's held set: a replica's copy of the home's set, which
    /// replaces whatever it held before (an item the home released is no longer in it).
    pub(crate) async fn replace_held(
        &self,
        space: SpaceId,
        items: &[ItemId],
    ) -> Result<(), StoreError> {
        let txn = self.writer().begin().await.store()?;
        let outcome = async {
            held::Entity::delete_many()
                .filter(held::Column::SpaceId.eq(space.0))
                .exec(&txn)
                .await
                .store()?;
            // Only the space's own items can be held by it: the home of one space can't lift or
            // set the hold of an item of another.
            let (owner_type, owner_id) = crate::tables::items::owner_parts(Owner::Space(space));
            let ids: Vec<Uuid> = items.iter().map(|i| i.0).collect();
            let owned: Vec<Uuid> = crate::tables::items::Entity::find()
                .filter(crate::tables::items::Column::OwnerType.eq(owner_type))
                .filter(crate::tables::items::Column::OwnerId.eq(owner_id))
                .filter(crate::tables::items::Column::Id.is_in(ids))
                .all(&txn)
                .await
                .store()?
                .into_iter()
                .map(|row| row.id)
                .collect();
            for item in items.iter().filter(|i| owned.contains(&i.0)) {
                held::Entity::delete_many()
                    .filter(held::Column::ItemId.eq(item.0))
                    .filter(held::Column::SpaceId.eq(space.0))
                    .exec(&txn)
                    .await
                    .store()?;
                held::Entity::insert(held::ActiveModel {
                    item_id: Set(item.0),
                    space_id: Set(space.0),
                })
                .exec(&txn)
                .await
                .store()?;
            }
            Ok::<(), StoreError>(())
        }
        .await;
        finish(txn, outcome, "a failed copy of the held items").await
    }

    pub(crate) async fn read_held(&self, space: SpaceId) -> Result<Vec<ItemId>, StoreError> {
        Ok(held::Entity::find()
            .filter(held::Column::SpaceId.eq(space.0))
            .order_by_asc(held::Column::ItemId)
            .all(self.reader())
            .await
            .store()?
            .into_iter()
            .map(|row| ItemId(row.item_id))
            .collect())
    }
}

impl SqlStore {
    /// The chain records after `after` with their boxes and names, for publishing to replicas.
    pub(crate) async fn chain_wire_after(
        &self,
        space: SpaceId,
        after: Option<u64>,
    ) -> Result<Vec<ChainWire>, StoreError> {
        let from = after.map_or(0, |a| a.saturating_add(1));
        let mut out = Vec::new();
        for record in self.chain_records(space, from).await? {
            let seq = to_i64(record.seq, "seq")?;
            let seals = seals::Entity::find()
                .filter(seals::Column::SpaceId.eq(space.0))
                .filter(seals::Column::Seq.eq(seq))
                .order_by_asc(seals::Column::KeyRef)
                .order_by_asc(seals::Column::Member)
                .all(self.reader())
                .await
                .store()?;
            let names = names::Entity::find()
                .filter(names::Column::SpaceId.eq(space.0))
                .filter(names::Column::Seq.eq(seq))
                .order_by_asc(names::Column::Target)
                .all(self.reader())
                .await
                .store()?;
            out.push(ChainWire {
                seq: record.seq,
                link: record.link,
                epoch: record.epoch,
                by: *record.by.0.as_bytes(),
                at: record.at,
                entry: record.entry,
                signature: record.signature,
                cosignature: record.cosignature,
                seals: seals
                    .into_iter()
                    .map(|row| {
                        Ok(WireSeal {
                            key: row.key_ref,
                            version: u32::try_from(row.version).map_err(|_| bad("version"))?,
                            member: *row.member.as_bytes(),
                            bundle_version: u32::try_from(row.bundle_version)
                                .map_err(|_| bad("bundle version"))?,
                            sealed: row.sealed,
                        })
                    })
                    .collect::<Result<_, StoreError>>()?,
                names: names
                    .into_iter()
                    .map(|row| {
                        Ok(WireName {
                            target: row.target,
                            version: u32::try_from(row.version).map_err(|_| bad("version"))?,
                            hash: <[u8; 32]>::try_from(row.name_hash.as_slice())
                                .map_err(|_| bad("name hash"))?,
                            sealed: row.sealed,
                        })
                    })
                    .collect::<Result<_, StoreError>>()?,
            });
        }
        Ok(out)
    }

    /// Keeps a chain record a replica took from the home, when it is the next in the chain and
    /// verifies on top of the records held: signatures, cosignature, link, rules and authority,
    /// as the home's own append checks it. What is stored is replayed as verified from then on,
    /// so nothing else may get in. The replica's other tables come from the space home records,
    /// so nothing is derived here.
    pub(crate) async fn keep_chain_wire(
        &self,
        space: SpaceId,
        wire: &ChainWire,
    ) -> Result<(), StoreError> {
        let (next, state) = match self.chain_state(space).await? {
            Some((head, state)) => (head.seq.saturating_add(1), state),
            None => (0, Arc::new(State::empty())),
        };
        if wire.seq != next {
            return Err(StoreError::Backend(
                "a chain record from the home was refused: it is not the next one".into(),
            ));
        }
        let applied = verify_wire(space, &state, wire)?;
        let txn = self.writer().begin().await.store()?;
        let outcome = async {
            if head_in(&txn, space).await?.map_or(0, |h| h.seq + 1) != next {
                return Ok::<bool, StoreError>(false);
            }
            let seq = to_i64(wire.seq, "seq")?;
            records::Entity::insert(records::ActiveModel {
                space_id: Set(space.0),
                seq: Set(seq),
                link: Set(wire.link.to_vec()),
                epoch: Set(i64::from(wire.epoch)),
                signer: Set(Uuid::from_bytes(wire.by)),
                at: Set(to_i64(wire.at, "at")?),
                entry: Set(wire.entry.clone()),
                signature: Set(wire.signature.clone()),
                cosignature: Set(wire.cosignature.clone()),
            })
            .exec(&txn)
            .await
            .store()?;
            for seal in &wire.seals {
                seals::Entity::insert(seals::ActiveModel {
                    space_id: Set(space.0),
                    seq: Set(seq),
                    key_ref: Set(seal.key.clone()),
                    version: Set(i64::from(seal.version)),
                    member: Set(Uuid::from_bytes(seal.member)),
                    bundle_version: Set(i64::from(seal.bundle_version)),
                    sealed: Set(seal.sealed.clone()),
                })
                .exec(&txn)
                .await
                .store()?;
            }
            for name in &wire.names {
                names::Entity::insert(names::ActiveModel {
                    space_id: Set(space.0),
                    seq: Set(seq),
                    target: Set(name.target.clone()),
                    version: Set(i64::from(name.version)),
                    name_hash: Set(name.hash.to_vec()),
                    sealed: Set(name.sealed.clone()),
                })
                .exec(&txn)
                .await
                .store()?;
            }
            Ok(true)
        }
        .await;
        let kept = finish(txn, outcome, "a failed chain record from the home").await;
        if matches!(kept, Ok(true)) {
            let head = ChainHead {
                seq: wire.seq,
                link: applied.link,
                epoch: wire.epoch,
            };
            self.chain_states()
                .put(space, head, Arc::new(applied.state));
        }
        // A record that sets the space's policies sets what this replica enforces too: derived from
        // the chain, never from a policies record of the home's own that no chain record backs.
        let sets_policies = sc::Record::parse(&wire.entry)
            .is_ok_and(|r| matches!(r.kind(), sc::Kind::Create | sc::Kind::Policies));
        if kept.is_ok() && sets_policies {
            self.project_policies_of(space).await?;
        }
        kept.map(|_| ())
    }
}

/// Verifies a wire record as the next one after `state`, and that what the wire says about it is
/// what the signed entry says.
fn verify_wire(space: SpaceId, state: &State, wire: &ChainWire) -> Result<sc::Applied, StoreError> {
    let refused = |why: String| {
        StoreError::Backend(format!("a chain record from the home was refused: {why}"))
    };
    let signed = sc::SignedRecord {
        entry: wire.entry.clone(),
        signature: wire.signature.clone(),
        cosignature: wire.cosignature.clone(),
    };
    let applied = state
        .apply(space.as_bytes(), &signed)
        .map_err(|e| refused(e.to_string()))?;
    let record = sc::Record::parse(&wire.entry).map_err(|e| refused(e.to_string()))?;
    if wire.seq != record.seq
        || wire.epoch != record.epoch
        || wire.by != record.by
        || wire.at != record.at
        || wire.link != applied.link
    {
        return Err(refused("it doesn't say what its entry says".into()));
    }
    Ok(applied)
}

#[cfg(test)]
mod chain_states_tests {
    use super::*;

    #[test]
    fn a_full_cache_drops_only_the_state_used_longest_ago() {
        let cache = ChainStates::default();
        let head = ChainHead {
            seq: 0,
            link: [0; 32],
            epoch: 1,
        };
        let state = Arc::new(State::empty());
        let space = |n: usize| SpaceId(Uuid::from_u128(n as u128));
        for n in 0..MAX_CACHED_CHAINS {
            cache.put(space(n), head, Arc::clone(&state));
        }
        // The first is read again, so the second is now the oldest.
        assert!(cache.get(space(0), &head).is_some());
        cache.put(space(MAX_CACHED_CHAINS), head, state);
        assert!(cache.get(space(1), &head).is_none());
        assert!(cache.get(space(0), &head).is_some());
        assert!(cache.get(space(2), &head).is_some());
        assert!(cache.get(space(MAX_CACHED_CHAINS), &head).is_some());
    }
}

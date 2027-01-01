//! The limits on what one account keeps and on the server's disk, held where something new comes
//! in. What is stored already can still be read, edited and deleted.

use crate::problem::Problem;
use axum::http::StatusCode;
use kemlock_app::admin::Live;
use kemlock_app::ports::ItemStore;
use kemlock_app::quota::{
    CHANGE_ROW_BYTES, ITEM_ROW_BYTES, ItemSize, LOG_KEPT, StorageLimits, StorageUse,
};
use kemlock_domain::spaces::{MemberState, SpaceRole, SpaceState};
use kemlock_domain::{ItemId, ItemWrite, Owner, UserId, WriteSignature};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, LazyLock, Mutex as StdMutex, PoisonError, Weak};
use tokio::sync::{Mutex, OwnedMutexGuard};

/// What a value sealed again may gain over the one it replaces without being counted as growth,
/// and what a write may add to a stored item while the server's disk is under its floor.
const GROWTH_SLACK: u64 = 256;

/// What one charged account may still add while the disk is under its floor: growth, signatures
/// and change-log rows together. An ordinary person's edits never meet it.
const LOW_DISK_ALLOWANCE: u64 = 1024 * 1024;

/// The most an append may add to a chain's tables and still be held like an edit of an item: an
/// everyday change to a space is far under this.
const SMALL_CHAIN_GROWTH: u64 = 64 * 1024;

/// Bytes each charged account has added since the disk went low. Forgotten when it has room.
static LOW_DISK_ADDED: LazyLock<std::sync::Mutex<HashMap<UserId, u64>>> =
    LazyLock::new(Default::default);

/// The limits are read before the write they hold, not inside it, so the writes that add
/// something to one account take turns (on one server process). One lock for each account that
/// has a write running or waiting.
static GATES: LazyLock<std::sync::Mutex<HashMap<UserId, Weak<Mutex<()>>>>> =
    LazyLock::new(Default::default);

/// One lock for each writer that has a write running or waiting. Taken before the charged
/// accounts' turns, so one writer has one place in anyone's queue.
static WRITERS: LazyLock<std::sync::Mutex<HashMap<UserId, Weak<Mutex<()>>>>> =
    LazyLock::new(Default::default);

/// A turn to check the limits and write.
pub(crate) type Turn = OwnedMutexGuard<()>;

/// The turn of `account`, the one charged for what is written; hold it until the write is done.
pub(crate) async fn gate(account: UserId) -> Turn {
    lock_of(&GATES, account).await
}

/// The turn of `writer`, taken before any charged account's.
async fn gate_writer(writer: UserId) -> Turn {
    lock_of(&WRITERS, writer).await
}

async fn lock_of(
    map: &LazyLock<std::sync::Mutex<HashMap<UserId, Weak<Mutex<()>>>>>,
    account: UserId,
) -> Turn {
    let lock = {
        let mut gates = map.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(lock) = gates.get(&account).and_then(Weak::upgrade) {
            lock
        } else {
            // The locks nobody holds or waits for go here.
            gates.retain(|_, lock| lock.strong_count() > 0);
            let lock = Arc::new(Mutex::new(()));
            gates.insert(account, Arc::downgrade(&lock));
            lock
        }
    };
    lock.lock_owned().await
}

/// One listing or tag upload of an account runs at a time. Each account has its own turn, so
/// one account's reading does not hold up another's writes.
pub(crate) async fn dedup_turn(user: UserId) -> OwnedMutexGuard<()> {
    static TURNS: LazyLock<StdMutex<HashMap<UserId, Arc<Mutex<()>>>>> =
        LazyLock::new(|| StdMutex::new(HashMap::new()));
    let lock = {
        let mut turns = TURNS.lock().unwrap_or_else(PoisonError::into_inner);
        turns.retain(|_, lock| Arc::strong_count(lock) > 1);
        turns
            .entry(user)
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    };
    lock.lock_owned().await
}

/// The writer's turn, then the turns of every account charged for writes to `owners`. Charged
/// turns are always taken in the same order, so two requests can't each wait for the other.
pub(crate) async fn gate_owners<S: ItemStore>(
    store: &S,
    writer: UserId,
    owners: BTreeSet<Owner>,
) -> Result<Vec<Turn>, Problem> {
    let mut accounts = BTreeSet::new();
    for owner in owners {
        accounts.insert(charged(store, owner).await?.unwrap_or(writer));
    }
    // The writer's turn first: nobody waits for a writer's turn while holding a charged one.
    let mut turns = Vec::with_capacity(accounts.len() + 1);
    turns.push(gate_writer(writer).await);
    for account in accounts {
        turns.push(gate(account).await);
    }
    Ok(turns)
}

async fn charged<S: ItemStore>(store: &S, owner: Owner) -> Result<Option<UserId>, Problem> {
    store
        .charged_account(owner)
        .await
        .map_err(|e| Problem::from(kemlock_app::AppError::from(e)))
}

/// The account whose turn a write of `actor` into a space takes: the one the space's storage
/// counts to, its longest-standing confirmed Owner. `None` for someone who is no member, whose
/// write is refused without a word about how full anything is.
pub(crate) fn payer(space: &SpaceState, actor: UserId) -> Option<UserId> {
    space
        .members
        .iter()
        .any(|m| m.user == actor && m.state != MemberState::Revoked)
        .then(|| {
            space
                .members
                .iter()
                .filter(|m| m.is_confirmed() && m.role == SpaceRole::Owner)
                .min_by_key(|m| (m.invited_at, m.user.0))
                .map_or(actor, |m| m.user)
        })
}

/// 413 `storage-limit-exceeded`.
pub(crate) fn storage_full() -> Problem {
    Problem::new(
        StatusCode::PAYLOAD_TOO_LARGE,
        "storage-limit-exceeded",
        "Your storage is full. Delete items, Sends or files to make room.",
    )
}

/// 507 `server-storage-low`, while the server's disk is under its floor.
pub(crate) fn server_has_room(live: &Live) -> Result<(), Problem> {
    if live.storage_low() {
        return Err(low_disk());
    }
    Ok(())
}

fn low_disk() -> Problem {
    Problem::new(
        StatusCode::INSUFFICIENT_STORAGE,
        "server-storage-low",
        "This server is almost out of space. Tell the person who runs it.",
    )
}

/// Forgets the sums kept while the disk was low, once it has room again.
fn forget_low_disk(live: &Live) {
    if !live.storage_low() {
        LOW_DISK_ADDED
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }
}

/// Adds `bytes` to what `account` has written since the disk went low. A deletion may go on
/// past the allowance; anything else is refused with 507 once the sum would pass it.
fn charge_low_disk(live: &Live, account: UserId, bytes: u64, deletion: bool) -> Result<(), Problem> {
    forget_low_disk(live);
    if !live.storage_low() || bytes == 0 {
        return Ok(());
    }
    let mut added = LOW_DISK_ADDED
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let sum = added.entry(account).or_insert(0);
    *sum = sum.saturating_add(bytes);
    if *sum > LOW_DISK_ALLOWANCE && !deletion {
        return Err(low_disk());
    }
    Ok(())
}

async fn used<S: ItemStore>(store: &S, owner: Owner) -> Result<Option<StorageUse>, Problem> {
    store
        .storage_of(owner)
        .await
        .map_err(|e| Problem::from(kemlock_app::AppError::from(e)))
}

/// The limits `writer`'s writes are held to, when `account` is charged for them.
fn limits_for(live: &Live, _writer: UserId, _account: Option<UserId>) -> StorageLimits {
    live.storage_limits()
}

/// Refuses a space past `KEMLOCK_USER_SPACE_LIMIT`, or any on a full disk.
pub(crate) async fn check_new_space<S: ItemStore>(
    store: &S,
    live: &Live,
    user: UserId,
) -> Result<(), Problem> {
    server_has_room(live)?;
    let Some(limit) = live.space_count_limit() else {
        return Ok(());
    };
    match used(store, Owner::User(user)).await? {
        Some(used) if used.spaces >= limit => Err(Problem::new(
            StatusCode::FORBIDDEN,
            "space-limit-reached",
            "You own as many spaces as this server allows.",
        )),
        _ => Ok(()),
    }
}

/// Refuses a Send of `vault` bytes of text or `file` bytes of a file that the limits don't take.
pub(crate) async fn check_new_send<S: ItemStore>(
    store: &S,
    live: &Live,
    user: UserId,
    vault: u64,
    file: u64,
) -> Result<(), Problem> {
    server_has_room(live)?;
    let limits = live.storage_limits();
    let count = live.send_count_limit();
    if limits.is_unlimited() && count.is_none() {
        return Ok(());
    }
    let Some(used) = used(store, Owner::User(user)).await? else {
        return Ok(());
    };
    if count.is_some_and(|limit| used.sends >= limit) {
        return Err(Problem::new(
            StatusCode::FORBIDDEN,
            "send-limit-reached",
            "You have as many Sends as this server allows. Delete one to make another.",
        ));
    }
    if !limits.takes_own(&used, vault, file) {
        return Err(storage_full());
    }
    Ok(())
}

/// Holds the records, sealed key copies and sealed names an append adds to a space's chain to the
/// limits of the account `owner` answers to. A small append goes on as far as an edit of an item
/// would; a large one must fit as something new, and is refused on a full disk. `_writer` is the
/// account that sends the append, which need not be the one that pays.
pub(crate) async fn check_chain<S: ItemStore>(
    store: &S,
    live: &Live,
    _writer: UserId,
    owner: Owner,
    added: u64,
) -> Result<(), Problem> {
    let small = added <= SMALL_CHAIN_GROWTH;
    if !small {
        server_has_room(live)?;
    }
    let limits = live.storage_limits();
    if added == 0 || limits.is_unlimited() {
        return Ok(());
    }
    let Some(used) = used(store, owner).await? else {
        return Ok(());
    };
    // A small append stays inside the growth an edit may make, and leaves the Owner the tenth
    // kept for their own vault. A large one must fit as something new.
    let fits = if small {
        limits.lets_grow_own(&used, added)
    } else {
        limits.takes_own(&used, added, 0)
    };
    if fits { Ok(()) } else { Err(storage_full()) }
}

/// Holds what one space's chain keeps to half of what the account paying for it may keep, against
/// anyone but that account. A chain is freed only with its space, so without this an Admin could
/// fill the owner's storage for good.
pub(crate) fn check_chain_share(live: &Live, kept: u64, added: u64) -> Result<(), Problem> {
    let limits = live.storage_limits();
    let share = [limits.vault, limits.total]
        .into_iter()
        .flatten()
        .min()
        .map(|limit| limit / 2);
    if share.is_some_and(|share| kept.saturating_add(added) > share) {
        return Err(Problem::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "storage-limit-exceeded",
            "This space has taken its share of the owner's storage. Its owner can still change it.",
        ));
    }
    Ok(())
}

/// Refuses `vault` new bytes of what is kept beside `owner`'s items (a "Not duplicates" answer, an
/// agent runner's data) that the limits don't take, or any on a full disk.
pub(crate) async fn check_new_data<S: ItemStore>(
    store: &S,
    live: &Live,
    owner: Owner,
    vault: u64,
) -> Result<(), Problem> {
    server_has_room(live)?;
    let limits = live.storage_limits();
    if limits.is_unlimited() {
        return Ok(());
    }
    match used(store, owner).await? {
        Some(used) if !limits.takes(&used, vault, 0) => Err(storage_full()),
        _ => Ok(()),
    }
}

/// Refuses a growth of `owner`'s stored items and text Sends that an edit would be refused.
pub(crate) async fn check_growth<S: ItemStore>(
    store: &S,
    live: &Live,
    owner: Owner,
    grown: u64,
) -> Result<(), Problem> {
    let writer = match owner {
        Owner::User(user) => user,
        Owner::Space(_) => charged(store, owner)
            .await?
            .unwrap_or(UserId(uuid::Uuid::nil())),
    };
    growth_within(store, live, live.storage_limits(), writer, owner, grown).await
}

/// [`check_growth`] against `limits`.
async fn growth_within<S: ItemStore>(
    store: &S,
    live: &Live,
    limits: StorageLimits,
    writer: UserId,
    owner: Owner,
    grown: u64,
) -> Result<(), Problem> {
    // A full disk takes no more than the little that saving an item again can add.
    if grown > GROWTH_SLACK {
        server_has_room(live)?;
    }
    let account = charged(store, owner).await?.unwrap_or(writer);
    charge_low_disk(live, account, grown, false)?;
    if grown == 0 || limits.is_unlimited() {
        return Ok(());
    }
    match used(store, owner).await? {
        Some(used)
            if !(if owner == Owner::User(writer) {
                limits.lets_grow_own(&used, grown)
            } else {
                limits.lets_grow(&used, grown)
            }) =>
        {
            Err(storage_full())
        }
        _ => Ok(()),
    }
}

/// Refuses an edit that makes a text Send longer than the limits or the disk take. Hold the
/// account's [`gate`] from reading the stored Send until the edit is written. An edit that adds
/// nothing, such as switching a Send off, always passes.
pub(crate) async fn check_send_growth<S: ItemStore>(
    store: &S,
    live: &Live,
    user: UserId,
    grown: u64,
) -> Result<(), Problem> {
    if grown == 0 {
        return Ok(());
    }
    growth_within(
        store,
        live,
        live.storage_limits(),
        user,
        Owner::User(user),
        grown,
    )
    .await
}

async fn sizes<S: ItemStore>(
    store: &S,
    ids: &[ItemId],
) -> Result<HashMap<ItemId, ItemSize>, Problem> {
    Ok(store
        .sizes_of(ids)
        .await
        .map_err(|e| Problem::from(kemlock_app::AppError::from(e)))?
        .into_iter()
        .map(|item| (item.id, item))
        .collect())
}

/// Holds items sealed again (a key replacement, a key rotation) to the limits. Each comes as its
/// id and the length of its new ciphertext and item key together. One written as long as it is
/// always passes; what `owner`'s items gain counts as growth. A little slack past the normal
/// growth bound is taken only while usage stays within [`StorageLimits::lets_reseal`]. Signatures
/// are left out: a new one takes the old one's place and has a fixed length, and giving an item
/// its first must not stop a key rotation.
pub(crate) async fn check_resealed<S: ItemStore>(
    store: &S,
    live: &Live,
    writer: UserId,
    owner: Owner,
    items: &[(ItemId, u64)],
) -> Result<(), Problem> {
    if items.is_empty() || (live.storage_limits().is_unlimited() && !live.storage_low()) {
        forget_low_disk(live);
        return Ok(());
    }
    let ids: Vec<ItemId> = items.iter().map(|(id, _)| *id).collect();
    let stored = sizes(store, &ids).await?;
    let grown = items.iter().fold(0_u64, |grown, (id, length)| {
        let excess = stored
            .get(id)
            .filter(|old| old.owner == owner)
            .map_or(0, |old| length.saturating_sub(old.sealed));
        grown.saturating_add(excess)
    });
    let limits = limits_for(live, writer, charged(store, owner).await?);
    if grown > GROWTH_SLACK {
        server_has_room(live)?;
    }
    let account = charged(store, owner).await?.unwrap_or(writer);
    charge_low_disk(live, account, grown, false)?;
    if grown == 0 || limits.is_unlimited() {
        return Ok(());
    }
    match used(store, owner).await? {
        Some(used) if !limits.lets_reseal(&used, grown) => Err(storage_full()),
        _ => Ok(()),
    }
}

/// The length of the ciphertext and item key a write gives its item; `None` for a delete.
pub(crate) fn length(write: &ItemWrite) -> Option<u64> {
    write
        .sealed
        .as_ref()
        .map(|s| (s.ciphertext.len() + s.item_key.len()) as u64)
}

/// What a write's signature takes as stored; 0 unsigned.
fn signature_length(write: &ItemWrite) -> u64 {
    write.signature.as_ref().map_or(0, |s| {
        (s.signature.len() + WriteSignature::STORED_LEN - WriteSignature::SIGNATURE_LEN) as u64
    })
}

/// What a set of writes adds to one owner.
struct Added {
    /// Bytes of items that don't exist yet, or were deleted.
    new: u64,
    /// By how much stored items get longer.
    grown: u64,
    /// Some stored item gets longer by more than a write of it adds.
    stretched: bool,
    /// Bytes of change log that writes over stored items add.
    history: u64,
    /// Bytes this set adds while the disk is under its floor: growth, signatures and log rows.
    low: u64,
    /// Every write in the set deletes a stored item.
    deletes_only: bool,
}

impl Default for Added {
    fn default() -> Self {
        Added {
            new: 0,
            grown: 0,
            stretched: false,
            history: 0,
            low: 0,
            deletes_only: true,
        }
    }
}

impl Added {
    fn add(&mut self, other: &Added) {
        self.new = self.new.saturating_add(other.new);
        self.grown = self.grown.saturating_add(other.grown);
        self.stretched |= other.stretched;
        self.history = self.history.saturating_add(other.history);
        self.low = self.low.saturating_add(other.low);
        self.deletes_only &= other.deletes_only;
    }
}

/// Holds item writes to the limits. New items must fit and take room on the disk, and so does a
/// deletion of an item the server doesn't hold, which stores a tombstone. A stored item may always
/// be deleted or written no longer than it is, and may grow as
/// [`StorageLimits::lets_grow`](kemlock_app::quota::StorageLimits::lets_grow) says, by a little
/// even on a full disk. A repeated write of an item that exists is not new, so a lost answer can
/// still be asked for again.
pub(crate) async fn check_items<S: ItemStore>(
    store: &S,
    live: &Live,
    writer: UserId,
    writes: &[&ItemWrite],
) -> Result<(), Problem> {
    let limits = live.storage_limits();
    if writes.is_empty() || (limits.is_unlimited() && !live.storage_low()) {
        forget_low_disk(live);
        return Ok(());
    }
    // Lengths alone: a request may name every item of the vault.
    let ids: Vec<ItemId> = writes.iter().map(|w| w.id).collect();
    let stored = sizes(store, &ids).await?;
    let mut owners: BTreeMap<[u8; 17], (Owner, Added)> = BTreeMap::new();
    for write in writes {
        let old = stored.get(&write.id);
        // An id another owner holds is refused by the use case; its size is none of the writer's.
        if old.is_some_and(|old| old.owner != write.owner) {
            continue;
        }
        let (_, added) = owners
            .entry(write.owner.to_bytes())
            .or_insert_with(|| (write.owner, Added::default()));
        // What the row comes to hold.
        let sealed = length(write).unwrap_or(0);
        let bytes = sealed.saturating_add(signature_length(write));
        // Every write over a row stays in the change log; the first deletion of a live item is
        // not held to it, so that deleting always works.
        if old.is_some_and(|old| {
            (write.sealed.is_some() || old.tombstone) && old.revision < LOG_KEPT
        }) {
            added.history = added.history.saturating_add(CHANGE_ROW_BYTES);
        }
        if write.sealed.is_some() {
            added.deletes_only = false;
        }
        match old {
            None => {
                added.new = added
                    .new
                    .saturating_add(bytes.saturating_add(ITEM_ROW_BYTES));
            }
            Some(old) if write.sealed.is_none() => {
                // A deletion still writes a signature and a log row, which count on a full disk.
                added.low = added.low.saturating_add(
                    signature_length(write)
                        .saturating_sub(old.signature)
                        .saturating_add(CHANGE_ROW_BYTES),
                );
            }
            Some(old) if old.tombstone => {
                added.new = added.new.saturating_add(bytes.saturating_sub(old.bytes()));
            }
            Some(old) => {
                added.grown = added.grown.saturating_add(bytes.saturating_sub(old.bytes()));
                let log = if old.revision < LOG_KEPT {
                    CHANGE_ROW_BYTES
                } else {
                    0
                };
                added.low = added
                    .low
                    .saturating_add(bytes.saturating_sub(old.bytes()).saturating_add(log));
                // A signature doesn't count here: its length is fixed, and an item written
                // unsigned may get its first on a full disk.
                added.stretched |= sealed > old.sealed.saturating_add(GROWTH_SLACK);
            }
        }
    }
    // Spaces that count towards one account are added up together.
    let mut accounts: BTreeMap<[u8; 17], (Owner, Option<UserId>, Added)> = BTreeMap::new();
    for (owner, added) in owners.into_values() {
        let account = charged(store, owner).await?;
        accounts
            .entry(account.map_or(owner, Owner::User).to_bytes())
            .or_insert_with(|| (owner, account, Added::default()))
            .2
            .add(&added);
    }
    for (owner, account, added) in accounts.into_values() {
        let limits = limits_for(live, writer, account);
        if added.new > 0 || added.stretched {
            server_has_room(live)?;
        }
        charge_low_disk(
            live,
            account.unwrap_or(writer),
            added.low,
            added.deletes_only,
        )?;
        if added.new == 0 && added.grown == 0 && added.history == 0 {
            continue;
        }
        let Some(used) = used(store, owner).await? else {
            continue;
        };
        let fits_history = added.history == 0 || limits.keeps_history(&used, added.history);
        let own = owner == Owner::User(writer);
        let fits = if own {
            limits.takes_own(&used, added.new, 0) && limits.lets_grow_own(&used, added.grown)
        } else {
            limits.takes(&used, added.new, 0) && limits.lets_grow(&used, added.grown)
        };
        if !fits || !fits_history {
            return Err(storage_full());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn one_account_never_waits_for_another() {
        // Ids that end alike, as someone who chooses their own would make them.
        let held = UserId(uuid::Uuid::from_u128(0x0100));
        let other = UserId(uuid::Uuid::from_u128(0x0200));
        let soon = Duration::from_millis(50);

        let turn = gate(held).await;
        assert!(tokio::time::timeout(soon, gate(other)).await.is_ok());
        assert!(tokio::time::timeout(soon, gate(held)).await.is_err());
        drop(turn);
        assert!(tokio::time::timeout(soon, gate(held)).await.is_ok());
    }

    #[tokio::test]
    async fn one_writer_holds_one_place_in_a_queue() {
        let writer = UserId(uuid::Uuid::from_u128(0x0300));
        let soon = Duration::from_millis(50);
        let turn = gate_writer(writer).await;
        assert!(tokio::time::timeout(soon, gate_writer(writer)).await.is_err());
        // The charged-account turn of the same id is a different lock.
        assert!(tokio::time::timeout(soon, gate(writer)).await.is_ok());
        drop(turn);
        assert!(tokio::time::timeout(soon, gate_writer(writer)).await.is_ok());
    }

    #[tokio::test]
    async fn one_account_does_not_hold_another_accounts_duplicate_turn() {
        let a = UserId::random();
        let b = UserId::random();
        let held = dedup_turn(a).await;
        let other = tokio::time::timeout(Duration::from_millis(200), dedup_turn(b)).await;
        assert!(other.is_ok(), "another account waited on this one's turn");
        drop(held);
    }

    #[tokio::test]
    async fn one_account_takes_its_duplicate_turn_alone() {
        let a = UserId::random();
        let held = dedup_turn(a).await;
        let same = tokio::time::timeout(Duration::from_millis(50), dedup_turn(a)).await;
        assert!(same.is_err(), "the same account took two turns at once");
        drop(held);
        let again = tokio::time::timeout(Duration::from_millis(200), dedup_turn(a)).await;
        assert!(again.is_ok());
    }
}

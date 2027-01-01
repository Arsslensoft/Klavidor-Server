//! The limits on what one account keeps and on the server's disk, held where something new comes
//! in. What is stored already can still be read, edited and deleted.

use crate::problem::Problem;
use axum::http::StatusCode;
use kemlock_app::admin::Live;
use kemlock_app::ports::ItemStore;
use kemlock_app::quota::StorageUse;
use kemlock_domain::{ItemId, ItemWrite, Owner, UserId};
use std::collections::{BTreeMap, HashMap};
use std::hash::{BuildHasher, RandomState};
use std::sync::{Arc, LazyLock, Mutex as StdMutex, PoisonError};
use tokio::sync::{Mutex, MutexGuard, OwnedMutexGuard};

/// What a value sealed again may gain over the one it replaces without being counted as growth.
const RESEAL_SLACK: u64 = 256;

/// The limits are read before the write they hold, not inside it, so the writes of one account
/// that add something take turns (on one server process).
static GATES: [Mutex<()>; 64] = [const { Mutex::const_new(()) }; 64];

/// `user`'s turn to check the limits and write; hold it until the write is done.
pub(crate) async fn gate(user: UserId) -> MutexGuard<'static, ()> {
    GATES[stripe(user, GATES.len())].lock().await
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

/// Which of `stripes` turns is `user`'s, by a hash keyed for this process: a client picks its
/// account's id, and must not pick whom it takes turns with.
fn stripe(user: UserId, stripes: usize) -> usize {
    static KEY: LazyLock<RandomState> = LazyLock::new(RandomState::new);
    usize::try_from(KEY.hash_one(user) % stripes as u64).unwrap_or(0)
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
        return Err(Problem::new(
            StatusCode::INSUFFICIENT_STORAGE,
            "server-storage-low",
            "This server is almost out of space. Tell the person who runs it.",
        ));
    }
    Ok(())
}

async fn used<S: ItemStore>(store: &S, owner: Owner) -> Result<Option<StorageUse>, Problem> {
    store
        .storage_of(owner)
        .await
        .map_err(|e| Problem::from(kemlock_app::AppError::from(e)))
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
    if !limits.takes(&used, vault, file) {
        return Err(storage_full());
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
    let limits = live.storage_limits();
    if grown == 0 || limits.is_unlimited() {
        return Ok(());
    }
    match used(store, owner).await? {
        Some(used) if !limits.lets_grow(&used, grown) => Err(storage_full()),
        _ => Ok(()),
    }
}

/// Holds items sealed again (a key replacement, a key rotation) to the limits. Each comes as its
/// id and the length of its new ciphertext and item key together. One written about as long as it
/// is always passes; what `owner`'s items gain beyond that counts as growth.
pub(crate) async fn check_resealed<S: ItemStore>(
    store: &S,
    live: &Live,
    owner: Owner,
    items: &[(ItemId, u64)],
) -> Result<(), Problem> {
    if items.is_empty() || live.storage_limits().is_unlimited() {
        return Ok(());
    }
    let ids: Vec<ItemId> = items.iter().map(|(id, _)| *id).collect();
    let stored: HashMap<ItemId, u64> = store
        .get_many(&ids)
        .await
        .map_err(|e| Problem::from(kemlock_app::AppError::from(e)))?
        .into_iter()
        .filter(|item| item.owner == owner)
        .map(|item| {
            let length = item.ciphertext.as_ref().map_or(0, Vec::len)
                + item.item_key.as_ref().map_or(0, Vec::len);
            (item.id, length as u64)
        })
        .collect();
    let grown = items.iter().fold(0_u64, |grown, (id, length)| {
        let excess = stored.get(id).map_or(0, |old| {
            length.saturating_sub(old.saturating_add(RESEAL_SLACK))
        });
        grown.saturating_add(excess)
    });
    check_growth(store, live, owner, grown).await
}

/// The stored length a write gives its item; `None` for a delete.
pub(crate) fn length(write: &ItemWrite) -> Option<u64> {
    write
        .sealed
        .as_ref()
        .map(|s| (s.ciphertext.len() + s.item_key.len()) as u64)
}

/// What a set of writes adds to one owner.
#[derive(Default)]
struct Added {
    /// Bytes of items that don't exist yet.
    new: u64,
    /// By how much stored items get longer.
    grown: u64,
}

/// Holds item writes to the limits. New items must fit; a stored one may always be deleted or
/// written no longer than it is, and may grow up to twice the vault limit. A repeated write of an
/// item that exists is not new, so a lost answer can still be asked for again.
pub(crate) async fn check_items<S: ItemStore>(
    store: &S,
    live: &Live,
    writes: &[&ItemWrite],
) -> Result<(), Problem> {
    let limits = live.storage_limits();
    if limits.is_unlimited() && !live.storage_low() {
        return Ok(());
    }
    let ids: Vec<ItemId> = writes
        .iter()
        .filter(|w| w.sealed.is_some())
        .map(|w| w.id)
        .collect();
    if ids.is_empty() {
        return Ok(());
    }
    let stored: HashMap<ItemId, u64> = store
        .get_many(&ids)
        .await
        .map_err(|e| Problem::from(kemlock_app::AppError::from(e)))?
        .into_iter()
        .map(|item| {
            let length = item.ciphertext.as_ref().map_or(0, Vec::len)
                + item.item_key.as_ref().map_or(0, Vec::len);
            (item.id, length as u64)
        })
        .collect();
    let mut owners: BTreeMap<[u8; 17], (Owner, Added)> = BTreeMap::new();
    for write in writes {
        let Some(length) = length(write) else {
            continue;
        };
        let (_, added) = owners
            .entry(write.owner.to_bytes())
            .or_insert_with(|| (write.owner, Added::default()));
        match stored.get(&write.id) {
            None => added.new = added.new.saturating_add(length),
            Some(old) => added.grown = added.grown.saturating_add(length.saturating_sub(*old)),
        }
    }
    for (owner, added) in owners.into_values() {
        if added.new > 0 {
            server_has_room(live)?;
        }
        if added.new == 0 && added.grown == 0 {
            continue;
        }
        let Some(used) = used(store, owner).await? else {
            continue;
        };
        if !limits.takes(&used, added.new, 0) || !limits.lets_grow(&used, added.grown) {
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

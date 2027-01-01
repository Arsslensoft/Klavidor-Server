//! The limits on what one account keeps and on the server's disk, held where something new comes
//! in. What is stored already can still be read, edited and deleted.

use crate::problem::Problem;
use axum::http::StatusCode;
use kemlock_app::admin::Live;
use kemlock_app::ports::ItemStore;
use kemlock_app::quota::StorageUse;
use kemlock_domain::spaces::{MemberState, SpaceRole, SpaceState};
use kemlock_domain::{ItemId, ItemWrite, Owner, UserId};
use std::collections::{BTreeMap, HashMap};
use tokio::sync::{Mutex, MutexGuard};

/// What a value sealed again may gain over the one it replaces without being counted as growth.
const RESEAL_SLACK: u64 = 256;

/// The most an append may add to a chain's tables and still be held like an edit of an item: an
/// everyday change to a space is far under this.
const SMALL_CHAIN_GROWTH: u64 = 64 * 1024;

/// The limits are read before the write they hold, not inside it, so the writes of one account
/// that add something take turns (on one server process).
static GATES: [Mutex<()>; 64] = [const { Mutex::const_new(()) }; 64];

/// `user`'s turn to check the limits and write; hold it until the write is done.
pub(crate) async fn gate(user: UserId) -> MutexGuard<'static, ()> {
    GATES[usize::from(user.0.as_bytes()[15]) % GATES.len()]
        .lock()
        .await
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
    // Without a vault limit a small one goes on as far as twice the total, as edits of items go
    // on: members who can't free the owner's storage must still be able to keep the space going.
    let fits = match (small, limits.vault, limits.total) {
        (true, Some(_), _) => limits.lets_grow(&used, added),
        (true, None, Some(total)) => {
            let kept = used.vault_bytes.saturating_add(used.file_bytes);
            kept.saturating_add(added) <= total.saturating_mul(2)
        }
        _ => limits.takes(&used, added, 0),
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

//! Storage quotas (`KEMLOCK_USER_ATTACHMENT_LIMIT`, `KEMLOCK_ORG_ATTACHMENT_LIMIT` and
//! `KEMLOCK_USER_SEND_LIMIT`): a limit unset is no limit, and so is a 0 saved in the console; one the
//! environment sets to 0 switches the feature off; any other is a number of bytes (the settings
//! take KiB), counted against what the owner stores already.
//!
//! [`check`] is called when a file or a file Send is announced and again when an attachment's
//! bytes arrive, so a quota lowered in between is held to there. A file Send is checked once,
//! when it is made.

use kemlock_domain::{Item, ItemId, Owner};

/// What the storage limits charge for an item's row besides the bytes it stores: the row itself,
/// a deleted item's too, and its index entries. It bounds how many rows an account can make.
pub const ITEM_ROW_BYTES: u64 = 512;

/// What the limits charge for one kept entry of the change log.
pub const CHANGE_ROW_BYTES: u64 = 256;

/// The entries of the change log kept for one item. A further write of an item that already
/// holds this many adds none: the oldest goes.
pub const LOG_KEPT: u64 = 128;

/// What the storage limits charge for a file besides its bytes: the row, and the least a file
/// takes on a disk or in a bucket.
pub const FILE_ROW_BYTES: u64 = 4096;

/// The most files of one owner that may be announced and not yet uploaded.
pub const MAX_PENDING_UPLOADS: u64 = 100;

/// The most files one item holds.
pub const MAX_FILES_PER_ITEM: u64 = 1000;

/// What an item is and how much it stores, without what it seals: what the limits compare a write
/// with. Reading it costs the same however large the item is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ItemSize {
    pub id: ItemId,
    pub owner: Owner,
    /// The ciphertext and item key together.
    pub sealed: u64,
    /// The stored write signature; 0 for an item written unsigned.
    pub signature: u64,
    pub tombstone: bool,
    /// The revision stored now.
    pub revision: u64,
}

impl ItemSize {
    pub fn of(item: &Item) -> Self {
        ItemSize {
            id: item.id,
            owner: item.owner,
            sealed: item.size() as u64,
            // `writer (16) ‖ u32be(key version) ‖ signature`, as `WriteSignature::to_stored`.
            signature: item
                .signature
                .as_ref()
                .map_or(0, |s| (20 + s.signature.len()) as u64),
            tombstone: item.is_tombstone(),
            revision: item.revision.0,
        }
    }

    /// The bytes the item's row stores.
    pub fn bytes(&self) -> u64 {
        self.sealed.saturating_add(self.signature)
    }
}

/// Why a quota refuses a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuotaRefusal {
    /// The limit is 0: the feature is off for everyone.
    Disabled,
    /// Nothing is left of the limit.
    Reached,
    /// Some is left, but not enough for this file.
    Exceeded,
    /// As many files as are taken: [`MAX_PENDING_UPLOADS`] or [`MAX_FILES_PER_ITEM`].
    TooMany,
}

impl QuotaRefusal {
    /// What is said when an attachment is refused.
    pub fn attachment_message(self) -> &'static str {
        match self {
            QuotaRefusal::Disabled => "This server does not store attachments",
            QuotaRefusal::Reached => {
                "No room is left for attachments. Remove one you no longer need, then try again"
            }
            QuotaRefusal::Exceeded => "This file is larger than the room left for attachments",
            QuotaRefusal::TooMany => {
                "Too many files are waiting to be uploaded, or this item holds as many as it can. \
                 Remove one, or try again later"
            }
        }
    }

    /// What is said when a file Send is refused.
    pub fn send_message(self) -> &'static str {
        match self {
            QuotaRefusal::Disabled => "This server does not take files in Sends",
            QuotaRefusal::Reached => {
                "No room is left for files in Sends. Remove a Send you no longer need, then try again"
            }
            QuotaRefusal::Exceeded => "This file is larger than the room left for files in Sends",
            QuotaRefusal::TooMany => "This server takes no more files in Sends",
        }
    }
}

/// Whether a file of `size` bytes fits a quota of `limit` bytes when `used` bytes are stored
/// already. `None` is no limit.
pub fn check(limit: Option<u64>, used: u64, size: u64) -> Result<(), QuotaRefusal> {
    let Some(limit) = limit else {
        return Ok(());
    };
    if limit == 0 {
        return Err(QuotaRefusal::Disabled);
    }
    let left = limit.saturating_sub(used);
    if left == 0 {
        return Err(QuotaRefusal::Reached);
    }
    if size > left {
        return Err(QuotaRefusal::Exceeded);
    }
    Ok(())
}

/// What an account answers for: its own vault, Sends and files, and those of each space where it
/// is the longest-standing Owner.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StorageUse {
    /// Items and text Sends.
    pub vault_bytes: u64,
    /// Attachments and file Sends.
    pub file_bytes: u64,
    /// The account's own vault and text Sends, without the spaces it answers for.
    pub own_vault_bytes: u64,
    /// The account's own files and file Sends, without the spaces it answers for.
    pub own_file_bytes: u64,
    /// The change log of its items, [`CHANGE_ROW_BYTES`] for each entry kept. Not part of the
    /// vault: it is held to a bound of its own ([`StorageLimits::keeps_history`]).
    pub history_bytes: u64,
    pub sends: u64,
    pub spaces: u64,
}

/// The limits on what one account keeps (`KEMLOCK_USER_STORAGE_LIMIT_MIB` and
/// `KEMLOCK_USER_VAULT_LIMIT_MIB`), in bytes; `None` is no limit. They refuse what is new. What is
/// stored already can still be read, edited and deleted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StorageLimits {
    pub total: Option<u64>,
    pub vault: Option<u64>,
}

impl StorageLimits {
    pub fn is_unlimited(&self) -> bool {
        self.total.is_none() && self.vault.is_none()
    }

    /// Whether `vault` new bytes of items and text Sends and `files` new bytes of files fit.
    pub fn takes(&self, used: &StorageUse, vault: u64, files: u64) -> bool {
        let added = vault.saturating_add(files);
        if added == 0 {
            return true;
        }
        let total = used
            .vault_bytes
            .saturating_add(used.file_bytes)
            .saturating_add(added);
        let fits_total = self.total.is_none_or(|limit| total <= limit);
        let fits_vault = vault == 0
            || self
                .vault
                .is_none_or(|limit| used.vault_bytes.saturating_add(vault) <= limit);
        fits_total && fits_vault
    }

    /// Whether the account itself may add to its own vault, Sends and files. Combined usage may
    /// already be past a limit because of its spaces; the account may still add while its own
    /// bytes stay within a tenth of each limit.
    pub fn takes_own(&self, used: &StorageUse, vault: u64, files: u64) -> bool {
        if self.takes(used, vault, files) {
            return true;
        }
        let own_vault = used.own_vault_bytes.saturating_add(vault);
        let own_total = own_vault
            .saturating_add(used.own_file_bytes)
            .saturating_add(files);
        let fits_vault = vault == 0 || self.vault.is_none_or(|limit| own_vault <= limit / 10);
        let fits_total = self.total.is_none_or(|limit| own_total <= limit / 10);
        fits_vault && fits_total
    }

    /// The limits for a write by someone other than the account charged for it: a member filling
    /// a space leaves its Owner a tenth of each limit for their own things.
    pub fn for_member(self) -> StorageLimits {
        let less = |limit: Option<u64>| limit.map(|limit| limit - limit / 10);
        StorageLimits {
            total: less(self.total),
            vault: less(self.vault),
        }
    }

    /// Whether `added` more bytes of change log fit. The log of one account may take as much as
    /// the vault limit (the total limit where there is no vault limit); past that a stored item
    /// whose log is not yet full can't be written again, though it can still be deleted.
    pub fn keeps_history(&self, used: &StorageUse, added: u64) -> bool {
        self.vault
            .or(self.total)
            .is_none_or(|limit| used.history_bytes.saturating_add(added) <= limit)
    }

    /// Whether items stored already may grow by `grown` bytes. They may past the limits, so that
    /// editing goes on working: up to twice the vault limit, and past the total limit by no more
    /// than the vault limit (a tenth of the total where there is no vault limit).
    pub fn lets_grow(&self, used: &StorageUse, grown: u64) -> bool {
        if grown == 0 {
            return true;
        }
        let vault = used.vault_bytes.saturating_add(grown);
        let total = vault.saturating_add(used.file_bytes);
        self.vault
            .is_none_or(|limit| vault <= limit.saturating_mul(2))
            && self
                .total
                .is_none_or(|limit| total <= limit.saturating_add(self.vault.unwrap_or(limit / 10)))
    }

    /// Whether the account's own stored items may grow by `grown` bytes. Combined usage may
    /// already be past the growth bound because of its spaces; the account may still edit its
    /// own items while its own vault stays within a tenth of each limit.
    pub fn lets_grow_own(&self, used: &StorageUse, grown: u64) -> bool {
        if self.lets_grow(used, grown) {
            return true;
        }
        let own = used.own_vault_bytes.saturating_add(grown);
        self.vault.is_none_or(|limit| own <= limit / 10)
            && self
                .total
                .is_none_or(|limit| own.saturating_add(used.own_file_bytes) <= limit / 10)
    }

    /// Whether items sealed again may grow by `grown` bytes. Growth within
    /// [`lets_grow`](Self::lets_grow) always passes. A little more, of the kind a re-seal can
    /// add, passes only while usage stays within three times the vault limit and the total plus
    /// twice the vault limit (a fifth of the total where there is no vault limit).
    pub fn lets_reseal(&self, used: &StorageUse, grown: u64) -> bool {
        if grown == 0 || self.lets_grow(used, grown) {
            return true;
        }
        let vault = used.vault_bytes.saturating_add(grown);
        let total = vault.saturating_add(used.file_bytes);
        self.vault
            .is_none_or(|limit| vault <= limit.saturating_mul(3))
            && self.total.is_none_or(|limit| {
                total <= limit.saturating_add(self.vault.unwrap_or(limit / 10).saturating_mul(2))
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_limit_takes_anything() {
        assert_eq!(check(None, u64::MAX, u64::MAX), Ok(()));
    }

    #[test]
    fn a_full_account_takes_nothing_new_and_items_still_grow_for_a_while() {
        let limits = StorageLimits {
            total: Some(1_000),
            vault: Some(400),
        };
        let used = StorageUse {
            vault_bytes: 400,
            file_bytes: 100,
            ..StorageUse::default()
        };
        assert!(limits.takes(&used, 0, 500));
        assert!(!limits.takes(&used, 0, 501));
        assert!(!limits.takes(&used, 1, 0));
        assert!(limits.takes(&used, 0, 0));
        assert!(limits.lets_grow(&used, 400));
        assert!(!limits.lets_grow(&used, 401));
        assert!(StorageLimits::default().takes(&used, u64::MAX, u64::MAX));
    }

    #[test]
    fn growth_is_held_to_the_total_limit_where_the_vault_has_none() {
        let limits = StorageLimits {
            total: Some(1_000),
            vault: None,
        };
        let used = StorageUse {
            vault_bytes: 600,
            file_bytes: 400,
            ..StorageUse::default()
        };
        assert!(limits.lets_grow(&used, 100));
        assert!(!limits.lets_grow(&used, 101));
    }

    #[test]
    fn a_reseal_may_pass_the_growth_bound_only_up_to_the_outer_one() {
        let limits = StorageLimits {
            total: Some(1_000),
            vault: Some(400),
        };
        let used = StorageUse {
            vault_bytes: 800,
            file_bytes: 100,
            ..StorageUse::default()
        };
        assert!(limits.lets_grow(&used, 0));
        assert!(!limits.lets_grow(&used, 1));
        assert!(limits.lets_reseal(&used, 400));
        assert!(!limits.lets_reseal(&used, 401));
        assert!(limits.lets_reseal(&used, 0));
    }

    #[test]
    fn the_change_log_may_take_as_much_as_the_vault() {
        let limits = StorageLimits {
            total: Some(10_000),
            vault: Some(1_000),
        };
        let used = StorageUse {
            history_bytes: 900,
            ..StorageUse::default()
        };
        assert!(limits.keeps_history(&used, 100));
        assert!(!limits.keeps_history(&used, 101));
        assert!(StorageLimits::default().keeps_history(&used, u64::MAX));
    }

    #[test]
    fn a_member_is_held_to_nine_tenths() {
        let limits = StorageLimits {
            total: Some(1_000),
            vault: None,
        };
        assert_eq!(
            limits.for_member(),
            StorageLimits {
                total: Some(900),
                vault: None
            }
        );
    }

    #[test]
    fn the_account_may_still_fill_a_tenth_of_its_own_vault() {
        let limits = StorageLimits {
            total: Some(1_000),
            vault: Some(1_000),
        };
        let used = StorageUse {
            vault_bytes: 2_000,
            own_vault_bytes: 50,
            ..StorageUse::default()
        };
        assert!(!limits.takes(&used, 1, 0));
        assert!(limits.takes_own(&used, 50, 0));
        assert!(!limits.takes_own(&used, 51, 0));
        assert!(!limits.lets_grow(&used, 1));
        assert!(limits.lets_grow_own(&used, 50));
        assert!(!limits.lets_grow_own(&used, 51));
    }

    #[test]
    fn a_limit_of_zero_switches_the_feature_off() {
        assert_eq!(check(Some(0), 0, 1), Err(QuotaRefusal::Disabled));
    }

    #[test]
    fn a_file_fits_what_is_left_and_not_a_byte_more() {
        assert_eq!(check(Some(1_000), 400, 600), Ok(()));
        assert_eq!(check(Some(1_000), 400, 601), Err(QuotaRefusal::Exceeded));
        assert_eq!(check(Some(1_000), 1_000, 1), Err(QuotaRefusal::Reached));
        // Over the limit already (the limit was lowered): nothing is left either.
        assert_eq!(check(Some(1_000), 5_000, 1), Err(QuotaRefusal::Reached));
    }
}

//! How many versions are held beside an item's head.
//!
//! A server can sign one version again and again as new changes of its own, each of which nothing
//! replaces, so what is held beside a head is bounded. Past a bound the versions that rank highest
//! stay; the others are in the log as applied and are not held.

use crate::wire::ChangeKey;
use kemlock_domain::Item;
use std::collections::HashMap;

/// The most versions held beside an item's head: as many as the apps are sent of one item.
pub const MAX_SIBLINGS: usize = 64;

/// The most of them accepted by one server.
pub const MAX_SIBLINGS_PER_ORIGIN: usize = 16;

/// The most ciphertext those of one server hold between them; its first is held whatever its size.
/// An honest origin has one or two versions, and a set larger than a sync answer can list is of
/// no use beside a head.
pub const MAX_SIBLING_BYTES_PER_ORIGIN: u64 = 2 * 1024 * 1024;

/// Cuts `siblings`, given highest ranked first, to those that are held.
pub fn bound(siblings: &mut Vec<Item>) {
    let held = within_bounds(siblings.iter().map(|version| {
        let bytes = version.ciphertext.as_ref().map_or(0, Vec::len);
        (ChangeKey::of(&version.change), bytes as u64)
    }));
    siblings.retain(|version| held.contains(&ChangeKey::of(&version.change)));
}

/// The keys of those held, of versions given highest ranked first with the length of each
/// ciphertext.
fn within_bounds(siblings: impl IntoIterator<Item = (ChangeKey, u64)>) -> Vec<ChangeKey> {
    let mut held = Vec::new();
    let mut origins: HashMap<_, (usize, u64)> = HashMap::new();
    for (key, bytes) in siblings {
        if held.len() == MAX_SIBLINGS {
            break;
        }
        let (count, total) = origins.entry(key.origin).or_default();
        if *count == MAX_SIBLINGS_PER_ORIGIN
            || (*count > 0 && total.saturating_add(bytes) > MAX_SIBLING_BYTES_PER_ORIGIN)
        {
            continue;
        }
        *count += 1;
        *total = total.saturating_add(bytes);
        held.push(key);
    }
    held
}

#[cfg(test)]
mod tests {
    use super::*;
    use kemlock_domain::ServerId;

    fn key(origin: u8, seq: u64) -> ChangeKey {
        ChangeKey {
            origin: ServerId(uuid::Uuid::from_bytes([origin; 16])),
            seq,
        }
    }

    #[test]
    fn one_origin_holds_so_many_versions_and_so_many_bytes_and_leaves_room_for_others() {
        let mut siblings: Vec<_> = (1..=40).map(|seq| (key(1, seq), 10)).collect();
        siblings.push((key(2, 1), 10));
        let held = within_bounds(siblings);
        assert_eq!(held.len(), MAX_SIBLINGS_PER_ORIGIN + 1);
        assert_eq!(held.first(), Some(&key(1, 1)));
        assert_eq!(held.last(), Some(&key(2, 1)));

        let large = MAX_SIBLING_BYTES_PER_ORIGIN;
        let held = within_bounds([(key(1, 1), large + 1), (key(1, 2), 1), (key(2, 1), large)]);
        assert_eq!(held, vec![key(1, 1), key(2, 1)]);
    }

    #[test]
    fn an_item_holds_so_many_versions_altogether() {
        let siblings = (1..=10u8).flat_map(|origin| (1..=16).map(move |seq| (key(origin, seq), 1)));
        assert_eq!(within_bounds(siblings).len(), MAX_SIBLINGS);
    }
}

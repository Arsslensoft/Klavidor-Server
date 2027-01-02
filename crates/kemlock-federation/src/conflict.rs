//! Merging versions of one item that two servers accepted while apart.
//!
//! Servers can't read items, so they can't merge them. What they can do is keep every version
//! that no other version replaced. A version replaces another when the other is in its lineage.
//! Of the versions nobody replaced, the one with the latest HLC time (then the higher origin id,
//! then the higher sequence number) is the **head**, the one devices sync; the others are **siblings**, kept until a write supersedes them. The rule depends only on
//! the set of versions, so every server that holds the same set picks the same head, whatever
//! order the versions arrived in.

use crate::change::ChangeRecord;
use crate::crypto::sha256;
use crate::wire::ChangeKey;
use kemlock_domain::spaces::CollectionId;
use kemlock_domain::{Hlc, Item, ItemId, Revision};

/// What a merge needs to know about a stored version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Version {
    pub key: ChangeKey,
    pub hlc: Hlc,
    pub revision: Revision,
    /// The versions this one replaced.
    pub lineage: Vec<ChangeKey>,
    /// Sealed under keys its account has replaced (a server that had not got the new ones accepted
    /// it). It opens for nobody: it is not held beside a version the current keys open, and
    /// replaces none, whatever its revision and lineage. Not set by [`Version::of`]; the store
    /// knows the account's keys.
    pub stale: bool,
    /// A digest of the writer's signed content: item, revision, key version, collection,
    /// ciphertext and item key. A writer signs neither the change id nor the lineage.
    pub content: [u8; 32],
    /// The signed content is already known here under another change id. Such a record
    /// replaces nothing by its lineage.
    pub replayed: bool,
    /// The writer signed this version. A first statement does not name the versions it replaces,
    /// so such a version replaces the head and not a sibling.
    pub signed: bool,
    /// The content hashes a second statement named. `None` when the writer signed the first
    /// statement, or signed nothing.
    pub replaced: Option<Vec<[u8; 32]>>,
}

/// The digest of what a writer signs of a version.
pub fn signed_content(
    item: ItemId,
    revision: Revision,
    key_version: u32,
    collection: Option<CollectionId>,
    ciphertext: Option<&[u8]>,
    item_key: Option<&[u8]>,
) -> [u8; 32] {
    let mut buf = Vec::new();
    buf.extend_from_slice(item.as_bytes());
    buf.extend_from_slice(&revision.0.to_be_bytes());
    buf.extend_from_slice(&key_version.to_be_bytes());
    match collection {
        Some(id) => {
            buf.push(1);
            buf.extend_from_slice(id.0.as_bytes());
        }
        None => buf.push(0),
    }
    match ciphertext {
        Some(bytes) => {
            buf.push(1);
            buf.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
            buf.extend_from_slice(bytes);
        }
        None => buf.push(0),
    }
    match item_key {
        Some(bytes) => {
            buf.push(1);
            buf.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
            buf.extend_from_slice(bytes);
        }
        None => buf.push(0),
    }
    sha256(&buf)
}

/// [`signed_content`] of a stored item.
pub fn content_of(item: &Item, collection: Option<CollectionId>) -> [u8; 32] {
    signed_content(
        item.id,
        item.revision,
        item.key_version,
        collection,
        item.ciphertext.as_deref(),
        item.item_key.as_deref(),
    )
}

impl Version {
    pub fn of(record: &ChangeRecord) -> Version {
        Version {
            key: record.key(),
            hlc: record.change.hlc,
            revision: record.revision,
            lineage: record.lineage.clone(),
            stale: false,
            content: signed_content(
                record.item,
                record.revision,
                record.key_version,
                record.collection,
                record.ciphertext.as_deref(),
                record.item_key.as_deref(),
            ),
            replayed: false,
            signed: record.write.is_some(),
            replaced: (!record.replaced.is_empty()).then(|| record.replaced.clone()),
        }
    }

    /// Later versions sort higher: HLC time, then origin id, then sequence number; with
    /// [`Rank::Revision`], the revision first.
    ///
    /// The revision comes first so that a version below another unreplaced version's revision never
    /// takes the head from it, however late its clock: a replica that re-signs an old ciphertext as a
    /// new change that leaves the head out of its lineage can't roll the item back that way
    /// (docs/federation.md, "Rollback"). Concurrent edits of one revision are still ordered by clock.
    fn rank(&self, by: Rank) -> (bool, Revision, Hlc, ChangeKey) {
        let revision = match by {
            Rank::Clock => Revision(0),
            Rank::Revision => self.revision,
        };
        (!self.stale, revision, self.hlc, self.key)
    }

    /// Whether this version replaces `other`: it names it, and it is far enough ahead of it.
    ///
    /// Naming a version is only the sending server's word (a writer signs neither the change's id
    /// nor its lineage), so the signed revision has to agree: higher than the other's, or, with
    /// [`Rank::Clock`], no lower, as a device that merges two versions by clock may write the
    /// result at the revision of one of them. An old version re-signed as a new change can't drop
    /// one that is as far along as it. Across a key replacement the keys decide instead: one the
    /// current keys open replaces what they don't open, and never the other way round.
    fn replaces(&self, other: &Version, by: Rank, head: Option<ChangeKey>) -> bool {
        if self.replayed || self.key == other.key || !self.lineage.contains(&other.key) {
            return false;
        }
        // A second statement names the versions it replaces. A first statement names none, so a
        // signed version drops a sibling only when the writer signed that version's content.
        if let Some(replaced) = &self.replaced {
            if !replaced.contains(&other.content) {
                return false;
            }
        } else if self.signed && head != Some(other.key) {
            return false;
        }
        match (self.stale, other.stale) {
            (false, true) => true,
            (true, false) => false,
            _ => match by {
                Rank::Clock => self.revision >= other.revision,
                Rank::Revision => self.revision > other.revision,
            },
        }
    }
}

/// How the head is chosen among the versions nothing replaced.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Rank {
    /// By clock alone: what servers did before writer signatures. Used while a server of the vault
    /// doesn't say it ranks by revision (`x-kemlock-signed-writes1`), so all of them agree.
    #[default]
    Clock,
    /// By revision first.
    Revision,
}

/// The result of adding a version to what a server holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Merge {
    /// Whether the new version is held after the merge. False for a duplicate, for a version
    /// an held version already replaced, for a rollback and for one of [`unkept`](Self::unkept).
    pub kept: bool,
    /// The new version names the head in its lineage but has a revision no higher than the
    /// head's: a record that would roll the item back. It is not kept.
    pub regressed: bool,
    /// The head after the merge.
    pub head: ChangeKey,
    /// The siblings after the merge, latest first.
    pub siblings: Vec<ChangeKey>,
    /// Held versions the new one replaced: to be deleted.
    pub dropped: Vec<ChangeKey>,
    /// Whether the head is another version than before.
    pub head_changed: bool,
    /// Versions under replaced keys, held or new, that are let go because a version the current
    /// keys open is held. What they say is lost, so the store notes each for its person.
    pub unkept: Vec<ChangeKey>,
}

/// Adds `incoming` to the versions `held` (the head and the siblings; at least the head), the head
/// chosen by clock.
pub fn merge(held: &[Version], held_head: Option<ChangeKey>, incoming: &Version) -> Merge {
    merge_ranked(held, held_head, incoming, Rank::Clock)
}

/// [`merge`], choosing the head as `rank` says.
pub fn merge_ranked(
    held: &[Version],
    held_head: Option<ChangeKey>,
    incoming: &Version,
    rank: Rank,
) -> Merge {
    // The writer's signature covers the content, not the change id or the lineage. A record
    // whose content is already known under another change id replaces nothing by its lineage.
    let mut incoming = incoming.clone();
    if held
        .iter()
        .any(|v| v.key != incoming.key && v.content == incoming.content)
    {
        incoming.replayed = true;
    }
    let incoming = &incoming;
    // A version replaces the head only at a higher revision (docs/federation.md, "Rollback"): a
    // replica that re-signs an old ciphertext as a new change naming the head can't roll it back.
    // Revisions compare only between two versions on the same side of a key replacement: what
    // opens with the current keys takes the head whatever revision a version under older ones
    // reached, and one under older keys never takes it from a current one.
    let regressed = held_head.is_some_and(|head| {
        incoming.lineage.contains(&head)
            && held.iter().any(|v| {
                v.key == head && v.revision >= incoming.revision && v.stale == incoming.stale
            })
    });
    let known = regressed
        || held
            .iter()
            .any(|v| v.key == incoming.key || v.replaces(incoming, rank, held_head));

    let mut all: Vec<&Version> = held.iter().collect();
    if !known {
        all.push(incoming);
    }
    // Versions no other version replaced, latest first.
    let mut maximal: Vec<&Version> = all
        .iter()
        .copied()
        .filter(|v| !all.iter().any(|w| w.replaces(v, rank, held_head)))
        .collect();
    maximal.sort_by_key(|v| std::cmp::Reverse(v.rank(rank)));

    // Where one of them opens with the current keys, those that don't are let go.
    let mut unkept = Vec::new();
    if maximal.first().is_some_and(|v| !v.stale) {
        unkept = maximal.iter().filter(|v| v.stale).map(|v| v.key).collect();
        maximal.retain(|v| !v.stale);
    }

    let dropped: Vec<ChangeKey> = held
        .iter()
        .filter(|v| !maximal.iter().any(|m| m.key == v.key))
        .map(|v| v.key)
        .collect();
    let head = maximal.first().map_or(incoming.key, |v| v.key);
    let siblings: Vec<ChangeKey> = maximal.iter().skip(1).map(|v| v.key).collect();
    Merge {
        kept: !known && !unkept.contains(&incoming.key),
        regressed,
        head,
        siblings,
        dropped,
        head_changed: held_head != Some(head),
        unkept,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kemlock_domain::ServerId;

    fn id(n: u8) -> ServerId {
        ServerId(uuid::Uuid::from_bytes([n; 16]))
    }

    fn key(origin: u8, seq: u64) -> ChangeKey {
        ChangeKey {
            origin: id(origin),
            seq,
        }
    }

    fn v(origin: u8, seq: u64, hlc: u64, revision: u64, lineage: &[ChangeKey]) -> Version {
        let mut content = [0u8; 32];
        content[0] = origin;
        content[1..9].copy_from_slice(&seq.to_be_bytes());
        Version {
            key: key(origin, seq),
            hlc: Hlc(hlc),
            revision: Revision(revision),
            lineage: lineage.to_vec(),
            stale: false,
            content,
            replayed: false,
            signed: false,
            replaced: None,
        }
    }

    #[test]
    fn a_successor_replaces_the_head() {
        let base = v(1, 1, 10, 1, &[]);
        let next = v(2, 7, 20, 2, &[base.key]);
        let m = merge(std::slice::from_ref(&base), Some(base.key), &next);
        assert!(m.kept);
        assert_eq!(m.head, next.key);
        assert!(m.siblings.is_empty());
        assert_eq!(m.dropped, vec![base.key]);
        assert!(m.head_changed);
    }

    #[test]
    fn a_version_under_replaced_keys_never_takes_the_head() {
        let base = v(1, 1, 10, 1, &[]);
        let rotated = v(1, 2, 20, 2, &[base.key]);
        // Written later, twice, by a server that still had the old keys.
        let mut old = v(2, 5, 30, 3, &[base.key]);
        old.stale = true;
        for rank in [Rank::Clock, Rank::Revision] {
            let m = merge_ranked(
                std::slice::from_ref(&rotated),
                Some(rotated.key),
                &old,
                rank,
            );
            assert!(!m.kept);
            assert_eq!(m.head, rotated.key);
            assert!(m.siblings.is_empty());
            assert_eq!(m.unkept, vec![old.key]);
            // Held first, it goes when the new version arrives.
            let m = merge_ranked(std::slice::from_ref(&old), Some(old.key), &rotated, rank);
            assert!(m.kept);
            assert_eq!(m.head, rotated.key);
            assert!(m.siblings.is_empty());
            assert_eq!(m.unkept, vec![old.key]);
            // Made on top of the new one, it replaces nothing all the same.
            let mut over = v(2, 6, 40, 3, &[rotated.key]);
            over.stale = true;
            let m = merge_ranked(
                std::slice::from_ref(&rotated),
                Some(rotated.key),
                &over,
                rank,
            );
            assert_eq!(m.head, rotated.key);
            assert_eq!(m.unkept, vec![over.key]);
            // The home saw what a replica wrote under the old keys, so its next write names it,
            // at a revision that can be lower: it still takes the head.
            let mut ahead = v(2, 7, 30, 6, &[base.key]);
            ahead.stale = true;
            let next = v(1, 8, 50, 3, &[rotated.key, ahead.key]);
            let m = merge_ranked(std::slice::from_ref(&ahead), Some(ahead.key), &next, rank);
            assert!(m.kept);
            assert_eq!(m.head, next.key);
            assert!(m.siblings.is_empty());
            // Alone, it is all there is, and it stays.
            let m = merge_ranked(&[], None, &old, rank);
            assert_eq!(m.head, old.key);
            assert!(m.kept && m.unkept.is_empty());
        }
    }

    #[test]
    fn a_duplicate_or_an_ancestor_changes_nothing() {
        let base = v(1, 1, 10, 1, &[]);
        let next = v(2, 7, 20, 2, &[base.key]);
        let held = [next.clone()];
        for old in [next.clone(), base.clone()] {
            let m = merge(&held, Some(next.key), &old);
            assert!(!m.kept);
            assert_eq!(m.head, next.key);
            assert!(m.dropped.is_empty());
            assert!(!m.head_changed);
        }
    }

    #[test]
    fn concurrent_versions_are_both_kept_and_the_later_clock_is_the_head() {
        let base = v(1, 1, 10, 1, &[]);
        let a = v(1, 2, 20, 2, &[base.key]);
        let b = v(2, 5, 30, 2, &[base.key]);
        // A is held; B arrives.
        let m = merge(std::slice::from_ref(&a), Some(a.key), &b);
        assert!(m.kept);
        assert_eq!(m.head, b.key);
        assert_eq!(m.siblings, vec![a.key]);
        assert!(m.dropped.is_empty());
        assert!(m.head_changed);
        // B is held; A arrives: the same result, and the head didn't change.
        let m = merge(std::slice::from_ref(&b), Some(b.key), &a);
        assert!(m.kept);
        assert_eq!(m.head, b.key);
        assert_eq!(m.siblings, vec![a.key]);
        assert!(!m.head_changed);
    }

    #[test]
    fn the_result_does_not_depend_on_arrival_order() {
        let base = v(1, 1, 10, 1, &[]);
        let a = v(1, 2, 20, 2, &[base.key]);
        let b = v(2, 5, 30, 2, &[base.key]);
        let c = v(3, 9, 25, 2, &[base.key]);
        let orders: [[&Version; 3]; 6] = [
            [&a, &b, &c],
            [&a, &c, &b],
            [&b, &a, &c],
            [&b, &c, &a],
            [&c, &a, &b],
            [&c, &b, &a],
        ];
        let mut results = Vec::new();
        for order in orders {
            let mut held = vec![base.clone()];
            let mut head = Some(base.key);
            for incoming in order {
                let m = merge(&held, head, incoming);
                if m.kept {
                    held.push(incoming.clone());
                }
                held.retain(|h| !m.dropped.contains(&h.key));
                head = Some(m.head);
            }
            let mut siblings: Vec<ChangeKey> = held
                .iter()
                .map(|h| h.key)
                .filter(|k| Some(*k) != head)
                .collect();
            siblings.sort();
            results.push((head, siblings));
        }
        assert!(results.windows(2).all(|w| w[0] == w[1]), "{results:?}");
        assert_eq!(results[0].0, Some(b.key));
        assert_eq!(results[0].1.len(), 2);
    }

    #[test]
    fn a_version_that_replaced_both_resolves_the_conflict() {
        let base = v(1, 1, 10, 1, &[]);
        let a = v(1, 2, 20, 2, &[base.key]);
        let b = v(2, 5, 30, 2, &[base.key]);
        let merged = v(1, 3, 40, 3, &[b.key, a.key, base.key]);
        let m = merge(&[b.clone(), a.clone()], Some(b.key), &merged);
        assert!(m.kept);
        assert_eq!(m.head, merged.key);
        assert!(m.siblings.is_empty());
        assert_eq!(m.dropped.len(), 2);
    }

    #[test]
    fn a_version_that_replaced_only_the_head_leaves_the_sibling() {
        let base = v(1, 1, 10, 1, &[]);
        let a = v(1, 2, 20, 2, &[base.key]);
        let b = v(2, 5, 30, 2, &[base.key]);
        // Someone edited B without seeing A.
        let edit = v(2, 6, 40, 3, &[b.key, base.key]);
        let m = merge(&[b.clone(), a.clone()], Some(b.key), &edit);
        assert_eq!(m.head, edit.key);
        assert_eq!(m.siblings, vec![a.key]);
        assert_eq!(m.dropped, vec![b.key]);
    }

    #[test]
    fn a_first_version_is_the_head() {
        let first = v(1, 1, 10, 1, &[]);
        let m = merge(&[], None, &first);
        assert!(m.kept);
        assert_eq!(m.head, first.key);
        assert!(m.head_changed);
    }

    #[test]
    fn a_replay_with_a_late_clock_that_leaves_the_head_out_of_its_lineage_stays_a_sibling() {
        // The head is revision 5. A replica re-signs revision 3 with a clock far ahead and a
        // lineage that names only the base: nothing replaces the head, and the replay is not it.
        let base = v(1, 1, 10, 1, &[]);
        let head = v(1, 9, 20, 5, &[base.key]);
        let replay = v(2, 4, 99, 3, &[base.key]);
        let m = merge_ranked(
            std::slice::from_ref(&head),
            Some(head.key),
            &replay,
            Rank::Revision,
        );
        assert!(m.kept);
        assert!(!m.regressed);
        assert_eq!(m.head, head.key);
        assert_eq!(m.siblings, vec![replay.key]);
        assert!(!m.head_changed);
        // Whatever order they arrive in, the head is the same.
        let m = merge_ranked(
            std::slice::from_ref(&replay),
            Some(replay.key),
            &head,
            Rank::Revision,
        );
        assert_eq!(m.head, head.key);
        // By clock alone, as servers that don't rank by revision do, the replay takes the head.
        let m = merge(std::slice::from_ref(&head), Some(head.key), &replay);
        assert_eq!(m.head, replay.key);
    }

    #[test]
    fn equal_clocks_break_by_origin_then_sequence() {
        let base = v(1, 1, 10, 1, &[]);
        let a = v(1, 2, 20, 2, &[base.key]);
        let b = v(2, 2, 20, 2, &[base.key]);
        let m = merge(std::slice::from_ref(&a), Some(a.key), &b);
        assert_eq!(m.head, b.key);
    }

    #[test]
    fn a_version_that_names_the_head_at_a_lower_revision_is_a_rollback() {
        // The head is revision 5. A replica re-signs an old ciphertext as a new change at
        // revision 3, with a late clock and a lineage that names the head.
        let base = v(1, 1, 10, 1, &[]);
        let head = v(1, 9, 20, 5, &[base.key]);
        let replay = v(2, 4, 99, 3, &[head.key, base.key]);
        let m = merge(std::slice::from_ref(&head), Some(head.key), &replay);
        assert!(!m.kept);
        assert!(m.regressed);
        assert_eq!(m.head, head.key);
        assert!(m.dropped.is_empty());
        assert!(!m.head_changed);
        // The same revision doesn't replace it either.
        let same = v(2, 5, 99, 5, &[head.key]);
        assert!(merge(std::slice::from_ref(&head), Some(head.key), &same).regressed);
    }

    #[test]
    fn naming_a_sibling_drops_it_only_from_further_along() {
        let base = v(1, 1, 10, 1, &[]);
        let head = v(1, 2, 30, 3, &[base.key]);
        let sibling = v(2, 5, 20, 3, &[base.key]);
        let held = [head.clone(), sibling.clone()];
        // An older version, signed once more as a new change that names the sibling.
        let replay = v(3, 9, 99, 2, &[sibling.key]);
        for rank in [Rank::Clock, Rank::Revision] {
            let m = merge_ranked(&held, Some(head.key), &replay, rank);
            assert!(m.kept && m.dropped.is_empty(), "{rank:?}");
            // Held first, it doesn't keep the sibling out either.
            let m = merge_ranked(
                std::slice::from_ref(&replay),
                Some(replay.key),
                &sibling,
                rank,
            );
            assert!(m.kept && m.dropped.is_empty(), "{rank:?}");
            assert_eq!(
                m.head,
                if rank == Rank::Clock {
                    replay.key
                } else {
                    sibling.key
                }
            );
        }
        // By revision, one no further along than the sibling doesn't drop it.
        let level = v(3, 10, 99, 3, &[sibling.key]);
        let m = merge_ranked(&held, Some(head.key), &level, Rank::Revision);
        assert!(m.kept && m.dropped.is_empty());
        // One further along does.
        let next = v(1, 3, 40, 4, &[head.key, sibling.key]);
        let m = merge_ranked(&held, Some(head.key), &next, Rank::Revision);
        assert_eq!(m.head, next.key);
        assert_eq!(m.dropped.len(), 2);
    }

    #[test]
    fn a_resolution_may_name_a_sibling_of_a_higher_revision() {
        // A device merged the head (revision 3) with a sibling that is further along (4): the
        // server makes the merge revision 4, the head's plus one. Only the head's revision counts.
        let base = v(1, 1, 10, 1, &[]);
        let head = v(1, 2, 30, 3, &[base.key]);
        let sibling = v(2, 5, 20, 4, &[base.key]);
        let merged = v(1, 3, 40, 4, &[head.key, sibling.key, base.key]);
        let m = merge(&[head.clone(), sibling], Some(head.key), &merged);
        assert!(m.kept);
        assert!(!m.regressed);
        assert_eq!(m.head, merged.key);
    }

    #[test]
    fn a_signed_version_drops_a_sibling_only_when_the_writer_named_it() {
        let head = v(1, 9, 20, 5, &[]);
        let sibling = v(2, 5, 15, 4, &[]);
        let held = [head.clone(), sibling.clone()];
        // A first statement does not name the sibling: a higher signed revision that names it
        // leaves it.
        let mut first = v(3, 1, 40, 6, &[head.key, sibling.key]);
        first.signed = true;
        let m = merge_ranked(&held, Some(head.key), &first, Rank::Revision);
        assert!(m.kept);
        assert!(!m.dropped.contains(&sibling.key));
        assert!(m.siblings.contains(&sibling.key));
        // A second statement that names the sibling's content drops it.
        let mut second = first.clone();
        second.replaced = Some(vec![head.content, sibling.content]);
        let m = merge_ranked(&held, Some(head.key), &second, Rank::Revision);
        assert_eq!(m.head, second.key);
        assert_eq!(m.dropped.len(), 2);
    }

    #[test]
    fn a_resent_signed_version_replaces_nothing_by_its_lineage() {
        // Head H is revision 5. Sibling S is revision 4. A replica sends H's signed content
        // again as a change of its own, naming S. The revision is above S, but the content is
        // already known, so S stays.
        let head = v(1, 9, 20, 5, &[]);
        let sibling = v(2, 5, 15, 4, &[]);
        let mut replay = v(3, 1, 40, 5, &[sibling.key]);
        replay.content = head.content;
        let held = [head.clone(), sibling.clone()];
        for rank in [Rank::Clock, Rank::Revision] {
            let m = merge_ranked(&held, Some(head.key), &replay, rank);
            assert!(m.kept, "{rank:?}");
            assert!(m.dropped.is_empty(), "{rank:?}");
            // The replay may take the head by clock; the sibling and the held head stay.
            assert!(
                m.head == sibling.key || m.siblings.contains(&sibling.key),
                "{rank:?}"
            );
            assert!(
                m.head == head.key || m.siblings.contains(&head.key),
                "{rank:?}"
            );
        }
    }
}

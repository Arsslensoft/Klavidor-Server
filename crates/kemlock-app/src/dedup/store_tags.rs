//! Storing tags: beside an item write ([`StoreTags`]) and for an item already stored
//! ([`BackfillTags`], `PUT /kem/v1/items/{id}/tags`).
//!
//! The server never makes a tag. A write without tags clears the item's tags (the store does it in
//! the write's own transaction), so a tag always belongs to the revision it was made for.

use super::access::{Need, authorize, authorize_item_write, visible};
use super::error::DedupError;
use super::ports::TagStore;
use crate::authenticate::Actor;
use crate::ports::ItemStore;
use crate::spaces::SpaceRepo;
use kemlock_domain::dedup::MAX_TAGS_PER_OWNER;
use kemlock_domain::spaces::SpaceState;
use kemlock_domain::{Item, ItemId, MatchingSettings, Owner, Revision, TagSet};
use std::collections::hash_map::Entry;
use std::collections::{BTreeSet, HashMap};

/// What became of the tags that came with a write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TagOutcome {
    /// Whether the tags were stored. They are not when server matching is off for the owner or
    /// the tags were made under another dedup key version; the item itself was written either way.
    pub stored: bool,
    /// The other items of the owner that share a tag with this one, and that the writer may see:
    /// in a space, only items of collections they hold a grant on. Ids of the others would tell a
    /// member with edit on one collection which guesses match items they can't see.
    pub matches: Vec<ItemId>,
}

impl TagOutcome {
    fn ignored() -> TagOutcome {
        TagOutcome {
            stored: false,
            matches: Vec::new(),
        }
    }
}

/// Stores the tags that came with item writes.
#[derive(Debug)]
pub struct StoreTags<T, R> {
    pub tags: T,
    pub spaces: R,
}

/// What a batch has read and stored for one owner.
struct OwnerTags {
    settings: MatchingSettings,
    /// The space's state, for a space with matching on.
    space: Option<SpaceState>,
    /// How many tags the owner had, and has been given since.
    kept: u64,
    /// The items whose tags were stored, in the order they were.
    written: Vec<ItemId>,
}

impl<T: TagStore, R: SpaceRepo> StoreTags<T, R> {
    /// Stores `tags` for `item`, which was just written. Nothing is stored for a deleted item.
    pub async fn after_write(
        &self,
        actor: &Actor,
        item: &Item,
        tags: TagSet,
    ) -> Result<TagOutcome, DedupError> {
        let tags = HashMap::from([(item.id, tags)]);
        let mut out = self
            .after_batch(actor, std::slice::from_ref(item), tags)
            .await?;
        Ok(out
            .pop()
            .map_or_else(TagOutcome::ignored, |(_, outcome)| outcome))
    }

    /// [`after_write`](Self::after_write) for a batch: the writes that carried tags, by item id.
    /// Returns an outcome for each of those items, in the order of `items`. All the tags are stored
    /// first, and the matches of each owner's items are then read once.
    pub async fn after_batch(
        &self,
        actor: &Actor,
        items: &[Item],
        mut tags: HashMap<ItemId, TagSet>,
    ) -> Result<Vec<(ItemId, TagOutcome)>, DedupError> {
        let mut owners: HashMap<Owner, OwnerTags> = HashMap::new();
        let mut out = Vec::new();
        for item in items {
            let Some(set) = tags.remove(&item.id) else {
                continue;
            };
            let owner = match owners.entry(item.owner) {
                Entry::Occupied(found) => found.into_mut(),
                Entry::Vacant(slot) => slot.insert(self.owner_tags(actor, item.owner).await?),
            };
            let stored = self.store(owner, item, &set).await?;
            out.push((
                item.id,
                TagOutcome {
                    stored,
                    matches: Vec::new(),
                },
            ));
        }
        for (owner, read) in &owners {
            if read.written.is_empty() {
                continue;
            }
            let mut matches = self
                .tags
                .matches_many(*owner, read.settings.version, &read.written)
                .await?;
            if let Some(space) = &read.space {
                let all: BTreeSet<ItemId> = matches.values().flatten().copied().collect();
                if !all.is_empty() {
                    let all: Vec<ItemId> = all.into_iter().collect();
                    let seen = visible(&self.spaces, space, actor.user, &all).await?;
                    for found in matches.values_mut() {
                        found.retain(|item| seen.contains(item));
                    }
                }
            }
            for (id, outcome) in &mut out {
                if let Some(found) = matches.remove(&*id) {
                    outcome.matches = found;
                }
            }
        }
        Ok(out)
    }

    /// What storing an owner's tags needs. Who may see the matches is settled here, before anything
    /// is stored: a failure must not leave stored tags that the answer then calls not stored.
    async fn owner_tags(&self, actor: &Actor, owner: Owner) -> Result<OwnerTags, DedupError> {
        let settings = self.tags.settings(owner).await?;
        let mut read = OwnerTags {
            settings,
            space: None,
            kept: 0,
            written: Vec::new(),
        };
        if read.settings.enabled {
            if let Owner::Space(_) = owner {
                read.space = authorize(&self.spaces, actor.user, owner, Need::Read).await?;
            }
            read.kept = self.tags.tag_count(owner).await?;
        }
        Ok(read)
    }

    /// Whether `tags` were stored for `item`.
    async fn store(
        &self,
        owner: &mut OwnerTags,
        item: &Item,
        tags: &TagSet,
    ) -> Result<bool, DedupError> {
        let count = tags.tags.len() as u64;
        if item.is_tombstone()
            || !owner.settings.enabled
            || tags.version != owner.settings.version
            || (count > 0 && owner.kept.saturating_add(count) > MAX_TAGS_PER_OWNER)
        {
            return Ok(false);
        }
        let stored = self
            .tags
            .put_tags(item.owner, item.id, item.revision, tags)
            .await?;
        if stored {
            owner.kept = owner.kept.saturating_add(count);
            owner.written.push(item.id);
        }
        Ok(stored)
    }
}

/// Backfills the tags of an item's current revision without resending the item.
#[derive(Debug)]
pub struct BackfillTags<T, I, R> {
    pub tags: T,
    pub items: I,
    pub spaces: R,
}

impl<T: TagStore, I: ItemStore, R: SpaceRepo> BackfillTags<T, I, R> {
    /// Stores `tags` for item `id` at revision `expected` (`If-Match`) and returns the items that
    /// share one. An empty set clears the item's tags. A stale revision is `StaleItem`, tags made
    /// under another key version are `StaleVersion`, and server matching being off is
    /// `MatchingOff`.
    pub async fn execute(
        &self,
        actor: &Actor,
        id: ItemId,
        expected: Revision,
        tags: TagSet,
    ) -> Result<Vec<ItemId>, DedupError> {
        let item = self.items.get(id).await?.ok_or(DedupError::NotFound)?;
        // Who may write them, before anything says what the item looks like.
        let state = authorize(&self.spaces, actor.user, item.owner, Need::Read).await?;
        if let Some(state) = &state {
            authorize_item_write(&self.spaces, state, actor.user, id).await?;
        }
        let settings = self.tags.settings(item.owner).await?;
        if !settings.enabled {
            return Err(DedupError::MatchingOff);
        }
        if tags.version != settings.version {
            return Err(DedupError::StaleVersion {
                current: settings.version,
            });
        }
        if item.is_tombstone() {
            return Err(DedupError::NotFound);
        }
        if item.revision != expected {
            return Err(DedupError::StaleItem {
                item: id,
                current: Some(item.revision),
            });
        }
        let count = tags.tags.len() as u64;
        if count > 0
            && self.tags.tag_count(item.owner).await?.saturating_add(count) > MAX_TAGS_PER_OWNER
        {
            return Err(DedupError::TooManyTags);
        }
        let stored = self.tags.put_tags(item.owner, id, expected, &tags).await?;
        if !stored {
            // The item was written again between the read and the store.
            let current = self.items.get(id).await?.map(|i| i.revision);
            return Err(DedupError::StaleItem { item: id, current });
        }
        let matches = self.tags.matches(item.owner, settings.version, id).await?;
        narrow(&self.spaces, actor, state.as_ref(), matches).await
    }
}

/// The matches `actor` may see. In a vault they are the owner's own; in a space they are the
/// items of collections the actor holds a grant on, as `ListDuplicates` shows them.
async fn narrow<R: SpaceRepo>(
    spaces: &R,
    actor: &Actor,
    state: Option<&SpaceState>,
    matches: Vec<ItemId>,
) -> Result<Vec<ItemId>, DedupError> {
    // No state: a vault, whose matches are all the owner's own, and the owner is the only writer.
    let Some(state) = state else {
        return Ok(matches);
    };
    if matches.is_empty() {
        return Ok(matches);
    }
    let seen = visible(spaces, state, actor.user, &matches).await?;
    Ok(matches
        .into_iter()
        .filter(|item| seen.contains(item))
        .collect())
}

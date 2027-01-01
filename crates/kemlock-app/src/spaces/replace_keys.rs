//! Replace keys: the second half of offboarding.
//!
//! Revoking or removing a member (or taking a collection away from one) marks the keys they held
//! for replacement and pauses writes. The client then makes new keys, seals them to the members
//! who stay, encrypts the names again under the new space key and re-wraps every item of the
//! replaced collections, and sends it all here. The server takes it as one transaction: new key
//! versions, new sealed copies, new names and the re-wrapped items, or nothing. Until it lands,
//! item writes into the paused space or collection are refused.
//!
//! The server can't open anything it is sent, so it checks completeness instead: exactly the
//! members who may hold a key got a copy, every name is replaced with the space key, and every live
//! `kem1` item of a replaced collection is written again under the new key version.
//!
//! One replacement may take some of the waiting keys and leave the rest: nobody is given a key they
//! may not use, so no one person need be able to replace them all. The space key is an owner's or
//! admin's to replace. A collection's key takes edit on that collection, held by its manager or by
//! an owner or admin: they are the ones the apps accept a collection key from, and only someone who
//! may write the items writes them again.
//!
//! The duplicate cleaner's tags are HMACs under a key derived from the space key, so replacing the
//! space key moves the space's dedup key version and deletes its tags (`TagStore::bump_version`,
//! the step `RotateDedupKey` names); a tag of the old version then matches nothing. Replacing only
//! collection keys leaves it alone: the dedup key doesn't come from them.

use super::error::SpacesError;
use super::key_boxes::{KeyBoxFacts, KeyBoxKey, KeyBoxVerifier, check_box};
use super::ports::{KeyReplacement, SpaceChanges, SpaceItemInfo, SpaceRepo};
use super::support::{SealedCollectionKey, SealedSpaceKey, load_open, record};
use crate::authenticate::Actor;
use crate::config::AuthConfig;
use crate::dedup::TagStore;
use crate::ports::{Clock, EventLog, ItemStore, Notifier};
use kemlock_domain::spaces::{
    Collection, CollectionId, Group, GroupId, KeyCopy, SpaceError, SpaceRole, SpaceState,
    apply_space_write, check_sealed_key, check_sealed_name,
};
use kemlock_domain::{Item, ItemError, ItemFormat, ItemId, ItemWrite, Owner, SpaceId, UserId};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug)]
pub struct ReplaceKeys<R, I, T, V, N, C, K> {
    pub spaces: R,
    pub items: I,
    pub tags: T,
    pub events: V,
    pub push: N,
    pub clock: C,
    pub config: AuthConfig,
    pub boxes: K,
}

/// A replaced collection key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CollectionRekey {
    pub collection: CollectionId,
    /// The new key's version: the collection's current version plus one.
    pub key_version: u32,
    /// The new key sealed to every confirmed member who may hold the collection.
    pub keys: Vec<SealedCollectionKey>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplacementInput {
    /// The space key's version after the replacement: the current version plus one when the space
    /// key is replaced, the current version when only collection keys are (also while the space key
    /// still waits).
    pub space_key_version: u32,
    /// The space's name under the new space key. Required when the space key is replaced.
    pub space_name: Option<Vec<u8>>,
    /// The new space key sealed to every confirmed member.
    pub sealed_space_keys: Vec<SealedSpaceKey>,
    /// Every collection's name under the new space key (when the space key is replaced).
    pub collection_names: Vec<(CollectionId, Vec<u8>)>,
    /// Every group's name under the new space key (when the space key is replaced).
    pub group_names: Vec<(GroupId, Vec<u8>)>,
    /// The replaced collection keys, each of a collection awaiting replacement.
    pub collections: Vec<CollectionRekey>,
    /// The re-wrapped items, each with its collection and written as the next revision.
    pub writes: Vec<(CollectionId, ItemWrite)>,
}

/// The route asks this before it reads anything of the space's storage. A confirmed member may
/// go on: a collection's manager replaces that collection's key, and an owner or admin replaces
/// the rest.
pub async fn check_may_replace<R: SpaceRepo>(
    spaces: &R,
    actor: UserId,
    space: SpaceId,
) -> Result<(), SpacesError> {
    load_open(spaces, space)
        .await?
        .confirmed_actor(actor)
        .map(|_| ())
}

fn invalid(why: &'static str) -> SpacesError {
    SpacesError::Rule(SpaceError::Invalid(why))
}

impl<R: SpaceRepo, I: ItemStore, T: TagStore, V: EventLog, N: Notifier, C: Clock, K: KeyBoxVerifier>
    ReplaceKeys<R, I, T, V, N, C, K>
{
    /// Lands a key replacement. The space key takes an owner or admin, each collection key edit on
    /// the collection as its manager, an owner or an admin. Returns the re-written items.
    pub async fn execute(
        &self,
        actor: &Actor,
        space: SpaceId,
        input: ReplacementInput,
    ) -> Result<Vec<Item>, SpacesError> {
        self.execute_with_held(actor, space, input, Vec::new())
            .await
    }

    /// Lands a key replacement that names live items as **held**: kept, but not served as live,
    /// and counted as covered by the completeness check, so a replacement doesn't have to
    /// re-wrap an item its writer can't open (for instance one a removed member wrote under a
    /// key they kept). Each held item must be a live item of a replaced collection and not be
    /// re-written.
    pub async fn execute_with_held(
        &self,
        actor: &Actor,
        space: SpaceId,
        input: ReplacementInput,
        held: Vec<ItemId>,
    ) -> Result<Vec<Item>, SpacesError> {
        let state = load_open(&self.spaces, space).await?;
        let me = state.confirmed_actor(actor.user)?;
        let admin = matches!(me.role, SpaceRole::Owner | SpaceRole::Admin);
        let plan = state
            .replacement_plan()
            .ok_or(SpaceError::State("no key is waiting to be replaced"))?;
        let now = self.clock.now();

        let mut changes = SpaceChanges {
            base: Some(Box::new(state.clone())),
            ..SpaceChanges::new(space)
        };
        let mut space_row = state.space.clone();
        space_row.updated_at = now;

        // The space key, its sealed copies, and every name under it.
        let mut collection_names: BTreeMap<CollectionId, Vec<u8>> = BTreeMap::new();
        let mut group_names: BTreeMap<GroupId, Vec<u8>> = BTreeMap::new();
        // Whether this request replaces the space key: its version says so.
        let new_space_key = input.space_key_version != state.space.key_version;
        if new_space_key {
            if !plan.space_key {
                return Err(invalid(
                    "only collection keys await replacement: leave the space key and names alone",
                ));
            }
            if !admin {
                return Err(
                    SpaceError::Forbidden("only an owner or admin replaces the space key").into(),
                );
            }
            let version = state
                .space
                .key_version
                .checked_add(1)
                .ok_or(invalid("the space key can't be replaced again"))?;
            if input.space_key_version != version {
                return Err(invalid("the new space key must be the next version"));
            }
            let name = input.space_name.ok_or(invalid(
                "the space's name must be encrypted under the new key",
            ))?;
            check_sealed_name(&name)?;

            let sealed: BTreeMap<UserId, &SealedSpaceKey> = unique(
                input.sealed_space_keys.iter().map(|k| (k.user, k)),
                "the space key is sealed twice to one member",
            )?;
            let confirmed: BTreeSet<UserId> = state.confirmed_members().map(|m| m.user).collect();
            if sealed.keys().copied().collect::<BTreeSet<_>>() != confirmed {
                return Err(invalid(
                    "seal the new space key to exactly the confirmed members",
                ));
            }
            for key in sealed.values() {
                check_sealed_key(&key.sealed)?;
            }
            for member in state.confirmed_members() {
                let mut updated = member.clone();
                let key = sealed
                    .get(&member.user)
                    .ok_or(invalid("seal the new space key to every confirmed member"))?;
                updated.sealed_space_key = Some(key.sealed.clone());
                updated.sealed_by = Some(
                    check_box(
                        &self.boxes,
                        KeyBoxFacts {
                            space,
                            key: KeyBoxKey::Space,
                            key_version: version,
                            recipient: member.user,
                            sealed_box: &key.sealed,
                            sealer: actor.user,
                        },
                        &key.signature,
                    )
                    .await?,
                );
                updated.key_version = Some(version);
                changes.members.push(updated);
            }

            collection_names = unique(
                input.collection_names.iter().map(|(c, n)| (*c, n.clone())),
                "a collection is named twice",
            )?;
            group_names = unique(
                input.group_names.iter().map(|(g, n)| (*g, n.clone())),
                "a group is named twice",
            )?;
            if collection_names.keys().copied().collect::<BTreeSet<_>>()
                != state
                    .collections
                    .iter()
                    .map(|c| c.id)
                    .collect::<BTreeSet<_>>()
                || group_names.keys().copied().collect::<BTreeSet<_>>()
                    != state.groups.iter().map(|g| g.id).collect::<BTreeSet<_>>()
            {
                return Err(invalid(
                    "encrypt every collection's and group's name under the new space key",
                ));
            }
            for name in collection_names.values().chain(group_names.values()) {
                check_sealed_name(name)?;
            }
            space_row.key_version = version;
            space_row.name = name;
            space_row.keys_pending_since = None;
        } else if input.space_name.is_some()
            || !input.sealed_space_keys.is_empty()
            || !input.collection_names.is_empty()
            || !input.group_names.is_empty()
        {
            return Err(invalid(
                "without a new space key, leave the sealed space keys and names alone",
            ));
        }

        // The collection keys.
        let rekeys: BTreeMap<CollectionId, &CollectionRekey> = unique(
            input.collections.iter().map(|r| (r.collection, r)),
            "a collection key is replaced twice",
        )?;
        if !rekeys.keys().all(|id| plan.collections.contains(id)) {
            return Err(invalid(
                "replace the keys of collections that await it and of no other",
            ));
        }
        if rekeys.is_empty() && !new_space_key {
            return Err(invalid("replace at least one key that awaits it"));
        }
        let mut new_versions: BTreeMap<CollectionId, u32> = BTreeMap::new();
        for (id, rekey) in &rekeys {
            let collection = state
                .collection(*id)
                .ok_or(invalid("there is no such collection"))?;
            let version = collection
                .key_version
                .checked_add(1)
                .ok_or(invalid("the collection key can't be replaced again"))?;
            let may = state
                .access(actor.user, *id)
                .is_some_and(|a| a.manage || (admin && a.edit));
            // No grant makes a manager while the key waits unless its holder has the key already.
            // Where no confirmed member but an owner does, or none at all, it is that owner's to
            // replace, or the collection would stay paused for good.
            let last_resort = me.role == SpaceRole::Owner
                && state.recipients(*id).iter().all(|user| *user == actor.user);
            if !may && !last_resort {
                return Err(SpaceError::Forbidden(
                    "replacing a collection's key takes edit on it, as its manager, an owner or an admin",
                )
                .into());
            }
            if rekey.key_version != version {
                return Err(invalid("the new collection key must be the next version"));
            }
            let sealed: BTreeMap<UserId, &SealedCollectionKey> = unique(
                rekey.keys.iter().map(|k| (k.user, k)),
                "a collection key is sealed twice to one member",
            )?;
            if rekey.keys.iter().any(|k| k.collection != *id)
                || sealed.keys().copied().collect::<BTreeSet<_>>() != state.recipients(*id)
            {
                return Err(invalid(
                    "seal each new collection key to exactly the members who may hold it",
                ));
            }
            for (user, key) in sealed {
                check_sealed_key(&key.sealed)?;
                let sealed_by = check_box(
                    &self.boxes,
                    KeyBoxFacts {
                        space,
                        key: KeyBoxKey::Collection(*id),
                        key_version: version,
                        recipient: user,
                        sealed_box: &key.sealed,
                        sealer: actor.user,
                    },
                    &key.signature,
                )
                .await?;
                changes.key_copies.push(KeyCopy {
                    collection: *id,
                    user,
                    key_version: version,
                    sealed: key.sealed.clone(),
                    sealed_by: Some(sealed_by),
                });
            }
            new_versions.insert(*id, version);
        }
        for collection in &state.collections {
            let renamed = collection_names.get(&collection.id);
            let version = new_versions.get(&collection.id);
            if renamed.is_none() && version.is_none() {
                continue;
            }
            let mut updated: Collection = collection.clone();
            if let Some(name) = renamed {
                updated.name = name.clone();
            }
            if let Some(version) = version {
                updated.key_version = *version;
                updated.stale_since = None;
            }
            changes.collections.push(updated);
        }
        for group in &state.groups {
            if let Some(name) = group_names.get(&group.id) {
                let mut updated: Group = group.clone();
                updated.name = name.clone();
                changes.groups.push(updated);
            }
        }
        changes.space = Some(space_row);

        // The re-wrapped items.
        let infos = self.spaces.space_items(space).await?;
        let by_id: BTreeMap<ItemId, &SpaceItemInfo> = infos.iter().map(|i| (i.id, i)).collect();
        let mut written: BTreeSet<ItemId> = BTreeSet::new();
        let mut drafts = Vec::with_capacity(input.writes.len());
        // How many items of each collection this replacement writes, for the event log.
        let mut rewritten: BTreeMap<CollectionId, usize> = BTreeMap::new();
        for (collection, write) in input.writes {
            let id = write.id;
            if write.owner != Owner::Space(space) {
                return Err(invalid("a replacement writes items of this space only"));
            }
            if !written.insert(id) {
                return Err(invalid("an item is rewritten twice"));
            }
            let info = by_id
                .get(&id)
                .ok_or(invalid("a replacement rewrites existing items only"))?;
            if info.collection != Some(collection) || info.deleted || write.sealed.is_none() {
                return Err(invalid(
                    "a replacement rewrites live items, each in the collection it is in",
                ));
            }
            // Only a replaced collection is written to: the caller's edit on it was checked above.
            match new_versions.get(&collection) {
                Some(version)
                    if write.format != ItemFormat::Kem1 || *version == write.key_version => {}
                _ => {
                    return Err(invalid(
                        "rewrite items of the replaced collections only, kem1 ones under their new key version",
                    ));
                }
            }
            let stored = self.items.get(id).await?.ok_or(SpacesError::NotFound)?;
            let draft = apply_space_write(
                write,
                Some(&stored),
                actor.user,
                self.config.item_limits,
                now,
            )
            .map_err(|e| SpacesError::from_item(id, e))?;
            // An owner's or admin's unsigned rewrite is accepted, on purpose: the rewrites are a new
            // envelope of other members' items, which no signature of theirs covers, and a
            // signed-only space must not be stuck at 423 for want of a client that signs its
            // replacement. A signed one carries its signature as any write does.
            if !admin && crate::signed_writes::refuses_unsigned(&self.items, &draft).await? {
                return Err(SpacesError::from_item(id, ItemError::SignatureRequired));
            }
            drafts.push((draft, collection));
            *rewritten.entry(collection).or_default() += 1;
        }
        let held: BTreeSet<ItemId> = held.into_iter().collect();
        for id in &held {
            let live_in_replaced = by_id.get(id).is_some_and(|info| {
                !info.deleted && info.collection.is_some_and(|c| rekeys.contains_key(&c))
            });
            if !live_in_replaced || written.contains(id) {
                return Err(invalid(
                    "hold only live items of a replaced collection that the replacement doesn't rewrite",
                ));
            }
        }
        for info in &infos {
            let replaced = info.collection.is_some_and(|c| rekeys.contains_key(&c));
            if replaced
                && !info.deleted
                && info.format == ItemFormat::Kem1
                && !written.contains(&info.id)
                && !held.contains(&info.id)
            {
                return Err(invalid(
                    "every live kem1 item of a replaced collection must be re-wrapped",
                ));
            }
        }

        // Before the replacement lands: if the transaction then fails, the cost is a needless
        // re-tag, where a bump that failed after it landed would leave tags made under the old
        // key mixed with new ones under one version.
        if new_space_key {
            self.tags.bump_version(Owner::Space(space), now).await?;
        }
        let stored = self
            .spaces
            .replace_keys(KeyReplacement {
                changes,
                writes: drafts,
            })
            .await?;
        if !held.is_empty() {
            let held: Vec<ItemId> = held.into_iter().collect();
            self.spaces.hold_items(space, &held).await?;
        }
        record(
            &self.events,
            actor,
            "space.keys.replace",
            format!("{space}: {} items", stored.len()),
            now,
        )
        .await;
        for (collection, count) in rewritten {
            record(
                &self.events,
                actor,
                "space.keys.replace",
                format!("{space}/{collection}: {count} items rewritten"),
                now,
            )
            .await;
        }
        if let Some(newest) = stored.iter().map(|i| i.change).max_by_key(|c| c.seq) {
            self.push.sync_now(Owner::Space(space), newest).await;
        }
        Ok(stored)
    }
}

/// Collects pairs into a map, refusing a key that appears twice.
fn unique<K: Ord, T>(
    pairs: impl Iterator<Item = (K, T)>,
    why: &'static str,
) -> Result<BTreeMap<K, T>, SpacesError> {
    let mut map = BTreeMap::new();
    for (key, value) in pairs {
        if map.insert(key, value).is_some() {
            return Err(invalid(why));
        }
    }
    Ok(map)
}

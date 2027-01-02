//! `SpaceMirror` on `SqlStore`: a space's home-only state as home records carry it.
//!
//! At the home the snapshot reads the space the way `SpaceRepo::load` does, keeps only the
//! confirmed members (the ones whose accounts a replica holds), and adds the collection keys sealed
//! to each of them and the policies. At a replica each record becomes one `SpaceChanges`, applied
//! in one transaction: an upsert of its entity, with the grants of a collection and the key copies
//! of a member replaced as a set, or the removal of an entity that is gone.

use crate::error::StoreResult;
use crate::repo::federation_wiring::note_once;
use crate::store::SqlStore;
use crate::tables::federation::vault_federation;
use crate::tables::federation_wiring::{erased_accounts, replicated_accounts};
use crate::tables::items::owner_parts;
use crate::tables::space_tables::{
    collection_grants, collection_keys, collections, group_members, groups, members,
};
use kemlock_app::policies::PolicyRepo;
use kemlock_app::ports::{StoreError, UserRepo};
use kemlock_app::spaces::{SpaceChainRepo, SpaceChanges, SpaceRepo};
use kemlock_crypto::bundle::Bundle;
use kemlock_domain::spaces::{CollectionId, Grantee, GroupId, MemberState, SpaceState};
use kemlock_domain::{Owner, SpaceId, UserId};
use kemlock_federation::home::Policy;
use kemlock_federation::ports::VaultRepo;
use kemlock_federation::spaces::{PolicyState, SpaceMirror, SpaceRecord, SpaceSnapshot};
use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter};
use std::collections::BTreeSet;
use time::OffsetDateTime;
use uuid::Uuid;

/// Refuses (`Duplicate`) a new account under an id this server already names with no account to it:
/// a space's member, group, grant or key row, a federated personal vault, or the mark of an erased
/// account. Whoever registers chooses the id, and would take what goes with it.
pub(super) async fn refuse_named_id<C: ConnectionTrait>(
    db: &C,
    user: UserId,
) -> Result<(), StoreError> {
    let (owner_type, owner_id) = owner_parts(Owner::User(user));
    let named = members::Entity::find()
        .filter(members::Column::UserId.eq(user.0))
        .one(db)
        .await
        .store()?
        .is_some()
        || group_members::Entity::find()
            .filter(group_members::Column::UserId.eq(user.0))
            .one(db)
            .await
            .store()?
            .is_some()
        || collection_grants::Entity::find()
            .filter(collection_grants::Column::GranteeType.eq(collection_grants::GRANTEE_MEMBER))
            .filter(collection_grants::Column::GranteeId.eq(user.0))
            .one(db)
            .await
            .store()?
            .is_some()
        || collection_keys::Entity::find()
            .filter(collection_keys::Column::UserId.eq(user.0))
            .one(db)
            .await
            .store()?
            .is_some()
        || vault_federation::Entity::find_by_id((owner_type, owner_id))
            .one(db)
            .await
            .store()?
            .is_some()
        || erased_accounts::Entity::find_by_id(user.0)
            .one(db)
            .await
            .store()?
            .is_some();
    if named {
        return Err(StoreError::Duplicate);
    }
    Ok(())
}

/// The fingerprint of an account's bundle, when it is one.
fn fingerprint_of(public_bundle: &[u8]) -> Option<Vec<u8>> {
    Bundle::from_bytes(public_bundle)
        .ok()
        .map(|bundle| bundle.fingerprint().to_vec())
}

impl SqlStore {
    /// Whether `user` may act in `space` when the account held here is another server's copy.
    ///
    /// The member row and the copy are always stored: the chain arrives after the member
    /// records, and a copy that is only behind catches up without a new member record. The
    /// copy acts only if it follows that space's home, or the home of the person's own vault
    /// federated here, or its current bundle is the one the space has on record. The copy's
    /// `origin` is another server's word and does not count. No confirmation and no chain
    /// bundle means no.
    pub(crate) async fn copy_acts_in_space(
        &self,
        user: UserId,
        space: SpaceId,
    ) -> Result<bool, StoreError> {
        let Some(copy) = replicated_accounts::Entity::find_by_id(user.0)
            .one(self.writer())
            .await
            .store()?
        else {
            return Ok(true);
        };
        let me = self.origin();
        if copy.home == me.0 {
            return Ok(true);
        }
        if let Some(homed) = VaultRepo::get_vault(self, Owner::Space(space)).await?
            && copy.home == homed.home.0
        {
            return Ok(true);
        }
        let personal = VaultRepo::get_vault(self, Owner::User(user)).await?;
        if personal.is_some_and(|v| v.policy == Policy::Federated && v.home.0 == copy.home) {
            return Ok(true);
        }
        let Some(account) = UserRepo::by_id(self, user).await? else {
            return Ok(false);
        };
        let held = fingerprint_of(&account.public_bundle);
        if let Some((_, state)) = SpaceChainRepo::chain_state(self, space).await? {
            let on_record = state
                .members
                .get(user.0.as_bytes())
                .and_then(|m| m.bundle.as_ref())
                .map(|b| b.fingerprint().to_vec());
            return Ok(held.is_some() && held == on_record);
        }
        let Some(place) = members::Entity::find_by_id((space.0, user.0))
            .one(self.writer())
            .await
            .store()?
        else {
            return Ok(false);
        };
        Ok(held.is_some() && place.confirmed_fingerprint == held)
    }

    /// Notes for the admin, once, that a copy's place in a space is withheld.
    pub(crate) async fn note_place_withheld(&self, user: UserId) -> Result<(), StoreError> {
        note_once(
            self.writer(),
            "federation.member_keys_differ",
            user.0.to_string(),
        )
        .await
    }

    /// Whether `user` is an un-federated local account that a foreign home of `space` has no
    /// authority to enroll or grant access to.
    ///
    /// A local account (exists in `users` and is not a copy another server speaks for) is allowed in
    /// a foreign space's replicated records only when:
    /// - it is already a member of `space` locally (e.g. after a failover where this server was
    ///   previously the home of `space`), or
    /// - its personal vault is federated to the space's home server (cross-server membership).
    async fn is_unauthorized_local_target(
        &self,
        space: SpaceId,
        state: &SpaceState,
        user: UserId,
    ) -> Result<bool, StoreError> {
        if UserRepo::by_id(self, user).await?.is_none() {
            return Ok(false);
        }
        if self.is_foreign_copy(user).await? {
            return Ok(false);
        }
        if state.members.iter().any(|m| m.user == user) {
            return Ok(false);
        }
        let Some(space_fed) = VaultRepo::get_vault(self, Owner::Space(space)).await? else {
            return Ok(false);
        };
        if space_fed.home == self.origin() {
            return Ok(false);
        }
        let personal = VaultRepo::get_vault(self, Owner::User(user)).await?;
        let federated_to_home = personal.is_some_and(|v| {
            v.policy == Policy::Federated
                && (v.home == space_fed.home || v.replicas.contains(&space_fed.home))
        });
        Ok(!federated_to_home)
    }
}

impl SpaceMirror for SqlStore {
    async fn space_snapshot(&self, space: SpaceId) -> Result<Option<SpaceSnapshot>, StoreError> {
        let Some(mut state) = SpaceRepo::load(self, space).await? else {
            return Ok(None);
        };
        state.members.retain(|m| m.state == MemberState::Confirmed);
        let confirmed: BTreeSet<UserId> = state.members.iter().map(|m| m.user).collect();
        for group in &mut state.groups {
            group.members.retain(|u| confirmed.contains(u));
        }
        state.grants.retain(|g| match g.grantee {
            Grantee::Member(user) => confirmed.contains(&user),
            Grantee::Group(_) => true,
        });
        let mut key_copies = Vec::new();
        for member in &state.members {
            let copies = SpaceRepo::key_copies(self, space, member.user).await?;
            if !copies.is_empty() {
                key_copies.push((member.user, copies));
            }
        }
        let stored = PolicyRepo::space_policies(self, space).await?;
        let policies = stored.updated_at.map(|at| PolicyState {
            policies: stored.policies.clone(),
            updated_by: stored.updated_by,
            updated_at: Some(at),
        });
        let held = self.read_held(space).await?;
        Ok(Some(SpaceSnapshot {
            state,
            key_copies,
            policies,
            held,
        }))
    }

    async fn chain_records_after(
        &self,
        space: SpaceId,
        after: Option<u64>,
    ) -> Result<Vec<kemlock_federation::chain::ChainWire>, StoreError> {
        self.chain_wire_after(space, after).await
    }

    async fn apply_chain_record(
        &self,
        space: SpaceId,
        record: &kemlock_federation::chain::ChainWire,
    ) -> Result<(), StoreError> {
        self.keep_chain_wire(space, record).await
    }

    async fn chain_head_seq(&self, space: SpaceId) -> Result<Option<u64>, StoreError> {
        Ok(SpaceChainRepo::chain_head(self, space)
            .await?
            .map(|head| head.seq))
    }

    async fn ids_held_elsewhere(
        &self,
        space: SpaceId,
        collections: &[CollectionId],
        groups: &[GroupId],
    ) -> Result<bool, StoreError> {
        let mut holder = None;
        if !collections.is_empty() {
            let ids: Vec<Uuid> = collections.iter().map(|c| c.0).collect();
            holder = collections::Entity::find()
                .filter(collections::Column::Id.is_in(ids))
                .filter(collections::Column::SpaceId.ne(space.0))
                .one(self.writer())
                .await
                .store()?
                .map(|row| SpaceId(row.space_id));
        }
        if holder.is_none() && !groups.is_empty() {
            let ids: Vec<Uuid> = groups.iter().map(|g| g.0).collect();
            holder = groups::Entity::find()
                .filter(groups::Column::Id.is_in(ids))
                .filter(groups::Column::SpaceId.ne(space.0))
                .one(self.writer())
                .await
                .store()?
                .map(|row| SpaceId(row.space_id));
        }
        if let Some(held_by) = holder {
            // The record is dropped for good, and items of that collection with it: tell the admin.
            let noted = note_once(
                self.writer(),
                "federation.collection_id_taken",
                space.0.to_string(),
            )
            .await;
            if let Err(error) = noted {
                tracing::warn!(%error, "a taken collection id was not noted");
            }
            if let Some(homed) = VaultRepo::get_vault(self, Owner::Space(held_by)).await? {
                let noted = note_once(
                    self.writer(),
                    "federation.collection_id_held_by",
                    homed.home.0.to_string(),
                )
                .await;
                if let Err(error) = noted {
                    tracing::warn!(%error, "the server holding a taken collection id was not noted");
                }
            }
        }
        Ok(holder.is_some())
    }

    async fn apply_space_record(
        &self,
        space: SpaceId,
        record: &SpaceRecord,
    ) -> Result<(), StoreError> {
        let mut changes = SpaceChanges::new(space);
        match record {
            SpaceRecord::Space(row) => {
                changes.space = Some(row.clone());
                return if SpaceRepo::load(self, space).await?.is_some() {
                    self.write_changes(changes, false).await
                } else {
                    SpaceRepo::create(self, changes).await
                };
            }
            SpaceRecord::Held(items) => return self.replace_held(space, items).await,
            SpaceRecord::Policies(p) => {
                // A chained space's policies are the chain's: the home's own settings row, which no
                // chain record backs, is not what a replica enforces. They come from the chain.
                if self.space_has_chain(space).await? {
                    return self.project_policies_of(space).await.map(|_| ());
                }
                let by = p.updated_by.unwrap_or(UserId(Uuid::nil()));
                let at = p.updated_at.unwrap_or(OffsetDateTime::UNIX_EPOCH);
                return PolicyRepo::put_space_policies(self, space, &p.policies, by, at).await;
            }
            _ => {}
        }
        let Some(state) = SpaceRepo::load(self, space).await? else {
            tracing::warn!(%space, "a space record arrived before its space: ignored");
            return Ok(());
        };
        match record {
            SpaceRecord::Member(m) => {
                if self
                    .is_unauthorized_local_target(space, &state, m.user)
                    .await?
                {
                    tracing::warn!(%space, user = %m.user, "rejected federated space member targeting an un-federated local account");
                    return Ok(());
                }
                changes.members.push(m.clone());
            }
            SpaceRecord::MemberGone(user) => changes.members_removed.push(*user),
            SpaceRecord::Group(g) => {
                let mut group = g.clone();
                let mut kept = BTreeSet::new();
                for u in group.members {
                    if self.is_unauthorized_local_target(space, &state, u).await? {
                        tracing::warn!(%space, user = %u, "dropped un-federated local account from federated space group");
                    } else {
                        kept.insert(u);
                    }
                }
                group.members = kept;
                changes.groups.push(group);
            }
            SpaceRecord::GroupGone(g) => changes.groups_removed.push(*g),
            SpaceRecord::Collection { collection, grants } => {
                let mut filtered = Vec::with_capacity(grants.len());
                for grant in grants {
                    if let Grantee::Member(u) = grant.grantee
                        && self.is_unauthorized_local_target(space, &state, u).await?
                    {
                        tracing::warn!(%space, user = %u, "dropped federated collection grant targeting an un-federated local account");
                        continue;
                    }
                    filtered.push(*grant);
                }
                for old in state
                    .grants
                    .iter()
                    .filter(|g| g.collection == collection.id)
                {
                    if !filtered.iter().any(|g| g.grantee == old.grantee) {
                        changes.grants_removed.push((collection.id, old.grantee));
                    }
                }
                changes.collections.push(collection.clone());
                changes.grants.extend(filtered);
            }
            SpaceRecord::CollectionGone(c) => changes.collections_removed.push(*c),
            SpaceRecord::Keys { user, copies } => {
                if self
                    .is_unauthorized_local_target(space, &state, *user)
                    .await?
                {
                    tracing::warn!(%space, %user, "rejected federated space key copies targeting an un-federated local account");
                    return Ok(());
                }
                for old in SpaceRepo::key_copies(self, space, *user).await? {
                    if !copies.iter().any(|c| c.collection == old.collection) {
                        changes.key_copies_removed.push((old.collection, *user));
                    }
                }
                changes.key_copies.extend(copies.iter().cloned());
            }
            SpaceRecord::KeysGone(user) => {
                for old in SpaceRepo::key_copies(self, space, *user).await? {
                    changes.key_copies_removed.push((old.collection, *user));
                }
            }
            SpaceRecord::Space(_) | SpaceRecord::Policies(_) | SpaceRecord::Held(_) => {}
        }
        let member = match record {
            SpaceRecord::Member(m) => Some(m.user),
            _ => None,
        };
        self.write_changes(changes, false).await?;
        if let Some(user) = member
            && !self.copy_acts_in_space(user, space).await?
        {
            tracing::warn!(%space, %user, "a copied account's place in the space is withheld");
            self.note_place_withheld(user).await?;
        }
        Ok(())
    }

    async fn reapply_taken_space_records(&self) -> Result<(), StoreError> {
        SqlStore::reapply_taken_space_records(self).await
    }
}

impl SqlStore {
    /// Applies again the latest collection, group and key records of spaces whose records were
    /// left out because an id was taken. The refused records are still in `home_records`.
    pub async fn reapply_taken_space_records(&self) -> Result<(), StoreError> {
        use crate::tables::events;
        use kemlock_federation::ports::{HomeStatus, VaultRepo};
        use kemlock_federation::spaces::{KIND_COLLECTION, KIND_GROUP, KIND_KEYS};

        let noted = events::Entity::find()
            .filter(events::Column::Action.eq("federation.collection_id_taken"))
            .all(self.reader())
            .await
            .store()?;
        for event in noted {
            let Some(target) = event.target else {
                continue;
            };
            let Ok(id) = Uuid::parse_str(&target) else {
                continue;
            };
            let space = SpaceId(id);
            if SpaceRepo::load(self, space).await?.is_none() {
                continue;
            }
            let records = VaultRepo::home_records(self, Owner::Space(space), 0, u32::MAX).await?;
            for stored in records {
                if stored.status != HomeStatus::Applied {
                    continue;
                }
                if !matches!(
                    stored.record.kind.as_str(),
                    KIND_COLLECTION | KIND_GROUP | KIND_KEYS
                ) {
                    continue;
                }
                let Ok(Some(record)) =
                    SpaceRecord::from_record(space, &stored.record.kind, &stored.record.payload)
                else {
                    continue;
                };
                let (collections, groups) = match &record {
                    SpaceRecord::Collection { collection, .. } => (vec![collection.id], Vec::new()),
                    SpaceRecord::CollectionGone(id) => (vec![*id], Vec::new()),
                    SpaceRecord::Group(group) => (Vec::new(), vec![group.id]),
                    SpaceRecord::GroupGone(id) => (Vec::new(), vec![*id]),
                    SpaceRecord::Keys { copies, .. } => {
                        (copies.iter().map(|c| c.collection).collect(), Vec::new())
                    }
                    _ => (Vec::new(), Vec::new()),
                };
                if SpaceMirror::ids_held_elsewhere(self, space, &collections, &groups).await? {
                    continue;
                }
                if let Err(error) = SpaceMirror::apply_space_record(self, space, &record).await {
                    tracing::warn!(%error, %space, "a space record left out for a taken id could not be applied again");
                }
            }
        }
        Ok(())
    }
}

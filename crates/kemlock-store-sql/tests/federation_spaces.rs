//! A space's roles, keys and policies as home records, on SQL: the snapshot a home reads, and what
//! a replica's store holds after it applies the records.

mod common;

use common::{draft, memory, put};
use kemlock_app::admin::{AdminEventRepo, EventFilter};
use kemlock_app::policies::PolicyRepo;
use kemlock_app::ports::{ServerInfo, StoreError, UserRepo};
use kemlock_app::spaces::{SpaceChanges, SpaceRepo};
use kemlock_domain::policies::SpacePolicies;
use kemlock_domain::spaces::{
    Collection, CollectionGrant, CollectionId, CollectionPermission, CustomPermissions, Grantee,
    Group, GroupId, KeyCopy, Member, MemberState, Space, SpaceRole,
};
use kemlock_domain::{ItemId, ServerId, SpaceId, UserId};
use kemlock_federation::extra::{FedAdminRepo, OfferWrite, StoredOffer};
use kemlock_federation::home::VaultFederation;
use kemlock_federation::message::OfferState;
use kemlock_federation::ports::VaultRepo;
use kemlock_federation::spaces::{SpaceMirror, SpaceRecord, SpaceSnapshot};
use kemlock_store_sql::SqlStore;
use time::OffsetDateTime;
use time::macros::datetime;

const AT: OffsetDateTime = datetime!(2026-06-01 12:00:00 UTC);

fn member(space: SpaceId, user: UserId, role: SpaceRole, state: MemberState) -> Member {
    let confirmed = state == MemberState::Confirmed;
    Member {
        space,
        user,
        role,
        custom: CustomPermissions::NONE,
        state,
        invited_by: user,
        invited_at: AT,
        accepted_at: Some(AT),
        sealed_space_key: confirmed.then(|| vec![5; 64]),
        sealed_by: None,
        key_version: confirmed.then_some(1),
        confirmation: None,
        revoked_at: None,
    }
}

/// The records the home would publish for a snapshot, each carried through its payload.
fn records(space: SpaceId, snap: &SpaceSnapshot) -> Vec<SpaceRecord> {
    let mut out = vec![SpaceRecord::Space(snap.state.space.clone())];
    out.extend(snap.state.members.iter().cloned().map(SpaceRecord::Member));
    out.extend(snap.state.groups.iter().cloned().map(SpaceRecord::Group));
    for c in &snap.state.collections {
        out.push(SpaceRecord::Collection {
            collection: c.clone(),
            grants: snap
                .state
                .grants
                .iter()
                .filter(|g| g.collection == c.id)
                .copied()
                .collect(),
        });
    }
    for (user, copies) in &snap.key_copies {
        out.push(SpaceRecord::Keys {
            user: *user,
            copies: copies.clone(),
        });
    }
    if let Some(p) = &snap.policies {
        out.push(SpaceRecord::Policies(p.clone()));
    }
    out.into_iter()
        .map(|r| {
            SpaceRecord::from_record(space, r.kind(), &r.payload(space))
                .expect("a payload")
                .expect("a space kind")
        })
        .collect()
}

#[tokio::test]
async fn a_space_travels_between_two_stores_as_records() {
    let home = memory().await;
    let replica = memory().await;
    let space = SpaceId::random();
    let owner = UserId::random();
    let invited = UserId::random();
    let collection = Collection {
        id: CollectionId::random(),
        space,
        parent: None,
        name: vec![2; 40],
        key_version: 1,
        stale_since: None,
        created_at: AT,
    };
    let group = Group {
        id: GroupId::random(),
        space,
        name: vec![3; 40],
        members: [owner, invited].into_iter().collect(),
        created_at: AT,
    };
    SpaceRepo::create(
        &home,
        SpaceChanges {
            space: Some(Space {
                id: space,
                name: vec![1; 40],
                key_version: 1,
                keys_pending_since: None,
                created_at: AT,
                updated_at: AT,
            }),
            members: vec![
                member(space, owner, SpaceRole::Owner, MemberState::Confirmed),
                member(space, invited, SpaceRole::Member, MemberState::Invited),
            ],
            groups: vec![group],
            collections: vec![collection.clone()],
            grants: vec![
                CollectionGrant {
                    collection: collection.id,
                    grantee: Grantee::Member(owner),
                    permission: CollectionPermission::Manage,
                },
                CollectionGrant {
                    collection: collection.id,
                    grantee: Grantee::Member(invited),
                    permission: CollectionPermission::View,
                },
            ],
            key_copies: vec![KeyCopy {
                collection: collection.id,
                user: owner,
                key_version: 1,
                sealed: vec![9; 80],
                sealed_by: None,
            }],
            ..SpaceChanges::new(space)
        },
    )
    .await
    .expect("a space");
    PolicyRepo::put_space_policies(
        &home,
        space,
        &SpacePolicies {
            require_sso: true,
            ..SpacePolicies::default()
        },
        owner,
        AT,
    )
    .await
    .expect("policies");

    // The snapshot holds the confirmed member only, with what was sealed to them.
    let snap = SpaceMirror::space_snapshot(&home, space)
        .await
        .expect("a snapshot")
        .expect("the space");
    assert_eq!(snap.state.members.len(), 1);
    assert_eq!(snap.state.members[0].user, owner);
    assert_eq!(
        snap.state.groups[0].members.len(),
        1,
        "the invited one is not published"
    );
    assert_eq!(snap.state.grants.len(), 1);
    assert_eq!(snap.key_copies.len(), 1);
    assert_eq!(snap.key_copies[0].1.len(), 1);
    assert!(
        snap.policies
            .as_ref()
            .is_some_and(|p| p.policies.require_sso)
    );
    assert_eq!(
        SpaceMirror::space_snapshot(&home, SpaceId::random())
            .await
            .expect("no error"),
        None
    );

    // The replica applies the records in order, and then holds the same space.
    for record in records(space, &snap) {
        SpaceMirror::apply_space_record(&replica, space, &record)
            .await
            .expect("applied");
    }
    let held = SpaceMirror::space_snapshot(&replica, space)
        .await
        .expect("a snapshot")
        .expect("the space");
    assert_eq!(held.state.space, snap.state.space);
    assert_eq!(held.state.members, snap.state.members);
    assert_eq!(held.state.groups, snap.state.groups);
    assert_eq!(held.state.collections, snap.state.collections);
    assert_eq!(held.state.grants, snap.state.grants);
    assert_eq!(held.key_copies, snap.key_copies);
    assert_eq!(
        held.policies.as_ref().map(|p| p.policies.clone()),
        snap.policies.as_ref().map(|p| p.policies.clone())
    );

    // A grant that went away at the home goes at the replica; a role change replaces the row.
    let mut promoted = snap.state.members[0].clone();
    promoted.role = SpaceRole::Admin;
    let c = snap.state.collections[0].clone();
    for record in [
        SpaceRecord::Member(promoted),
        SpaceRecord::Collection {
            collection: c,
            grants: Vec::new(),
        },
    ] {
        SpaceMirror::apply_space_record(&replica, space, &record)
            .await
            .expect("applied");
    }
    let held = SpaceMirror::space_snapshot(&replica, space)
        .await
        .expect("a snapshot")
        .expect("the space");
    assert_eq!(held.state.members[0].role, SpaceRole::Admin);
    assert!(held.state.grants.is_empty());

    // A member who is gone takes their seat, grants and keys with them.
    SpaceMirror::apply_space_record(&replica, space, &SpaceRecord::MemberGone(owner))
        .await
        .expect("applied");
    SpaceMirror::apply_space_record(&replica, space, &SpaceRecord::KeysGone(owner))
        .await
        .expect("applied");
    let held = SpaceMirror::space_snapshot(&replica, space)
        .await
        .expect("a snapshot")
        .expect("the space");
    assert!(held.state.members.is_empty());
    assert!(held.key_copies.is_empty());
}

#[tokio::test]
async fn a_record_that_comes_before_its_space_is_ignored() {
    let replica = memory().await;
    let space = SpaceId::random();
    let user = UserId::random();
    SpaceMirror::apply_space_record(
        &replica,
        space,
        &SpaceRecord::Member(member(
            space,
            user,
            SpaceRole::Owner,
            MemberState::Confirmed,
        )),
    )
    .await
    .expect("ignored, not an error");
    assert_eq!(
        SpaceMirror::space_snapshot(&replica, space)
            .await
            .expect("no error"),
        None
    );
}

#[tokio::test]
async fn the_held_items_of_a_space_travel_as_a_set_the_replica_replaces() {
    let home = memory().await;
    let replica = memory().await;
    let space = SpaceId::random();
    let owner = UserId::random();
    SpaceRepo::create(
        &home,
        SpaceChanges {
            space: Some(Space {
                id: space,
                name: vec![1; 40],
                key_version: 1,
                keys_pending_since: None,
                created_at: AT,
                updated_at: AT,
            }),
            members: vec![member(
                space,
                owner,
                SpaceRole::Owner,
                MemberState::Confirmed,
            )],
            ..SpaceChanges::new(space)
        },
    )
    .await
    .expect("a space");
    let mut items = [ItemId::random(), ItemId::random(), ItemId::random()];
    items.sort();
    // The home and the replica both hold the space's items (the replica pulls them before the
    // home records); only a space's own items can be held.
    for item in items {
        for store in [&home, &replica] {
            put(
                store,
                draft(item, kemlock_domain::Owner::Space(space), None, 1),
            )
            .await;
        }
    }

    // The home's snapshot says which items its key replacement left held.
    let none = SpaceMirror::space_snapshot(&home, space)
        .await
        .expect("a snapshot")
        .expect("the space");
    assert!(none.held.is_empty());
    home.hold_items(space, &[items[1], items[0]])
        .await
        .expect("held");
    let snap = SpaceMirror::space_snapshot(&home, space)
        .await
        .expect("a snapshot")
        .expect("the space");
    assert_eq!(snap.held, vec![items[0], items[1]]);

    // The replica keeps the same held state once it applies the record the home would publish,
    // so it doesn't serve those items as live.
    let record = SpaceRecord::from_record(
        space,
        SpaceRecord::Held(snap.held.clone()).kind(),
        &SpaceRecord::Held(snap.held.clone()).payload(space),
    )
    .expect("a payload")
    .expect("a space kind");
    SpaceMirror::apply_space_record(&replica, space, &record)
        .await
        .expect("applied");
    assert_eq!(
        replica.held_items(space).await.expect("held"),
        vec![items[0], items[1]]
    );

    // A later record is the set as it is then: one item released, another held, and finally none.
    SpaceMirror::apply_space_record(
        &replica,
        space,
        &SpaceRecord::Held(vec![items[1], items[2]]),
    )
    .await
    .expect("applied");
    assert_eq!(
        replica.held_items(space).await.expect("held"),
        vec![items[1], items[2]]
    );
    SpaceMirror::apply_space_record(&replica, space, &SpaceRecord::Held(Vec::new()))
        .await
        .expect("applied");
    assert!(replica.held_items(space).await.expect("held").is_empty());
}

#[tokio::test]
async fn a_collection_or_group_of_another_space_is_reported_before_a_record_names_it() {
    let store = memory().await;
    let mine = SpaceId::random();
    let theirs = SpaceId::random();
    let owner = UserId::random();
    let space = |id: SpaceId| Space {
        id,
        name: vec![1; 40],
        key_version: 1,
        keys_pending_since: None,
        created_at: AT,
        updated_at: AT,
    };
    let collection = Collection {
        id: CollectionId::random(),
        space: theirs,
        parent: None,
        name: vec![2; 40],
        key_version: 1,
        stale_since: None,
        created_at: AT,
    };
    let group = Group {
        id: GroupId::random(),
        space: theirs,
        name: vec![3; 40],
        members: [owner].into_iter().collect(),
        created_at: AT,
    };
    for (id, collections, groups) in [
        (mine, Vec::new(), Vec::new()),
        (theirs, vec![collection.clone()], vec![group.clone()]),
    ] {
        SpaceRepo::create(
            &store,
            SpaceChanges {
                space: Some(space(id)),
                members: vec![member(id, owner, SpaceRole::Owner, MemberState::Confirmed)],
                groups,
                collections,
                ..SpaceChanges::new(id)
            },
        )
        .await
        .expect("a space");
    }

    // The other space's ids are taken, whichever kind a record names them as.
    assert_eq!(
        store.ids_held_elsewhere(mine, &[collection.id], &[]).await,
        Ok(true)
    );
    assert_eq!(
        store.ids_held_elsewhere(mine, &[], &[group.id]).await,
        Ok(true)
    );
    // Its own ids and ids nobody has are fine.
    assert_eq!(
        store
            .ids_held_elsewhere(theirs, &[collection.id], &[group.id])
            .await,
        Ok(false)
    );
    assert_eq!(
        store
            .ids_held_elsewhere(mine, &[CollectionId::random()], &[GroupId::random()])
            .await,
        Ok(false)
    );
    // The admin is told of the clash once for the space whose record is left out.
    let filter = EventFilter {
        action: Some("federation.collection_id_taken".to_owned()),
        target: Some(mine.0.to_string()),
        ..EventFilter::default()
    };
    let notes = AdminEventRepo::query_events(&store, &filter, None, 10)
        .await
        .expect("events");
    assert_eq!(notes.events.len(), 1);
}

/// A collection record left out because another space held its id is applied again once that
/// space is gone.
#[tokio::test]
async fn a_collection_left_out_for_a_taken_id_appears_when_the_other_space_goes() {
    use kemlock_app::spaces::SpaceRemoval;
    use kemlock_federation::home::HomeRecord;
    use kemlock_federation::ports::{HomeStatus, StoredHomeRecord};
    use kemlock_federation::spaces::encode_collection;

    let store = memory().await;
    let me = ServerInfo::server_id(&store);
    let (mine, theirs) = (SpaceId::random(), SpaceId::random());
    let owner = UserId::random();
    let home = ServerId::random();
    let space = |id: SpaceId| Space {
        id,
        name: vec![1; 40],
        key_version: 1,
        keys_pending_since: None,
        created_at: AT,
        updated_at: AT,
    };
    let collection = Collection {
        id: CollectionId::random(),
        space: theirs,
        parent: None,
        name: vec![2; 40],
        key_version: 1,
        stale_since: None,
        created_at: AT,
    };
    for id in [mine, theirs] {
        SpaceRepo::create(
            &store,
            SpaceChanges {
                space: Some(space(id)),
                members: vec![member(id, owner, SpaceRole::Owner, MemberState::Confirmed)],
                collections: if id == theirs {
                    vec![collection.clone()]
                } else {
                    Vec::new()
                },
                ..SpaceChanges::new(id)
            },
        )
        .await
        .expect("a space");
    }
    store
        .put_vault(&VaultFederation::federated(
            kemlock_domain::Owner::Space(mine),
            home,
            vec![me],
        ))
        .await
        .expect("federated");
    store
        .put_vault(&VaultFederation::federated(
            kemlock_domain::Owner::Space(theirs),
            me,
            vec![home],
        ))
        .await
        .expect("federated");
    let mut wanted = collection.clone();
    wanted.space = mine;
    store
        .put_home_record(&StoredHomeRecord {
            signed: vec![1; 8],
            record: HomeRecord {
                vault: kemlock_domain::Owner::Space(mine),
                index: 1,
                epoch: 1,
                kind: "space-collection".to_owned(),
                payload: encode_collection(&wanted, &[]),
                signer: home,
            },
            status: HomeStatus::Applied,
        })
        .await
        .expect("record");
    assert_eq!(
        store.ids_held_elsewhere(mine, &[collection.id], &[]).await,
        Ok(true)
    );
    store
        .remove_space(theirs, Some(owner))
        .await
        .expect("removed");
    store
        .reapply_taken_space_records()
        .await
        .expect("reapplied");
    let held = SpaceRepo::load(&store, mine)
        .await
        .expect("load")
        .expect("the space");
    assert!(held.collections.iter().any(|c| c.id == collection.id));
}

#[tokio::test]
async fn a_held_record_only_touches_the_items_of_its_own_space() {
    let replica = memory().await;
    let (mine, theirs) = (SpaceId::random(), SpaceId::random());
    let (own_item, their_item) = (ItemId::random(), ItemId::random());
    put(
        &replica,
        draft(own_item, kemlock_domain::Owner::Space(mine), None, 1),
    )
    .await;
    put(
        &replica,
        draft(their_item, kemlock_domain::Owner::Space(theirs), None, 1),
    )
    .await;
    // The other space's home holds its item.
    SpaceMirror::apply_space_record(&replica, theirs, &SpaceRecord::Held(vec![their_item]))
        .await
        .expect("held");

    // This space's home names both, and an id nobody has: only its own item is held, and the
    // other space's hold stays.
    SpaceMirror::apply_space_record(
        &replica,
        mine,
        &SpaceRecord::Held(vec![own_item, their_item, ItemId::random()]),
    )
    .await
    .expect("applied");
    assert_eq!(
        replica.held_items(mine).await.expect("held"),
        vec![own_item]
    );
    assert_eq!(
        replica.held_items(theirs).await.expect("held"),
        vec![their_item]
    );
    // And an empty set from this space doesn't release the other's item.
    SpaceMirror::apply_space_record(&replica, mine, &SpaceRecord::Held(Vec::new()))
        .await
        .expect("applied");
    assert_eq!(
        replica.held_items(theirs).await.expect("held"),
        vec![their_item]
    );
}

#[tokio::test]
async fn a_member_taken_out_signs_only_where_they_could_edit_and_only_before_they_left() {
    use kemlock_domain::Owner;
    use kemlock_federation::extra::{MemberStore, WRITE_SKEW_SECS};
    let store = memory().await;
    let space = SpaceId::random();
    let owner = UserId::random();
    let gone = UserId::random();
    let collection = |id: CollectionId| Collection {
        id,
        space,
        parent: None,
        name: vec![2; 40],
        key_version: 1,
        stale_since: None,
        created_at: AT,
    };
    let (editable, read_only, unshared) = (
        CollectionId::random(),
        CollectionId::random(),
        CollectionId::random(),
    );
    let mut revoked = member(space, gone, SpaceRole::Member, MemberState::Revoked);
    revoked.revoked_at = Some(AT);
    let grant = |collection, user, permission| CollectionGrant {
        collection,
        grantee: Grantee::Member(user),
        permission,
    };
    SpaceRepo::create(
        &store,
        SpaceChanges {
            space: Some(Space {
                id: space,
                name: vec![1; 40],
                key_version: 1,
                keys_pending_since: None,
                created_at: AT,
                updated_at: AT,
            }),
            members: vec![
                member(space, owner, SpaceRole::Owner, MemberState::Confirmed),
                revoked,
            ],
            collections: vec![
                collection(editable),
                collection(read_only),
                collection(unshared),
            ],
            grants: vec![
                grant(editable, owner, CollectionPermission::Manage),
                grant(editable, gone, CollectionPermission::Edit),
                grant(read_only, owner, CollectionPermission::Manage),
                grant(read_only, gone, CollectionPermission::View),
                grant(unshared, owner, CollectionPermission::Manage),
            ],
            ..SpaceChanges::new(space)
        },
    )
    .await
    .expect("a space");
    let vault = Owner::Space(space);
    let left = u64::try_from(AT.unix_timestamp()).expect("a time");
    let may = |user, collection, made| {
        let store = &store;
        async move {
            store
                .writer_may_edit(vault, user, collection, made)
                .await
                .expect("a read")
        }
    };

    // Before they left, where they held edit.
    assert_eq!(may(gone, editable, left - 1_000).await, Some(true));
    assert_eq!(
        may(gone, editable, left + WRITE_SKEW_SECS).await,
        Some(true)
    );
    // After they left, not.
    assert_eq!(
        may(gone, editable, left + WRITE_SKEW_SECS + 1).await,
        Some(false)
    );
    // Never where they could only read, or had no grant.
    assert_eq!(may(gone, read_only, left - 1_000).await, Some(false));
    assert_eq!(may(gone, unshared, left - 1_000).await, Some(false));
    // A confirmed member is judged by their grants alone.
    assert_eq!(may(owner, unshared, left + 1_000_000).await, Some(true));
    // A collection the server doesn't hold is a reason to wait.
    assert_eq!(may(gone, CollectionId::random(), left).await, None);
}

#[tokio::test]
async fn a_collection_is_this_spaces_another_spaces_or_not_known_yet() {
    use kemlock_domain::Owner;
    use kemlock_federation::extra::MemberStore;
    let store = memory().await;
    let owner = UserId::random();
    let make = |space: SpaceId, collection: CollectionId| SpaceChanges {
        space: Some(Space {
            id: space,
            name: vec![1; 40],
            key_version: 1,
            keys_pending_since: None,
            created_at: AT,
            updated_at: AT,
        }),
        members: vec![member(
            space,
            owner,
            SpaceRole::Owner,
            MemberState::Confirmed,
        )],
        collections: vec![Collection {
            id: collection,
            space,
            parent: None,
            name: vec![2; 40],
            key_version: 1,
            stale_since: None,
            created_at: AT,
        }],
        ..SpaceChanges::new(space)
    };
    let (mine, theirs) = (SpaceId::random(), SpaceId::random());
    let (my_collection, their_collection) = (CollectionId::random(), CollectionId::random());
    SpaceRepo::create(&store, make(mine, my_collection))
        .await
        .expect("a space");
    SpaceRepo::create(&store, make(theirs, their_collection))
        .await
        .expect("another space");

    let ask = |collection| store.space_has_collection(Owner::Space(mine), collection);
    assert_eq!(ask(my_collection).await, Ok(Some(true)));
    assert_eq!(ask(their_collection).await, Ok(Some(false)));
    assert_eq!(ask(CollectionId::random()).await, Ok(None));
    // A space this server doesn't hold knows nothing yet; a personal vault has no collections.
    assert_eq!(
        store
            .space_has_collection(Owner::Space(SpaceId::random()), my_collection)
            .await,
        Ok(None)
    );
    assert_eq!(
        store
            .space_has_collection(Owner::User(owner), my_collection)
            .await,
        Ok(Some(false))
    );
}

/// An offer waits for the admin. A space made here under its id in the meantime keeps the id to
/// itself: accepting the offer would pour the other server's space into that one.
#[tokio::test]
async fn an_offered_space_is_not_accepted_over_one_made_here_since() {
    use kemlock_domain::Owner;
    let store = memory().await;
    let me = ServerInfo::server_id(&store);
    let home = ServerId::random();
    let space = SpaceId::random();
    let vault = Owner::Space(space);
    let offer = StoredOffer {
        vault,
        home,
        epoch: 1,
        replicas: vec![me],
        state: OfferState::Pending,
        received_at: 1,
    };
    store.put_offer(&offer).await.expect("an offer");
    let owner = UserId::random();
    SpaceRepo::create(
        &store,
        SpaceChanges {
            space: Some(Space {
                id: space,
                name: vec![1; 40],
                key_version: 1,
                keys_pending_since: None,
                created_at: AT,
                updated_at: AT,
            }),
            members: vec![member(
                space,
                owner,
                SpaceRole::Owner,
                MemberState::Confirmed,
            )],
            ..SpaceChanges::new(space)
        },
    )
    .await
    .expect("a space");

    let accepted = StoredOffer {
        state: OfferState::Accepted,
        ..offer.clone()
    };
    let settings = VaultFederation::federated(vault, home, vec![me]);
    assert_eq!(
        store
            .accept_stored_offer(&offer, &accepted, &settings)
            .await,
        Ok(OfferWrite::HeldHere)
    );
    assert_eq!(store.get_vault(vault).await, Ok(None));
}

/// A replica holds a member's rows before, or without, the account they name. Registration lets
/// the client choose the id, and no account made here takes one that is already named.
#[tokio::test]
async fn no_new_account_takes_the_id_of_a_member_without_one() {
    let store = memory().await;
    let (space, user) = (SpaceId::random(), UserId::random());
    SpaceRepo::create(
        &store,
        SpaceChanges {
            space: Some(Space {
                id: space,
                name: vec![1; 40],
                key_version: 1,
                keys_pending_since: None,
                created_at: AT,
                updated_at: AT,
            }),
            members: vec![member(
                space,
                user,
                SpaceRole::Owner,
                MemberState::Confirmed,
            )],
            ..SpaceChanges::new(space)
        },
    )
    .await
    .expect("a space");

    let mut taken = common::user(&common::unique_email("named"));
    taken.id = user;
    assert_eq!(
        UserRepo::insert(&store, &taken).await,
        Err(StoreError::Duplicate)
    );
    taken.id = UserId::random();
    UserRepo::insert(&store, &taken).await.expect("account");
}

/// A change is signed for the collection it names. One from a server that isn't the space's home
/// moves no item out of a collection its writer may only view: the home asked that of its own.
#[tokio::test]
async fn a_replicated_change_moves_no_item_out_of_a_collection_its_writer_may_not_edit() {
    use kemlock_domain::{Owner, Revision, VersionVector, WriteSignature};
    use kemlock_federation::change::ChangeRecord;
    use kemlock_federation::ports::{ApplyOutcome, ReplicaStore};

    let other = memory().await;
    let store = memory().await;
    let (space, writer, item) = (SpaceId::random(), UserId::random(), ItemId::random());
    let vault = Owner::Space(space);
    let (viewed, edited) = (CollectionId::random(), CollectionId::random());
    let collection = |id| Collection {
        id,
        space,
        parent: None,
        name: vec![2; 40],
        key_version: 1,
        stale_since: None,
        created_at: AT,
    };
    let grant = |id, permission| CollectionGrant {
        collection: id,
        grantee: Grantee::Member(writer),
        permission,
    };
    SpaceRepo::create(
        &store,
        SpaceChanges {
            space: Some(Space {
                id: space,
                name: vec![1; 40],
                key_version: 1,
                keys_pending_since: None,
                created_at: AT,
                updated_at: AT,
            }),
            members: vec![
                member(
                    space,
                    UserId::random(),
                    SpaceRole::Owner,
                    MemberState::Confirmed,
                ),
                member(space, writer, SpaceRole::Member, MemberState::Confirmed),
            ],
            collections: vec![collection(viewed), collection(edited)],
            grants: vec![
                grant(viewed, CollectionPermission::View),
                grant(edited, CollectionPermission::Edit),
            ],
            ..SpaceChanges::new(space)
        },
    )
    .await
    .expect("a space");

    let newest = async || {
        let mut page = ReplicaStore::export_since(&other, vault, &VersionVector::new(), 10)
            .await
            .expect("export");
        let entry = page.entries.remove(0);
        ChangeRecord::from_item(&entry.item, entry.lineage)
    };
    put(&other, draft(item, vault, None, 1)).await;
    let first = newest().await.in_collection(Some(viewed));
    assert_eq!(
        ReplicaStore::apply(&store, &first, b"signature").await,
        Ok(ApplyOutcome::Applied)
    );
    put(&other, draft(item, vault, Some(1), 2)).await;
    let mut moved = newest().await.in_collection(Some(edited));
    assert_eq!(moved.revision, Revision(2));
    moved.write = Some(WriteSignature {
        writer,
        key_version: 1,
        signature: vec![7; 3373],
    });
    assert_eq!(
        ReplicaStore::apply(&store, &moved, b"signature").await,
        Ok(ApplyOutcome::Refused)
    );
    let filter = EventFilter {
        action: Some("federation.servers_left_apart".to_owned()),
        target: Some(space.0.to_string()),
        ..EventFilter::default()
    };
    let notes = AdminEventRepo::query_events(&store, &filter, None, 10)
        .await
        .expect("events");
    assert_eq!(notes.events.len(), 1);
    assert_eq!(
        ReplicaStore::apply(&store, &moved, b"signature").await,
        Ok(ApplyOutcome::Refused)
    );
    let notes = AdminEventRepo::query_events(&store, &filter, None, 10)
        .await
        .expect("events");
    assert_eq!(notes.events.len(), 1);

    // The same change, accepted by the vault's home, has been asked there.
    let home = ServerInfo::server_id(&other);
    let settings = VaultFederation::federated(vault, home, vec![ServerInfo::server_id(&store)]);
    store.put_vault(&settings).await.expect("federated");
    assert_eq!(
        ReplicaStore::apply(&store, &moved, b"signature").await,
        Ok(ApplyOutcome::Applied)
    );
}

/// Any server whose space this one accepted can be first to make the copy of an account, under
/// keys of its own. The row is stored, and the copy acts only under the keys the space has on
/// record, whichever of the two arrives first.
#[tokio::test]
async fn a_copy_made_by_another_server_takes_no_place_under_keys_the_space_did_not_confirm() {
    use kemlock_crypto::{bundle::Bundle, kx1, sig1};
    use kemlock_domain::Owner;
    use kemlock_domain::spaces::Confirmation;
    use kemlock_federation::extra::MemberStore;
    use kemlock_federation::members::MemberAccount;

    let store = memory().await;
    let me = ServerInfo::server_id(&store);
    let (home, other) = (ServerId::random(), ServerId::random());
    let (space, owner, user) = (SpaceId::random(), UserId::random(), UserId::random());
    let bundle = |n: u8, version: u32| Bundle {
        account_id: *user.as_bytes(),
        key_version: version,
        kx1_public: kx1::PublicKey::from_bytes(&[n; 1600]).expect("length"),
        sig_public: sig1::PublicKey::from_bytes(&[n; 1984])
            .expect("length")
            .into(),
    };
    SpaceRepo::create(
        &store,
        SpaceChanges {
            space: Some(Space {
                id: space,
                name: vec![1; 40],
                key_version: 1,
                keys_pending_since: None,
                created_at: AT,
                updated_at: AT,
            }),
            members: vec![member(
                space,
                owner,
                SpaceRole::Owner,
                MemberState::Confirmed,
            )],
            ..SpaceChanges::new(space)
        },
    )
    .await
    .expect("a space");
    let settings = VaultFederation::federated(Owner::Space(space), home, vec![me]);
    store.put_vault(&settings).await.expect("federated");

    let template = common::user(&common::unique_email("planted"));
    let account = |n: u8, version: u32| MemberAccount {
        id: user,
        email: template.email.as_str().to_owned(),
        name: None,
        kdf: template.kdf.clone(),
        wrapped_root_key: template.wrapped_root_key.clone(),
        public_bundle: bundle(n, version).to_bytes(),
        bundle_signature: template.bundle_signature.clone(),
        sealed_private_keys: template.sealed_private_keys.clone(),
        key_version: version,
        created_at: AT.unix_timestamp(),
        updated_at: AT.unix_timestamp(),
        past_bundles: Vec::new(),
        home: None,
        devices: Vec::new(),
    };
    let confirmed = |keys: u8| {
        let mut row = member(space, user, SpaceRole::Member, MemberState::Confirmed);
        row.confirmation = Some(Confirmation {
            by: owner,
            at: AT,
            fingerprint: bundle(keys, 1).fingerprint().to_vec(),
            member_key_version: 1,
            statement: vec![3; 16],
            signature: vec![4; 16],
        });
        SpaceRecord::Member(row)
    };
    async fn acts(store: &SqlStore, space: SpaceId, user: UserId) -> Result<bool, StoreError> {
        SpaceRepo::copy_acts_in(store, space, user).await
    }
    async fn stored(store: &SqlStore, space: SpaceId, user: UserId) -> bool {
        SpaceRepo::load(store, space)
            .await
            .expect("load")
            .expect("the space")
            .members
            .iter()
            .any(|m| m.user == user && m.state == MemberState::Confirmed)
    }

    // The copy first, then the member: other keys, no place.
    store
        .apply_member_account(Owner::Space(space), other, &account(2, 1))
        .await
        .expect("the copy");
    store
        .apply_space_record(space, &confirmed(1))
        .await
        .expect("applied");
    assert!(
        stored(&store, space, user).await,
        "the member row is stored"
    );
    assert_eq!(acts(&store, space, user).await, Ok(false));

    // The member first, then the copy: the same.
    let store = memory().await;
    store.put_vault(&settings).await.expect("federated");
    SpaceRepo::create(
        &store,
        SpaceChanges {
            space: Some(Space {
                id: space,
                name: vec![1; 40],
                key_version: 1,
                keys_pending_since: None,
                created_at: AT,
                updated_at: AT,
            }),
            members: vec![member(
                space,
                owner,
                SpaceRole::Owner,
                MemberState::Confirmed,
            )],
            ..SpaceChanges::new(space)
        },
    )
    .await
    .expect("a space");
    store
        .apply_space_record(space, &confirmed(1))
        .await
        .expect("applied");
    store
        .apply_member_account(Owner::Space(space), other, &account(2, 1))
        .await
        .expect("the copy");
    assert!(stored(&store, space, user).await);
    assert_eq!(acts(&store, space, user).await, Ok(false));

    // Matching keys: the copy acts. A later version with other keys does not.
    store
        .apply_member_account(Owner::Space(space), other, &account(1, 1))
        .await
        .expect("caught up");
    assert_eq!(acts(&store, space, user).await, Ok(true));
    store
        .apply_member_account(Owner::Space(space), other, &account(3, 2))
        .await
        .expect("replaced");
    assert_eq!(acts(&store, space, user).await, Ok(false));
    // An older bundle that still matches the confirmation does not roll the held keys back.
    store
        .apply_member_account(Owner::Space(space), other, &account(1, 1))
        .await
        .expect("older");
    let held = UserRepo::by_id(&store, user)
        .await
        .expect("read")
        .expect("the copy");
    assert_eq!(held.key_version, 2);
    assert_eq!(acts(&store, space, user).await, Ok(false));

    // A member without a confirmation: no place.
    let bare = member(space, user, SpaceRole::Member, MemberState::Confirmed);
    store
        .apply_space_record(space, &SpaceRecord::Member(bare))
        .await
        .expect("applied");
    store
        .apply_member_account(Owner::Space(space), other, &account(1, 1))
        .await
        .expect("keys");
    assert_eq!(acts(&store, space, user).await, Ok(false));

    // A copy published in the space home's place still follows the server that made it:
    // naming that home as origin does not give it a place under other keys.
    let store = memory().await;
    store.put_vault(&settings).await.expect("federated");
    SpaceRepo::create(
        &store,
        SpaceChanges {
            space: Some(Space {
                id: space,
                name: vec![1; 40],
                key_version: 1,
                keys_pending_since: None,
                created_at: AT,
                updated_at: AT,
            }),
            members: vec![member(
                space,
                owner,
                SpaceRole::Owner,
                MemberState::Confirmed,
            )],
            ..SpaceChanges::new(space)
        },
    )
    .await
    .expect("a space");
    store
        .apply_inherited_account(Owner::Space(space), other, home, &account(2, 1))
        .await
        .expect("heir");
    store
        .apply_space_record(space, &confirmed(1))
        .await
        .expect("applied");
    assert_eq!(
        SpaceRepo::copy_acts_in(&store, space, user).await,
        Ok(false)
    );
}

/// A copy whose keys the space did not confirm is refused the space and a batch write. Matching
/// keys are served.
#[tokio::test]
async fn a_withheld_copy_neither_reads_nor_writes_the_space() {
    use kemlock_app::ports::{Clock, Notifier};
    use kemlock_app::spaces::{GetSpace, PutSpaceBatch, SpacesError};
    use kemlock_app::{Actor, AuthConfig};
    use kemlock_crypto::{bundle::Bundle, kx1, sig1};
    use kemlock_domain::spaces::Confirmation;
    use kemlock_domain::{
        ChangeId, DeviceId, ItemFormat, ItemKind, ItemWrite, Owner, Revision, Sealed,
    };
    use kemlock_federation::extra::MemberStore;
    use kemlock_federation::members::MemberAccount;

    #[derive(Clone, Copy)]
    struct FixedClock;
    impl Clock for FixedClock {
        fn now(&self) -> OffsetDateTime {
            AT
        }
    }
    #[derive(Clone, Copy)]
    struct Silent;
    impl Notifier for Silent {
        async fn sync_now(&self, _owner: Owner, _change: ChangeId) {}
    }

    let store = memory().await;
    let me = ServerInfo::server_id(&store);
    let home = ServerId::random();
    let other = ServerId::random();
    let (space, owner, user) = (SpaceId::random(), UserId::random(), UserId::random());
    let collection = CollectionId::random();
    let bundle = |n: u8, version: u32| Bundle {
        account_id: *user.as_bytes(),
        key_version: version,
        kx1_public: kx1::PublicKey::from_bytes(&[n; 1600]).expect("length"),
        sig_public: sig1::PublicKey::from_bytes(&[n; 1984])
            .expect("length")
            .into(),
    };
    SpaceRepo::create(
        &store,
        SpaceChanges {
            space: Some(Space {
                id: space,
                name: vec![1; 40],
                key_version: 1,
                keys_pending_since: None,
                created_at: AT,
                updated_at: AT,
            }),
            members: vec![
                member(space, owner, SpaceRole::Owner, MemberState::Confirmed),
                {
                    let mut row = member(space, user, SpaceRole::Member, MemberState::Confirmed);
                    row.confirmation = Some(Confirmation {
                        by: owner,
                        at: AT,
                        fingerprint: bundle(1, 1).fingerprint().to_vec(),
                        member_key_version: 1,
                        statement: vec![3; 16],
                        signature: vec![4; 16],
                    });
                    row
                },
            ],
            collections: vec![Collection {
                id: collection,
                space,
                parent: None,
                name: vec![2; 40],
                key_version: 1,
                stale_since: None,
                created_at: AT,
            }],
            grants: vec![CollectionGrant {
                collection,
                grantee: Grantee::Member(user),
                permission: CollectionPermission::Edit,
            }],
            ..SpaceChanges::new(space)
        },
    )
    .await
    .expect("a space");
    store
        .put_vault(&VaultFederation::federated(
            Owner::Space(space),
            home,
            vec![me],
        ))
        .await
        .expect("federated");

    let template = common::user(&common::unique_email("withheld"));
    let account = |n: u8, version: u32| MemberAccount {
        id: user,
        email: template.email.as_str().to_owned(),
        name: None,
        kdf: template.kdf.clone(),
        wrapped_root_key: template.wrapped_root_key.clone(),
        public_bundle: bundle(n, version).to_bytes(),
        bundle_signature: template.bundle_signature.clone(),
        sealed_private_keys: template.sealed_private_keys.clone(),
        key_version: version,
        created_at: AT.unix_timestamp(),
        updated_at: AT.unix_timestamp(),
        past_bundles: Vec::new(),
        home: None,
        devices: Vec::new(),
    };
    store
        .apply_member_account(Owner::Space(space), other, &account(2, 1))
        .await
        .expect("the copy");

    let actor = Actor {
        user,
        device: DeviceId::random(),
        admin: false,
    };
    let get = GetSpace {
        spaces: store.clone(),
        users: store.clone(),
    };
    let batch = PutSpaceBatch {
        spaces: store.clone(),
        items: store.clone(),
        events: store.clone(),
        push: Silent,
        clock: FixedClock,
        config: AuthConfig::default(),
    };
    let write = ItemWrite {
        id: ItemId::random(),
        owner: Owner::Space(space),
        kind: ItemKind::try_from("login".to_owned()).expect("kind"),
        format: ItemFormat::Kem1,
        expected: None,
        revision: Revision(1),
        key_version: 1,
        sealed: Some(Sealed {
            ciphertext: vec![0xaa; 64],
            item_key: vec![0xbb; kemlock_domain::item::ITEM_KEY_LEN],
        }),
        signature: None,
    };
    assert_eq!(get.execute(&actor, space).await, Err(SpacesError::NotFound));
    assert!(matches!(
        batch
            .execute(&actor, vec![(write.clone(), Some(collection))])
            .await,
        Err(SpacesError::NotFound)
    ));

    store
        .apply_member_account(Owner::Space(space), other, &account(1, 1))
        .await
        .expect("matching keys");
    get.execute(&actor, space).await.expect("the space");
    batch
        .execute(&actor, vec![(write, Some(collection))])
        .await
        .expect("the write");
}

/// Two servers that both publish the same account must list a device with the same thumbprint
/// before that device signs in here.
#[tokio::test]
async fn a_device_must_be_listed_by_every_server_that_publishes_the_account() {
    use kemlock_domain::{DeviceId, DeviceKind};
    use kemlock_federation::home::HomeRecord;
    use kemlock_federation::members::{MemberAccount, MemberDevice};
    use kemlock_federation::ports::{HomeStatus, StoredHomeRecord};
    use kemlock_federation::spaces::encode_member;

    let store = memory().await;
    let me = ServerInfo::server_id(&store);
    let (home_a, home_c) = (ServerId::random(), ServerId::random());
    let (space_a, space_c, user) = (SpaceId::random(), SpaceId::random(), UserId::random());
    let phone = DeviceId::random();
    let jkt = format!("jkt-{}", phone.0);
    for (space, home) in [(space_a, home_a), (space_c, home_c)] {
        store
            .put_vault(&VaultFederation::federated(
                kemlock_domain::Owner::Space(space),
                home,
                vec![me],
            ))
            .await
            .expect("federated");
    }
    let listed = |id, thumb: &str| MemberDevice {
        id,
        name: "Phone".to_owned(),
        kind: DeviceKind::KemlockAndroid,
        dpop_jkt: Some(thumb.to_owned()),
        second_key: None,
        created_at: AT.unix_timestamp(),
    };
    let account = |devices: Vec<MemberDevice>| {
        let template = common::user(&common::unique_email("homes"));
        MemberAccount {
            id: user,
            email: template.email.as_str().to_owned(),
            name: None,
            kdf: template.kdf.clone(),
            wrapped_root_key: template.wrapped_root_key.clone(),
            public_bundle: template.public_bundle.clone(),
            bundle_signature: template.bundle_signature.clone(),
            sealed_private_keys: template.sealed_private_keys.clone(),
            key_version: template.key_version,
            created_at: AT.unix_timestamp(),
            updated_at: AT.unix_timestamp(),
            past_bundles: Vec::new(),
            home: None,
            devices,
        }
    };
    let put = |space, home, index, kind: &str, payload: Vec<u8>| StoredHomeRecord {
        signed: vec![index as u8; 8],
        record: HomeRecord {
            vault: kemlock_domain::Owner::Space(space),
            index,
            epoch: 1,
            kind: kind.to_owned(),
            payload,
            signer: home,
        },
        status: HomeStatus::Applied,
    };
    let row = |space| member(space, user, SpaceRole::Member, MemberState::Confirmed);
    store
        .put_home_record(&put(
            space_a,
            home_a,
            1,
            "space-member",
            encode_member(&row(space_a)),
        ))
        .await
        .expect("member a");
    store
        .put_home_record(&put(
            space_c,
            home_c,
            1,
            "space-member",
            encode_member(&row(space_c)),
        ))
        .await
        .expect("member c");
    store
        .put_home_record(&put(
            space_a,
            home_a,
            2,
            "member-account",
            account(vec![listed(phone, &jkt)]).to_payload(),
        ))
        .await
        .expect("account a");
    store
        .put_home_record(&put(
            space_c,
            home_c,
            2,
            "member-account",
            account(vec![listed(DeviceId::random(), "other")]).to_payload(),
        ))
        .await
        .expect("account c");
    assert_eq!(
        store.device_listed_by_every_home(user, phone, &jkt).await,
        Ok(false)
    );
    store
        .put_home_record(&put(
            space_c,
            home_c,
            3,
            "member-account",
            account(vec![listed(phone, &jkt)]).to_payload(),
        ))
        .await
        .expect("account c again");
    assert_eq!(
        store.device_listed_by_every_home(user, phone, &jkt).await,
        Ok(true)
    );

    // The person left C's space: an older confirmed record is not the current one.
    let mut gone = row(space_c);
    gone.state = MemberState::Revoked;
    gone.revoked_at = Some(AT);
    store
        .put_home_record(&put(
            space_c,
            home_c,
            4,
            "space-member",
            encode_member(&gone),
        ))
        .await
        .expect("removed");
    assert_eq!(
        store.device_listed_by_every_home(user, phone, &jkt).await,
        Ok(true)
    );
}

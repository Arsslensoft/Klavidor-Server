//! The state the server keeps of a chain holds each key's current version only, and judges every
//! record as a state that holds all of them does.

mod chain_kit;

use chain_kit::{Chain, Person, Step, append_of};
use kemlock_app::spaces::{drop_replaced_keys, replay_records};
use kemlock_crypto::space_chain::{Body, CollectionPerm, Grantee, KeyRef, Role, State};
use kemlock_domain::SpaceId;
use uuid::Uuid;

const SPACE: [u8; 16] = [7; 16];
const COLLECTION: [u8; 16] = [9; 16];

/// A chain that replaces both kinds of key several times, and seals and removes in between.
fn steps(chain: &mut Chain, sam: &Person, ana: &Person) -> Vec<Step> {
    vec![
        chain.create(sam, COLLECTION),
        chain.invite(sam, ana.id, Role::Member),
        chain.confirm(sam, ana),
        chain.seal_space_key(sam, ana),
        chain.record(
            sam,
            Body::Grant {
                collection: COLLECTION,
                grantee: Grantee::User(ana.id),
                permission: CollectionPerm::Manage,
            },
        ),
        chain.seal_collection_key(sam, COLLECTION, ana),
        chain.rotate_collection(sam, COLLECTION, 2, &[sam, ana]),
        chain.rotate_collection(ana, COLLECTION, 3, &[sam, ana]),
        chain.remove(
            sam,
            ana.id,
            vec![KeyRef::Collection(COLLECTION), KeyRef::Space],
        ),
        chain.rotate_collection(sam, COLLECTION, 4, &[sam]),
    ]
}

#[test]
fn a_state_without_the_replaced_versions_judges_every_record_as_a_full_one_does() {
    let sam = Person::new([1; 16], 1);
    let ana = Person::new([2; 16], 2);
    let mut chain = Chain::new(SPACE, 0);
    let steps = steps(&mut chain, &sam, &ana);

    let mut full = State::empty();
    let mut pruned = State::empty();
    for step in &steps {
        full = full.apply(&SPACE, &step.record).expect("applies").state;
        pruned = pruned.apply(&SPACE, &step.record).expect("applies").state;
        drop_replaced_keys(&mut pruned);
        let mut expected = full.clone();
        drop_replaced_keys(&mut expected);
        assert_eq!(pruned, expected);
    }

    // Records that name a replaced version are refused by both, for the same reason.
    let head = chain.head;
    let old_seal = chain.seal_collection_key(&sam, COLLECTION, &sam);
    chain.head = head;
    let old_keys = chain.rotate_collection(&sam, COLLECTION, 2, &[&sam]);
    for step in [old_seal, old_keys] {
        let refused = full.apply(&SPACE, &step.record).err();
        assert!(refused.is_some());
        assert_eq!(pruned.apply(&SPACE, &step.record).err(), refused);
    }

    // A replay keeps no replaced version either.
    let refs: Vec<&Step> = steps.iter().collect();
    let space = SpaceId(Uuid::from_bytes(SPACE));
    let rows = append_of(space, &sam, &refs).records;
    let (_, replayed) = replay_records(space, &rows)
        .expect("replays")
        .expect("a chain");
    assert!(
        replayed
            .seals
            .keys()
            .all(|(key, version, _)| replayed.key_version(key) == Some(*version))
    );
    assert!(full.seals.len() > replayed.seals.len());
    assert_eq!(*replayed, pruned);
}

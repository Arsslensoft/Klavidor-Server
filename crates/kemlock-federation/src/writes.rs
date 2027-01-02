//! Checking the writing account's signature on a change record (docs/crypto.md, "Signed item
//! writes"; docs/federation.md, "Writer signatures").
//!
//! The origin server's signature says which server accepted a write. This says which account made
//! it, which a replica in the vault's set can neither make nor change: so it can't delete, roll
//! back or rewrite items the account did not.

use crate::change::ChangeRecord;
use crate::error::Result;
use crate::extra::MemberStore;
use crate::ports::{ReplicaStore, VaultRepo};
use kemlock_crypto::{item_write, owner::Owner as CryptoOwner};
use kemlock_domain::{Owner, ServerId};

/// What a server says in its descriptor when it understands a record with a writer signature
/// (field 15 of a change record, `docs/federation.md`, "Writer signatures") and ranks the head of an
/// item by revision first ("Rollback"). A server that doesn't refuses the records of a server that
/// signs: every server of a vault must be upgraded before its writes are signed.
pub const SIGNED_WRITES_CAPABILITY: &str = "x-kemlock-signed-writes1";

/// What a server says when it reads the past bundles of a member account record (payload key 14,
/// `docs/federation.md`, "Member accounts"). A server that doesn't refuses the whole record.
pub const PAST_BUNDLES_CAPABILITY: &str = "x-kemlock-past-bundles1";

/// What a server says when it follows an account that replaced its keys: the new wraps of its
/// Sends, its own copies of the old ones dropped, and a version under the old keys never the head
/// of an item (`docs/federation.md`, "Replacing the vault key"). A server that doesn't keeps the
/// old copies.
pub const ROTATION_CAPABILITY: &str = "x-kemlock-rotation1";

/// How far past the moment an account replaced its keys a change made by a server with a slow clock
/// may still be dated, and be taken as signed before it.
const RETIRED_KEY_SLACK_SECS: u64 = crate::extra::WRITE_SKEW_SECS;

/// The highest revision a change may carry. Revisions go up by one with each write of an item, so no
/// person's edits reach this; a record that says more is a peer's attempt to put an item out of
/// reach (a head at the top of the range can't be written past, and outranks every real version).
pub const MAX_REVISION: u64 = u32::MAX as u64;

/// How far below [`MAX_REVISION`] a change's revision must stay. A new item has no copy to compare
/// with, so a peer could hand one over at the very top of the range, where the next local write
/// goes past [`MAX_REVISION`] and every other server refuses it: the item would stop replicating.
/// An item that arrives with this much room left takes as many more edits as a person makes.
pub const REVISION_HEADROOM: u64 = 10_000;

/// How far above the highest revision this server holds of an item a change may be. A replica that
/// missed a stretch of edits catches up in order, so the real gap is small; one that jumps far ahead
/// takes the head from every real version, since the head is ranked by revision first.
pub const MAX_REVISION_JUMP: u64 = 10_000;

/// What to do with a record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Accept,
    /// Leave it out, for this reason: it will not do later either.
    Refuse(&'static str),
    /// Leave it out for now, for this reason: what it needs (the writer's keys, the list of the
    /// space's members) may arrive, and a later comparison fetches it again.
    Defer(&'static str),
}

/// The statement a record's writer signed, rebuilt from the record. `None` when the record carries
/// no signature, or can't have a statement (a revision of 0, say).
pub fn statement_of(record: &ChangeRecord) -> Option<item_write::Statement<'_>> {
    let write = record.write.as_ref()?;
    let sealed = match (&record.ciphertext, &record.item_key) {
        (Some(ciphertext), Some(item_key)) => Some((ciphertext.as_slice(), item_key.as_slice())),
        _ => None,
    };
    Some(item_write::Statement {
        owner: CryptoOwner::from_bytes(&record.owner.to_bytes()).ok()?,
        item_id: *record.item.as_bytes(),
        kind: record.kind.as_str(),
        revision: record.revision.0,
        deleted: record.deleted,
        envelope: item_write::envelope_hash(record.key_version, sealed).ok()?,
        writer: *write.writer.as_bytes(),
        writer_key_version: write.key_version,
        collection: record.collection.map(|c| *c.0.as_bytes()),
    })
}

/// Judges a record. Any record of a space that names a collection (signed or not)
/// must name one of that space: otherwise a peer could link an item to another space's collection.
///
/// A record is judged against the writer's signature and the owner's signed-only flag.
///
/// - With a signature: the writer must be allowed for the owner (the vault's own account, or a
///   member of the space, from this server's replicated member list); this server must hold the
///   writer's bundle at the key version the signature names; and the signature must verify over
///   the statement rebuilt from the record.
/// - Without one: refused when the owner is signed-only here.
pub async fn judge<S: ReplicaStore + MemberStore>(
    store: &S,
    record: &ChangeRecord,
) -> Result<Verdict> {
    if let (Owner::Space(_), Some(collection)) = (record.owner, record.collection) {
        match store.space_has_collection(record.owner, collection).await? {
            Some(true) => {}
            Some(false) => {
                return Ok(Verdict::Refuse(
                    "a change into a collection that is not this space's",
                ));
            }
            None => {
                return Ok(Verdict::Defer(
                    "a change into a collection this server does not know yet",
                ));
            }
        }
    }
    if record.revision.0 > MAX_REVISION - REVISION_HEADROOM {
        return Ok(Verdict::Refuse(
            "a change with a revision no run of edits reaches",
        ));
    }
    if record.revision.0 > MAX_REVISION_JUMP {
        let top = store
            .export_items(record.owner, &[record.item])
            .await?
            .iter()
            .map(|held| held.item.revision.0)
            .max();
        if top.is_some_and(|top| record.revision.0 > top.saturating_add(MAX_REVISION_JUMP)) {
            return Ok(Verdict::Refuse(
                "a change with a revision far above the one this server holds",
            ));
        }
    }
    let Some(write) = &record.write else {
        return Ok(if store.owner_signed_only(record.owner).await? {
            Verdict::Refuse("an unsigned change for an owner that accepts signed writes only")
        } else {
            Verdict::Accept
        });
    };
    // A member who has since left still wrote what they wrote before: the signature says who made
    // it, and the home checked their right to at the time.
    let allowed = match record.owner {
        Owner::User(user) => user == write.writer,
        Owner::Space(_) => store
            .writer_ids(record.owner)
            .await?
            .contains(&write.writer),
    };
    if !allowed {
        // The member list of a space may not have arrived yet; a personal vault is never written
        // by another account.
        let why = "a change written by an account that may not write here";
        return Ok(match record.owner {
            Owner::User(_) => Verdict::Refuse(why),
            Owner::Space(_) => Verdict::Defer(why),
        });
    }
    // A write into a space names its collection, which the signature covers, and the writer must
    // be able to edit it. The home checked that at write time; this stops a member from writing
    // into a collection they can't edit through a replica that doesn't ask. A collection or
    // member this server doesn't know yet is left out for now.
    if let Owner::Space(_) = record.owner {
        let Some(collection) = record.collection else {
            return Ok(Verdict::Refuse(
                "a signed change of a space that names no collection",
            ));
        };
        let made_secs = record.change.hlc.millis() / 1000;
        match store
            .writer_may_edit(record.owner, write.writer, collection, made_secs)
            .await?
        {
            // The date that lets a member who has left write is the origin's own word.
            Some(true) => {
                if !store
                    .member_ids(record.owner)
                    .await?
                    .contains(&write.writer)
                    && backdated(store, record).await?
                {
                    return Ok(Verdict::Refuse(
                        "a change of a removed member that its origin dated before its own earlier change",
                    ));
                }
            }
            Some(false) => {
                return Ok(Verdict::Refuse(
                    "a change into a collection its writer may not edit",
                ));
            }
            None => {
                return Ok(Verdict::Defer(
                    "a change into a collection this server does not know yet",
                ));
            }
        }
    }
    // The bundle of the key version the signature names, which may be one the account has
    // replaced since (docs/crypto.md, "Signed item writes", "Key versions").
    let Some(bundle) = store
        .writer_bundle_in(record.owner, write.writer, write.key_version)
        .await?
    else {
        return Ok(Verdict::Defer(
            "a change by a writer whose keys at that version we do not hold",
        ));
    };
    // Keys the account has replaced signed nothing after it did (a stolen old key must not write
    // new changes): only a change made before then, by the clock of the server that accepted it.
    // That clock is the origin's own word, so it is also held against the origin's other changes:
    // a change with a later sequence number than one this server holds can't be dated before it.
    if let Some(retired) = store
        .writer_bundle_retired_at_in(record.owner, write.writer, write.key_version)
        .await?
    {
        let made = record.change.hlc.millis() / 1000;
        if made
            >= u64::try_from(retired)
                .unwrap_or(0)
                .saturating_add(RETIRED_KEY_SLACK_SECS)
        {
            return Ok(Verdict::Refuse(
                "a change signed with keys the account had replaced by then",
            ));
        }
        if backdated(store, record).await? {
            return Ok(Verdict::Refuse(
                "a change signed with replaced keys that its origin dated before its own earlier change",
            ));
        }
    }
    let Some(statement) = statement_of(record) else {
        return Ok(Verdict::Refuse(
            "a change whose writer statement can't be made",
        ));
    };
    let stored = write.to_stored();
    let replaced = (!record.replaced.is_empty()).then_some(record.replaced.as_slice());
    Ok(
        match item_write::verify_stored_as(&statement, &bundle, &stored, replaced) {
            Ok(()) => Verdict::Accept,
            Err(_) => Verdict::Refuse("a change whose writer signature does not verify"),
        },
    )
}

/// What a server does with a change of a member who is no longer in the space.
///
/// A replica takes such a change only from the space's home, or when the home is its origin:
/// the home relays all it holds, so a new replica still gets a former member's old entries.
/// The home refuses one whose number is not above both what it has already pulled from that
/// origin and the newest number it holds from that origin in this vault: an honest origin
/// sends its numbers in order, including those a replica relayed.
pub async fn after_removal<S: ReplicaStore + MemberStore + VaultRepo>(
    store: &S,
    record: &ChangeRecord,
    from: ServerId,
    home: ServerId,
    me: ServerId,
) -> Result<Verdict> {
    let (Owner::Space(_), Some(write)) = (record.owner, &record.write) else {
        return Ok(Verdict::Accept);
    };
    if store
        .member_ids(record.owner)
        .await?
        .contains(&write.writer)
    {
        return Ok(Verdict::Accept);
    }
    if me != home {
        if from == home || record.change.origin == home {
            return Ok(Verdict::Accept);
        }
        return Ok(Verdict::Defer(
            "a change of a removed member that the space's home has not sent",
        ));
    }
    let cursor = store
        .peer_cursor(record.change.origin, record.owner)
        .await?;
    let held = store
        .newest_change_of(record.owner, record.change.origin)
        .await?
        .map(|(seq, _)| seq)
        .unwrap_or(0);
    let covered = cursor.get(record.change.origin).max(held);
    if record.change.seq <= covered {
        tracing::warn!(
            origin = %record.change.origin,
            seq = record.change.seq,
            "a change of a removed member whose number the origin's cursor already covers was left out"
        );
        return Ok(Verdict::Refuse(
            "a change of a removed member whose number its origin already sent",
        ));
    }
    Ok(Verdict::Accept)
}

/// Whether `record`'s date contradicts its origin: a later sequence number than a change this
/// server holds from it, and an earlier time. An origin's own changes are never so.
async fn backdated<S: ReplicaStore>(store: &S, record: &ChangeRecord) -> Result<bool> {
    let newest = store
        .newest_change_of(record.owner, record.change.origin)
        .await?;
    Ok(newest.is_some_and(|(seq, hlc)| {
        record.change.seq > seq
            && record
                .change
                .hlc
                .millis()
                .saturating_add(RETIRED_KEY_SLACK_SECS * 1000)
                < hlc.millis()
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::members::MemberAccount;
    use crate::memory::MemoryStore;
    use crate::ports::ReplicaStore;
    use kemlock_crypto::{bundle::Bundle, kx1, sig1};
    use kemlock_domain::spaces::CollectionId;
    use kemlock_domain::{
        ChangeId, Hlc, ItemFormat, ItemId, ItemKind, KdfParams, Revision, ServerId, SpaceId,
        UserId, WriteSignature,
    };

    fn account(id: UserId, bundle: Vec<u8>, key_version: u32) -> MemberAccount {
        MemberAccount {
            id,
            email: "writer@example.org".to_owned(),
            name: None,
            kdf: KdfParams::new_account([1; 16]),
            wrapped_root_key: vec![1; 8],
            public_bundle: bundle,
            bundle_signature: vec![2; 8],
            sealed_private_keys: vec![3; 8],
            key_version,
            created_at: 1,
            updated_at: 1,
            devices: Vec::new(),
            past_bundles: Vec::new(),
            home: None,
        }
    }

    /// A live `kem1` record of `owner`, signed by `writer` with `key`.
    fn signed_record(owner: Owner, writer: UserId, key: &sig1::SigningKey) -> ChangeRecord {
        let mut record = ChangeRecord {
            change: ChangeId {
                origin: ServerId::random(),
                seq: 1,
                hlc: Hlc::from_parts(1_700_000_000_000, 0),
            },
            item: ItemId::random(),
            owner,
            kind: ItemKind::try_from("login".to_owned()).expect("kind"),
            format: ItemFormat::Kem1,
            revision: Revision(2),
            key_version: 1,
            ciphertext: Some(vec![7; 40]),
            item_key: Some(vec![8; 60]),
            deleted: false,
            updated_at_ms: 1_700_000_000_123,
            lineage: Vec::new(),
            write: None,
            collection: None,
            replaced: Vec::new(),
        };
        // An item of a space is written into a collection, which the signature covers.
        if matches!(owner, Owner::Space(_)) {
            record.collection = Some(CollectionId(uuid::Uuid::from_bytes([0xC0; 16])));
        }
        sign(&mut record, writer, key);
        record
    }

    fn sign(record: &mut ChangeRecord, writer: UserId, key: &sig1::SigningKey) {
        record.write = Some(WriteSignature {
            writer,
            key_version: 1,
            signature: vec![0; WriteSignature::SIGNATURE_LEN],
        });
        let signature = {
            let statement = statement_of(record).expect("a statement");
            statement.sign(key).expect("signs")
        };
        if let Some(write) = &mut record.write {
            write.signature = signature;
        }
    }

    /// A store that holds `writer`'s bundle (made from `key`).
    fn store_for(writer: UserId, key: &sig1::SigningKey) -> MemoryStore {
        let bundle = Bundle {
            account_id: *writer.as_bytes(),
            key_version: 1,
            kx1_public: kx1::PublicKey::from_bytes(&[1; 1600]).expect("length"),
            sig_public: key.public_key().expect("public key").into(),
        }
        .to_bytes();
        let store = MemoryStore::new(ServerId::random());
        store.set_member_account(account(writer, bundle, 1));
        store
    }

    fn verdict_is_refusal(verdict: Result<Verdict>) -> bool {
        matches!(verdict, Ok(Verdict::Refuse(_) | Verdict::Defer(_)))
    }

    #[tokio::test]
    async fn a_record_signed_by_its_writer_is_accepted() {
        let writer = UserId::random();
        let key = sig1::SigningKey::from_bytes(&[5; 64]);
        let store = store_for(writer, &key);
        let record = signed_record(Owner::User(writer), writer, &key);
        assert_eq!(judge(&store, &record).await, Ok(Verdict::Accept));
    }

    #[tokio::test]
    async fn a_changed_record_a_forgery_and_a_stranger_are_refused() {
        let writer = UserId::random();
        let key = sig1::SigningKey::from_bytes(&[5; 64]);
        let store = store_for(writer, &key);
        let record = signed_record(Owner::User(writer), writer, &key);

        // What the writer signed is bound to: the ciphertext, the revision.
        let mut changed = record.clone();
        changed.ciphertext = Some(vec![1; 40]);
        assert!(verdict_is_refusal(judge(&store, &changed).await));
        let mut changed = record.clone();
        changed.revision = Revision(record.revision.0 + 1);
        assert!(verdict_is_refusal(judge(&store, &changed).await));

        // A signature made by another key.
        let other = sig1::SigningKey::from_bytes(&[9; 64]);
        let forged = signed_record(Owner::User(writer), writer, &other);
        assert!(verdict_is_refusal(judge(&store, &forged).await));

        // A signed record of another account's vault.
        let stranger = UserId::random();
        let not_theirs = signed_record(Owner::User(writer), stranger, &key);
        assert!(verdict_is_refusal(judge(&store, &not_theirs).await));

        // A writer this server holds no keys for.
        let empty = MemoryStore::new(ServerId::random());
        assert!(verdict_is_refusal(judge(&empty, &record).await));
    }

    #[tokio::test]
    async fn another_key_version_of_the_writer_is_refused() {
        let writer = UserId::random();
        let key = sig1::SigningKey::from_bytes(&[5; 64]);
        let store = store_for(writer, &key);
        let mut record = signed_record(Owner::User(writer), writer, &key);
        if let Some(write) = &mut record.write {
            write.key_version = 2;
        }
        assert!(verdict_is_refusal(judge(&store, &record).await));
    }

    #[tokio::test]
    async fn an_unsigned_record_is_refused_once_the_owner_is_signed_only_and_not_by_a_signed_one() {
        let writer = UserId::random();
        let key = sig1::SigningKey::from_bytes(&[5; 64]);
        let store = store_for(writer, &key);
        let signed = signed_record(Owner::User(writer), writer, &key);
        let mut unsigned = signed_record(Owner::User(writer), writer, &key);
        unsigned.write = None;
        assert_eq!(judge(&store, &unsigned).await, Ok(Verdict::Accept));

        ReplicaStore::apply(&store, &signed, &[1; 8])
            .await
            .expect("applies");
        // A signed record doesn't set the flag; the owner's request does.
        assert_eq!(judge(&store, &unsigned).await, Ok(Verdict::Accept));
        store.set_signed_only(Owner::User(writer), true);
        assert!(verdict_is_refusal(judge(&store, &unsigned).await));
        store.set_signed_only(Owner::User(writer), false);
        assert_eq!(judge(&store, &unsigned).await, Ok(Verdict::Accept));
    }

    #[tokio::test]
    async fn a_space_record_needs_a_member() {
        let writer = UserId::random();
        let key = sig1::SigningKey::from_bytes(&[5; 64]);
        let store = store_for(writer, &key);
        let space = Owner::Space(SpaceId::random());
        let record = signed_record(space, writer, &key);
        assert!(verdict_is_refusal(judge(&store, &record).await));
        store.set_members(space, vec![writer]);
        assert_eq!(judge(&store, &record).await, Ok(Verdict::Accept));
    }

    #[tokio::test]
    async fn a_member_who_left_still_wrote_what_they_signed_and_a_stranger_waits_for_the_list() {
        let writer = UserId::random();
        let key = sig1::SigningKey::from_bytes(&[5; 64]);
        let store = store_for(writer, &key);
        let space = Owner::Space(SpaceId::random());
        let record = signed_record(space, writer, &key);
        // Not a member now: the list may not have arrived, so the record is left out for now.
        assert!(matches!(
            judge(&store, &record).await,
            Ok(Verdict::Defer(_))
        ));
        // Taken out of the space since: what they signed before is still theirs.
        store.set_former_members(space, vec![writer]);
        assert_eq!(judge(&store, &record).await, Ok(Verdict::Accept));
        // Their signature still has to verify, and then it is refused for good.
        let mut forged = signed_record(space, writer, &key);
        forged.revision = Revision(9);
        assert!(matches!(
            judge(&store, &forged).await,
            Ok(Verdict::Refuse(_))
        ));
    }

    #[tokio::test]
    async fn a_signed_write_into_a_space_is_for_the_collection_it_names_and_one_its_writer_may_edit()
     {
        let writer = UserId::random();
        let key = sig1::SigningKey::from_bytes(&[5; 64]);
        let store = store_for(writer, &key);
        let space = Owner::Space(SpaceId::random());
        store.set_members(space, vec![writer]);
        let record = signed_record(space, writer, &key);
        let collection = record.collection.expect("a collection");
        assert_eq!(judge(&store, &record).await, Ok(Verdict::Accept));

        // The collection is what was signed: a replica that moves the item breaks the signature.
        let moved = record
            .clone()
            .in_collection(Some(CollectionId(uuid::Uuid::from_bytes([0xC1; 16]))));
        assert!(matches!(
            judge(&store, &moved).await,
            Ok(Verdict::Refuse(_))
        ));
        // Even where the writer may edit both collections, a signature binds exactly one of them:
        // the one it was made for is accepted, and the same signature under the other is refused.
        let other = CollectionId(uuid::Uuid::from_bytes([0xC1; 16]));
        store.set_edit(space, writer, other, Some(true));
        assert!(matches!(
            judge(&store, &moved).await,
            Ok(Verdict::Refuse(_))
        ));
        let mut for_other = record.clone().in_collection(Some(other));
        sign(&mut for_other, writer, &key);
        assert_eq!(judge(&store, &for_other).await, Ok(Verdict::Accept));
        assert!(matches!(
            judge(&store, &for_other.in_collection(Some(collection))).await,
            Ok(Verdict::Refuse(_))
        ));
        // A signed write of a space that names no collection is no write of the space.
        assert!(matches!(
            judge(&store, &record.clone().in_collection(None)).await,
            Ok(Verdict::Refuse(_))
        ));
        // A member who may not edit the collection did not write into it, whatever they signed.
        store.set_edit(space, writer, collection, Some(false));
        assert!(matches!(
            judge(&store, &record).await,
            Ok(Verdict::Refuse(_))
        ));
        // A collection this server hasn't heard of yet is a reason to wait.
        store.set_edit(space, writer, collection, None);
        assert!(matches!(
            judge(&store, &record).await,
            Ok(Verdict::Defer(_))
        ));
    }

    #[tokio::test]
    async fn a_change_that_names_a_collection_of_another_space_is_refused_signed_or_not() {
        let writer = UserId::random();
        let key = sig1::SigningKey::from_bytes(&[5; 64]);
        let store = store_for(writer, &key);
        let space = Owner::Space(SpaceId::random());
        store.set_members(space, vec![writer]);
        let signed = signed_record(space, writer, &key);
        let collection = signed.collection.expect("a collection");
        // An unsigned record naming the same collection.
        let mut unsigned = signed.clone();
        unsigned.write = None;
        for record in [&signed, &unsigned] {
            assert!(!verdict_is_refusal(judge(&store, record).await));
        }
        // The collection is another space's.
        store.set_has_collection(space, collection, Some(false));
        for record in [&signed, &unsigned] {
            assert!(matches!(
                judge(&store, record).await,
                Ok(Verdict::Refuse(_))
            ));
        }
        // Or not known here yet.
        store.set_has_collection(space, collection, None);
        for record in [&signed, &unsigned] {
            assert!(matches!(judge(&store, record).await, Ok(Verdict::Defer(_))));
        }
    }

    #[tokio::test]
    async fn a_revision_no_run_of_edits_reaches_is_refused_signed_or_not() {
        let writer = UserId::random();
        let key = sig1::SigningKey::from_bytes(&[5; 64]);
        let store = store_for(writer, &key);
        let owner = Owner::User(writer);
        let mut record = signed_record(owner, writer, &key);
        record.write = None;
        assert_eq!(judge(&store, &record).await, Ok(Verdict::Accept));
        // The top of the range is refused with room to spare, so an item can still be edited.
        for revision in [
            i64::MAX as u64,
            u64::MAX,
            MAX_REVISION + 1,
            MAX_REVISION,
            MAX_REVISION - REVISION_HEADROOM + 1,
        ] {
            record.revision = Revision(revision);
            assert!(matches!(
                judge(&store, &record).await,
                Ok(Verdict::Refuse(_))
            ));
        }

        record.revision = Revision(MAX_REVISION - REVISION_HEADROOM);
        assert!(!verdict_is_refusal(judge(&store, &record).await));

        // Far above what is held is refused too, where something is held; a gap a peer that missed
        // some edits would leave is not.
        let held = crate::testing::draft(record.item, owner, None, 1, 1_000);
        store.put(held).expect("an item");
        record.revision = Revision(1 + MAX_REVISION_JUMP);
        assert!(!verdict_is_refusal(judge(&store, &record).await));
        record.revision = Revision(2 + MAX_REVISION_JUMP);
        assert!(matches!(
            judge(&store, &record).await,
            Ok(Verdict::Refuse(_))
        ));
        // A new item with a high revision that is in range has nothing to compare with.
        record.item = ItemId::random();
        record.revision = Revision(MAX_REVISION_JUMP + 5);
        assert!(!verdict_is_refusal(judge(&store, &record).await));
    }

    #[tokio::test]
    async fn a_write_signed_before_a_key_replacement_is_checked_against_the_past_bundle() {
        use crate::members::PastBundle;
        let writer = UserId::random();
        let old_key = sig1::SigningKey::from_bytes(&[5; 64]);
        let new_key = sig1::SigningKey::from_bytes(&[6; 64]);
        let bundle_of = |version: u32, key: &sig1::SigningKey| {
            Bundle {
                account_id: *writer.as_bytes(),
                key_version: version,
                kx1_public: kx1::PublicKey::from_bytes(&[1; 1600]).expect("length"),
                sig_public: key.public_key().expect("public key").into(),
            }
            .to_bytes()
        };
        // The account is at key version 2 now and kept its first bundle.
        let store = MemoryStore::new(ServerId::random());
        let mut copy = account(writer, bundle_of(2, &new_key), 2);
        copy.past_bundles = vec![PastBundle {
            key_version: 1,
            public_bundle: bundle_of(1, &old_key),
            bundle_signature: vec![0; 8],
            // The account replaced them a long time after the records below were made.
            superseded_at: 1_800_000_000,
        }];
        store.set_member_account(copy);

        // A write signed under version 1 (by the old key) verifies against that bundle.
        let before = signed_record(Owner::User(writer), writer, &old_key);
        assert_eq!(judge(&store, &before).await, Ok(Verdict::Accept));
        // The old key can't sign as version 2, and the new key can't sign as version 1.
        let mut as_new = signed_record(Owner::User(writer), writer, &old_key);
        if let Some(write) = &mut as_new.write {
            write.key_version = 2;
        }
        assert!(verdict_is_refusal(judge(&store, &as_new).await));
        let by_new_as_old = signed_record(Owner::User(writer), writer, &new_key);
        assert!(verdict_is_refusal(judge(&store, &by_new_as_old).await));
        // A version the replica holds no bundle for is refused.
        let mut third = signed_record(Owner::User(writer), writer, &old_key);
        if let Some(write) = &mut third.write {
            write.key_version = 3;
        }
        assert!(verdict_is_refusal(judge(&store, &third).await));
    }

    #[tokio::test]
    async fn the_keys_an_account_replaced_sign_nothing_made_after_it_did() {
        use crate::members::PastBundle;
        let writer = UserId::random();
        let old_key = sig1::SigningKey::from_bytes(&[5; 64]);
        let new_key = sig1::SigningKey::from_bytes(&[6; 64]);
        let bundle_of = |version: u32, key: &sig1::SigningKey| {
            Bundle {
                account_id: *writer.as_bytes(),
                key_version: version,
                kx1_public: kx1::PublicKey::from_bytes(&[1; 1600]).expect("length"),
                sig_public: key.public_key().expect("public key").into(),
            }
            .to_bytes()
        };
        // The records are made at 1_700_000_000 s.
        let held = |superseded_at: i64| {
            let store = MemoryStore::new(ServerId::random());
            let mut copy = account(writer, bundle_of(2, &new_key), 2);
            copy.past_bundles = vec![PastBundle {
                key_version: 1,
                public_bundle: bundle_of(1, &old_key),
                bundle_signature: vec![0; 8],
                superseded_at,
            }];
            store.set_member_account(copy);
            store
        };
        let record = signed_record(Owner::User(writer), writer, &old_key);
        assert_eq!(
            judge(&held(1_700_000_001), &record).await,
            Ok(Verdict::Accept)
        );
        // A little past the moment, for a clock that runs slow, is still before it.
        assert_eq!(
            judge(&held(1_699_999_900), &record).await,
            Ok(Verdict::Accept)
        );
        // Made after the account replaced the keys: the old key is no longer the account.
        assert!(verdict_is_refusal(
            judge(&held(1_699_000_000), &record).await
        ));
    }

    #[tokio::test]
    async fn a_removed_member_writes_nothing_their_origin_dated_before_its_own_earlier_change() {
        let writer = UserId::random();
        let key = sig1::SigningKey::from_bytes(&[5; 64]);
        let store = store_for(writer, &key);
        let space = Owner::Space(SpaceId::random());
        store.set_former_members(space, vec![writer]);
        store
            .put(crate::testing::draft(
                ItemId::random(),
                space,
                None,
                1,
                1_800_000_000_000,
            ))
            .expect("an earlier change");
        let mut record = signed_record(space, writer, &key);
        record.change.origin = store.server_id();
        // A change numbered before the one held can be older than it.
        record.change.seq = 1;
        assert_eq!(judge(&store, &record).await, Ok(Verdict::Accept));
        // One numbered after it can't.
        record.change.seq = 2;
        assert!(matches!(
            judge(&store, &record).await,
            Ok(Verdict::Refuse(_))
        ));
        // A member who is still in the space is not held to it.
        store.set_members(space, vec![writer]);
        assert_eq!(judge(&store, &record).await, Ok(Verdict::Accept));
    }

    #[tokio::test]
    async fn a_reserved_number_of_a_removed_member_is_refused_at_the_home() {
        let writer = UserId::random();
        let key = sig1::SigningKey::from_bytes(&[5; 64]);
        let store = store_for(writer, &key);
        let space = Owner::Space(SpaceId::random());
        store.set_former_members(space, vec![writer]);
        let origin = ServerId::random();
        let mut cursor = kemlock_domain::VersionVector::new();
        cursor.observe(&kemlock_domain::ChangeId {
            origin,
            seq: 4,
            hlc: Hlc::from_parts(1_800_000_000_000, 0),
        });
        store
            .set_peer_cursor(origin, space, &cursor)
            .await
            .expect("cursor");
        let mut record = signed_record(space, writer, &key);
        record.change.origin = origin;
        record.change.seq = 3;
        let home = store.server_id();
        assert!(matches!(
            after_removal(&store, &record, origin, home, home).await,
            Ok(Verdict::Refuse(_))
        ));
        record.change.seq = 5;
        assert_eq!(
            after_removal(&store, &record, origin, home, home).await,
            Ok(Verdict::Accept)
        );
    }

    #[tokio::test]
    async fn a_reserved_number_is_refused_when_the_home_holds_a_higher_one_from_a_relay() {
        let writer = UserId::random();
        let key = sig1::SigningKey::from_bytes(&[5; 64]);
        let store = store_for(writer, &key);
        let space = Owner::Space(SpaceId::random());
        store.set_former_members(space, vec![writer]);
        let origin = ServerId::random();
        let mut held = signed_record(space, writer, &key);
        held.change.origin = origin;
        held.change.seq = 4;
        store
            .apply(&held, b"signature")
            .await
            .expect("the relayed change");
        let mut record = signed_record(space, writer, &key);
        record.change.origin = origin;
        record.change.seq = 3;
        let home = store.server_id();
        assert!(matches!(
            after_removal(&store, &record, origin, home, home).await,
            Ok(Verdict::Refuse(_))
        ));
    }

    #[tokio::test]
    async fn a_replica_takes_a_removed_members_change_from_the_home_and_not_from_the_origin() {
        let writer = UserId::random();
        let key = sig1::SigningKey::from_bytes(&[5; 64]);
        let store = store_for(writer, &key);
        let space = Owner::Space(SpaceId::random());
        store.set_former_members(space, vec![writer]);
        let home = ServerId::random();
        let origin = ServerId::random();
        let me = store.server_id();
        let mut record = signed_record(space, writer, &key);
        record.change.origin = origin;
        assert!(matches!(
            after_removal(&store, &record, origin, home, me).await,
            Ok(Verdict::Defer(_))
        ));
        assert_eq!(
            after_removal(&store, &record, home, home, me).await,
            Ok(Verdict::Accept)
        );
        record.change.origin = home;
        assert_eq!(
            after_removal(&store, &record, origin, home, me).await,
            Ok(Verdict::Accept)
        );
    }

    #[tokio::test]
    async fn old_entries_of_a_former_member_reach_a_new_replica_from_the_home() {
        let writer = UserId::random();
        let key = sig1::SigningKey::from_bytes(&[5; 64]);
        let store = store_for(writer, &key);
        let space = Owner::Space(SpaceId::random());
        store.set_former_members(space, vec![writer]);
        let home = ServerId::random();
        let origin = ServerId::random();
        let mut record = signed_record(space, writer, &key);
        record.change.origin = origin;
        record.change.seq = 1;
        assert_eq!(
            after_removal(&store, &record, home, home, store.server_id()).await,
            Ok(Verdict::Accept)
        );
    }

    #[tokio::test]
    async fn a_change_in_another_vault_is_not_the_newest_of_this_one() {
        let writer = UserId::random();
        let key = sig1::SigningKey::from_bytes(&[5; 64]);
        let store = store_for(writer, &key);
        let space = Owner::Space(SpaceId::random());
        store.set_former_members(space, vec![writer]);
        // A later number in another vault of the same origin is not this vault's newest.
        store
            .put(crate::testing::draft(
                ItemId::random(),
                Owner::User(writer),
                None,
                1,
                1_800_000_000_000,
            ))
            .expect("a change of another vault");
        let mut record = signed_record(space, writer, &key);
        record.change.origin = store.server_id();
        record.change.seq = 2;
        assert_eq!(judge(&store, &record).await, Ok(Verdict::Accept));
    }

    #[tokio::test]
    async fn a_change_with_replaced_keys_is_not_dated_before_an_earlier_change_of_its_origin() {
        use crate::members::PastBundle;
        let writer = UserId::random();
        let old_key = sig1::SigningKey::from_bytes(&[5; 64]);
        let new_key = sig1::SigningKey::from_bytes(&[6; 64]);
        let bundle_of = |version: u32, key: &sig1::SigningKey| {
            Bundle {
                account_id: *writer.as_bytes(),
                key_version: version,
                kx1_public: kx1::PublicKey::from_bytes(&[1; 1600]).expect("length"),
                sig_public: key.public_key().expect("public key").into(),
            }
            .to_bytes()
        };
        // The account replaced its first keys at 1_700_000_100 s; the record below claims to be
        // made at 1_700_000_000 s, before that.
        let store = MemoryStore::new(ServerId::random());
        let mut copy = account(writer, bundle_of(2, &new_key), 2);
        copy.past_bundles = vec![PastBundle {
            key_version: 1,
            public_bundle: bundle_of(1, &old_key),
            bundle_signature: vec![0; 8],
            superseded_at: 1_700_000_100,
        }];
        store.set_member_account(copy);
        let mut record = signed_record(Owner::User(writer), writer, &old_key);
        // The origin is this store's own server, which already holds one of its changes, made at
        // 1_800_000_000_000 ms.
        record.change.origin = store.server_id();
        sign(&mut record, writer, &old_key);
        store
            .put(crate::testing::draft(
                ItemId::random(),
                Owner::User(writer),
                None,
                1,
                1_800_000_000_000,
            ))
            .expect("an earlier change");
        // A change numbered before the one held can be older than it.
        record.change.seq = 1;
        sign(&mut record, writer, &old_key);
        assert_eq!(judge(&store, &record).await, Ok(Verdict::Accept));
        // One numbered after it can't: the origin dated it into the past to use the old keys.
        record.change.seq = 2;
        sign(&mut record, writer, &old_key);
        assert!(matches!(
            judge(&store, &record).await,
            Ok(Verdict::Refuse(_))
        ));
    }
}

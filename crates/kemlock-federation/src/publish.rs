//! Writing home records at a vault's home.
//!
//! A home record is one home-only write on its way to the replicas. The home keeps, for each
//! (kind, entity) pair, the payload it last published, and makes a new record only when the
//! payload changed or the last one was made under an earlier epoch: a home that took over says
//! the whole state again under its own signature, since a replica only quarantines what an
//! earlier home signed. The entity is named by the byte string under key 1 of every payload (a
//! user id, a collection id, ...). Each record's index is [`home_index`] of the vault's epoch and the
//! next count within that epoch, so a home that was replaced and the one that replaced it never
//! make two records with one index.

use crate::cbor::Value;
use crate::chain;
use crate::error::{FedError, Result};
use crate::home::{HomeRecord, MAX_PAYLOAD, Policy, VaultFederation, home_index, index_seq};
use crate::members;
use crate::parts;
use crate::ports::{HomeStatus, StoredHomeRecord};
use crate::replicate::{FedStore, Replica};
use crate::signedflag;
use crate::spaces;
use kemlock_domain::{Owner, ServerId};
use std::collections::{BTreeMap, HashMap, HashSet};

/// The applied records among `records` (in index order), with each payload that was cut into
/// parts put back together where its last part stands.
pub(crate) fn whole_records(records: &[StoredHomeRecord]) -> Vec<HomeRecord> {
    let mut out = Vec::new();
    let mut cut: HashMap<[u8; 32], BTreeMap<u32, Vec<u8>>> = HashMap::new();
    for stored in records {
        if stored.status != HomeStatus::Applied {
            continue;
        }
        if stored.record.kind != parts::KIND {
            out.push(stored.record.clone());
            continue;
        }
        parts::read(&stored.record.payload, |part| {
            let held = cut.entry(part.digest).or_default();
            held.insert(part.index, part.data.to_vec());
            if part.index + 1 == part.total
                && let Some(payload) = parts::join(held, part.total, &part.digest)
            {
                out.push(HomeRecord {
                    kind: part.kind,
                    payload,
                    ..stored.record.clone()
                });
            }
        });
    }
    out
}

/// The parts held of a payload too large for one record, by their number, and whether all of them are of the current epoch.
type CutPayload = (BTreeMap<u32, Vec<u8>>, bool);

/// How far before a payload's parts the join still looks, beyond twice their number.
const JOIN_SLACK: u64 = 256;
/// How many home records one read of a vault's records asks for: at most 16 MiB of payloads.
const SURVEY_PAGE: u32 = 64;

/// The map key that marks a payload as "this entity is gone".
pub(crate) const GONE_KEY: u64 = 15;
/// How often a record is tried at a later index when another pass took the one it was made for.
const PUT_TRIES: u32 = 4;

/// The entity a payload is about: its key 1, a byte string.
pub(crate) fn entity_key(payload: &[u8]) -> Option<Vec<u8>> {
    let value = Value::decode(payload).ok()?;
    let fields = value.as_fields().ok()?;
    fields.bytes(1).ok().map(<[u8]>::to_vec)
}

/// Whether a payload says its entity is gone.
pub(crate) fn is_gone(payload: &[u8]) -> bool {
    Value::decode(payload)
        .ok()
        .and_then(|v| v.as_fields().ok().map(|f| f.get(GONE_KEY).is_some()))
        .unwrap_or(false)
}

/// What a vault's held home records say of themselves.
pub(crate) struct HomePlan {
    /// The index of the newest applied record of each (kind, entity).
    pub(crate) heads: HashMap<(String, Vec<u8>), u64>,
    /// How many applied records each signer made that stay.
    pub(crate) per_signer: HashMap<ServerId, u64>,
    /// What the payloads of those add up to, by signer, chain records left out.
    pub(crate) bytes_per_signer: HashMap<ServerId, u64>,
    /// What the payloads of chain records, and of the parts that carry them, add up to.
    pub(crate) chain_bytes_per_signer: HashMap<ServerId, u64>,
    /// How many applied records stay.
    pub(crate) applied: u64,
    /// The payload bytes of the records held, of any status, whose kind this server doesn't know.
    pub(crate) unknown_bytes: u64,
    /// The applied records a newer one of the same entity replaces. A signer's newest record is
    /// never among them: the cursor of what a server sent us is the index of its newest record.
    pub(crate) superseded: Vec<u64>,
}

/// What a plan needs of one record, so that no payload is held while it is made.
struct Seen {
    index: u64,
    signer: ServerId,
    applied: bool,
    /// The kind and entity, for an applied record that names one.
    entity: Option<(String, Vec<u8>)>,
    bytes: u64,
    known: bool,
    /// A chain record, or a part that carries one.
    chain: bool,
}

impl Seen {
    fn of(vault: Owner, stored: &StoredHomeRecord) -> Seen {
        let record = &stored.record;
        let applied = stored.status == HomeStatus::Applied;
        Seen {
            index: record.index,
            signer: record.signer,
            applied,
            entity: applied
                .then(|| entity_key(&record.payload))
                .flatten()
                .map(|key| (record.kind.clone(), key)),
            bytes: record.payload.len() as u64,
            known: is_known(record),
            chain: matches!(vault, Owner::Space(_)) && is_chain_record(record),
        }
    }
}

/// Whether `record` is a chain home record, or a part that carries one.
pub(crate) fn is_chain_record(record: &HomeRecord) -> bool {
    if chain::is_chain_kind(&record.kind) {
        return chain::ChainWire::from_payload(&record.payload).is_ok();
    }
    record.kind == parts::KIND
        && parts::read(&record.payload, |part| chain::is_chain_kind(&part.kind)).unwrap_or(false)
}

/// Whether `record` is of the chain kind, or a part that names that kind, parsed or not.
pub(crate) fn is_chain_kind_record(record: &HomeRecord) -> bool {
    chain::is_chain_kind(&record.kind)
        || (record.kind == parts::KIND
            && parts::read(&record.payload, |part| chain::is_chain_kind(&part.kind))
                .unwrap_or(false))
}

/// Whether `record` is the last part of a set.
pub(crate) fn is_last_part(record: &HomeRecord) -> bool {
    record.kind == parts::KIND
        && parts::read(&record.payload, |part| part.index + 1 == part.total).unwrap_or(false)
}

/// Whether this server knows what to do with `record`: its kind, or for a part the kind of the
/// whole.
pub(crate) fn is_known(record: &HomeRecord) -> bool {
    let known = |kind: &str| {
        matches!(
            kind,
            members::KIND | members::HEIR_KIND | members::SIGNED_OUT_KIND | signedflag::KIND
        ) || chain::is_chain_kind(kind)
            || spaces::is_space_kind(kind)
    };
    if record.kind == parts::KIND {
        parts::read(&record.payload, |part| known(&part.kind)).unwrap_or(false)
    } else {
        known(&record.kind)
    }
}

/// Works out which of `records` (in index order) stay. Quarantined records are left out of all of
/// it: the vault's admins redo or drop them, and they have their own bound.
pub(crate) fn plan_home_records(vault: Owner, records: &[StoredHomeRecord]) -> HomePlan {
    plan_of(
        &records
            .iter()
            .map(|stored| Seen::of(vault, stored))
            .collect::<Vec<_>>(),
    )
}

fn plan_of(records: &[Seen]) -> HomePlan {
    let mut heads: HashMap<(String, Vec<u8>), u64> = HashMap::new();
    let mut newest: HashMap<ServerId, u64> = HashMap::new();
    for record in records {
        let last = newest.entry(record.signer).or_insert(0);
        *last = (*last).max(record.index);
        if let Some(entity) = &record.entity {
            let head = heads.entry(entity.clone()).or_insert(0);
            *head = (*head).max(record.index);
        }
    }
    let mut plan = HomePlan {
        heads: HashMap::new(),
        per_signer: HashMap::new(),
        bytes_per_signer: HashMap::new(),
        chain_bytes_per_signer: HashMap::new(),
        applied: 0,
        unknown_bytes: 0,
        superseded: Vec::new(),
    };
    for record in records {
        let replaced = record
            .entity
            .as_ref()
            .is_some_and(|entity| heads.get(entity).is_some_and(|head| *head > record.index))
            && newest.get(&record.signer) != Some(&record.index);
        if replaced {
            plan.superseded.push(record.index);
            continue;
        }
        if !record.known {
            plan.unknown_bytes = plan.unknown_bytes.saturating_add(record.bytes);
        }
        if record.applied {
            // Chain records skip the count on the visit that stores them; the plan
            // rebuilt from the vault must leave them out the same way.
            if !record.chain {
                *plan.per_signer.entry(record.signer).or_insert(0) += 1;
                plan.applied += 1;
            }
            let held = if record.chain {
                plan.chain_bytes_per_signer
                    .entry(record.signer)
                    .or_insert(0)
            } else {
                plan.bytes_per_signer.entry(record.signer).or_insert(0)
            };
            *held = held.saturating_add(record.bytes);
        }
    }
    plan.heads = heads;
    plan
}

/// Publishing for one vault, in one pass.
pub(crate) struct Publisher {
    settings: VaultFederation,
    next_seq: u64,
    /// The last applied payload of each (kind, entity), and whether it was made under the
    /// vault's current epoch.
    latest: HashMap<(String, Vec<u8>), (Vec<u8>, bool)>,
    /// How many records this pass has made.
    pub(crate) made: usize,
}

impl Publisher {
    /// Whether another server was the vault's home before this one.
    pub(crate) fn taken_over(&self) -> bool {
        self.settings
            .home_history
            .iter()
            .any(|(_, home)| *home != self.settings.home)
    }

    /// The last payload held of `kind` for the entity `key`, of whatever epoch.
    pub(crate) fn last(&self, kind: &str, key: &[u8]) -> Option<&[u8]> {
        self.latest
            .get(&(kind.to_owned(), key.to_vec()))
            .map(|(payload, _)| payload.as_slice())
    }

    /// The entities of `kind` that have a live (not gone) record.
    pub(crate) fn live_keys(&self, kind: &str) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        for ((k, key), (payload, _)) in &self.latest {
            if k == kind && !is_gone(payload) {
                out.push(key.clone());
            }
        }
        out
    }

    /// Every entity of `kind` a record was made for, gone ones included.
    pub(crate) fn known_keys(&self, kind: &str) -> Vec<Vec<u8>> {
        self.latest
            .keys()
            .filter(|(k, _)| k == kind)
            .map(|(_, key)| key.clone())
            .collect()
    }

    /// The entities of `kind` whose last record is of the current epoch.
    pub(crate) fn current_keys(&self, kind: &str) -> Vec<Vec<u8>> {
        self.latest
            .iter()
            .filter(|((k, _), (_, current))| k == kind && *current)
            .map(|((_, key), _)| key.clone())
            .collect()
    }
}

impl Publisher {
    /// Forgets the last payload made for the entity `key` of `kind`, so the next one is made even
    /// if it is the same.
    pub(crate) fn forget(&mut self, kind: &str, key: Vec<u8>) {
        self.latest.remove(&(kind.to_owned(), key));
    }
}

impl<S: FedStore> Replica<S> {
    /// Every home record held for `vault`, in index order, read a page at a time.
    pub(crate) async fn held_home_records(&self, vault: Owner) -> Result<Vec<StoredHomeRecord>> {
        let mut out: Vec<StoredHomeRecord> = Vec::new();
        let mut after = 0;
        loop {
            let page = self.store.home_records(vault, after, SURVEY_PAGE).await?;
            let more = page.len() == SURVEY_PAGE as usize;
            after = page.last().map_or(after, |last| last.record.index);
            out.extend(page);
            if !more {
                return Ok(out);
            }
        }
    }

    /// Reads the home records held for `vault` and drops the ones a newer record of the same
    /// entity replaces, so a vault holds one record of each (kind, entity) however often it changed.
    /// Resolves with the records that stay and what is known of them.
    pub(crate) async fn survey_home_records(
        &self,
        vault: Owner,
    ) -> Result<(Vec<StoredHomeRecord>, HomePlan)> {
        let mut held = self.held_home_records(vault).await?;
        let plan = plan_home_records(vault, &held);
        if !plan.superseded.is_empty() {
            self.store
                .delete_home_records(vault, &plan.superseded)
                .await?;
            let gone: HashSet<u64> = plan.superseded.iter().copied().collect();
            held.retain(|stored| !gone.contains(&stored.record.index));
        }
        Ok((held, plan))
    }

    /// [`survey_home_records`](Self::survey_home_records) for a caller that wants the plan only:
    /// the records are read a page at a time and not kept.
    pub(crate) async fn plan_of_home_records(&self, vault: Owner) -> Result<HomePlan> {
        let mut seen = Vec::new();
        let mut after = 0;
        loop {
            let page = self.store.home_records(vault, after, SURVEY_PAGE).await?;
            let more = page.len() == SURVEY_PAGE as usize;
            after = page.last().map_or(after, |last| last.record.index);
            seen.extend(page.iter().map(|stored| Seen::of(vault, stored)));
            if !more {
                break;
            }
        }
        let plan = plan_of(&seen);
        if !plan.superseded.is_empty() {
            self.store
                .delete_home_records(vault, &plan.superseded)
                .await?;
        }
        Ok(plan)
    }

    /// The applied records of `vault` of the kinds `wanted` takes, in index order, with what was
    /// cut into parts put together. Only those are held while the rest is read.
    pub(crate) async fn whole_records_of(
        &self,
        vault: Owner,
        wanted: impl Fn(&str) -> bool + Send,
    ) -> Result<Vec<HomeRecord>> {
        let mut kept = Vec::new();
        let mut after = 0;
        loop {
            let page = self.store.home_records(vault, after, SURVEY_PAGE).await?;
            let more = page.len() == SURVEY_PAGE as usize;
            after = page.last().map_or(after, |last| last.record.index);
            kept.extend(page.into_iter().filter(|stored| {
                stored.status == HomeStatus::Applied
                    && if stored.record.kind == parts::KIND {
                        parts::read(&stored.record.payload, |part| wanted(&part.kind))
                            .unwrap_or(false)
                    } else {
                        wanted(&stored.record.kind)
                    }
            }));
            if !more {
                return Ok(whole_records(&kept));
            }
        }
    }

    /// Starts publishing for `vault`, or `None` unless this server is the home of a federated
    /// vault: a replica makes no home records.
    pub(crate) async fn publisher(&self, vault: Owner) -> Result<Option<Publisher>> {
        let Some(settings) = self.store.get_vault(vault).await? else {
            return Ok(None);
        };
        if settings.policy != Policy::Federated || settings.home != self.server_id() {
            return Ok(None);
        }
        let (existing, _) = self.survey_home_records(vault).await?;
        let mut next_seq = 1;
        let mut latest = HashMap::new();
        // The parts seen of each payload that was too large for one record, by its digest.
        let mut cut: HashMap<[u8; 32], CutPayload> = HashMap::new();
        for stored in &existing {
            if stored.record.epoch == settings.epoch {
                next_seq = next_seq.max(index_seq(stored.record.index) + 1);
            }
            if stored.status == HomeStatus::Applied && stored.record.kind == parts::KIND {
                let current = stored.record.epoch == settings.epoch;
                parts::read(&stored.record.payload, |part| {
                    let (held, all_current) = cut
                        .entry(part.digest)
                        .or_insert_with(|| (BTreeMap::new(), true));
                    held.insert(part.index, part.data.to_vec());
                    *all_current &= current;
                    // The last part is written last: with it the payload has been published.
                    if part.index + 1 == part.total
                        && let Some(whole) = parts::join(held, part.total, &part.digest)
                        && let Some(key) = entity_key(&whole)
                    {
                        latest.insert((part.kind, key), (whole, *all_current));
                    }
                });
                continue;
            }
            if stored.status == HomeStatus::Applied
                && let Some(key) = entity_key(&stored.record.payload)
            {
                latest.insert(
                    (stored.record.kind.clone(), key),
                    (
                        stored.record.payload.clone(),
                        stored.record.epoch == settings.epoch,
                    ),
                );
            }
        }
        Ok(Some(Publisher {
            settings,
            next_seq,
            latest,
            made: 0,
        }))
    }

    /// Makes a home record of `kind` with `payload` unless the last one for that entity said the
    /// same. False when nothing was made.
    pub(crate) async fn publish(
        &self,
        publisher: &mut Publisher,
        kind: &str,
        payload: Vec<u8>,
    ) -> Result<bool> {
        let Some(key) = entity_key(&payload) else {
            return Ok(false);
        };
        if publisher
            .latest
            .get(&(kind.to_owned(), key.clone()))
            .is_some_and(|(last, current)| *current && *last == payload)
        {
            return Ok(false);
        }
        if payload.len() > MAX_PAYLOAD {
            let Some(cut) = parts::split(kind, &key, &payload) else {
                tracing::warn!(%kind, "a home record is too large to replicate");
                return Ok(false);
            };
            // Every part is written, even one that reads as an earlier one did: a receiver
            // joins them when the last arrives.
            for part in cut {
                self.put_record(publisher, parts::KIND, part).await?;
            }
        } else {
            self.put_record(publisher, kind, payload.clone()).await?;
        }
        publisher
            .latest
            .insert((kind.to_owned(), key), (payload, true));
        Ok(true)
    }

    /// Makes one home record.
    async fn put_record(
        &self,
        publisher: &mut Publisher,
        kind: &str,
        payload: Vec<u8>,
    ) -> Result<()> {
        let vault = publisher.settings.owner;
        let epoch = publisher.settings.epoch;
        for _ in 0..PUT_TRIES {
            let record = HomeRecord {
                vault,
                index: home_index(epoch, publisher.next_seq),
                epoch,
                kind: kind.to_owned(),
                payload: payload.clone(),
                signer: self.server_id(),
            };
            let signed = record.sign(&self.identity().signing)?.encode();
            let stored = StoredHomeRecord {
                signed,
                record,
                status: HomeStatus::Applied,
            };
            if self.store.put_home_record(&stored).await? {
                publisher.next_seq += 1;
                publisher.made += 1;
                return Ok(());
            }
            // Another pass over this vault took the index while this one read: go after it.
            for held in self.held_home_records(vault).await? {
                if held.record.epoch == epoch {
                    publisher.next_seq = publisher.next_seq.max(index_seq(held.record.index) + 1);
                }
            }
        }
        Err(FedError::Store(
            "a home record could not be written: its index stayed taken".to_owned(),
        ))
    }

    /// The parts held of the set `last` belongs to, including `last` itself.
    async fn held_parts(
        &self,
        last: &HomeRecord,
        charge: bool,
    ) -> Option<(String, u32, [u8; 32], BTreeMap<u32, Vec<u8>>)> {
        let (kind, index, total, digest, data) = parts::read(&last.payload, |part| {
            (
                part.kind,
                part.index,
                part.total,
                part.digest,
                part.data.to_vec(),
            )
        })?;
        if index + 1 != total {
            return None;
        }
        // The parts are written one after the other, so they stand just before the last, with
        // room for records another pass wrote between them. Nothing further back is read.
        let span = u64::from(total) * 2 + JOIN_SLACK;
        if charge && !self.reserve_join(last.signer, span) {
            tracing::warn!(signer = %last.signer, "a server's records asked for too much joining: the whole was not applied");
            return None;
        }
        let mut after = last.index.saturating_sub(span);
        let mut held = BTreeMap::new();
        held.insert(index, data);
        while after < last.index {
            let page = match self
                .store
                .home_records(last.vault, after, SURVEY_PAGE)
                .await
            {
                Ok(page) => page,
                Err(e) => {
                    tracing::warn!(error = %e, "the parts of a home record could not be read");
                    return None;
                }
            };
            let Some(end) = page.last().map(|stored| stored.record.index) else {
                break;
            };
            after = end;
            for stored in page {
                if stored.record.index < last.index
                    && stored.status == HomeStatus::Applied
                    && stored.record.kind == parts::KIND
                {
                    parts::read(&stored.record.payload, |part| {
                        if part.digest == digest {
                            held.insert(part.index, part.data.to_vec());
                        }
                    });
                }
            }
        }
        Some((kind, total, digest, held))
    }

    /// The record a part completes: the whole payload as a record of its kind, once the last part
    /// is applied and every part is held. `None` for an earlier part, or while one is missing.
    pub(crate) async fn joined_record(&self, last: &HomeRecord) -> Option<HomeRecord> {
        let (kind, total, digest, held) = self.held_parts(last, true).await?;
        let Some(payload) = parts::join(&held, total, &digest) else {
            tracing::warn!("a part of a home record is missing: the whole was not applied");
            return None;
        };
        Some(HomeRecord {
            kind,
            payload,
            ..last.clone()
        })
    }

    /// The whole payload of a last part, without charging the join budget. Used to decide
    /// whether the set counts on the chain bound before the last part is stored.
    pub(crate) async fn peek_joined(&self, last: &HomeRecord) -> Option<HomeRecord> {
        let (kind, total, digest, held) = self.held_parts(last, false).await?;
        let payload = parts::join(&held, total, &digest)?;
        Some(HomeRecord {
            kind,
            payload,
            ..last.clone()
        })
    }

    /// The indexes of every held part of the set `record` belongs to, and of `record` itself.
    pub(crate) async fn part_set_indexes(&self, record: &HomeRecord) -> Vec<u64> {
        let Some((_, _, digest, _)) = parts::read(&record.payload, |part| {
            (part.kind, part.index, part.digest, part.total)
        }) else {
            return vec![record.index];
        };
        let mut indexes = vec![record.index];
        let mut after = 0;
        loop {
            let page = match self
                .store
                .home_records(record.vault, after, SURVEY_PAGE)
                .await
            {
                Ok(page) => page,
                Err(_) => break,
            };
            let more = page.len() == SURVEY_PAGE as usize;
            after = page.last().map_or(after, |last| last.record.index);
            for stored in page {
                if stored.record.kind == parts::KIND
                    && parts::read(&stored.record.payload, |part| part.digest == digest)
                        .unwrap_or(false)
                    && !indexes.contains(&stored.record.index)
                {
                    indexes.push(stored.record.index);
                }
            }
            if !more {
                break;
            }
        }
        indexes
    }

    /// Makes one home record of `kind` for `vault` at its home. `None` at a server that is not the
    /// home. The payload must be a CBOR map with the entity's id as a byte string under key 1.
    pub async fn publish_home_record(
        &self,
        vault: Owner,
        kind: &str,
        payload: Vec<u8>,
    ) -> Result<Option<bool>> {
        let Some(mut publisher) = self.publisher(vault).await? else {
            return Ok(None);
        };
        Ok(Some(self.publish(&mut publisher, kind, payload).await?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload(entity: u8, fill: u8, gone: bool) -> Vec<u8> {
        let mut entries = vec![
            (0, Value::Uint(1)),
            (1, Value::bytes(&[entity; 16])),
            (2, Value::bytes(&[fill])),
        ];
        if gone {
            entries.push((GONE_KEY, Value::flag(true)));
        }
        Value::map(entries).encode()
    }

    /// Two passes over one vault read the same next index; the one that writes second must not
    /// count a record the store did not take.
    #[tokio::test]
    async fn a_record_whose_index_was_taken_is_written_after_it() {
        use crate::memory::MemoryStore;
        use crate::ports::VaultRepo as _;
        use crate::testing::identity;

        let me = identity(1, 1_800_000_000, &crate::Suite::IMPLEMENTED);
        let id = me.server;
        let replica = Replica::new(MemoryStore::new(id), std::sync::Arc::new(me));
        let vault = Owner::User(kemlock_domain::UserId::random());
        replica
            .store()
            .put_vault(&VaultFederation::federated(
                vault,
                id,
                vec![ServerId::random()],
            ))
            .await
            .expect("settings");
        let mut first = replica.publisher(vault).await.expect("read").expect("home");
        let mut second = replica.publisher(vault).await.expect("read").expect("home");

        assert!(
            replica
                .publish(&mut first, "member", payload(1, 1, false))
                .await
                .expect("written")
        );
        assert!(
            replica
                .publish(&mut second, "member", payload(2, 1, false))
                .await
                .expect("written")
        );

        let held = replica
            .store()
            .home_records(vault, 0, 10)
            .await
            .expect("read");
        let payloads: Vec<_> = held.iter().map(|h| h.record.payload.clone()).collect();
        assert_eq!(payloads, [payload(1, 1, false), payload(2, 1, false)]);
    }

    #[test]
    fn a_payload_names_its_entity_and_may_say_it_is_gone() {
        assert_eq!(entity_key(&payload(7, 1, false)), Some(vec![7; 16]));
        assert!(!is_gone(&payload(7, 1, false)));
        assert!(is_gone(&payload(7, 1, true)));
        assert_eq!(entity_key(&[0xff]), None);
        assert!(!is_gone(&[0xff]));
    }
}

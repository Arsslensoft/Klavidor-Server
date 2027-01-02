//! File Sends travel with a federated vault, as ciphertext, so a Send link keeps working when the
//! vault fails over to a replica.
//!
//! A Send is stored as it was made: its name and notes, its key and its payload are sealed on the
//! owner's device, and a file Send's bytes are an encrypted file in blob storage. A replica lists a
//! peer's Sends of a personal vault (`Sends`), keeps a row for each (the same row, the same access
//! id, so the same link) and copies the file the way it copies an attachment: in chunks (`Blob`),
//! up to [`ON_DEMAND_THRESHOLD`], with a larger one fetched the first time someone opens it. The
//! server never opens a Send: it checks lengths and formats, and the blob store checks the file is
//! a `KMA1` file (for the format that says it is) as it does for an upload.
//!
//! A space has no Sends. A Send that the owner deleted at the home is deleted at a replica that
//! copied it, at that replica's next visit to the home. After a promotion the new home holds copies
//! of Sends that were made elsewhere, so it also says what became of them to the server that made
//! them: it lists its copies back, and an entry for each it deleted ([`removal`]).

use crate::blobs::{MAX_FETCH, ON_DEMAND_THRESHOLD};
use crate::cbor::{Fields, Value};
use crate::error::{FedError, Result};
use crate::home::former_home_still_counts;
use crate::message::{MAX_PAGES_PER_VISIT, Request, Response};
use crate::replicate::{Channel, FedStore, Replica};
use kemlock_app::ports::StoreError;
use kemlock_domain::sends::{
    CLOCK_SKEW, MAX_ACCESS_COUNT, MAX_DELETION_DAYS, MAX_META_LEN, MAX_PAYLOAD_LEN,
    MAX_SEALED_KEY_LEN, PASSWORD_HASH_LEN, PASSWORD_SALT_LEN, SendFile, SendFileFormat, SendFormat,
    SendId, SendKind, SendPassword, SendRecord,
};
use kemlock_domain::{BlobId, Owner, ServerId, UserId};
use std::collections::HashSet;
use std::future::{Future, ready};
use std::time::{Duration, Instant};
use time::OffsetDateTime;

type R<T> = std::result::Result<T, StoreError>;

/// What a server lists among its descriptor's suites to say it answers `Sends` (request 17).
/// `negotiate` skips names it doesn't know, so an older peer keeps the name and ignores it; an
/// older peer would drop the session on a request type it doesn't know, so none is sent to a peer
/// that doesn't list it.
pub const SENDS_CAPABILITY: &str = "x-kemlock-sends1";
/// What a server lists to say it reads the format of a Send with a password (field 15). A format
/// 2 Send goes to no other server: one that doesn't know the field refuses the whole page.
pub const SEND_FORMAT_CAPABILITY: &str = "x-kemlock-send-format1";
/// What a server lists to say it reads a removal entry, and takes its own Sends back from the
/// vault's home without bringing a deleted one to life. Only such a peer is sent either.
pub const SEND_REMOVALS_CAPABILITY: &str = "x-kemlock-send-removals1";
/// How long the home says that a Send is gone: longer than any Send lives.
pub const REMOVALS_KEPT: time::Duration = time::Duration::days(31);
/// The most Sends one `Sends` response carries.
pub const MAX_SEND_ENTRIES: u32 = 50;
/// The most Sends one vault copies from one peer. A legitimate account holds far fewer; the cap
/// keeps a peer from filling this server's disk and database with Sends.
pub const MAX_REPLICATED_SENDS: usize = 2_000;
/// The Sends read from the store at a time for a response.
const SEND_READ_STEP: u32 = 8;
/// After this many new Sends refused for room in one visit, the rest are left out without asking
/// again: each ask is a sum over several tables.
const ROOM_REFUSALS: usize = 3;
/// A response stops growing past this many bytes of Sends, so a frame stays far below its cap.
const PAGE_BYTES: usize = 1_500_000;
/// The longest sealed part (name and notes, payload) of a Send a replica reads. Of those it reads,
/// it keeps only what is within the limits of a Send made here.
pub const MAX_SEALED: usize = 1024 * 1024;

fn millis(time: OffsetDateTime) -> u64 {
    u64::try_from(time.unix_timestamp_nanos() / 1_000_000).unwrap_or(0)
}

fn from_millis(ms: u64) -> Result<OffsetDateTime> {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(ms) * 1_000_000)
        .map_err(|_| FedError::Malformed("a time is out of range"))
}

/// A Send as it travels: deterministic CBOR, keys as in `docs/federation.md`.
pub fn send_to_value(send: &SendRecord) -> Value {
    let mut entries = vec![
        (0, Value::bytes(send.id.as_bytes())),
        (1, Value::Uint(u64::from(send.kind.code().unsigned_abs()))),
        (2, Value::Bytes(send.meta.clone())),
        (3, Value::Bytes(send.sealed_key.clone())),
        (4, Value::Bytes(send.payload.clone())),
        (8, Value::Uint(u64::from(send.access_count))),
        (9, Value::flag(send.hide_email)),
        (10, Value::flag(send.disabled)),
        (12, Value::Uint(millis(send.deletion_at))),
        (13, Value::Uint(millis(send.created_at))),
        (14, Value::Uint(millis(send.revised_at))),
    ];
    if let Some(file) = send.file {
        entries.push((
            5,
            Value::map(vec![
                (0, Value::bytes(file.blob.as_bytes())),
                (1, Value::Uint(file.size)),
                (2, Value::text(file.format.as_str())),
            ]),
        ));
    }
    if let Some(password) = &send.password {
        entries.push((
            6,
            Value::map(vec![
                (0, Value::Bytes(password.salt.clone())),
                (1, Value::Bytes(password.hash.clone())),
            ]),
        ));
        // Format 1 is never written, so it reads the same as before.
        if password.format == SendFormat::V2 {
            entries.push((15, Value::Uint(u64::from(password.format.number()))));
        }
    }
    if let Some(max) = send.max_access {
        entries.push((7, Value::Uint(u64::from(max))));
    }
    if let Some(expires) = send.expires_at {
        entries.push((11, Value::Uint(millis(expires))));
    }
    Value::map(entries)
}

/// Reads a Send, checking every length and the pairing of kind and file before anything is kept.
pub fn send_from_value(value: &Value, owner: UserId) -> Result<SendRecord> {
    let f: Fields<'_> = value.as_fields()?;
    f.only(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15])?;
    let kind = i16::try_from(f.uint(1)?)
        .ok()
        .and_then(SendKind::from_code)
        .ok_or(FedError::Malformed("an unknown Send kind"))?;
    let meta = f.bytes(2)?;
    let sealed_key = f.bytes(3)?;
    let payload = f.bytes(4)?;
    if meta.len() > MAX_SEALED
        || payload.len() > MAX_SEALED
        || sealed_key.len() > MAX_SEALED_KEY_LEN
    {
        return Err(FedError::Malformed("a sealed part of a Send is too long"));
    }
    let file = match f.get(5) {
        None => None,
        Some(v) => {
            let ff = v.as_fields()?;
            ff.only(&[0, 1, 2])?;
            let size = ff.uint(1)?;
            if size == 0 {
                return Err(FedError::Malformed("a Send file is empty"));
            }
            Some(SendFile {
                blob: BlobId::from_bytes(ff.fixed::<16>(0)?),
                size,
                format: SendFileFormat::parse(ff.text(2)?)
                    .ok_or(FedError::Malformed("an unknown Send file format"))?,
                // Only ready files are listed.
                ready: true,
            })
        }
    };
    if (kind == SendKind::File) != file.is_some() {
        return Err(FedError::Malformed("a Send's kind and file don't agree"));
    }
    let format = match f.get(15) {
        None => SendFormat::V1,
        Some(_) if f.uint(15)? == 2 && f.get(6).is_some() => SendFormat::V2,
        Some(_) => return Err(FedError::Malformed("an unknown Send format")),
    };
    let password = match f.get(6) {
        None => None,
        Some(v) => {
            let pf = v.as_fields()?;
            pf.only(&[0, 1])?;
            let (salt, hash) = (pf.bytes(0)?, pf.bytes(1)?);
            if salt.len() != PASSWORD_SALT_LEN || hash.len() != PASSWORD_HASH_LEN {
                return Err(FedError::Malformed("a Send password has the wrong length"));
            }
            Some(SendPassword {
                salt: salt.to_vec(),
                hash: hash.to_vec(),
                format,
            })
        }
    };
    let small = |key: u64| -> Result<u32> {
        u32::try_from(f.uint(key)?).map_err(|_| FedError::Malformed("a count is out of range"))
    };
    Ok(SendRecord {
        id: SendId(uuid::Uuid::from_bytes(f.fixed::<16>(0)?)),
        owner,
        kind,
        meta: meta.to_vec(),
        sealed_key: sealed_key.to_vec(),
        payload: payload.to_vec(),
        file,
        password,
        max_access: f.get(7).map(|_| small(7)).transpose()?,
        access_count: small(8)?.min(MAX_ACCESS_COUNT),
        hide_email: f.flag(9)?,
        disabled: f.flag(10)?,
        expires_at: f.get(11).map(|_| from_millis(f.uint(11)?)).transpose()?,
        deletion_at: from_millis(f.uint(12)?)?,
        created_at: from_millis(f.uint(13)?)?,
        revised_at: from_millis(f.uint(14)?)?,
    })
}

/// The entry that says the Send `id` was deleted at `at`: a note that is off, past its deletion
/// date and with nothing sealed in it, which no real Send is.
pub fn removal(owner: UserId, id: SendId, at: OffsetDateTime) -> SendRecord {
    SendRecord {
        id,
        owner,
        kind: SendKind::Text,
        meta: Vec::new(),
        sealed_key: Vec::new(),
        payload: Vec::new(),
        file: None,
        password: None,
        max_access: None,
        access_count: 0,
        hide_email: true,
        disabled: true,
        expires_at: None,
        deletion_at: at,
        created_at: at,
        revised_at: at,
    }
}

/// Whether `send` is a [`removal`] entry.
pub fn is_removal(send: &SendRecord) -> bool {
    send.disabled && send.meta.is_empty() && send.sealed_key.is_empty() && send.payload.is_empty()
}

/// The page of a home: `rows` and the removal entries of `gone`, together in id order, at most
/// `limit`. Each of the two lists must hold its first `limit` in id order.
pub fn with_removals(
    mut rows: Vec<SendRecord>,
    owner: UserId,
    gone: Vec<(SendId, OffsetDateTime)>,
    limit: u32,
) -> Vec<SendRecord> {
    let held: HashSet<SendId> = rows.iter().map(|s| s.id).collect();
    rows.extend(
        gone.into_iter()
            .filter(|(id, _)| !held.contains(id))
            .map(|(id, at)| removal(owner, id, at)),
    );
    rows.sort_by_key(|s| s.id);
    rows.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
    rows
}

/// A revision time is never stored later than `now`.
fn not_after(at: OffsetDateTime, now: OffsetDateTime) -> OffsetDateTime {
    at.min(now)
}

/// The earlier of two optional ends: a missing end is later than any date.
fn earlier(ours: Option<OffsetDateTime>, theirs: Option<OffsetDateTime>) -> Option<OffsetDateTime> {
    match (ours, theirs) {
        (Some(ours), Some(theirs)) => Some(ours.min(theirs)),
        (ours, theirs) => ours.or(theirs),
    }
}

/// `next` with the Send kept at least as closed as `held` already is.
fn never_reopen(held: &SendRecord, mut next: SendRecord) -> SendRecord {
    next.disabled |= held.disabled;
    next.expires_at = earlier(held.expires_at, next.expires_at);
    next.deletion_at = held.deletion_at.min(next.deletion_at);
    next
}

/// Whether `offered` differs from `held` in what a revision may change.
fn revision_differs(held: &SendRecord, offered: &SendRecord) -> bool {
    held.meta != offered.meta
        || held.sealed_key != offered.sealed_key
        || held.payload != offered.payload
        || held.password != offered.password
        || held.max_access != offered.max_access
        || held.hide_email != offered.hide_email
        || held.disabled != offered.disabled
        || held.expires_at != offered.expires_at
        || held.deletion_at != offered.deletion_at
        || held.revised_at != offered.revised_at
}

/// The offered row as a revision of `held`: owner, file, view count and creation stay.
fn taken(held: &SendRecord, offered: &SendRecord, now: OffsetDateTime) -> SendRecord {
    let mut next = SendRecord {
        id: held.id,
        owner: held.owner,
        kind: held.kind,
        file: held.file,
        access_count: held.access_count,
        created_at: held.created_at,
        ..offered.clone()
    };
    next.revised_at = not_after(next.revised_at, now);
    next
}

/// Closes `held` as far as `offered` does, or `None` when that changes nothing.
fn closed_further(
    held: &SendRecord,
    offered: &SendRecord,
    now: OffsetDateTime,
) -> Option<SendRecord> {
    let mut next = held.clone();
    next.disabled |= offered.disabled;
    next.expires_at = earlier(held.expires_at, offered.expires_at);
    next.deletion_at = held.deletion_at.min(offered.deletion_at);
    if next == *held {
        return None;
    }
    next.revised_at = not_after(offered.revised_at, now);
    Some(next)
}

/// When the promotion that replaced `from` was issued, if this vault still has that record.
/// A copy may take a full revision from the server it came from only up to that time. The latest
/// promotion is not that time: after two promotions the first former home was replaced earlier.
pub fn full_revision_until(
    vault: &crate::home::VaultFederation,
    earlier: &[Vec<u8>],
    from: ServerId,
) -> Option<OffsetDateTime> {
    let mut replaced = None;
    let mut consider = |envelope: &[u8]| {
        let Ok(record) = crate::home::peek_promotion(envelope) else {
            return;
        };
        if record.previous_home == from {
            replaced =
                Some(replaced.map_or(record.issued_at, |held: u64| held.max(record.issued_at)));
        }
    };
    for envelope in earlier {
        consider(envelope);
    }
    if let Some(envelope) = vault.promotion.as_deref() {
        consider(envelope);
    }
    let issued = replaced?;
    OffsetDateTime::from_unix_timestamp(i64::try_from(issued).ok()?).ok()
}

/// The row `held` with what `offered`, from the server `from`, changes about it, or `None` when
/// nothing is taken. The owner, the file and the view count are never changed here.
///
/// The vault's home says what a Send is: its revision is taken when it is newer. When it is not
/// newer but differs, a copy (`copied_from` names the server it came from) takes the home's
/// revision and a Send made here keeps its row; in both, the Send is never reopened. The server
/// a copy came from, once it is not the home, may take a full revision that is newer than the
/// row held and not after `former_full_until` (the promotion that replaced it); after that time
/// it may only close the Send further: switch it off, or end it sooner. A server that was the
/// home and still counts (`was_home`) may also close a Send further. A revision time later
/// than `now` is stored as `now`.
#[allow(clippy::too_many_arguments)]
pub fn revised(
    held: &SendRecord,
    offered: &SendRecord,
    from: ServerId,
    from_home: bool,
    copied_from: Option<ServerId>,
    was_home: bool,
    former_full_until: Option<OffsetDateTime>,
    now: OffsetDateTime,
) -> Option<SendRecord> {
    let newer = offered.revised_at > held.revised_at;
    if from_home && newer {
        let next = taken(held, offered, now);
        return (next != *held).then_some(next);
    }
    if from_home && revision_differs(held, offered) {
        if copied_from.is_some() {
            let next = never_reopen(held, taken(held, offered, now));
            return (next != *held).then_some(next);
        }
        return closed_further(held, offered, now);
    }
    if copied_from == Some(from) && newer {
        if former_full_until.is_some_and(|until| offered.revised_at <= until) {
            let next = taken(held, offered, now);
            return (next != *held).then_some(next);
        }
        return closed_further(held, offered, now);
    }
    if was_home && newer {
        return closed_further(held, offered, now);
    }
    None
}

/// What a peer's Send would add to what an account keeps here, as the account's own use counts it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SendCost {
    /// Whether it is a Send this server doesn't hold yet, and not one getting longer.
    pub new: bool,
    /// Bytes of the sealed parts of a text Send.
    pub vault_bytes: u64,
    /// Bytes of a file Send: its sealed parts, and its file when it is new.
    pub file_bytes: u64,
    /// Bytes of a new file, for the limit on files in Sends.
    pub upload: u64,
}

impl SendCost {
    /// The cost of `send`: all of it when new, else what it gains on `held`.
    fn of(send: &SendRecord, held: Option<&SendRecord>) -> SendCost {
        let sealed = |s: &SendRecord| (s.meta.len() as u64).saturating_add(s.payload.len() as u64);
        let upload = match held {
            None => send.file.map_or(0, |file| file.size),
            Some(_) => 0,
        };
        let bytes = sealed(send).saturating_sub(held.map_or(0, sealed));
        let file = held.unwrap_or(send).file.is_some();
        SendCost {
            new: held.is_none(),
            vault_bytes: if file { 0 } else { bytes },
            file_bytes: if file {
                bytes.saturating_add(upload)
            } else {
                0
            },
            upload,
        }
    }
}

/// Whether the sealed parts of `send` are within what a Send made here may have.
fn within_bounds(send: &SendRecord) -> bool {
    send.meta.len() <= MAX_META_LEN
        && send.payload.len() <= MAX_PAYLOAD_LEN
        && send.sealed_key.len() <= MAX_SEALED_KEY_LEN
}

/// Holds the dates of `send` to the longest a Send made here may last.
fn bound_dates(send: &mut SendRecord, now: OffsetDateTime) {
    let latest = now + time::Duration::days(MAX_DELETION_DAYS) + CLOCK_SKEW;
    send.deletion_at = send.deletion_at.min(latest);
    send.expires_at = send.expires_at.map(|at| at.min(latest));
}

/// What keeping a replicated Send did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendApply {
    /// A row was added.
    Added,
    /// The row was newer at the peer, or had fewer views, and took that.
    Updated,
    /// Nothing changed (or the id belongs to another account, which is refused).
    Unchanged,
}

/// What federation needs from storage to move Sends. The defaults say there are none.
pub trait SendSync: Send + Sync {
    /// The Sends of `owner` with an id after `after`, in id order, at most `limit`: those that are
    /// text, and the file Sends whose bytes are here. Nothing for a space. A copy that came from
    /// `not_from` is left out: handing a server its own Sends back would bring a deleted one to life.
    fn sends_after(
        &self,
        _owner: Owner,
        _after: SendId,
        _limit: u32,
        _not_from: ServerId,
    ) -> impl Future<Output = R<Vec<SendRecord>>> + Send {
        ready(Ok(Vec::new()))
    }

    /// As [`sends_after`](Self::sends_after), for a server that is the vault's home, asked by one
    /// that lists [`SEND_REMOVALS_CAPABILITY`]: the copies are listed to the server they came from
    /// too, with a [`removal`] entry for each copy deleted here within [`REMOVALS_KEPT`].
    /// `deleted_only` leaves out a purge and a copy dropped because a list no longer named it:
    /// a former home may say a Send is gone for good only when it was deleted.
    fn sends_after_as_home(
        &self,
        _owner: Owner,
        _after: SendId,
        _limit: u32,
        _deleted_only: bool,
    ) -> impl Future<Output = R<Vec<SendRecord>>> + Send {
        ready(Ok(Vec::new()))
    }

    /// The Send whose file is stored as `blob`, if any.
    fn send_of_blob(&self, _blob: BlobId) -> impl Future<Output = R<Option<SendRecord>>> + Send {
        ready(Ok(None))
    }

    /// The Send with this id, if any.
    fn send_row(&self, _id: SendId) -> impl Future<Output = R<Option<SendRecord>>> + Send {
        ready(Ok(None))
    }

    /// Whether no row may be added for `send`, which this server doesn't hold: its id is one
    /// another account's Send had here, or one whose Send was deleted for good.
    fn refuses_new_send(&self, _send: &SendRecord) -> impl Future<Output = R<bool>> + Send {
        ready(Ok(false))
    }

    /// Keeps a Send a peer holds: adds the row (only when `from` is the vault's federated home),
    /// marking it as copied from `from`, or takes what [`revised`] allows and a larger view count
    /// into the row held. Never changes the owner or the file of a row.
    fn apply_replicated_send(
        &self,
        _from: ServerId,
        _send: &SendRecord,
    ) -> impl Future<Output = R<SendApply>> + Send {
        ready(Ok(SendApply::Unchanged))
    }

    /// The ids of the Sends of `owner` this server copied from `from`.
    fn replicated_send_ids(
        &self,
        _owner: Owner,
        _from: ServerId,
    ) -> impl Future<Output = R<Vec<SendId>>> + Send {
        ready(Ok(Vec::new()))
    }

    /// Whether the Send was copied from a peer, and not made here.
    fn is_replicated_send(&self, _id: SendId) -> impl Future<Output = R<bool>> + Send {
        ready(Ok(false))
    }

    /// Deletes a Send of `owner` that the vault's home says is gone, made here or copied, for
    /// good: returns the row it was. The file's bytes are the caller's to delete.
    fn forget_send(
        &self,
        _owner: UserId,
        _id: SendId,
    ) -> impl Future<Output = R<Option<SendRecord>>> + Send {
        ready(Ok(None))
    }

    /// Deletes a Send that was copied from a peer, returning its file's blob if it had one. The
    /// file's bytes are the caller's to delete.
    fn drop_replicated_send(&self, _id: SendId) -> impl Future<Output = R<Option<BlobId>>> + Send {
        ready(Ok(None))
    }
}

/// What [`Replica::sync_sends`] did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SendReport {
    /// Rows added.
    pub rows: usize,
    /// Rows that took a newer revision.
    pub updated: usize,
    /// Files copied.
    pub fetched: usize,
    /// Files left for their first use, because they are over the threshold.
    pub deferred: usize,
    /// Sends left out: a file that couldn't be fetched, was too large or didn't check.
    pub skipped: usize,
    /// Sends deleted because the home or the server they came from no longer holds them.
    pub removed: usize,
}

impl<S: FedStore> Replica<S> {
    /// Serves a page of the Sends of `vault` to a peer. `as_home` says this server is the vault's
    /// home.
    pub(crate) async fn serve_sends(
        &self,
        peer: ServerId,
        vault: Owner,
        after: [u8; 16],
        limit: u32,
        as_home: bool,
        now: u64,
    ) -> Result<Response> {
        self.meter_export(peer, 0, now)?;
        let page = limit.clamp(1, MAX_SEND_ENTRIES) as usize;
        let peers = self.store.list_peers().await?;
        let asker = peers.iter().find(|p| p.id == peer);
        let reads_format = asker.is_some_and(|p| p.advertises(SEND_FORMAT_CAPABILITY));
        let tells_removals = asker.is_some_and(|p| p.advertises(SEND_REMOVALS_CAPABILITY));
        let former = self
            .store
            .get_vault(vault)
            .await?
            .is_some_and(|v| former_home_still_counts(&v, self.server_id(), now));
        // The home lists every Send it holds, copies from the asker included, so a former
        // home still hears a later switch. Removals stay for a peer that says it reads them.
        let tell_all = as_home || (former && tells_removals);
        let mut from = SendId(uuid::Uuid::from_bytes(after));
        let mut entries = Vec::new();
        let mut bytes = 0usize;
        let sealed = |s: &SendRecord| s.meta.len() + s.payload.len() + s.sealed_key.len();
        // What was read for this answer, which the peer is held to like any other read.
        let mut read = 0u64;
        // A few rows at a time: a whole page of long Sends is far more than one answer carries.
        let more = loop {
            let ask = SEND_READ_STEP + 1;
            let mut rows = if tell_all {
                self.store
                    .sends_after_as_home(vault, from, ask, !as_home)
                    .await?
            } else {
                self.store.sends_after(vault, from, ask, peer).await?
            };
            if !tells_removals {
                rows.retain(|row| !is_removal(row));
            }
            read = rows
                .iter()
                .fold(read, |total, row| total.saturating_add(sealed(row) as u64));
            let further = rows.len() > SEND_READ_STEP as usize;
            let mut full = false;
            for row in rows.into_iter().take(SEND_READ_STEP as usize) {
                if entries.len() >= page {
                    full = true;
                    break;
                }
                from = row.id;
                // Left out for a peer that can't read it, which then drops a copy it held.
                if row.format() == SendFormat::V2 && !reads_format {
                    continue;
                }
                bytes += sealed(&row) + 200;
                if !entries.is_empty() && bytes > PAGE_BYTES {
                    full = true;
                    break;
                }
                entries.push(row);
            }
            // A page that was left out whole must not read as the end of the list, so the
            // reading goes on until there is an entry or the list ends.
            if full || !further || entries.len() >= page {
                break full || further;
            }
        };
        self.meter_export(peer, read, now)?;
        Ok(Response::Sends {
            vault,
            entries,
            more,
        })
    }

    /// Copies the Sends of the personal vault `vault` that `peer` holds: a new row (and its file,
    /// when small enough) is taken only when `peer` is the vault's current home; any other server
    /// in the set may only update rows already held here (higher view counts, or revisions of
    /// copies that came from it). When `peer` is the vault's home, the copies it no longer holds
    /// are deleted. Returns what it did; a Send whose file can't be had or that a non-home server
    /// tries to introduce is counted in `skipped`.
    pub async fn sync_sends<C: Channel>(
        &self,
        channel: &mut C,
        peer: ServerId,
        vault: Owner,
    ) -> Result<SendReport> {
        let far = Instant::now() + Duration::from_secs(60 * 60 * 24);
        self.sync_sends_until(channel, peer, vault, far).await
    }

    /// [`sync_sends`](Self::sync_sends) that copies no file past `until`: what didn't arrive is
    /// left for a later visit.
    pub async fn sync_sends_until<C: Channel>(
        &self,
        channel: &mut C,
        peer: ServerId,
        vault: Owner,
        until: Instant,
    ) -> Result<SendReport> {
        let settings = self.authorize(peer, vault).await?;
        let Owner::User(owner) = vault else {
            return Ok(SendReport::default());
        };
        let from_home = settings.home == peer;
        let now = OffsetDateTime::now_utc()
            .unix_timestamp()
            .max(0)
            .unsigned_abs();
        let from_former = former_home_still_counts(&settings, peer, now);
        let mut report = SendReport::default();
        let mut seen: HashSet<SendId> = HashSet::new();
        // What this peer's copies already are here, to hold the vault to its share of rows.
        let known: HashSet<SendId> = self
            .store
            .replicated_send_ids(vault, peer)
            .await?
            .into_iter()
            .collect();
        let mut after = [0u8; 16];
        // Whether the peer's list was read to its end: only then is `seen` all of it.
        let mut listed = false;
        let mut room_refusals = 0usize;
        for _ in 0..MAX_PAGES_PER_VISIT {
            let response = channel
                .call(&Request::Sends {
                    vault,
                    after,
                    limit: MAX_SEND_ENTRIES,
                })
                .await?;
            let (entries, more) = match response {
                Response::Sends {
                    vault: v,
                    entries,
                    more,
                } if v == vault => (entries, more),
                Response::Error { detail, .. } => return Err(FedError::Remote(detail)),
                _ => return Err(FedError::Malformed("an unexpected response to a Send list")),
            };
            let Some(last) = entries.last() else {
                listed = true;
                break;
            };
            if *last.id.as_bytes() <= after {
                return Err(FedError::Malformed("the Sends are not in order"));
            }
            after = *last.id.as_bytes();
            for entry in &entries {
                if entry.owner != owner {
                    return Err(FedError::Malformed("a Send names another owner"));
                }
                // The home's word, or a former home that still counts, deletes a Send. From any
                // other server the entry says no more than a list that leaves the Send out.
                if is_removal(entry) {
                    if (from_home || from_former)
                        && let Some(gone) = self.store.forget_send(owner, entry.id).await?
                    {
                        if let Some(file) = gone.file {
                            self.delete_unheld_file(file.blob).await?;
                        }
                        report.removed += 1;
                    }
                    continue;
                }
                seen.insert(entry.id);
                // Only the vault's home may introduce a new Send for its account: another replica
                // in the set may only bring higher view counts (or revisions of copies it
                // previously provided as home), never create a Send in the account's name.
                let held = self.store.send_row(entry.id).await?;
                let have_row = held.is_some();
                if !have_row && !from_home {
                    tracing::info!(
                        %peer,
                        send = %entry.id,
                        "a new Send from a server that is not the vault's home was refused"
                    );
                    report.skipped += 1;
                    continue;
                }
                // A peer can't fill the disk with Sends: past the share a vault may hold from one
                // peer, only the copies already here are kept up to date.
                if !have_row && known.len().saturating_add(report.rows) >= MAX_REPLICATED_SENDS {
                    report.skipped += 1;
                    continue;
                }
                // Whether its file could be had has no bearing on deleting what the peer dropped:
                // `seen` is the peer's whole list.
                self.take_send(
                    channel,
                    peer,
                    entry,
                    held.as_ref(),
                    until,
                    &mut report,
                    &mut room_refusals,
                )
                .await?;
            }
            if !more {
                listed = true;
                break;
            }
        }
        // A copy is deleted when the server it came from no longer lists it, whichever server
        // that is: a Send deleted at the home, and a copy made from a replica's relay of it. The
        // list is in id order, so a list read in part is complete up to the last id read: a copy
        // at or below it that wasn't listed is gone, and the rest is judged at a later visit.
        let read_to = after;
        let mut ids = self.store.replicated_send_ids(vault, peer).await?;
        ids.retain(|id| !seen.contains(id) && (listed || *id.as_bytes() <= read_to));
        for id in ids {
            if let Some(blob) = self.store.drop_replicated_send(id).await? {
                self.delete_unheld_file(blob).await?;
            }
            report.removed += 1;
        }
        Ok(report)
    }

    /// Deletes the file of a Send that is gone, only when no other row holds it: a copy never
    /// deletes what it doesn't own.
    async fn delete_unheld_file(&self, blob: BlobId) -> Result<()> {
        if let Some(files) = &self.files
            && self.store.send_of_blob(blob).await?.is_none()
            && self.store.attachment_of_blob(blob).await?.is_none()
            && let Err(e) = files.delete(blob).await
        {
            tracing::info!(error = %e, "a deleted Send's file stayed in storage");
        }
        Ok(())
    }

    /// Keeps one Send of a peer, with its file, held to what a Send made here is held to. `held`
    /// is the row this server has of it. `false` when it was left out.
    #[allow(clippy::too_many_arguments)]
    async fn take_send<C: Channel>(
        &self,
        channel: &mut C,
        peer: ServerId,
        entry: &SendRecord,
        held: Option<&SendRecord>,
        until: Instant,
        report: &mut SendReport,
        room_refusals: &mut usize,
    ) -> Result<bool> {
        if !within_bounds(entry) {
            tracing::info!(%peer, send = %entry.id, "a Send is longer than this server takes");
            report.skipped += 1;
            return Ok(false);
        }
        let mut bounded = entry.clone();
        bound_dates(&mut bounded, OffsetDateTime::now_utc());
        let entry = &bounded;
        let have_row = held.is_some();
        // Asked before its file is fetched, which no row would then name.
        if !have_row && self.store.refuses_new_send(entry).await? {
            report.skipped += 1;
            return Ok(false);
        }
        let owner = Owner::User(entry.owner);
        let cost = SendCost::of(entry, held);
        if !have_row {
            // No room here: the copy is not made yet, so a later visit takes it.
            if !self.may_store_peer_data() {
                report.deferred += 1;
                return Ok(false);
            }
            if *room_refusals >= ROOM_REFUSALS {
                report.skipped += 1;
                return Ok(false);
            }
            if entry.file.is_some_and(|f| f.size > self.largest_file()) {
                tracing::info!(%peer, send = %entry.id, "no room for a Send");
                report.skipped += 1;
                return Ok(false);
            }
            if !self.send_takes(owner, cost).await {
                tracing::info!(%peer, send = %entry.id, "no room for a Send");
                *room_refusals += 1;
                report.skipped += 1;
                return Ok(false);
            }
        }
        if let Some(file) = entry.file {
            // A file Send needs file storage, and a server without it takes the notes only.
            if self.files.is_none()
                || file.size > MAX_FETCH
                || (!have_row && file.size > self.largest_file())
            {
                report.skipped += 1;
                return Ok(false);
            }
            // A copy owns its file alone. A blob another Send or an attachment already holds is
            // not taken: writing it would overwrite that file, and deleting the copy later
            // would delete it.
            let other_send = self.store.send_of_blob(file.blob).await?;
            let held_elsewhere = other_send.is_some_and(|other| other.id != entry.id)
                || self.store.attachment_of_blob(file.blob).await?.is_some();
            if held_elsewhere {
                tracing::info!(%peer, send = %entry.id, "a Send names a file another row holds");
                report.skipped += 1;
                return Ok(false);
            }
            let present = match &self.files {
                Some(files) => files
                    .has(file.blob)
                    .await
                    .map_err(|_| FedError::Store("blob storage failed".to_owned()))?,
                None => true,
            };
            if !present && !have_row && file.size <= ON_DEMAND_THRESHOLD {
                // Left for later, without reserving, once the visit has no time left.
                if Instant::now() >= until {
                    report.deferred += 1;
                    return Ok(false);
                }
                // Held to so many bytes an hour from one peer, as attachments are. What arrived
                // is kept for the next visit; only what didn't come is given back.
                if !self.reserve_taken(peer, file.size) {
                    report.deferred += 1;
                    return Ok(false);
                }
                let fetched = self
                    .fetch_file_until(
                        channel,
                        owner,
                        file.blob,
                        file.size,
                        Some(until),
                        Some(peer),
                    )
                    .await;
                match fetched {
                    Ok((true, _)) => report.fetched += 1,
                    Ok((false, _)) => {
                        report.deferred += 1;
                        return Ok(false);
                    }
                    Err(e) => {
                        let send = entry.id;
                        tracing::info!(%peer, %send, error = %e, "a Send's file didn't copy");
                        report.skipped += 1;
                        return Ok(false);
                    }
                }
            } else if !present && file.size > ON_DEMAND_THRESHOLD {
                report.deferred += 1;
            }
        }
        // A Send that got longer needs room, as an edit here does. Without it, what it holds here
        // stays and the rest of the revision is taken: its dates, its switch, its password.
        let gained = cost.vault_bytes.saturating_add(cost.file_bytes);
        if let Some(held) = held
            && gained > 0
            && (!self.may_store_peer_data() || !self.send_takes(owner, cost).await)
        {
            bounded.meta.clone_from(&held.meta);
            bounded.payload.clone_from(&held.payload);
        }
        match self.store.apply_replicated_send(peer, &bounded).await? {
            SendApply::Added => report.rows += 1,
            SendApply::Updated => report.updated += 1,
            SendApply::Unchanged => {}
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    fn sample(file: Option<SendFile>) -> SendRecord {
        SendRecord {
            id: SendId::random(),
            owner: UserId::random(),
            kind: if file.is_some() {
                SendKind::File
            } else {
                SendKind::Text
            },
            meta: vec![1; 40],
            sealed_key: vec![2; 64],
            payload: vec![3; 90],
            file,
            password: Some(SendPassword {
                format: SendFormat::V1,
                salt: vec![4; PASSWORD_SALT_LEN],
                hash: vec![5; PASSWORD_HASH_LEN],
            }),
            max_access: Some(5),
            access_count: 2,
            hide_email: true,
            disabled: false,
            expires_at: Some(datetime!(2026-12-01 10:00:00 UTC)),
            deletion_at: datetime!(2026-12-24 10:00:00 UTC),
            created_at: datetime!(2026-11-24 10:00:00 UTC),
            revised_at: datetime!(2026-11-25 10:00:00.123 UTC),
        }
    }

    fn file(format: SendFileFormat) -> SendFile {
        SendFile {
            blob: BlobId::random(),
            size: 4096,
            format,
            ready: true,
        }
    }

    #[test]
    fn a_send_round_trips_with_and_without_its_options() {
        for send in [sample(Some(file(SendFileFormat::Kma1))), sample(None)] {
            let bytes = send_to_value(&send).encode();
            let back = send_from_value(&Value::decode(&bytes).expect("decode"), send.owner);
            assert_eq!(back, Ok(send));
        }
        let mut bare = sample(None);
        bare.password = None;
        bare.max_access = None;
        bare.expires_at = None;
        let value = send_to_value(&bare);
        assert_eq!(send_from_value(&value, bare.owner), Ok(bare));
    }

    #[test]
    fn a_send_that_disagrees_with_itself_is_refused() {
        let owner = UserId::random();
        // A file kind without a file, and a file on a note.
        let mut text = sample(None);
        text.owner = owner;
        let mut value = send_to_value(&text);
        if let Value::Map(entries) = &mut value {
            for (k, v) in entries.iter_mut() {
                if *k == 1 {
                    *v = Value::Uint(1);
                }
            }
        }
        assert!(send_from_value(&value, owner).is_err());
        let mut with_file = sample(Some(file(SendFileFormat::Kma1)));
        with_file.owner = owner;
        let mut value = send_to_value(&with_file);
        if let Value::Map(entries) = &mut value {
            for (k, v) in entries.iter_mut() {
                if *k == 1 {
                    *v = Value::Uint(0);
                }
            }
        }
        assert!(send_from_value(&value, owner).is_err());
    }

    #[test]
    fn a_view_count_past_the_most_a_send_holds_is_brought_down_to_it() {
        let mut send = sample(None);
        send.access_count = u32::MAX;
        let back = send_from_value(&send_to_value(&send), send.owner).expect("read");
        assert_eq!(back.access_count, MAX_ACCESS_COUNT);
    }

    #[test]
    fn lengths_and_unknown_fields_are_checked() {
        let owner = UserId::random();
        let send = sample(None);
        let with = |key: u64, new: Value| {
            let mut value = send_to_value(&send);
            if let Value::Map(entries) = &mut value {
                entries.retain(|(k, _)| *k != key);
                entries.push((key, new));
                entries.sort_by_key(|(k, _)| *k);
            }
            value
        };
        assert!(send_from_value(&with(2, Value::Bytes(vec![0; MAX_SEALED + 1])), owner).is_err());
        assert!(
            send_from_value(
                &with(3, Value::Bytes(vec![0; MAX_SEALED_KEY_LEN + 1])),
                owner
            )
            .is_err()
        );
        assert!(
            send_from_value(
                &with(
                    6,
                    Value::map(vec![
                        (0, Value::Bytes(vec![0; 5])),
                        (1, Value::Bytes(vec![0; PASSWORD_HASH_LEN])),
                    ])
                ),
                owner
            )
            .is_err()
        );
        assert!(send_from_value(&with(15, Value::Uint(1)), owner).is_err());
        assert!(send_from_value(&with(1, Value::Uint(7)), owner).is_err());
        let mut empty = sample(Some(file(SendFileFormat::Kma1)));
        empty.file = empty.file.map(|f| SendFile { size: 0, ..f });
        assert!(send_from_value(&send_to_value(&empty), empty.owner).is_err());
    }

    // ---- replication between two in-memory servers ----

    use crate::blobs::BlobFiles;
    use crate::memory::MemoryStore;
    use crate::suite::Suite;
    use crate::testing::identity;
    use kemlock_app::federation_view::BoxFut;
    use kemlock_app::files::BlobError;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    const NOW: u64 = 1_800_000_000;

    /// File storage in memory.
    #[derive(Default)]
    struct Files {
        held: Mutex<HashMap<BlobId, Vec<u8>>>,
    }

    impl Files {
        fn put(&self, blob: BlobId, data: Vec<u8>) {
            self.held.lock().expect("lock").insert(blob, data);
        }

        fn get(&self, blob: BlobId) -> Option<Vec<u8>> {
            self.held.lock().expect("lock").get(&blob).cloned()
        }
    }

    impl BlobFiles for Files {
        fn read_chunk(
            &self,
            blob: BlobId,
            offset: u64,
            len: u32,
        ) -> BoxFut<'_, std::result::Result<(u64, Vec<u8>), BlobError>> {
            Box::pin(async move {
                let held = self.held.lock().expect("lock");
                let data = held.get(&blob).ok_or(BlobError::NotFound)?;
                let start = usize::try_from(offset)
                    .unwrap_or(usize::MAX)
                    .min(data.len());
                let end = start.saturating_add(len as usize).min(data.len());
                Ok((data.len() as u64, data[start..end].to_vec()))
            })
        }

        fn has(&self, blob: BlobId) -> BoxFut<'_, std::result::Result<bool, BlobError>> {
            Box::pin(async move { Ok(self.get(blob).is_some()) })
        }

        fn store(
            &self,
            blob: BlobId,
            data: Vec<u8>,
        ) -> BoxFut<'_, std::result::Result<(), BlobError>> {
            Box::pin(async move {
                self.put(blob, data);
                Ok(())
            })
        }

        fn delete(&self, blob: BlobId) -> BoxFut<'_, std::result::Result<(), BlobError>> {
            Box::pin(async move {
                self.held.lock().expect("lock").remove(&blob);
                Ok(())
            })
        }
    }

    struct Direct<'a> {
        remote: &'a Replica<MemoryStore>,
        caller: ServerId,
    }

    impl Channel for Direct<'_> {
        async fn call(&mut self, request: &Request) -> Result<Response> {
            Ok(self.remote.serve(self.caller, request, NOW).await.response)
        }
    }

    struct Pair {
        a: Replica<MemoryStore>,
        b: Replica<MemoryStore>,
        a_files: Arc<Files>,
        b_files: Arc<Files>,
        a_id: ServerId,
        b_id: ServerId,
        vault: Owner,
        user: UserId,
    }

    /// A is the home of a personal vault, B its replica.
    async fn pair() -> Pair {
        let ia = identity(1, NOW, &Suite::IMPLEMENTED);
        let ib = identity(2, NOW, &Suite::IMPLEMENTED);
        let (a_files, b_files) = (Arc::new(Files::default()), Arc::new(Files::default()));
        let a = Replica::new(MemoryStore::new(ia.server), Arc::new(ia.clone()))
            .with_blob_files(a_files.clone());
        let b = Replica::new(MemoryStore::new(ib.server), Arc::new(ib.clone()))
            .with_blob_files(b_files.clone());
        a.pin_peer(&ib.descriptor, NOW).await.expect("pin");
        b.pin_peer(&ia.descriptor, NOW).await.expect("pin");
        let user = UserId::random();
        let vault = Owner::User(user);
        a.federate(vault, vec![ib.server]).await.expect("federate");
        b.accept_vault(vault, ia.server, vec![ib.server])
            .await
            .expect("accept");
        Pair {
            a,
            b,
            a_files,
            b_files,
            a_id: ia.server,
            b_id: ib.server,
            vault,
            user,
        }
    }

    impl Pair {
        fn send(&self, file: Option<(u64, SendFileFormat)>) -> SendRecord {
            let mut send = sample(file.map(|(size, format)| SendFile {
                blob: BlobId::random(),
                size,
                format,
                ready: true,
            }));
            send.owner = self.user;
            send
        }

        /// A file Send at A whose bytes are there.
        fn file_send(&self, len: usize, format: SendFileFormat) -> SendRecord {
            let send = self.send(Some((len as u64, format)));
            let blob = send.file.map(|f| f.blob).expect("file");
            self.a_files
                .put(blob, (0..len).map(|i| (i % 251) as u8).collect());
            self.a.store.put_send(send.clone());
            send
        }

        async fn sync(&self) -> Result<SendReport> {
            let mut channel = Direct {
                remote: &self.a,
                caller: self.b_id,
            };
            self.b.sync_sends(&mut channel, self.a_id, self.vault).await
        }
    }

    #[tokio::test]
    async fn a_note_and_file_send_copy_to_the_replica() {
        let t = pair().await;
        let note = t.send(None);
        t.a.store.put_send(note.clone());
        let kma1 = t.file_send(5000, SendFileFormat::Kma1);

        let report = t.sync().await.expect("sync");
        assert_eq!((report.rows, report.fetched, report.skipped), (2, 1, 0));
        for sent in [&note, &kma1] {
            assert_eq!(t.b.store.send(sent.id).as_ref(), Some(sent));
        }
        let kb = kma1.file.expect("file").blob;
        assert_eq!(t.b_files.get(kb), t.a_files.get(kb));

        // A second visit has nothing to do.
        assert_eq!(t.sync().await, Ok(SendReport::default()));
    }

    #[tokio::test]
    async fn a_peer_cannot_fill_the_replica_with_sends() {
        let t = pair().await;
        let mut sent = Vec::new();
        for _ in 0..MAX_REPLICATED_SENDS + 3 {
            let send = t.send(None);
            t.a.store.put_send(send.clone());
            sent.push(send);
        }
        let report = t.sync().await.expect("sync");
        assert_eq!(
            (report.rows, report.skipped),
            (MAX_REPLICATED_SENDS, 3),
            "the share a vault may hold from one peer"
        );
        let held = sent
            .iter()
            .filter(|s| t.b.store.send(s.id).is_some())
            .count();
        assert_eq!(held, MAX_REPLICATED_SENDS);

        // The copies already held still follow the peer, and a visit adds nothing more.
        let again = t.sync().await.expect("sync");
        assert_eq!((again.rows, again.skipped), (0, 3));
    }

    #[tokio::test]
    async fn a_copy_is_held_to_the_lengths_and_dates_of_a_send_made_here() {
        let t = pair().await;
        let mut long = t.send(None);
        long.payload = vec![3; MAX_PAYLOAD_LEN + 1];
        let mut lasting = t.send(None);
        lasting.deletion_at = OffsetDateTime::now_utc() + time::Duration::days(3_650);
        lasting.expires_at = Some(lasting.deletion_at);
        t.a.store.put_send(long.clone());
        t.a.store.put_send(lasting.clone());

        let report = t.sync().await.expect("sync");
        assert_eq!((report.rows, report.skipped), (1, 1));
        assert!(t.b.store.send(long.id).is_none());
        let held = t.b.store.send(lasting.id).expect("held");
        let latest = OffsetDateTime::now_utc() + time::Duration::days(MAX_DELETION_DAYS + 1);
        assert!(held.deletion_at < latest);
        assert_eq!(held.expires_at, Some(held.deletion_at));
    }

    #[tokio::test]
    async fn a_note_of_a_peer_needs_room_on_the_server_and_in_the_account() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let mut t = pair().await;
        let (disk, account) = (
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(true)),
        );
        let (has_disk, has_room) = (disk.clone(), account.clone());
        t.b =
            t.b.with_room(move || has_disk.load(Ordering::SeqCst))
                .with_send_room(move |_, _| {
                    let room = has_room.load(Ordering::SeqCst);
                    Box::pin(async move { room })
                });
        let mut note = t.send(None);
        t.a.store.put_send(note.clone());

        // The disk is full, then the account: no row.
        assert_eq!(t.sync().await.expect("sync").deferred, 1);
        disk.store(true, Ordering::SeqCst);
        account.store(false, Ordering::SeqCst);
        assert_eq!(t.sync().await.expect("sync").skipped, 1);
        assert!(t.b.store.send(note.id).is_none());

        account.store(true, Ordering::SeqCst);
        assert_eq!(t.sync().await.expect("sync").rows, 1);

        // Without room it does not grow, and is still switched off.
        account.store(false, Ordering::SeqCst);
        let kept = note.payload.clone();
        note.payload = vec![3; 5_000];
        note.disabled = true;
        note.revised_at += time::Duration::hours(1);
        t.a.store.put_send(note.clone());
        assert_eq!(t.sync().await.expect("sync").updated, 1);
        let held = t.b.store.send(note.id).expect("held");
        assert_eq!((held.payload, held.disabled), (kept, true));
    }

    #[tokio::test]
    async fn after_a_few_refusals_for_room_the_other_new_sends_are_left_out() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let mut t = pair().await;
        let asked = Arc::new(AtomicUsize::new(0));
        let count = asked.clone();
        t.b = t.b.with_send_room(move |_, _| {
            count.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { false })
        });
        for _ in 0..10 {
            t.a.store.put_send(t.send(None));
        }
        let report = t.sync().await.expect("sync");
        assert_eq!(report.rows, 0);
        assert_eq!(report.skipped, 10);
        assert_eq!(asked.load(Ordering::SeqCst), ROOM_REFUSALS);
    }

    #[tokio::test]
    async fn a_peers_send_file_is_held_to_the_largest_file_and_the_hourly_share() {
        let mut t = pair().await;
        t.b = t.b.with_largest_file(|| 1_000).with_take_back_budget(1_000);
        let large = t.file_send(1_001, SendFileFormat::Kma1);
        let first = t.file_send(600, SendFileFormat::Kma1);
        let second = t.file_send(600, SendFileFormat::Kma1);

        let report = t.sync().await.expect("sync");
        // One of the two fits the hour, and the other waits.
        assert_eq!((report.rows, report.fetched), (1, 1));
        assert_eq!((report.skipped, report.deferred), (1, 1));
        assert!(t.b.store.send(large.id).is_none());
        let held = [first, second]
            .iter()
            .filter(|s| t.b.store.send(s.id).is_some())
            .count();
        assert_eq!(held, 1);
    }

    #[tokio::test]
    async fn no_send_file_is_copied_once_the_time_is_up() {
        let t = pair().await;
        let send = t.file_send(600, SendFileFormat::Kma1);
        let mut channel = Direct {
            remote: &t.a,
            caller: t.b_id,
        };
        let report =
            t.b.sync_sends_until(&mut channel, t.a_id, t.vault, Instant::now())
                .await
                .expect("sync");
        assert_eq!((report.fetched, report.deferred), (0, 1));
        assert!(t.b.store.send(send.id).is_none());
        assert_eq!(t.b_files.get(send.file.expect("file").blob), None);
    }

    #[tokio::test]
    async fn a_visit_with_no_time_left_does_not_use_the_hourly_share() {
        let mut t = pair().await;
        t.b = t.b.with_take_back_budget(600);
        let send = t.file_send(600, SendFileFormat::Kma1);
        let mut channel = Direct {
            remote: &t.a,
            caller: t.b_id,
        };
        let report =
            t.b.sync_sends_until(&mut channel, t.a_id, t.vault, Instant::now())
                .await
                .expect("sync");
        assert_eq!((report.fetched, report.deferred), (0, 1));
        assert!(t.b.store.send(send.id).is_none());
        // The share is untouched: a later visit can still take the file.
        assert!(t.b.reserve_taken(t.a_id, 600));
    }

    #[tokio::test]
    async fn a_list_is_read_in_pages_and_counted_against_the_peer() {
        use crate::quota::WorkLimits;
        let t = pair().await;
        for _ in 0..MAX_SEND_ENTRIES + 3 {
            t.a.store.put_send(t.send(None));
        }
        let asked = Request::Sends {
            vault: t.vault,
            after: [0; 16],
            limit: MAX_SEND_ENTRIES,
        };
        let page = t.a.serve(t.b_id, &asked, NOW).await.response;
        assert!(
            matches!(&page, Response::Sends { entries, more: true, .. }
                if entries.len() == MAX_SEND_ENTRIES as usize),
            "{page:?}"
        );
        // A peer that has had its share of reads is refused.
        let a = t.a.with_work_limits(WorkLimits {
            export_bytes_per_window: 1,
            ..WorkLimits::default()
        });
        let refused = a.serve(t.b_id, &asked, NOW).await.response;
        assert!(matches!(refused, Response::Error { .. }), "{refused:?}");
    }

    #[tokio::test]
    async fn a_file_over_the_threshold_gets_its_row_and_waits_for_first_use() {
        let t = pair().await;
        let big = t.send(Some((ON_DEMAND_THRESHOLD + 1, SendFileFormat::Kma1)));
        t.a.store.put_send(big.clone());
        let report = t.sync().await.expect("sync");
        assert_eq!((report.rows, report.fetched, report.deferred), (1, 0, 1));
        assert!(t.b.store.send(big.id).is_some());
        assert_eq!(t.b_files.get(big.file.expect("file").blob), None);
    }

    #[tokio::test]
    async fn a_file_that_cannot_be_fetched_leaves_its_send_out_and_the_rest_go_on() {
        let t = pair().await;
        // The row is listed at A, but its bytes are gone there.
        let lost = t.send(Some((4000, SendFileFormat::Kma1)));
        t.a.store.put_send(lost.clone());
        let fine = t.send(None);
        t.a.store.put_send(fine.clone());
        let report = t.sync().await.expect("sync");
        assert_eq!((report.rows, report.skipped), (1, 1));
        assert!(t.b.store.send(lost.id).is_none());
        assert!(t.b.store.send(fine.id).is_some());

        // A file past the cap is never taken.
        let huge = t.send(Some((MAX_FETCH + 1, SendFileFormat::Kma1)));
        t.a.store.put_send(huge.clone());
        let report = t.sync().await.expect("sync");
        assert!(t.b.store.send(huge.id).is_none());
        assert_eq!(
            report.skipped, 2,
            "the lost one is tried again, the huge one is refused"
        );
    }

    #[tokio::test]
    async fn a_new_send_whose_file_is_over_this_servers_limit_is_not_taken() {
        let mut t = pair().await;
        t.b = t.b.with_largest_file(|| 100);
        let large = t.send(Some((4000, SendFileFormat::Kma1)));
        t.a.store.put_send(large.clone());
        let report = t.sync().await.expect("sync");
        assert_eq!((report.rows, report.skipped), (0, 1));
        assert!(t.b.store.send(large.id).is_none());
    }

    #[tokio::test]
    async fn a_newer_revision_and_a_higher_view_count_reach_the_replica() {
        let t = pair().await;
        let send = t.send(None);
        t.a.store.put_send(send.clone());
        t.sync().await.expect("sync");

        // Views used at the replica don't go backwards when A has fewer.
        let mut at_b = t.b.store.send(send.id).expect("copied");
        at_b.access_count = 4;
        t.b.store.put_send(at_b);
        let mut edited = send.clone();
        edited.disabled = true;
        edited.max_access = Some(9);
        edited.revised_at = send.revised_at + time::Duration::hours(1);
        t.a.store.put_send(edited.clone());
        let report = t.sync().await.expect("sync");
        assert_eq!((report.rows, report.updated), (0, 1));
        let now = t.b.store.send(send.id).expect("held");
        assert!(now.disabled);
        assert_eq!(now.max_access, Some(9));
        assert_eq!(now.access_count, 4);

        // And A's higher count reaches B.
        let mut counted = edited;
        counted.access_count = 7;
        t.a.store.put_send(counted);
        t.sync().await.expect("sync");
        assert_eq!(t.b.store.send(send.id).expect("held").access_count, 7);
    }

    #[tokio::test]
    async fn the_homes_edit_reaches_a_copy_that_carries_a_later_time() {
        let t = pair().await;
        let mut send = t.send(None);
        send.max_access = None;
        t.a.store.put_send(send.clone());
        t.sync().await.expect("sync");
        // The replica's copy looks later than the edit, as a view once made it.
        let mut viewed = send.clone();
        viewed.revised_at += time::Duration::hours(2);
        t.b.store.put_send(viewed);
        let mut off = send.clone();
        off.disabled = true;
        off.revised_at += time::Duration::hours(1);
        t.a.store.put_send(off.clone());
        assert_eq!(t.sync().await.expect("sync").updated, 1);
        assert!(t.b.store.send(send.id).expect("held").disabled);
    }

    #[tokio::test]
    async fn another_peer_cannot_rewrite_a_copy_or_a_send_made_at_the_replica() {
        use crate::home::VaultFederation;
        use crate::ports::VaultRepo as _;
        let t = pair().await;
        let mut copied = t.send(None);
        copied.max_access = None;
        t.a.store.put_send(copied.clone());
        t.sync().await.expect("sync");
        let mut local = t.send(None);
        local.max_access = None;
        t.b.store.put_send(local.clone());
        assert_eq!(t.b.store.send(copied.id), Some(copied.clone()));

        // A server in the set with a newer revision of each that clears the password and
        // disables it: its revision is refused for both (it isn't the server the copy came from,
        // nor the vault's home, and the other was never copied), but a larger view count is taken
        // of a Send with no view limit.
        let stranger = ServerId::random();
        for target in [&copied, &local] {
            let mut hostile = target.clone();
            hostile.revised_at += time::Duration::days(1);
            hostile.password = None;
            hostile.disabled = true;
            assert_eq!(
                t.b.store.apply_replicated_send(stranger, &hostile).await,
                Ok(SendApply::Unchanged)
            );
            hostile.access_count += 5;
            assert_eq!(
                t.b.store.apply_replicated_send(stranger, &hostile).await,
                Ok(SendApply::Updated)
            );
        }
        for target in [&copied, &local] {
            let held = t.b.store.send(target.id).expect("held");
            assert_eq!(held.access_count, target.access_count + 5);
            assert_eq!(
                SendRecord {
                    access_count: target.access_count,
                    ..held
                },
                *target
            );
        }

        // A promotion makes the stranger the home: from then on its revision is taken.
        t.b.store
            .put_vault(&VaultFederation::federated(t.vault, stranger, vec![t.a_id]))
            .await
            .expect("settings");
        let mut revised = copied.clone();
        revised.revised_at += time::Duration::days(2);
        revised.disabled = true;
        assert_eq!(
            t.b.store.apply_replicated_send(stranger, &revised).await,
            Ok(SendApply::Updated)
        );
        t.b.store
            .put_vault(&VaultFederation::federated(t.vault, t.a_id, vec![stranger]))
            .await
            .expect("settings");

        // A limited Send is opened at its home only, so a server that never was its home can't
        // use its views up.
        let mut limited = t.send(None);
        limited.max_access = Some(3);
        t.b.store.put_send(limited.clone());
        let mut claimed = limited.clone();
        claimed.access_count = 3;
        assert_eq!(
            t.b.store
                .apply_replicated_send(ServerId::random(), &claimed)
                .await,
            Ok(SendApply::Unchanged)
        );
        assert_eq!(t.b.store.send(limited.id), Some(limited));

        // The server the copy came from can still update it.
        let mut update = copied.clone();
        update.revised_at += time::Duration::days(3);
        update.disabled = false;
        assert_eq!(
            t.b.store.apply_replicated_send(t.a_id, &update).await,
            Ok(SendApply::Updated)
        );
        assert!(!t.b.store.send(copied.id).expect("held").disabled);
    }

    #[test]
    fn a_removal_entry_survives_the_wire_and_no_send_reads_as_one() {
        let owner = UserId::random();
        let entry = removal(owner, SendId::random(), datetime!(2026-11-25 10:00:00 UTC));
        let bytes = send_to_value(&entry).encode();
        let back = send_from_value(&Value::decode(&bytes).expect("decode"), owner);
        assert_eq!(back, Ok(entry.clone()));
        assert!(is_removal(&entry));
        let mut off = sample(None);
        off.disabled = true;
        assert!(!is_removal(&off));
    }

    #[tokio::test]
    async fn what_the_new_home_does_reaches_the_server_a_send_was_made_on() {
        use crate::home::VaultFederation;
        use crate::ports::VaultRepo as _;
        use crate::testing::identity_advertising;
        let extras = [SENDS_CAPABILITY, SEND_REMOVALS_CAPABILITY];
        let ia = identity_advertising(1, NOW, &Suite::IMPLEMENTED, &extras);
        let ib = identity_advertising(2, NOW, &Suite::IMPLEMENTED, &extras);
        let a = Replica::new(MemoryStore::new(ia.server), Arc::new(ia.clone()));
        let b = Replica::new(MemoryStore::new(ib.server), Arc::new(ib.clone()));
        a.pin_peer(&ib.descriptor, NOW).await.expect("pin");
        b.pin_peer(&ia.descriptor, NOW).await.expect("pin");
        let user = UserId::random();
        let vault = Owner::User(user);
        a.federate(vault, vec![ib.server]).await.expect("federate");
        b.accept_vault(vault, ia.server, vec![ib.server])
            .await
            .expect("accept");

        let mut gone = sample(None);
        gone.owner = user;
        let mut off = sample(None);
        off.owner = user;
        a.store.put_send(gone.clone());
        a.store.put_send(off.clone());
        let mut from_a = Direct {
            remote: &a,
            caller: ib.server,
        };
        b.sync_sends(&mut from_a, ia.server, vault)
            .await
            .expect("copied");

        // B is promoted, and the owner deletes one Send there and switches the other off.
        for store in [&a.store, &b.store] {
            store
                .put_vault(&VaultFederation::federated(
                    vault,
                    ib.server,
                    vec![ia.server],
                ))
                .await
                .expect("settings");
        }
        b.store.remove_send(gone.id);
        let mut switched = off.clone();
        switched.disabled = true;
        switched.revised_at += time::Duration::hours(1);
        b.store.put_send(switched.clone());

        let mut from_b = Direct {
            remote: &b,
            caller: ia.server,
        };
        let report = a
            .sync_sends(&mut from_b, ib.server, vault)
            .await
            .expect("sync from the new home");
        assert_eq!((report.removed, report.updated, report.rows), (1, 1, 0));
        assert_eq!(a.store.send(gone.id), None);
        assert_eq!(a.store.send(off.id), Some(switched));
        // Nothing more to do, and the deleted one stays deleted.
        let again = a
            .sync_sends(&mut from_b, ib.server, vault)
            .await
            .expect("again");
        assert_eq!(again, SendReport::default());
    }

    #[tokio::test]
    async fn the_former_home_can_only_close_a_send_further() {
        use crate::home::VaultFederation;
        use crate::ports::VaultRepo as _;
        let t = pair().await;
        let send = t.send(None);
        t.a.store.put_send(send.clone());
        t.sync().await.expect("sync");
        t.b.store
            .put_vault(&VaultFederation::federated(t.vault, t.b_id, vec![t.a_id]))
            .await
            .expect("settings");

        let mut looser = send.clone();
        looser.revised_at += time::Duration::hours(1);
        looser.password = None;
        looser.expires_at = None;
        looser.deletion_at += time::Duration::days(1);
        assert_eq!(
            t.b.store.apply_replicated_send(t.a_id, &looser).await,
            Ok(SendApply::Unchanged)
        );
        let mut closing = looser;
        closing.disabled = true;
        closing.deletion_at = send.deletion_at - time::Duration::days(1);
        assert_eq!(
            t.b.store.apply_replicated_send(t.a_id, &closing).await,
            Ok(SendApply::Updated)
        );
        assert_eq!(
            t.b.store.send(send.id),
            Some(SendRecord {
                disabled: true,
                deletion_at: closing.deletion_at,
                revised_at: closing.revised_at,
                ..send
            })
        );
    }

    #[tokio::test]
    async fn a_send_the_home_dropped_goes_from_the_replica_but_one_made_there_stays() {
        let t = pair().await;
        let gone = t.file_send(600, SendFileFormat::Kma1);
        let kept = t.send(None);
        t.a.store.put_send(kept.clone());
        t.sync().await.expect("sync");
        let blob = gone.file.expect("file").blob;
        assert!(t.b_files.get(blob).is_some());

        // The owner made another Send at the replica itself.
        let local = t.send(None);
        t.b.store.put_send(local.clone());

        t.a.store.remove_send(gone.id);
        let report = t.sync().await.expect("sync");
        assert_eq!(report.removed, 1);
        assert!(t.b.store.send(gone.id).is_none());
        assert_eq!(t.b_files.get(blob), None, "the file went with it");
        assert!(t.b.store.send(kept.id).is_some());
        assert!(t.b.store.send(local.id).is_some());
    }

    #[tokio::test]
    async fn an_unfederated_vault_and_a_stranger_get_nothing() {
        let t = pair().await;
        let space = Owner::Space(kemlock_domain::SpaceId::random());
        let mut channel = Direct {
            remote: &t.a,
            caller: t.b_id,
        };
        // Not a vault either server federates: refused before anything is asked.
        assert!(t.b.sync_sends(&mut channel, t.a_id, space).await.is_err());

        // A server that is not paired may not list the Sends.
        let stranger = identity(9, NOW, &Suite::IMPLEMENTED);
        let asked =
            t.a.serve(
                stranger.server,
                &Request::Sends {
                    vault: t.vault,
                    after: [0; 16],
                    limit: 50,
                },
                NOW,
            )
            .await;
        assert!(matches!(asked.response, Response::Error { .. }));
    }

    #[tokio::test]
    async fn a_file_is_only_served_to_the_vault_of_its_owner() {
        let t = pair().await;
        let send = t.file_send(500, SendFileFormat::Kma1);
        let blob = send.file.expect("file").blob;
        let other = Owner::User(UserId::random());
        let ask = |vault| Request::Blob {
            vault,
            blob,
            offset: 0,
            len: 100,
        };
        let mine = t.a.serve(t.b_id, &ask(t.vault), NOW).await.response;
        assert!(
            matches!(mine, Response::BlobChunk { size: 500, .. }),
            "{mine:?}"
        );
        let wrong = t.a.serve(t.b_id, &ask(other), NOW).await.response;
        assert!(matches!(wrong, Response::Error { .. }));
    }

    #[tokio::test]
    async fn a_copy_is_not_handed_back_so_a_send_deleted_at_home_stays_deleted() {
        let t = pair().await;
        let gone = t.send(None);
        t.a.store.put_send(gone.clone());
        t.sync().await.expect("sync");
        assert!(t.b.store.send(gone.id).is_some());

        // The owner deletes it at the home. The home asks the replica for its Sends...
        t.a.store.remove_send(gone.id);
        let mut to_b = Direct {
            remote: &t.b,
            caller: t.a_id,
        };
        let listed = to_b
            .call(&Request::Sends {
                vault: t.vault,
                after: [0; 16],
                limit: 50,
            })
            .await
            .expect("answer");
        // ...and the copy is not among them, so the home can't take it back.
        assert!(
            matches!(&listed, Response::Sends { entries, .. } if entries.is_empty()),
            "{listed:?}"
        );
        // The replica drops it at its next visit.
        assert_eq!(t.sync().await.expect("sync").removed, 1);

        // A Send made at the replica is listed to the home.
        let local = t.send(None);
        t.b.store.put_send(local.clone());
        let listed = to_b
            .call(&Request::Sends {
                vault: t.vault,
                after: [0; 16],
                limit: 50,
            })
            .await
            .expect("answer");
        assert!(
            matches!(&listed, Response::Sends { entries, .. } if entries.len() == 1 && entries[0].id == local.id)
        );
    }

    /// A home whose list never ends: the first page names `first`, every later one a new Send.
    struct Endless {
        first: SendRecord,
        calls: u128,
        owner: UserId,
    }

    impl Channel for Endless {
        async fn call(&mut self, request: &Request) -> Result<Response> {
            let Request::Sends { vault, .. } = request else {
                return Err(FedError::Malformed("not a Send list"));
            };
            let entry = if self.calls == 0 {
                self.first.clone()
            } else {
                let mut filler = sample(None);
                filler.id = SendId(uuid::Uuid::from_u128(1000 + self.calls));
                filler.owner = self.owner;
                filler
            };
            self.calls += 1;
            Ok(Response::Sends {
                vault: *vault,
                entries: vec![entry],
                more: true,
            })
        }
    }

    #[tokio::test]
    async fn a_list_read_in_part_still_deletes_the_copies_below_where_it_stopped() {
        let t = pair().await;
        let at = |n: u128| {
            let mut send = t.send(None);
            send.id = SendId(uuid::Uuid::from_u128(n));
            send
        };
        // Three copies: one below what the visit will read, the one it reads, and one past it.
        let (below, read, beyond) = (at(10), at(20), at(u128::MAX));
        for send in [&below, &read, &beyond] {
            t.a.store.put_send(send.clone());
        }
        t.sync().await.expect("sync");
        assert_eq!(t.b.store.send_ids().len(), 3);

        // The home no longer lists the first, and its list is longer than one visit reads.
        let mut channel = Endless {
            first: read.clone(),
            calls: 0,
            owner: t.user,
        };
        let report =
            t.b.sync_sends(&mut channel, t.a_id, t.vault)
                .await
                .expect("sync");
        assert_eq!(channel.calls, MAX_PAGES_PER_VISIT as u128);
        assert_eq!(report.removed, 1);
        assert!(t.b.store.send(below.id).is_none());
        // What the visit did not reach stays until a visit reads that far.
        assert!(t.b.store.send(read.id).is_some());
        assert!(t.b.store.send(beyond.id).is_some());
    }

    #[tokio::test]
    async fn a_send_that_cannot_be_copied_does_not_hold_back_the_deletion_of_others() {
        let t = pair().await;
        let gone = t.send(None);
        t.a.store.put_send(gone.clone());
        t.sync().await.expect("sync");

        // A file the replica won't take stays in the home's list for good.
        let huge = t.send(Some((MAX_FETCH + 1, SendFileFormat::Kma1)));
        t.a.store.put_send(huge);
        t.a.store.remove_send(gone.id);
        let report = t.sync().await.expect("sync");
        assert_eq!((report.skipped, report.removed), (1, 1));
        assert!(t.b.store.send(gone.id).is_none());
    }

    #[tokio::test]
    async fn a_send_naming_a_file_another_row_holds_is_refused_and_that_file_is_left_alone() {
        let t = pair().await;
        // The replica holds a Send of its own, with a file.
        let own = t.send(Some((300, SendFileFormat::Kma1)));
        let blob = own.file.expect("file").blob;
        t.b.store.put_send(own.clone());
        t.b_files.put(blob, vec![7; 300]);

        // The home's Send names the same blob, as a hostile or broken home could.
        let mut stolen = t.send(Some((300, SendFileFormat::Kma1)));
        stolen.file = stolen.file.map(|f| SendFile { blob, ..f });
        t.a.store.put_send(stolen.clone());
        t.a_files.put(blob, vec![9; 300]);

        let report = t.sync().await.expect("sync");
        assert_eq!((report.rows, report.skipped), (0, 1));
        assert!(t.b.store.send(stolen.id).is_none());
        assert_eq!(t.b_files.get(blob), Some(vec![7; 300]), "not overwritten");
        assert!(t.b.store.send(own.id).is_some());
    }

    #[tokio::test]
    async fn deleting_a_copy_leaves_a_file_another_row_holds() {
        let t = pair().await;
        let copied = t.file_send(200, SendFileFormat::Kma1);
        t.sync().await.expect("sync");
        let blob = copied.file.expect("file").blob;
        // Another Send here comes to name the same blob (a row from before the check).
        let mut other = t.send(Some((200, SendFileFormat::Kma1)));
        other.file = other.file.map(|f| SendFile { blob, ..f });
        t.b.store.put_send(other.clone());

        t.a.store.remove_send(copied.id);
        let report = t.sync().await.expect("sync");
        assert_eq!(report.removed, 1);
        assert!(t.b_files.get(blob).is_some(), "the other row's file stays");
    }

    #[tokio::test]
    async fn a_server_without_file_storage_still_copies_notes() {
        let t = pair().await;
        // A replica of the same vault with no file storage configured.
        let ic = identity(3, NOW, &Suite::IMPLEMENTED);
        let ia = identity(1, NOW, &Suite::IMPLEMENTED);
        let c = Replica::new(MemoryStore::new(ic.server), Arc::new(ic.clone()));
        let home = Replica::new(MemoryStore::new(ia.server), Arc::new(ia.clone()))
            .with_blob_files(t.a_files.clone());
        c.pin_peer(&ia.descriptor, NOW).await.expect("pin");
        home.pin_peer(&ic.descriptor, NOW).await.expect("pin");
        home.federate(t.vault, vec![ic.server])
            .await
            .expect("federate");
        c.accept_vault(t.vault, ia.server, vec![ic.server])
            .await
            .expect("accept");

        let note = t.send(None);
        home.store.put_send(note.clone());
        let file = t.send(Some((300, SendFileFormat::Kma1)));
        t.a_files.put(file.file.expect("file").blob, vec![1; 300]);
        home.store.put_send(file.clone());

        let mut channel = Direct {
            remote: &home,
            caller: ic.server,
        };
        let report = c
            .sync_sends(&mut channel, ia.server, t.vault)
            .await
            .expect("sync");
        assert_eq!((report.rows, report.skipped), (1, 1));
        assert!(c.store.send(note.id).is_some());
        assert!(
            c.store.send(file.id).is_none(),
            "no row for a file it can't hold"
        );
    }

    #[tokio::test]
    async fn only_the_vault_home_may_introduce_new_sends_including_after_promotion() {
        let ia = identity(1, NOW, &Suite::IMPLEMENTED);
        let ib = identity(2, NOW, &Suite::IMPLEMENTED);
        let ic = identity(3, NOW, &Suite::IMPLEMENTED);
        let (a_files, b_files, c_files) = (
            Arc::new(Files::default()),
            Arc::new(Files::default()),
            Arc::new(Files::default()),
        );
        let a = Replica::new(MemoryStore::new(ia.server), Arc::new(ia.clone()))
            .with_blob_files(a_files.clone());
        let b = Replica::new(MemoryStore::new(ib.server), Arc::new(ib.clone()))
            .with_blob_files(b_files.clone());
        let c = Replica::new(MemoryStore::new(ic.server), Arc::new(ic.clone()))
            .with_blob_files(c_files.clone());
        for (server, peers) in [
            (&a, [&ib.descriptor, &ic.descriptor]),
            (&b, [&ia.descriptor, &ic.descriptor]),
            (&c, [&ia.descriptor, &ib.descriptor]),
        ] {
            for desc in peers {
                server.pin_peer(desc, NOW).await.expect("pin");
            }
        }
        let user = UserId::random();
        let vault = Owner::User(user);
        a.federate(vault, vec![ib.server, ic.server])
            .await
            .expect("federate");
        for replica in [&b, &c] {
            replica
                .accept_vault(vault, ia.server, vec![ib.server, ic.server])
                .await
                .expect("accept");
        }

        let make_note = |hide_email: bool| {
            let mut s = sample(None);
            s.owner = user;
            s.hide_email = hide_email;
            // No view limit: a replica opens it, so its count is heard.
            s.max_access = None;
            s
        };
        let make_file = |files: &Files, len: usize| {
            let mut s = sample(Some(SendFile {
                blob: BlobId::random(),
                size: len as u64,
                format: SendFileFormat::Kma1,
                ready: true,
            }));
            s.owner = user;
            s.hide_email = false;
            files.put(s.file.expect("file").blob, vec![5; len]);
            s
        };

        // Home A creates a note and a file Send: replica B takes both.
        let home_note = make_note(false);
        let home_file = make_file(&a_files, 400);
        a.store.put_send(home_note.clone());
        a.store.put_send(home_file.clone());
        let mut b_from_a = Direct {
            remote: &a,
            caller: ib.server,
        };
        let report = b
            .sync_sends(&mut b_from_a, ia.server, vault)
            .await
            .expect("sync from home");
        assert_eq!((report.rows, report.fetched, report.skipped), (2, 1, 0));
        assert_eq!(b.store.send(home_note.id), Some(home_note.clone()));
        assert_eq!(b.store.send(home_file.id), Some(home_file.clone()));

        // C (a non-home replica) also holds A's note with a higher view count, and tries to
        // inject a brand-new note (with hide_email: false) and a brand-new file Send.
        let mut c_from_a = Direct {
            remote: &a,
            caller: ic.server,
        };
        c.sync_sends(&mut c_from_a, ia.server, vault)
            .await
            .expect("c syncs from home");
        let mut viewed = c.store.send(home_note.id).expect("copied");
        viewed.access_count += 3;
        c.store.put_send(viewed);
        let rogue_note = make_note(false);
        let rogue_file = make_file(&c_files, 500);
        let rogue_blob = rogue_file.file.expect("file").blob;
        c.store.put_send(rogue_note.clone());
        c.store.put_send(rogue_file.clone());

        // B syncing from C takes the higher view count on the existing Send, but refuses both
        // new Sends and fetches neither file.
        let mut b_from_c = Direct {
            remote: &c,
            caller: ib.server,
        };
        let report = b
            .sync_sends(&mut b_from_c, ic.server, vault)
            .await
            .expect("sync from non-home replica");
        assert_eq!(
            (report.rows, report.updated, report.fetched, report.skipped),
            (0, 1, 0, 2)
        );
        assert!(b.store.send(rogue_note.id).is_none());
        assert!(b.store.send(rogue_file.id).is_none());
        assert_eq!(
            b_files.get(rogue_blob),
            None,
            "no file fetched for refused Send"
        );
        assert_eq!(
            b.store.send(home_note.id).expect("held").access_count,
            home_note.access_count + 3
        );

        // Home A syncing from C likewise refuses C's injected Sends.
        let mut a_from_c = Direct {
            remote: &c,
            caller: ia.server,
        };
        let report = a
            .sync_sends(&mut a_from_c, ic.server, vault)
            .await
            .expect("home syncs from replica");
        assert_eq!((report.rows, report.fetched, report.skipped), (0, 0, 2));
        assert!(a.store.send(rogue_note.id).is_none());
        assert!(a.store.send(rogue_file.id).is_none());
        assert_eq!(a_files.get(rogue_blob), None);

        // Verified promotion: C becomes the new home, and both A's and B's admins accept it.
        let promotion = c.promote(vault, NOW).await.expect("promote C");
        for (target, id) in [(&a, ia.server), (&b, ib.server)] {
            let mut channel = Direct {
                remote: target,
                caller: ic.server,
            };
            c.announce(&mut channel, promotion.clone())
                .await
                .expect_err("held for admin");
            let next = target.accept_demotion(vault).await.expect("admin accepts");
            assert_eq!(next.home, ic.server, "promoted at {id}");
        }

        // Now that C is the verified home, B accepts C's new Sends (and their files).
        let report = b
            .sync_sends(&mut b_from_c, ic.server, vault)
            .await
            .expect("sync from new home");
        assert_eq!((report.rows, report.fetched, report.skipped), (2, 1, 0));
        assert_eq!(b.store.send(rogue_note.id), Some(rogue_note));
        assert_eq!(b.store.send(rogue_file.id), Some(rogue_file));
        assert_eq!(b_files.get(rogue_blob), c_files.get(rogue_blob));

        // And the old home A (now a replica) can no longer introduce new Sends at B.
        let late_from_old_home = make_note(false);
        a.store.put_send(late_from_old_home.clone());
        let report = b
            .sync_sends(&mut b_from_a, ia.server, vault)
            .await
            .expect("sync from old home");
        assert_eq!((report.rows, report.skipped), (0, 1));
        assert!(b.store.send(late_from_old_home.id).is_none());
    }

    /// Three servers of one vault, each reading removal entries.
    async fn trio() -> (
        Replica<MemoryStore>,
        Replica<MemoryStore>,
        Replica<MemoryStore>,
        ServerId,
        ServerId,
        ServerId,
        Owner,
        UserId,
    ) {
        use crate::testing::identity_advertising;
        let extras = [SENDS_CAPABILITY, SEND_REMOVALS_CAPABILITY];
        let ia = identity_advertising(1, NOW, &Suite::IMPLEMENTED, &extras);
        let ib = identity_advertising(2, NOW, &Suite::IMPLEMENTED, &extras);
        let ic = identity_advertising(3, NOW, &Suite::IMPLEMENTED, &extras);
        let a = Replica::new(MemoryStore::new(ia.server), Arc::new(ia.clone()));
        let b = Replica::new(MemoryStore::new(ib.server), Arc::new(ib.clone()));
        let c = Replica::new(MemoryStore::new(ic.server), Arc::new(ic.clone()));
        for (server, peers) in [
            (&a, [&ib.descriptor, &ic.descriptor]),
            (&b, [&ia.descriptor, &ic.descriptor]),
            (&c, [&ia.descriptor, &ib.descriptor]),
        ] {
            for desc in peers {
                server.pin_peer(desc, NOW).await.expect("pin");
            }
        }
        let user = UserId::random();
        let vault = Owner::User(user);
        a.federate(vault, vec![ib.server, ic.server])
            .await
            .expect("federate");
        for replica in [&b, &c] {
            replica
                .accept_vault(vault, ia.server, vec![ib.server, ic.server])
                .await
                .expect("accept");
        }
        (a, b, c, ia.server, ib.server, ic.server, vault, user)
    }

    async fn visit(
        from: &Replica<MemoryStore>,
        to: &Replica<MemoryStore>,
        caller: ServerId,
        peer: ServerId,
        vault: Owner,
    ) -> SendReport {
        let mut channel = Direct {
            remote: from,
            caller,
        };
        to.sync_sends(&mut channel, peer, vault)
            .await
            .expect("sync")
    }

    #[tokio::test]
    async fn a_send_deleted_at_the_home_is_named_gone_after_the_home_is_lost() {
        use crate::home::VaultFederation;
        use crate::ports::VaultRepo as _;
        let (a, b, c, a_id, b_id, c_id, vault, user) = trio().await;
        let mut send = sample(None);
        send.owner = user;
        a.store.put_send(send.clone());
        visit(&a, &b, b_id, a_id, vault).await;
        visit(&a, &c, c_id, a_id, vault).await;
        assert!(c.store.send(send.id).is_some());

        // The owner deletes at A. B visits and drops its copy. A is then lost, and B is home.
        a.store.remove_send(send.id);
        visit(&a, &b, b_id, a_id, vault).await;
        assert!(b.store.send(send.id).is_none());
        for store in [&b.store, &c.store] {
            store
                .put_vault(&VaultFederation::federated(vault, b_id, vec![a_id, c_id]))
                .await
                .expect("settings");
        }
        let report = visit(&b, &c, c_id, b_id, vault).await;
        assert_eq!(report.removed, 1);
        assert!(c.store.send(send.id).is_none());
    }

    #[tokio::test]
    async fn a_send_deleted_at_the_home_again_is_named_gone_to_a_copy_from_elsewhere() {
        use crate::home::VaultFederation;
        use crate::ports::VaultRepo as _;
        let (a, b, c, a_id, b_id, c_id, vault, user) = trio().await;
        let mut send = sample(None);
        send.owner = user;
        a.store.put_send(send.clone());
        visit(&a, &b, b_id, a_id, vault).await;

        // B is home, C copies from B, then A is home again and the owner deletes there.
        for store in [&a.store, &b.store, &c.store] {
            store
                .put_vault(&VaultFederation::federated(vault, b_id, vec![a_id, c_id]))
                .await
                .expect("settings");
        }
        visit(&b, &c, c_id, b_id, vault).await;
        assert!(c.store.send(send.id).is_some());
        for store in [&a.store, &c.store] {
            store
                .put_vault(&VaultFederation::federated(vault, a_id, vec![b_id, c_id]))
                .await
                .expect("settings");
        }
        a.store.remove_send(send.id);
        let report = visit(&a, &c, c_id, a_id, vault).await;
        assert_eq!(report.removed, 1);
        assert!(c.store.send(send.id).is_none());
    }

    #[tokio::test]
    async fn the_homes_switch_off_closes_a_send_whose_row_looks_later() {
        use crate::home::VaultFederation;
        use crate::ports::VaultRepo as _;
        let t = pair().await;
        let send = t.send(None);
        t.a.store.put_send(send.clone());
        t.sync().await.expect("sync");
        t.b.store
            .put_vault(&VaultFederation::federated(t.vault, t.b_id, vec![t.a_id]))
            .await
            .expect("settings");
        t.a.store
            .put_vault(&VaultFederation::federated(t.vault, t.b_id, vec![t.a_id]))
            .await
            .expect("settings");

        // A view at A moved the row later, as a released server did. B, now home, switched off
        // at an earlier time.
        let mut viewed = send.clone();
        viewed.revised_at += time::Duration::hours(2);
        t.a.store.put_send(viewed);
        let mut off = send.clone();
        off.disabled = true;
        off.revised_at += time::Duration::hours(1);
        t.b.store.put_send(off);
        let mut from_b = Direct {
            remote: &t.b,
            caller: t.a_id,
        };
        t.a.sync_sends(&mut from_b, t.b_id, t.vault)
            .await
            .expect("sync");
        assert!(t.a.store.send(send.id).expect("held").disabled);
    }

    #[tokio::test]
    async fn a_copy_does_not_reopen_when_the_new_home_still_holds_an_older_row() {
        use crate::home::VaultFederation;
        use crate::ports::VaultRepo as _;
        let (a, b, c, a_id, b_id, c_id, vault, user) = trio().await;
        let mut send = sample(None);
        send.owner = user;
        a.store.put_send(send.clone());
        visit(&a, &b, b_id, a_id, vault).await;
        visit(&a, &c, c_id, a_id, vault).await;

        let mut off = send.clone();
        off.disabled = true;
        off.revised_at += time::Duration::hours(1);
        a.store.put_send(off);
        visit(&a, &c, c_id, a_id, vault).await;
        assert!(c.store.send(send.id).expect("held").disabled);

        // A is lost, B is home with the older open row. C visits B.
        for store in [&b.store, &c.store] {
            store
                .put_vault(&VaultFederation::federated(vault, b_id, vec![a_id, c_id]))
                .await
                .expect("settings");
        }
        visit(&b, &c, c_id, b_id, vault).await;
        assert!(c.store.send(send.id).expect("held").disabled);
    }

    async fn promote_b(t: &Pair) {
        let promotion = t.b.promote(t.vault, NOW).await.expect("promote");
        let mut channel = Direct {
            remote: &t.a,
            caller: t.b_id,
        };
        t.b.announce(&mut channel, promotion)
            .await
            .expect_err("held for admin");
        t.a.accept_demotion(t.vault).await.expect("admin accepts");
    }

    #[tokio::test]
    async fn a_former_homes_edit_before_the_promotion_is_taken_in_full() {
        let t = pair().await;
        let mut send = t.send(None);
        send.password = None;
        t.a.store.put_send(send.clone());
        t.sync().await.expect("sync");

        let mut guarded = send.clone();
        guarded.password = sample(None).password;
        guarded.revised_at += time::Duration::hours(1);
        t.a.store.put_send(guarded.clone());
        promote_b(&t).await;
        let mut from_a = Direct {
            remote: &t.a,
            caller: t.b_id,
        };
        t.b.sync_sends(&mut from_a, t.a_id, t.vault)
            .await
            .expect("sync");
        assert_eq!(
            t.b.store.send(send.id).expect("held").password,
            guarded.password
        );
    }

    #[tokio::test]
    async fn a_former_homes_edit_after_the_promotion_only_closes() {
        let t = pair().await;
        let mut send = t.send(None);
        send.password = None;
        t.a.store.put_send(send.clone());
        t.sync().await.expect("sync");
        promote_b(&t).await;

        let mut guarded = send.clone();
        guarded.password = sample(None).password;
        guarded.revised_at = OffsetDateTime::from_unix_timestamp(NOW as i64 + 3_600).expect("time");
        t.a.store.put_send(guarded);
        let mut from_a = Direct {
            remote: &t.a,
            caller: t.b_id,
        };
        t.b.sync_sends(&mut from_a, t.a_id, t.vault)
            .await
            .expect("sync");
        assert!(t.b.store.send(send.id).expect("held").password.is_none());
    }

    async fn promote_to(
        from: &Replica<MemoryStore>,
        others: &[&Replica<MemoryStore>],
        vault: Owner,
        new_home: ServerId,
    ) {
        let promotion = from.promote(vault, NOW).await.expect("promote");
        for target in others {
            let mut channel = Direct {
                remote: target,
                caller: new_home,
            };
            from.announce(&mut channel, promotion.clone())
                .await
                .expect_err("held for admin");
            target.accept_demotion(vault).await.expect("admin accepts");
        }
    }

    #[tokio::test]
    async fn a_former_home_still_closes_a_send_after_a_second_promotion() {
        let (a, b, c, a_id, b_id, c_id, vault, user) = trio().await;
        let mut send = sample(None);
        send.owner = user;
        a.store.put_send(send.clone());
        visit(&a, &b, b_id, a_id, vault).await;
        visit(&a, &c, c_id, a_id, vault).await;

        promote_to(&b, &[&a, &c], vault, b_id).await;
        let mut off = send.clone();
        off.disabled = true;
        off.revised_at += time::Duration::hours(1);
        b.store.put_send(off);
        // C is promoted before it or A visited B.
        promote_to(&c, &[&a, &b], vault, c_id).await;

        visit(&b, &c, c_id, b_id, vault).await;
        assert!(c.store.send(send.id).expect("held").disabled);
        visit(&b, &a, a_id, b_id, vault).await;
        assert!(a.store.send(send.id).expect("held").disabled);

        b.store.remove_send(send.id);
        let report = visit(&b, &c, c_id, b_id, vault).await;
        assert_eq!(report.removed, 1);
        assert!(c.store.send(send.id).is_none());
    }

    #[tokio::test]
    async fn a_first_former_home_cannot_reopen_a_send_after_two_promotions() {
        let (a, b, c, a_id, b_id, c_id, vault, user) = trio().await;
        let mut send = sample(None);
        send.owner = user;
        a.store.put_send(send.clone());
        visit(&a, &b, b_id, a_id, vault).await;
        visit(&a, &c, c_id, a_id, vault).await;

        promote_to(&b, &[&a, &c], vault, b_id).await;
        let mut off = send.clone();
        off.disabled = true;
        off.revised_at += time::Duration::hours(1);
        b.store.put_send(off);
        visit(&b, &c, c_id, b_id, vault).await;
        assert!(c.store.send(send.id).expect("held").disabled);

        promote_to(&c, &[&a, &b], vault, c_id).await;
        // A offers the open row again, dated at the second promotion.
        let mut open = send.clone();
        open.revised_at = OffsetDateTime::from_unix_timestamp(NOW as i64 + 7_200).expect("time");
        a.store.put_send(open);
        visit(&a, &c, c_id, a_id, vault).await;
        assert!(c.store.send(send.id).expect("held").disabled);
    }

    #[tokio::test]
    async fn a_purge_at_a_former_home_does_not_keep_the_homes_send_from_coming_back() {
        let (a, b, c, a_id, b_id, c_id, vault, user) = trio().await;
        let mut send = sample(None);
        send.owner = user;
        a.store.put_send(send.clone());
        visit(&a, &b, b_id, a_id, vault).await;
        visit(&a, &c, c_id, a_id, vault).await;

        promote_to(&b, &[&a, &c], vault, b_id).await;
        a.store.purge_send(send.id);
        visit(&a, &c, c_id, a_id, vault).await;
        // The copy came from A, so C drops it when A no longer lists it. That is not a deletion
        // for good: the home still has the Send.
        visit(&b, &c, c_id, b_id, vault).await;
        assert!(c.store.send(send.id).is_some());
    }
}

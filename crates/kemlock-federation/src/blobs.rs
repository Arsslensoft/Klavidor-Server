//! Attachments travel with a federated vault, by blob id.
//!
//! A replica lists a peer's attachments of a vault (`Blobs`), adds a row for each it lacks and
//! fetches the file in chunks (`Blob`) when it is at most [`ON_DEMAND_THRESHOLD`] (50 MiB). A
//! larger file gets its row only, and its bytes are fetched the first time someone downloads it:
//! [`OnDemandBlobs`] wraps the server's blob store, and when a read finds the blob missing it asks
//! a [`BlobFetcher`] to bring it from a peer first.
//!
//! The server never reads a file: chunks are bytes of a `KMA1` file as stored, and the blob store
//! checks the header and the length when the file is written, as it does for an upload. Nothing
//! signs a listing: a row made from a replica's gives way to the home's, including when the
//! replica hung the true file on another id, one deleted here is not taken up again, and before
//! a server is asked to delete its copy the two are compared. The old row is dropped only after
//! the home's file is here, and a hung row is dropped before the home's row is added, keeping
//! the blob that row will hold. A chunk of
//! a file is read by opening the blob and skipping to the offset, so a file of N bytes fetched in
//! 2 MiB chunks reads about N²/4 MiB from the store; that is why the first-use limit is high only
//! for files nobody fetches in bulk.

use crate::error::{FedError, Result};
use crate::message::{MAX_BLOB_ENTRIES, MAX_CHUNK, Request, Response};
use crate::replicate::{Channel, FedStore, Replica};
use bytes::Bytes;
use kemlock_app::federation_view::BoxFut;
use kemlock_app::files::{BlobError, BlobRead, BlobStore, BlobUpload, PresignedUrl};
use kemlock_app::quota::check as fits_quota;
use kemlock_domain::{Attachment, AttachmentId, AttachmentStatus, BlobId, Owner, ServerId};
use std::sync::Arc;
use std::time::{Duration, Instant};
use time::OffsetDateTime;

/// Files larger than this are fetched the first time they are used, not with their item.
pub const ON_DEMAND_THRESHOLD: u64 = 50 * 1024 * 1024;
/// The most attachment rows one item holds here because a peer lists them.
const MAX_LISTED_PER_ITEM: u64 = 1_000;
/// The most rows one item takes from a replica's listing. A client names at most 100 files
/// on an item, so a replica needs no more than that; the home's listing may still fill the
/// item up to [`MAX_LISTED_PER_ITEM`].
const MAX_LISTED_PER_ITEM_FROM_REPLICA: u64 = 100;
/// The most attachment rows one vault holds here because a peer lists them.
const MAX_LISTED_PER_VAULT: u64 = 100_000;
/// The largest file a replica fetches into memory in one go.
pub const MAX_FETCH: u64 = 512 * 1024 * 1024;

/// A file being written piece by piece.
pub trait BlobSink: Send {
    fn write(&mut self, chunk: Vec<u8>) -> BoxFut<'_, std::result::Result<(), BlobError>>;

    /// Makes the file visible.
    fn finish(self: Box<Self>) -> BoxFut<'static, std::result::Result<(), BlobError>>;

    /// Throws away what was written.
    fn abort(self: Box<Self>) -> BoxFut<'static, ()>;
}

/// How long a half fetched file waits for the next piece.
const PARTIAL_KEPT: Duration = Duration::from_secs(60 * 60);

/// A file that has partly arrived from a peer. It is only in memory: a restart starts it over.
pub(crate) struct Partial {
    sink: Option<Box<dyn BlobSink>>,
    /// The bytes themselves, where the storage takes a file only whole.
    data: Vec<u8>,
    received: u64,
    size: u64,
    since: Instant,
}

/// What [`BlobFiles::sink`] answers.
pub type SinkFut<'a> = BoxFut<'a, std::result::Result<Option<Box<dyn BlobSink>>, BlobError>>;

/// How this server's blob storage is read and written by federation.
pub trait BlobFiles: Send + Sync {
    /// The size of `blob` and `len` bytes of it from `offset` (fewer at the end).
    fn read_chunk(
        &self,
        blob: BlobId,
        offset: u64,
        len: u32,
    ) -> BoxFut<'_, std::result::Result<(u64, Vec<u8>), BlobError>>;

    /// Whether the blob is stored.
    fn has(&self, blob: BlobId) -> BoxFut<'_, std::result::Result<bool, BlobError>>;

    /// Stores a whole file. The blob store checks it is a `KMA1` file.
    fn store(&self, blob: BlobId, data: Vec<u8>) -> BoxFut<'_, std::result::Result<(), BlobError>>;

    /// A file of `size` bytes written as its pieces arrive. `None`, the default, when the whole
    /// of it has to be given to [`store`](Self::store).
    fn sink(&self, _blob: BlobId, _size: u64) -> SinkFut<'_> {
        Box::pin(async { Ok(None) })
    }

    /// Deletes a file, for a vault its home erased. One that is already gone is not an error. The
    /// default keeps nothing to delete.
    fn delete(&self, _blob: BlobId) -> BoxFut<'_, std::result::Result<(), BlobError>> {
        Box::pin(async { Ok(()) })
    }
}

/// [`BlobFiles`] over a [`BlobStore`].
#[derive(Clone, Debug)]
pub struct StoreFiles<B>(pub B);

struct Upload<U>(U);

impl<U: BlobUpload + 'static> BlobSink for Upload<U> {
    fn write(&mut self, chunk: Vec<u8>) -> BoxFut<'_, std::result::Result<(), BlobError>> {
        Box::pin(async move { self.0.write(Bytes::from(chunk)).await })
    }

    fn finish(self: Box<Self>) -> BoxFut<'static, std::result::Result<(), BlobError>> {
        Box::pin(async move { self.0.finish().await.map(|_| ()) })
    }

    fn abort(self: Box<Self>) -> BoxFut<'static, ()> {
        Box::pin(async move { self.0.abort().await })
    }
}

impl<B> BlobFiles for StoreFiles<B>
where
    B: BlobStore + 'static,
    B::Upload: 'static,
{
    fn read_chunk(
        &self,
        blob: BlobId,
        offset: u64,
        len: u32,
    ) -> BoxFut<'_, std::result::Result<(u64, Vec<u8>), BlobError>> {
        Box::pin(async move { self.0.open_range(blob, offset, len).await })
    }

    fn has(&self, blob: BlobId) -> BoxFut<'_, std::result::Result<bool, BlobError>> {
        Box::pin(async move {
            match self.0.open(blob).await {
                Ok(_) => Ok(true),
                Err(BlobError::NotFound) => Ok(false),
                Err(e) => Err(e),
            }
        })
    }

    fn store(&self, blob: BlobId, data: Vec<u8>) -> BoxFut<'_, std::result::Result<(), BlobError>> {
        Box::pin(async move {
            let mut upload = self.0.begin(blob, data.len() as u64).await?;
            if let Err(e) = upload.write(Bytes::from(data)).await {
                upload.abort().await;
                return Err(e);
            }
            upload.finish().await.map(|_| ())
        })
    }

    fn sink(&self, blob: BlobId, size: u64) -> SinkFut<'_> {
        Box::pin(async move {
            let upload = self.0.begin(blob, size).await?;
            Ok(Some(Box::new(Upload(upload)) as Box<dyn BlobSink>))
        })
    }

    fn delete(&self, blob: BlobId) -> BoxFut<'_, std::result::Result<(), BlobError>> {
        Box::pin(async move {
            match self.0.delete(blob).await {
                Ok(()) | Err(BlobError::NotFound) => Ok(()),
                Err(e) => Err(e),
            }
        })
    }
}

/// Brings a file this server holds a row for but not the bytes of from a peer.
pub trait BlobFetcher: Send + Sync {
    fn fetch(&self, blob: BlobId) -> BoxFut<'_, std::result::Result<(), BlobError>>;
}

/// A blob store that fetches a missing file from a peer the first time it is read.
#[derive(Clone)]
pub struct OnDemandBlobs<B> {
    inner: B,
    fetcher: Arc<dyn BlobFetcher>,
}

impl<B> std::fmt::Debug for OnDemandBlobs<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OnDemandBlobs").finish_non_exhaustive()
    }
}

impl<B: BlobStore> OnDemandBlobs<B> {
    pub fn new(inner: B, fetcher: Arc<dyn BlobFetcher>) -> OnDemandBlobs<B> {
        OnDemandBlobs { inner, fetcher }
    }
}

impl<B: BlobStore> BlobStore for OnDemandBlobs<B> {
    type Upload = B::Upload;

    async fn begin(
        &self,
        blob: BlobId,
        max_size: u64,
    ) -> std::result::Result<B::Upload, BlobError> {
        self.inner.begin(blob, max_size).await
    }

    async fn open(&self, blob: BlobId) -> std::result::Result<BlobRead, BlobError> {
        match self.inner.open(blob).await {
            Err(BlobError::NotFound) => {
                self.fetcher.fetch(blob).await?;
                self.inner.open(blob).await
            }
            other => other,
        }
    }

    async fn verify(&self, blob: BlobId, expected: u64) -> std::result::Result<(), BlobError> {
        self.inner.verify(blob, expected).await
    }

    async fn delete(&self, blob: BlobId) -> std::result::Result<(), BlobError> {
        self.inner.delete(blob).await
    }

    async fn presigned_upload(
        &self,
        blob: BlobId,
    ) -> std::result::Result<Option<PresignedUrl>, BlobError> {
        self.inner.presigned_upload(blob).await
    }

    async fn purge_staging(
        &self,
        older_than: std::time::Duration,
    ) -> std::result::Result<u64, BlobError> {
        self.inner.purge_staging(older_than).await
    }

    /// A direct bucket URL only for a file that is already here: a missing one is fetched by the
    /// streamed download, which goes through [`open`](Self::open).
    async fn presigned_download(
        &self,
        blob: BlobId,
    ) -> std::result::Result<Option<PresignedUrl>, BlobError> {
        match self.inner.open(blob).await {
            Ok(_) => self.inner.presigned_download(blob).await,
            Err(BlobError::NotFound) => Ok(None),
            Err(e) => Err(e),
        }
    }
}

/// What [`Replica::sync_blobs`] did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BlobReport {
    /// Rows added for attachments we hadn't heard of.
    pub rows: usize,
    /// Files fetched.
    pub fetched: usize,
    /// Files left for their first use, because they are over the threshold.
    pub deferred: usize,
    /// Entries left out: an item this vault doesn't hold, or a file another row already holds.
    pub skipped: usize,
    /// Of those, the ones whose item this server holds no version of.
    pub gone: usize,
    /// Entries left out, or files left unfetched, because there is no room for them here: a limit
    /// on the owner's files, or on this server's storage.
    pub no_room: usize,
    /// The listing stopped (its pages or its time ran out) before the end: the rest comes at the
    /// next visit, from where it stopped.
    pub unfinished: bool,
    /// Files the peer lists and doesn't hold: there is nothing to fetch.
    pub missing: usize,
    /// Entries left out, and taking back also files left, for being larger than this server
    /// takes.
    pub too_large: usize,
    /// This hour's bytes from the peer are used up.
    pub paused: bool,
    /// Files that didn't arrive as a file, and taking back also those this server holds other
    /// bytes of than the peer: tried again at the next listing.
    pub failed: usize,
}

/// A channel that remembers whether a call failed, which says nothing about the file asked for.
struct Watched<'a, C> {
    channel: &'a mut C,
    broke: bool,
}

impl<C: Channel> Channel for Watched<'_, C> {
    async fn call(&mut self, request: &Request) -> Result<Response> {
        let response = self.channel.call(request).await;
        self.broke |= response.is_err();
        response
    }
}

/// What a server answers for a file it has no bytes of.
pub(crate) const NO_SUCH_FILE: &str = "no such file";

fn blob_error(e: &BlobError) -> FedError {
    tracing::warn!(error = %e, "blob storage failed during replication");
    FedError::Store("blob storage failed".to_owned())
}

impl<S: FedStore> Replica<S> {
    /// Serves a page of the attachments of `vault` to `peer`.
    pub(crate) async fn serve_blob_list(
        &self,
        vault: Owner,
        after: [u8; 16],
        limit: u32,
    ) -> Result<Response> {
        let page = limit.min(MAX_BLOB_ENTRIES as u32) as usize;
        let mut from = AttachmentId(uuid::Uuid::from_bytes(after));
        let mut listed = Vec::new();
        // An empty row is no file and is not listed, and a page of nothing but those must not
        // read as the end of the list.
        let more = loop {
            let rows = self
                .store
                .attachments_after(vault, from, (page as u32).saturating_add(1))
                .await?;
            let full = rows.len() > page;
            if let Some(last) = rows.last() {
                from = last.id;
            }
            listed.extend(rows.into_iter().filter(|a| a.size > 0));
            if listed.len() > page {
                break true;
            }
            if !full {
                break false;
            }
        };
        let entries = listed
            .into_iter()
            .take(page)
            .map(|a| crate::message::BlobEntry {
                attachment: a.id,
                item: a.item,
                blob: a.blob,
                size: a.size,
            })
            .collect();
        Ok(Response::Blobs {
            vault,
            entries,
            more,
        })
    }

    /// Serves signed file records of `vault`: uploads this server accepted or copied with a
    /// signature, and deletions it signed.
    pub(crate) async fn serve_signed_blobs(
        &self,
        vault: Owner,
        after: [u8; 16],
        limit: u32,
    ) -> Result<Response> {
        let page = limit.min(MAX_BLOB_ENTRIES as u32);
        let from = AttachmentId(uuid::Uuid::from_bytes(after));
        let mut stored = self
            .store
            .signed_files_after(vault, from, page.saturating_add(1))
            .await?;
        let more = stored.len() > page as usize;
        stored.truncate(page as usize);
        // A file this server accepted and has not signed yet is signed now, from its bytes.
        let rows = self.store.attachments_after(vault, from, page).await?;
        for row in rows {
            if stored.iter().any(|s| s.attachment == row.id) {
                continue;
            }
            let local = self.store.attachment_origin_known(row.id).await?
                && self.store.attachment_source(row.id).await?.is_none();
            if !local {
                continue;
            }
            if let Some(signed) = self.sign_local_file(vault, &row).await? {
                self.store.put_signed_file(vault, &signed).await?;
                stored.push(signed);
            }
        }
        // A deletion of a file this server signed is signed now, from the upload record.
        let pending: Vec<_> = stored.iter().filter(|s| !s.deleted).cloned().collect();
        for held in pending {
            if !self.store.attachment_deleted(held.attachment).await? {
                continue;
            }
            if let Some(signed) = self.sign_local_deletion(vault, &held).await? {
                self.store.put_signed_file(vault, &signed).await?;
                if let Some(slot) = stored.iter_mut().find(|s| s.attachment == held.attachment) {
                    *slot = signed;
                }
            }
        }
        stored.sort_by_key(|s| s.attachment);
        let more = more || stored.len() > page as usize;
        stored.truncate(page as usize);
        Ok(Response::SignedBlobs {
            vault,
            records: stored.into_iter().map(|s| s.envelope).collect(),
            more,
        })
    }

    /// Hashes a ready file this server holds and signs it with this server's identity key.
    async fn sign_local_file(
        &self,
        vault: Owner,
        row: &Attachment,
    ) -> Result<Option<crate::filesign::StoredFileSign>> {
        let Some(files) = self.files.as_ref() else {
            return Ok(None);
        };
        if !row.is_ready() || !files.has(row.blob).await.map_err(|e| blob_error(&e))? {
            return Ok(None);
        }
        let digest = self.digest_of(row.blob, row.size).await?;
        let record = crate::filesign::FileRecord {
            vault,
            attachment: row.id,
            item: row.item,
            blob: row.blob,
            size: row.size,
            digest,
            signer: self.server_id(),
            issued_at: crate::session::unix_now(),
            kind: crate::filesign::KIND_UPLOAD,
        };
        let envelope = record.sign(&self.identity().signing)?.encode();
        Ok(Some(crate::filesign::StoredFileSign {
            attachment: row.id,
            digest,
            signer: self.server_id(),
            envelope,
            deleted: false,
        }))
    }

    /// Signs a deletion of a file this server already signed as an upload.
    async fn sign_local_deletion(
        &self,
        vault: Owner,
        held: &crate::filesign::StoredFileSign,
    ) -> Result<Option<crate::filesign::StoredFileSign>> {
        let signed = crate::signed::Signed::decode(&held.envelope)?;
        let upload = crate::filesign::FileRecord::from_body(&signed.body)?;
        if upload.kind != crate::filesign::KIND_UPLOAD || upload.vault != vault {
            return Ok(None);
        }
        let record = crate::filesign::FileRecord {
            kind: crate::filesign::KIND_DELETION,
            signer: self.server_id(),
            issued_at: crate::session::unix_now(),
            ..upload
        };
        let envelope = record.sign(&self.identity().signing)?.encode();
        Ok(Some(crate::filesign::StoredFileSign {
            attachment: held.attachment,
            digest: held.digest,
            signer: self.server_id(),
            envelope,
            deleted: true,
        }))
    }

    async fn digest_of(&self, blob: BlobId, size: u64) -> Result<[u8; 32]> {
        let files = self
            .files
            .as_ref()
            .ok_or(FedError::Refused("this server doesn't serve files"))?;
        let mut data = Vec::new();
        let mut offset = 0u64;
        while offset < size {
            let (_, chunk) = files
                .read_chunk(blob, offset, MAX_CHUNK)
                .await
                .map_err(|e| blob_error(&e))?;
            if chunk.is_empty() {
                break;
            }
            offset = offset.saturating_add(chunk.len() as u64);
            data.extend_from_slice(&chunk);
        }
        if data.len() as u64 != size {
            return Err(FedError::Invalid(
                "a stored file is not the size of its row",
            ));
        }
        Ok(kemlock_crypto::hash::sha256(&data))
    }

    /// Checks a signed file record from `peer` for `entry`. `None` when the peer does not
    /// advertise signed files, so an older listing is still taken.
    async fn signed_listing(
        &self,
        peer: ServerId,
        vault: Owner,
        entry: &crate::message::BlobEntry,
        records: &[(crate::filesign::FileRecord, Vec<u8>)],
    ) -> Result<Option<crate::filesign::StoredFileSign>> {
        let Some(held) = self.store.get_peer(peer).await? else {
            return Ok(None);
        };
        if !held.advertises(crate::filesign::SIGNED_FILES_CAPABILITY) {
            return Ok(None);
        }
        let Some((record, envelope)) = records
            .iter()
            .find(|(record, _)| record.attachment == entry.attachment)
        else {
            return Err(FedError::Invalid("a listed file has no signed record"));
        };
        if record.vault != vault
            || record.item != entry.item
            || record.blob != entry.blob
            || record.size != entry.size
            || record.kind != crate::filesign::KIND_UPLOAD
        {
            return Err(FedError::Invalid(
                "a signed file record does not match the listing",
            ));
        }
        let key_bytes = self
            .known_key(vault, record.signer)
            .await?
            .ok_or(FedError::Invalid(
                "a signed file record names a server whose key is not held",
            ))?;
        let key = kemlock_crypto::sig::SigPublicKey::from_any_bytes(&key_bytes)
            .map_err(|_| FedError::Invalid("a stored identity key is not valid"))?;
        let signed = crate::signed::Signed::decode(envelope)?;
        record.verify(&signed, &key)?;
        Ok(Some(crate::filesign::StoredFileSign {
            attachment: record.attachment,
            digest: record.digest,
            signer: record.signer,
            envelope: envelope.clone(),
            deleted: false,
        }))
    }

    /// Signed file records of `vault` from `peer` after `after`. Empty when the peer does not
    /// advertise signed files, so an older listing is still taken.
    async fn signed_page<C: Channel>(
        &self,
        channel: &mut C,
        peer: ServerId,
        vault: Owner,
        after: [u8; 16],
    ) -> Result<Vec<(crate::filesign::FileRecord, Vec<u8>)>> {
        let Some(held) = self.store.get_peer(peer).await? else {
            return Ok(Vec::new());
        };
        if !held.advertises(crate::filesign::SIGNED_FILES_CAPABILITY) {
            return Ok(Vec::new());
        }
        let response = channel
            .call(&Request::SignedBlobs {
                vault,
                after,
                limit: MAX_BLOB_ENTRIES as u32,
            })
            .await?;
        let records = match response {
            Response::SignedBlobs {
                vault: v, records, ..
            } if v == vault => records,
            Response::Error { detail, .. } => return Err(FedError::Remote(detail)),
            _ => {
                return Err(FedError::Malformed(
                    "an unexpected response to a signed file list",
                ));
            }
        };
        let mut out = Vec::with_capacity(records.len());
        for envelope in records {
            let signed = crate::signed::Signed::decode(&envelope)?;
            let record = crate::filesign::FileRecord::from_body(&signed.body)?;
            out.push((record, envelope));
        }
        Ok(out)
    }

    /// Takes a signed deletion from `peer`: the row goes, the bytes go when no other row holds
    /// them, and the id is kept as deleted so a later listing does not bring it back.
    async fn take_signed_deletion(
        &self,
        peer: ServerId,
        vault: Owner,
        record: &crate::filesign::FileRecord,
        envelope: &[u8],
    ) -> Result<bool> {
        if record.vault != vault || record.kind != crate::filesign::KIND_DELETION {
            return Ok(false);
        }
        let key_bytes = self
            .known_key(vault, record.signer)
            .await?
            .ok_or(FedError::Invalid(
                "a signed file record names a server whose key is not held",
            ))?;
        let key = kemlock_crypto::sig::SigPublicKey::from_any_bytes(&key_bytes)
            .map_err(|_| FedError::Invalid("a stored identity key is not valid"))?;
        let signed = crate::signed::Signed::decode(envelope)?;
        record.verify(&signed, &key)?;
        let home = self.vault_home(vault).await?;
        let held_sign = self.store.signed_file(record.attachment).await?;
        let origin = held_sign.as_ref().map(|s| s.signer);
        let allowed =
            record.signer == peer && (home == Some(record.signer) || origin == Some(record.signer));
        if !allowed {
            return Ok(false);
        }
        if let Some(row) = self.store.attachment(record.attachment).await?
            && row.owner == vault
        {
            self.store.take_deleted_attachment(row.id).await?;
            if !self.blob_in_use(row.blob).await?
                && let Some(files) = &self.files
            {
                files.delete(row.blob).await.map_err(|e| blob_error(&e))?;
            }
        } else {
            self.store
                .take_deleted_attachment(record.attachment)
                .await?;
        }
        self.store
            .put_signed_file(
                vault,
                &crate::filesign::StoredFileSign {
                    attachment: record.attachment,
                    digest: record.digest,
                    signer: record.signer,
                    envelope: envelope.to_vec(),
                    deleted: true,
                },
            )
            .await?;
        Ok(true)
    }

    /// Whether the file just stored as `blob` matches the digest kept for `attachment`. True when
    /// no digest is held, so an older file is still served.
    pub(crate) async fn fetched_file_matches(
        &self,
        attachment: AttachmentId,
        blob: BlobId,
        size: u64,
    ) -> Result<bool> {
        let Some(held) = self.store.signed_file(attachment).await? else {
            return Ok(true);
        };
        if held.deleted {
            return Ok(false);
        }
        Ok(self.digest_of(blob, size).await? == held.digest)
    }

    async fn digest_matches_listing(
        &self,
        entry: &crate::message::BlobEntry,
        sign: Option<&crate::filesign::StoredFileSign>,
    ) -> Result<bool> {
        let Some(sign) = sign else {
            return Ok(true);
        };
        Ok(self.digest_of(entry.blob, entry.size).await? == sign.digest)
    }

    /// Serves a chunk of one file of `vault`.
    ///
    /// The store has no ranged read, so a chunk at `offset` makes it read `offset` plus the chunk
    /// from the start of the file: what a peer asks for is counted at that cost
    /// ([`WorkLimits`](crate::quota::WorkLimits)), and an offset no file this server fetches
    /// reaches is refused.
    pub(crate) async fn serve_blob_chunk(
        &self,
        peer: ServerId,
        vault: Owner,
        blob: BlobId,
        offset: u64,
        len: u32,
        now: u64,
    ) -> Result<Response> {
        let files = self
            .files
            .as_ref()
            .ok_or(FedError::Refused("this server doesn't serve files"))?;
        if offset >= MAX_FETCH {
            return Err(FedError::Refused(
                "an offset past any file this server serves",
            ));
        }
        // Looked up before anything is counted: asking for a file that isn't here costs nothing.
        let held = match self
            .store
            .attachment_of_blob(blob)
            .await?
            .filter(|a| a.owner == vault && a.is_ready())
        {
            Some(attachment) => attachment.blob,
            // The file of a Send of the vault's owner, whose bytes have arrived.
            None => self
                .store
                .send_of_blob(blob)
                .await?
                .filter(|s| Owner::User(s.owner) == vault)
                .and_then(|s| s.file)
                .filter(|f| f.ready)
                .map(|f| f.blob)
                .ok_or(FedError::Refused(NO_SUCH_FILE))?,
        };
        let cost = u64::from(len.min(MAX_CHUNK));
        if !self
            .work
            .allow_blob_read(&self.work_limits, peer, cost, now)
        {
            return Err(FedError::Refused(
                "too much of this server's storage was read for this peer: try later",
            ));
        }
        // A row without its file is one this server only listed: said apart from a failure.
        let (size, data) = files
            .read_chunk(held, offset, len.min(MAX_CHUNK))
            .await
            .map_err(|e| match e {
                BlobError::NotFound => {
                    self.work.refund_blob_read(peer, cost);
                    FedError::Refused(NO_SUCH_FILE)
                }
                e => blob_error(&e),
            })?;
        Ok(Response::BlobChunk {
            vault,
            blob,
            size,
            offset,
            data,
        })
    }

    /// Fetches one file of `vault` from the peer on the other end of `channel` and stores it.
    pub async fn fetch_blob<C: Channel>(
        &self,
        channel: &mut C,
        vault: Owner,
        blob: BlobId,
        size: u64,
    ) -> Result<()> {
        self.fetch_file(channel, vault, blob, size).await
    }

    /// [`fetch_blob`](Self::fetch_blob) that gives up when `until` has passed, between two chunks.
    /// False when it did: nothing was stored, and the file is fetched when someone first opens it.
    pub async fn fetch_blob_until<C: Channel>(
        &self,
        channel: &mut C,
        vault: Owner,
        blob: BlobId,
        size: u64,
        until: Instant,
    ) -> Result<bool> {
        self.fetch_file_until(channel, vault, blob, size, Some(until), None)
            .await
            .map(|(done, _)| done)
    }

    /// As [`fetch_blob`](Self::fetch_blob), for the file of an attachment or a Send.
    pub(crate) async fn fetch_file<C: Channel>(
        &self,
        channel: &mut C,
        vault: Owner,
        blob: BlobId,
        size: u64,
    ) -> Result<()> {
        self.fetch_file_until(channel, vault, blob, size, None, None)
            .await
            .map(|_| ())
    }

    /// How many bytes of the file came, beside [`fetch_file_until`](Self::fetch_file_until).
    pub(crate) async fn fetch_file_progress<C: Channel>(
        &self,
        channel: &mut C,
        vault: Owner,
        blob: BlobId,
        size: u64,
        until: Option<Instant>,
    ) -> Result<(bool, u64)> {
        self.fetch_file_until(channel, vault, blob, size, until, None)
            .await
    }

    /// As [`fetch_file`](Self::fetch_file), giving up when `until` (if any) has passed, between
    /// two chunks: false then, with nothing stored. With `keep`, what arrived from that peer is
    /// set aside, and the next call for the same file goes on where this one stopped: a large
    /// file on a slow line arrives over several visits.
    pub(crate) async fn fetch_file_until<C: Channel>(
        &self,
        channel: &mut C,
        vault: Owner,
        blob: BlobId,
        size: u64,
        until: Option<Instant>,
        keep: Option<ServerId>,
    ) -> Result<(bool, u64)> {
        let files = self
            .files
            .as_ref()
            .ok_or(FedError::Refused("this server has no file storage"))?;
        if size == 0 || size > MAX_FETCH {
            return Err(FedError::Refused("the file is too large to fetch"));
        }
        let key = keep.map(|peer| (peer, vault, blob));
        let held = key.and_then(|key| self.partials().remove(&key));
        let mut file = match held {
            Some(held) if held.size == size => held,
            other => {
                if let Some(sink) = other.and_then(|held| held.sink) {
                    sink.abort().await;
                }
                Partial {
                    // Written as it arrives where the storage can, so a large file isn't held
                    // in memory.
                    sink: files.sink(blob, size).await.map_err(|e| blob_error(&e))?,
                    data: Vec::new(),
                    received: 0,
                    size,
                    since: Instant::now(),
                }
            }
        };
        // Whether the session failed, which says nothing against what arrived before.
        let mut broke = false;
        let before = file.received;
        let received = self
            .receive_file(channel, vault, blob, until, &mut file, &mut broke)
            .await;
        // The whole file was reserved ([`Replica::reserve_taken`]): what didn't come is given back.
        if let Some(peer) = keep {
            self.refund_taken(peer, size.saturating_sub(file.received - before));
        }
        match received {
            Ok(true) => match file.sink {
                Some(sink) => sink.finish().await.map_err(|e| blob_error(&e))?,
                None => files
                    .store(blob, file.data)
                    .await
                    .map_err(|e| blob_error(&e))?,
            },
            stopped => {
                let got = file.received.saturating_sub(before);
                let goes_on = broke || matches!(stopped, Ok(false));
                match key {
                    Some(key) if goes_on && file.received > 0 => {
                        file.since = Instant::now();
                        self.partials().insert(key, file);
                    }
                    _ => {
                        if let Some(sink) = file.sink {
                            sink.abort().await;
                        }
                    }
                }
                return stopped.map(|done| (done, got));
            }
        }
        Ok((true, file.received.saturating_sub(before)))
    }

    /// Gives up the files half fetched from `peer`, and those nothing has gone on with for an
    /// hour.
    pub(crate) async fn drop_partials(&self, peer: Option<ServerId>) {
        let dropped: Vec<Partial> = {
            let mut held = self.partials();
            let keys: Vec<_> = held
                .iter()
                .filter(|((from, ..), file)| {
                    Some(*from) == peer || file.since.elapsed() >= PARTIAL_KEPT
                })
                .map(|(key, _)| *key)
                .collect();
            keys.iter().filter_map(|key| held.remove(key)).collect()
        };
        for sink in dropped.into_iter().filter_map(|file| file.sink) {
            sink.abort().await;
        }
    }

    /// Asks for the chunks of a file in order, from where `file` stopped, and adds them to it.
    /// False when `until` passed first. `broke` is set when the call itself failed.
    async fn receive_file<C: Channel>(
        &self,
        channel: &mut C,
        vault: Owner,
        blob: BlobId,
        until: Option<Instant>,
        file: &mut Partial,
        broke: &mut bool,
    ) -> Result<bool> {
        let size = file.size;
        while file.received < size {
            if until.is_some_and(|until| Instant::now() >= until) {
                return Ok(false);
            }
            let offset = file.received;
            let len = (size - offset).min(u64::from(MAX_CHUNK)) as u32;
            let response = channel
                .call(&Request::Blob {
                    vault,
                    blob,
                    offset,
                    len,
                })
                .await
                .inspect_err(|_| *broke = true)?;
            match response {
                Response::BlobChunk {
                    vault: v,
                    blob: b,
                    size: total,
                    offset: at,
                    data: chunk,
                } if v == vault && b == blob && total == size && at == offset => {
                    if chunk.is_empty() || chunk.len() > len as usize {
                        return Err(FedError::Malformed("a chunk has the wrong length"));
                    }
                    let added = chunk.len() as u64;
                    match &mut file.sink {
                        Some(sink) => sink.write(chunk).await.map_err(|e| blob_error(&e))?,
                        None => file.data.extend_from_slice(&chunk),
                    }
                    file.received += added;
                }
                Response::Error { detail, .. } => return Err(FedError::Remote(detail)),
                _ => return Err(FedError::Malformed("an unexpected response to a chunk")),
            }
        }
        Ok(true)
    }

    /// Whether what `peer` lists replaces the row of `id`: `peer` is the vault's home, and the
    /// row was made from another server's listing.
    async fn outranks_source(
        &self,
        vault: Owner,
        peer: ServerId,
        id: AttachmentId,
    ) -> Result<bool> {
        let home = self.store.get_vault(vault).await?.map(|v| v.home);
        Ok(home == Some(peer) && self.listed_by_other(peer, id).await?)
    }

    /// Whether the row of `id` was made from a listing by a server other than `peer`.
    async fn listed_by_other(&self, peer: ServerId, id: AttachmentId) -> Result<bool> {
        Ok(self
            .store
            .attachment_source(id)
            .await?
            .is_some_and(|from| from != peer))
    }

    /// Whether the row of `id` may give way to the home: it came from another server,
    /// or its origin was never kept. A local upload stays.
    async fn may_give_way_to_home(&self, home: ServerId, id: AttachmentId) -> Result<bool> {
        if self.listed_by_other(home, id).await? {
            return Ok(true);
        }
        if self.store.attachment_source(id).await?.is_some() {
            return Ok(false);
        }
        Ok(!self.store.attachment_origin_known(id).await?)
    }

    /// Whether the file `held` holds here is the one `peer` serves for the listing.
    /// `None` when `until` passed first. A missing local file does not match.
    #[allow(clippy::too_many_arguments)]
    async fn held_matches_listing<C: Channel>(
        &self,
        channel: &mut C,
        peer: ServerId,
        vault: Owner,
        held: &Attachment,
        listed_blob: BlobId,
        listed_size: u64,
        until: Instant,
    ) -> Result<Option<bool>> {
        if held.size != listed_size {
            return Ok(Some(false));
        }
        let Some(files) = &self.files else {
            return Ok(Some(true));
        };
        if !files.has(held.blob).await.map_err(|e| blob_error(&e))? {
            return Ok(Some(false));
        }
        if held.blob == listed_blob {
            return self
                .compare_file(channel, peer, vault, listed_blob, listed_size, until)
                .await;
        }
        let mut offset = 0u64;
        while offset < listed_size {
            if Instant::now() >= until {
                return Ok(None);
            }
            let len = (listed_size - offset).min(u64::from(MAX_CHUNK)) as u32;
            let response = channel
                .call(&Request::Blob {
                    vault,
                    blob: listed_blob,
                    offset,
                    len,
                })
                .await?;
            let (total, theirs) = match response {
                Response::BlobChunk {
                    vault: v,
                    blob: b,
                    size: total,
                    offset: at,
                    data,
                } if v == vault && b == listed_blob && at == offset => (total, data),
                Response::Error { detail, .. } if detail == NO_SUCH_FILE => {
                    return Ok(Some(true));
                }
                Response::Error { detail, .. } => return Err(FedError::Remote(detail)),
                _ => return Err(FedError::Malformed("an unexpected response to a chunk")),
            };
            if theirs.is_empty() || theirs.len() > len as usize {
                return Err(FedError::Malformed("a chunk has the wrong length"));
            }
            let (here, ours) = files
                .read_chunk(held.blob, offset, theirs.len() as u32)
                .await
                .map_err(|e| blob_error(&e))?;
            if total != listed_size || here != held.size || ours != theirs {
                return Ok(Some(false));
            }
            offset += theirs.len() as u64;
        }
        Ok(Some(true))
    }

    /// The vault's home, when the vault is held here.
    async fn vault_home(&self, vault: Owner) -> Result<Option<ServerId>> {
        Ok(self.store.get_vault(vault).await?.map(|v| v.home))
    }

    /// Rows of `vault` made from a replica's listing, which the home's listing may displace.
    async fn replica_listed_rows(&self, vault: Owner, home: ServerId) -> Result<Vec<Attachment>> {
        let mut out = Vec::new();
        let mut after = AttachmentId(uuid::Uuid::from_bytes([0; 16]));
        loop {
            let page = self.store.attachments_after(vault, after, 500).await?;
            let Some(last) = page.last() else {
                break;
            };
            after = last.id;
            let n = page.len();
            for row in page {
                // Only a row another server listed. A row whose origin was never kept may be
                // a local upload, and gives way only after the hung-id or byte check.
                if self.listed_by_other(home, row.id).await? {
                    out.push(row);
                }
            }
            if n < 500 {
                break;
            }
        }
        Ok(out)
    }

    /// Removes a row made from a listing, with its file when no other row holds it.
    /// `keep` is a blob the home's new row will hold: that file stays.
    async fn drop_listed(&self, row: &Attachment, keep: Option<BlobId>) -> Result<()> {
        self.store.drop_listed_attachment(row.id).await?;
        if keep == Some(row.blob) {
            return Ok(());
        }
        if let Some(files) = &self.files
            && !self.blob_in_use(row.blob).await?
        {
            files.delete(row.blob).await.map_err(|e| blob_error(&e))?;
        }
        Ok(())
    }

    /// Drops the rows that gave way, before the home's row is added: a hung row still
    /// holding the blob, or a row of the same id, would keep the home's insert from landing.
    async fn drop_given_way(&self, rows: &[Attachment], keep: Option<BlobId>) -> Result<()> {
        for row in rows {
            self.drop_listed(row, keep).await?;
        }
        Ok(())
    }

    /// Drops the rows that gave way, then adds the home's row. False when the id was taken
    /// meanwhile.
    async fn replace_listed(
        &self,
        row: &Attachment,
        peer: ServerId,
        give_way: &[Attachment],
        report: &mut BlobReport,
        usage: &mut Option<(u64, u64)>,
    ) -> Result<bool> {
        if !give_way.is_empty() {
            self.drop_given_way(give_way, Some(row.blob)).await?;
            *usage = None;
        }
        self.add_listed(row, peer, report, usage).await
    }

    /// Adds the row `peer` listed, and counts it. False when its id was taken meanwhile.
    async fn add_listed(
        &self,
        row: &Attachment,
        peer: ServerId,
        report: &mut BlobReport,
        usage: &mut Option<(u64, u64)>,
    ) -> Result<bool> {
        let added = self.store.add_listed_attachment(row, peer).await?;
        if added {
            report.rows += 1;
            *usage = usage.map(|(rows, bytes)| (rows + 1, bytes.saturating_add(row.size)));
        }
        Ok(added)
    }

    /// Whether the file `blob` here holds the bytes `peer` serves for it, compared piece by
    /// piece. `None` when `until` passed first: how far it got is remembered, and the next call
    /// goes on from there. A file `peer` doesn't hold is nothing to lose.
    async fn compare_file<C: Channel>(
        &self,
        channel: &mut C,
        peer: ServerId,
        vault: Owner,
        blob: BlobId,
        size: u64,
        until: Instant,
    ) -> Result<Option<bool>> {
        let Some(files) = &self.files else {
            return Ok(Some(true));
        };
        let key = (peer, blob);
        let mut offset = self.compared().get(&key).copied().unwrap_or(0);
        while offset < size {
            if Instant::now() >= until {
                return Ok(None);
            }
            let len = (size - offset).min(u64::from(MAX_CHUNK)) as u32;
            let response = channel
                .call(&Request::Blob {
                    vault,
                    blob,
                    offset,
                    len,
                })
                .await?;
            let (total, theirs) = match response {
                Response::BlobChunk {
                    vault: v,
                    blob: b,
                    size: total,
                    offset: at,
                    data,
                } if v == vault && b == blob && at == offset => (total, data),
                Response::Error { detail, .. } if detail == NO_SUCH_FILE => return Ok(Some(true)),
                Response::Error { detail, .. } => return Err(FedError::Remote(detail)),
                _ => return Err(FedError::Malformed("an unexpected response to a chunk")),
            };
            if theirs.is_empty() || theirs.len() > len as usize {
                return Err(FedError::Malformed("a chunk has the wrong length"));
            }
            let (here, ours) = files
                .read_chunk(blob, offset, theirs.len() as u32)
                .await
                .map_err(|e| blob_error(&e))?;
            if total != size || here != size || ours != theirs {
                self.compared().remove(&key);
                return Ok(Some(false));
            }
            offset += theirs.len() as u64;
            self.compared().insert(key, offset);
        }
        Ok(Some(true))
    }

    /// Whether a row of this server, an attachment or a Send, already holds the file `blob`.
    pub(crate) async fn blob_in_use(&self, blob: BlobId) -> Result<bool> {
        Ok(self.store.attachment_of_blob(blob).await?.is_some()
            || self.store.send_of_blob(blob).await?.is_some())
    }

    /// Copies the attachments of `vault` that `peer` holds: a row for each one we lack, and the
    /// file too when it is small enough and we don't have it.
    pub async fn sync_blobs<C: Channel>(
        &self,
        channel: &mut C,
        peer: ServerId,
        vault: Owner,
    ) -> Result<BlobReport> {
        let far = Instant::now() + std::time::Duration::from_secs(60 * 60 * 24);
        self.sync_blobs_until(channel, peer, vault, far).await
    }

    /// [`sync_blobs`](Self::sync_blobs) that stops at `until` (between two files), and keeps where
    /// the listing is, per peer and vault, so the next visit goes on from there: a vault with more
    /// attachments than one visit lists is listed in full over several. A file that couldn't be
    /// fetched before `until` is left for its first use, like a large one.
    pub async fn sync_blobs_until<C: Channel>(
        &self,
        channel: &mut C,
        peer: ServerId,
        vault: Owner,
        until: Instant,
    ) -> Result<BlobReport> {
        self.authorize(peer, vault).await?;
        self.copy_blobs(channel, peer, vault, until, ON_DEMAND_THRESHOLD, false)
            .await
    }

    /// [`sync_blobs_until`](Self::sync_blobs_until) without asking whether `peer` is one of the
    /// vault's servers, fetching files of up to `threshold` bytes. With `resume`, a file that
    /// didn't arrive whole goes on where it stopped at the next call.
    pub(crate) async fn copy_blobs<C: Channel>(
        &self,
        channel: &mut C,
        peer: ServerId,
        vault: Owner,
        until: Instant,
        threshold: u64,
        resume: bool,
    ) -> Result<BlobReport> {
        let mut report = BlobReport::default();
        // The vault's rows and their bytes, read when the first new one is listed.
        let mut usage: Option<(u64, u64)> = None;
        let mut after = self.store.blob_cursor(peer, vault).await?;
        for _ in 0..crate::message::MAX_PAGES_PER_VISIT {
            if Instant::now() >= until {
                report.unfinished = true;
                return Ok(report);
            }
            let response = channel
                .call(&Request::Blobs {
                    vault,
                    after,
                    limit: MAX_BLOB_ENTRIES as u32,
                })
                .await?;
            let (entries, more) = match response {
                Response::Blobs {
                    vault: v,
                    entries,
                    more,
                } if v == vault => (entries, more),
                Response::Error { detail, .. } => return Err(FedError::Remote(detail)),
                _ => return Err(FedError::Malformed("an unexpected response to a file list")),
            };
            let signed = self.signed_page(channel, peer, vault, after).await?;
            for (record, envelope) in &signed {
                if record.kind == crate::filesign::KIND_DELETION
                    && let Err(error) = self
                        .take_signed_deletion(peer, vault, record, envelope)
                        .await
                {
                    tracing::info!(%peer, attachment = ?record.attachment, error = %error, "a signed file deletion was left out");
                }
            }
            let Some(last) = entries.last() else {
                // The end: the next visit lists from the beginning again.
                self.store.set_blob_cursor(peer, vault, [0; 16]).await?;
                return Ok(report);
            };
            // A page that doesn't move past the last one is a peer that says there is more and
            // sends the same again.
            if *last.attachment.0.as_bytes() <= after {
                return Err(FedError::Invalid("the file list does not move forward"));
            }
            after = *last.attachment.0.as_bytes();
            for entry in &entries {
                // A file holds at least its header: an empty one is no attachment.
                if entry.size == 0 {
                    tracing::info!(%peer, attachment = ?entry.attachment, "an empty attachment of a peer was left out");
                    continue;
                }
                let kept_sign = match self.signed_listing(peer, vault, entry, &signed).await {
                    Ok(sign) => sign,
                    Err(error) => {
                        tracing::info!(%peer, attachment = ?entry.attachment, error = %error, "an unsigned or mismatched file listing was left out");
                        report.skipped += 1;
                        continue;
                    }
                };
                let home = self.vault_home(vault).await?;
                let peer_is_home = home == Some(peer);
                let mut held = self.store.attachment(entry.attachment).await?;
                // Rows that give way once the home's file is here: the same id listed by a
                // replica, or another id a replica hung the true file on.
                let mut give_way: Vec<Attachment> = Vec::new();
                if let Some(row) = &held
                    && (row.owner != vault
                        || row.item != entry.item
                        || row.blob != entry.blob
                        || row.size != entry.size
                        || !row.is_ready())
                {
                    // A row this server already holds says which file it is: what the peer names
                    // is checked against it, never taken. Otherwise a peer that knows an
                    // attachment id could name the file of another row (one still being
                    // uploaded, say) and fill it with bytes of its own. The exception is a row
                    // made from a replica's listing, which the home's listing replaces.
                    // A row whose origin was never kept is compared with the home's bytes:
                    // it stays when they match, and gives way only when they do not.
                    if row.owner != vault {
                        tracing::info!(%peer, attachment = ?entry.attachment, "an attachment of a peer didn't match the row this server holds: left out");
                        report.skipped += 1;
                        continue;
                    }
                    if self.outranks_source(vault, peer, row.id).await? {
                        tracing::warn!(%peer, attachment = ?entry.attachment, "a row a replica listed differs from the home's: replaced");
                        give_way.push(row.clone());
                        held = None;
                    } else if peer_is_home
                        && home.is_some_and(|h| h != self.server_id())
                        && self.may_give_way_to_home(peer, row.id).await?
                    {
                        match self
                            .held_matches_listing(
                                channel, peer, vault, row, entry.blob, entry.size, until,
                            )
                            .await?
                        {
                            Some(true) => {
                                tracing::info!(%peer, attachment = ?entry.attachment, "an attachment of a peer didn't match the row this server holds: left out");
                                report.skipped += 1;
                                continue;
                            }
                            Some(false) => {
                                tracing::warn!(%peer, attachment = ?entry.attachment, "a row of unknown source differs from the home's: replaced");
                                give_way.push(row.clone());
                                held = None;
                            }
                            None => {
                                report.unfinished = true;
                                return Ok(report);
                            }
                        }
                    } else {
                        tracing::info!(%peer, attachment = ?entry.attachment, "an attachment of a peer didn't match the row this server holds: left out");
                        report.skipped += 1;
                        continue;
                    }
                }
                // A new row is added once its file is here, or at once when the file is left for
                // later: a listing whose file doesn't come leaves nothing behind.
                let mut new_row = None;
                if held.is_none() {
                    if self.store.attachment_deleted(entry.attachment).await? {
                        continue;
                    }
                    // The peer says which item the file belongs to and which file it is, and
                    // neither is checked by its signature: the item must be one of this vault's,
                    // and the file one no other row (an attachment, or a Send's) holds, or the
                    // peer could hang a file on an item it doesn't own or make this server
                    // serve, and later delete, a file that belongs to another row.
                    let gone = self
                        .store
                        .export_items(vault, &[entry.item])
                        .await?
                        .is_empty();
                    report.gone += usize::from(gone);
                    if gone {
                        tracing::info!(%peer, attachment = ?entry.attachment, "an attachment of a peer was left out: its item isn't this vault's");
                        report.skipped += 1;
                        continue;
                    }
                    if self.blob_in_use(entry.blob).await? {
                        let holder = self.store.attachment_of_blob(entry.blob).await?;
                        let displaced = match &holder {
                            Some(row)
                                if peer_is_home
                                    && home.is_some_and(|h| h != self.server_id())
                                    && row.owner == vault
                                    && row.id != entry.attachment
                                    && give_way.iter().all(|g| g.id != row.id)
                                    && self.may_give_way_to_home(peer, row.id).await? =>
                            {
                                Some(row.clone())
                            }
                            Some(row) if give_way.iter().any(|g| g.id == row.id) => None,
                            _ => {
                                tracing::info!(%peer, attachment = ?entry.attachment, "an attachment of a peer was left out: its file is another row's");
                                report.skipped += 1;
                                continue;
                            }
                        };
                        if let Some(row) = displaced {
                            tracing::warn!(%peer, attachment = ?entry.attachment, "a replica hung the home's file on another id: the home's listing takes it");
                            give_way.push(row);
                        }
                    }
                    // A row is this server's disk and the owner's quota to spend: what a peer
                    // lists is held to the limits an upload here is held to.
                    if entry.size > self.largest_file() {
                        report.too_large += 1;
                        continue;
                    }
                    let (mut rows, mut bytes) = match usage {
                        Some(usage) => usage,
                        None => self.store.attachment_usage(vault).await?,
                    };
                    let mut on_item = self.store.attachments_on_item(entry.item).await?;
                    for row in &give_way {
                        rows = rows.saturating_sub(1);
                        bytes = bytes.saturating_sub(row.size);
                        if row.item == entry.item {
                            on_item = on_item.saturating_sub(1);
                        }
                    }
                    let item_cap = if peer_is_home {
                        MAX_LISTED_PER_ITEM
                    } else {
                        MAX_LISTED_PER_ITEM_FROM_REPLICA
                    };
                    let mut no_room = rows >= MAX_LISTED_PER_VAULT
                        || fits_quota(self.attachment_quota(vault), bytes, entry.size).is_err()
                        || on_item >= item_cap
                        || !self.account_takes(vault, entry.size).await;
                    // On a server that isn't the home, rows a replica listed give way when the
                    // home's entry needs the room.
                    if no_room
                        && peer_is_home
                        && home.is_some_and(|h| h != self.server_id())
                        && let Some(home_id) = home
                    {
                        let mut listed = self.replica_listed_rows(vault, home_id).await?;
                        listed.retain(|row| give_way.iter().all(|g| g.id != row.id));
                        listed.sort_by_key(|row| row.item != entry.item);
                        for row in listed {
                            if !no_room {
                                break;
                            }
                            rows = rows.saturating_sub(1);
                            bytes = bytes.saturating_sub(row.size);
                            if row.item == entry.item {
                                on_item = on_item.saturating_sub(1);
                            }
                            give_way.push(row);
                            no_room = rows >= MAX_LISTED_PER_VAULT
                                || fits_quota(self.attachment_quota(vault), bytes, entry.size)
                                    .is_err()
                                || on_item >= item_cap
                                || !self.account_takes(vault, entry.size).await;
                        }
                    }
                    // The row is not in yet: usage is read again after it is added or given up.
                    usage = None;
                    if no_room {
                        tracing::info!(%peer, attachment = ?entry.attachment, "an attachment of a peer was left out: there is no room for it here");
                        report.no_room += 1;
                        report.skipped += 1;
                        continue;
                    }
                    new_row = Some(Attachment {
                        id: entry.attachment,
                        item: entry.item,
                        owner: vault,
                        blob: entry.blob,
                        size: entry.size,
                        status: AttachmentStatus::Ready,
                        created_at: OffsetDateTime::now_utc(),
                    });
                }
                let present = match &self.files {
                    Some(files) => files.has(entry.blob).await.map_err(|e| blob_error(&e))?,
                    None => true,
                };
                if present {
                    if kept_sign.is_some()
                        && self.files.is_some()
                        && !self
                            .digest_matches_listing(entry, kept_sign.as_ref())
                            .await?
                    {
                        tracing::info!(%peer, attachment = ?entry.attachment, "a stored file did not match its signed digest: left out");
                        report.skipped += 1;
                        continue;
                    }
                    if let Some(row) = &new_row {
                        if self
                            .replace_listed(row, peer, &give_way, &mut report, &mut usage)
                            .await?
                        {
                            usage = None;
                            if let Some(sign) = &kept_sign {
                                self.store.put_signed_file(vault, sign).await?;
                            }
                        }
                    } else if resume
                        && (self
                            .store
                            .attachment_source(entry.attachment)
                            .await?
                            .is_some()
                            || !self.store.attachment_origin_known(entry.attachment).await?)
                    {
                        // The bytes here came from a peer, or their source is unknown, and this
                        // one is about to be asked to delete its own: having a file is not
                        // having its file.
                        match self
                            .compare_file(channel, peer, vault, entry.blob, entry.size, until)
                            .await?
                        {
                            Some(true) => {}
                            Some(false) => {
                                tracing::warn!(%peer, attachment = ?entry.attachment, "a file differs from the one this server holds: the peer keeps its copy");
                                report.failed += 1;
                            }
                            None => {
                                report.unfinished = true;
                                return Ok(report);
                            }
                        }
                    }
                    if let Some(sign) = &kept_sign {
                        self.store.put_signed_file(vault, sign).await?;
                    }
                    continue;
                }
                // The file is taken because a peer lists it: held to this server's own limit on
                // a file, and to so many bytes an hour.
                if entry.size > threshold.min(self.largest_file()) {
                    if let Some(row) = &new_row
                        && self
                            .replace_listed(row, peer, &give_way, &mut report, &mut usage)
                            .await?
                    {
                        usage = None;
                        if let Some(sign) = &kept_sign {
                            self.store.put_signed_file(vault, sign).await?;
                        }
                    }
                    if resume {
                        report.too_large += 1;
                    } else {
                        report.deferred += 1;
                    }
                    continue;
                }
                let room = self.may_store_peer_data();
                if !room || !self.reserve_taken(peer, entry.size) {
                    // A replacement waits until the home's file is here: without room the
                    // old row stays.
                    if give_way.is_empty()
                        && let Some(row) = &new_row
                        && self
                            .replace_listed(row, peer, &give_way, &mut report, &mut usage)
                            .await?
                    {
                        usage = None;
                    }
                    report.no_room += usize::from(!room);
                    report.paused = true;
                    if resume {
                        report.unfinished = true;
                        return Ok(report);
                    }
                    // The rows go on being listed: the file is fetched at a later visit, or
                    // when someone first opens it.
                    report.deferred += 1;
                    continue;
                }
                let mut watched = Watched {
                    channel: &mut *channel,
                    broke: false,
                };
                let fetched = self
                    .fetch_file_until(
                        &mut watched,
                        vault,
                        entry.blob,
                        entry.size,
                        Some(until),
                        resume.then_some(peer),
                    )
                    .await;
                let broke = watched.broke;
                // Where no part is kept, what didn't arrive whole isn't on the disk and isn't
                // counted. Where one is, the fetch itself gives back what didn't come.
                if !resume && !matches!(fetched, Ok((true, _))) {
                    self.refund_taken(peer, entry.size);
                }
                match fetched {
                    Ok((true, _)) => {
                        report.fetched += 1;
                        if kept_sign.is_some()
                            && !self
                                .digest_matches_listing(entry, kept_sign.as_ref())
                                .await?
                        {
                            tracing::info!(%peer, attachment = ?entry.attachment, "a fetched file did not match its signed digest: left out");
                            if let Some(files) = &self.files {
                                files.delete(entry.blob).await.map_err(|e| blob_error(&e))?;
                            }
                            report.skipped += 1;
                            continue;
                        }
                        if let Some(row) = &new_row {
                            if self
                                .replace_listed(row, peer, &give_way, &mut report, &mut usage)
                                .await?
                            {
                                usage = None;
                                if let Some(sign) = &kept_sign {
                                    self.store.put_signed_file(vault, sign).await?;
                                }
                            } else if !self.blob_in_use(row.blob).await?
                                && let Some(files) = &self.files
                            {
                                files.delete(row.blob).await.map_err(|e| blob_error(&e))?;
                            }
                        } else if let Some(sign) = &kept_sign {
                            self.store.put_signed_file(vault, sign).await?;
                        }
                    }
                    Ok((false, _)) => {
                        // Out of time for it: it is fetched when someone first opens it.
                        // A replacement keeps the old row until the home's file is here.
                        if give_way.is_empty()
                            && let Some(row) = &new_row
                            && self
                                .replace_listed(row, peer, &give_way, &mut report, &mut usage)
                                .await?
                        {
                            usage = None;
                        }
                        report.deferred += 1;
                        report.unfinished = true;
                    }
                    // Nothing to take: the peer lists it and doesn't hold it.
                    Err(FedError::Remote(detail)) if detail == NO_SUCH_FILE => report.missing += 1,
                    // The session is gone: the page is listed again at the next visit.
                    Err(e) if broke => return Err(e),
                    // One file that doesn't come must not hold back every file listed after it.
                    Err(e) => {
                        tracing::warn!(%peer, attachment = ?entry.attachment, error = %e, "a file of a peer didn't arrive: left out");
                        report.failed += 1;
                    }
                }
            }
            // The page is done: the next visit goes on after it.
            self.store.set_blob_cursor(peer, vault, after).await?;
            if !more {
                self.store.set_blob_cursor(peer, vault, [0; 16]).await?;
                return Ok(report);
            }
        }
        // The page limit of a visit: the rest comes at the next.
        report.unfinished = true;
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_core::Stream;
    use kemlock_app::files::range_of;
    use std::pin::Pin;

    fn read_of(chunks: Vec<Vec<u8>>) -> BlobRead {
        struct Chunks(std::vec::IntoIter<Vec<u8>>);
        impl Stream for Chunks {
            type Item = std::result::Result<Bytes, BlobError>;
            fn poll_next(
                mut self: Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<Option<Self::Item>> {
                std::task::Poll::Ready(self.0.next().map(|c| Ok(Bytes::from(c))))
            }
        }
        let size = chunks.iter().map(Vec::len).sum::<usize>() as u64;
        BlobRead {
            size,
            body: Box::pin(Chunks(chunks.into_iter())),
        }
    }

    #[tokio::test]
    async fn a_range_is_cut_across_chunk_boundaries() {
        let read = read_of(vec![vec![0, 1, 2, 3], vec![4, 5, 6, 7], vec![8, 9]]);
        let (size, data) = range_of(read, 3, 5).await.expect("a range");
        assert_eq!(size, 10);
        assert_eq!(data, vec![3, 4, 5, 6, 7]);
    }

    #[tokio::test]
    async fn a_peers_chunk_reads_are_counted_by_what_they_cost_the_store() {
        use crate::memory::MemoryStore;
        use crate::quota::WorkLimits;
        use crate::suite::Suite;
        use crate::testing::{draft, identity};
        use kemlock_domain::{ItemId, UserId};

        /// A store of one 3 MiB file that reads nothing.
        struct OneFile;
        impl BlobFiles for OneFile {
            fn read_chunk(
                &self,
                _blob: BlobId,
                offset: u64,
                len: u32,
            ) -> BoxFut<'_, std::result::Result<(u64, Vec<u8>), BlobError>> {
                let size = 3 * 1024 * 1024u64;
                let end = (offset + u64::from(len)).min(size);
                let data = vec![0u8; usize::try_from(end.saturating_sub(offset)).unwrap_or(0)];
                Box::pin(async move { Ok((size, data)) })
            }
            fn has(&self, _blob: BlobId) -> BoxFut<'_, std::result::Result<bool, BlobError>> {
                Box::pin(async { Ok(true) })
            }
            fn store(
                &self,
                _blob: BlobId,
                _data: Vec<u8>,
            ) -> BoxFut<'_, std::result::Result<(), BlobError>> {
                Box::pin(async { Ok(()) })
            }
        }

        const NOW: u64 = 1_800_000_000;
        let ia = identity(1, NOW, &Suite::IMPLEMENTED);
        let ib = identity(2, NOW, &Suite::IMPLEMENTED);
        let peer = ia.server;
        let me = Replica::new(MemoryStore::new(ib.server), Arc::new(ib.clone()))
            .with_blob_files(Arc::new(OneFile))
            .with_work_limits(WorkLimits {
                // Room for two chunks of 2 MiB and no more.
                blob_bytes_per_window: 4 * 1024 * 1024,
                scans_per_window: 30,
                ..WorkLimits::default()
            });
        me.pin_peer(&ia.descriptor, NOW).await.expect("pin");
        let vault = Owner::User(UserId::random());
        me.accept_vault(vault, peer, vec![ib.server])
            .await
            .expect("accept");
        let item = ItemId::random();
        me.store
            .put(draft(item, vault, None, 1, 1_000))
            .expect("an item");
        let blob = BlobId::random();
        me.store.put_attachment(Attachment {
            id: AttachmentId(uuid::Uuid::new_v4()),
            item,
            owner: vault,
            blob,
            size: 3 * 1024 * 1024,
            status: AttachmentStatus::Ready,
            created_at: OffsetDateTime::now_utc(),
        });

        let chunk = |offset: u64| me.serve_blob_chunk(peer, vault, blob, offset, MAX_CHUNK, NOW);
        // Asking for files that aren't here uses up nothing.
        for _ in 0..4 {
            let unknown = me.serve_blob_chunk(peer, vault, BlobId::random(), 0, MAX_CHUNK, NOW);
            assert!(unknown.await.is_err());
        }
        assert!(chunk(0).await.is_ok());
        assert!(chunk(2 * 1024 * 1024).await.is_ok());
        // The window is used up: the next read is refused, and so is an offset no file reaches,
        // however much is left.
        assert!(matches!(
            chunk(2 * 1024 * 1024).await,
            Err(FedError::Refused(_))
        ));
        assert!(matches!(chunk(MAX_FETCH).await, Err(FedError::Refused(_))));
    }

    #[tokio::test]
    async fn a_range_past_the_end_is_short_or_empty() {
        let read = read_of(vec![vec![1, 2, 3]]);
        let (_, data) = range_of(read, 2, 10).await.expect("a range");
        assert_eq!(data, vec![3]);
        let read = read_of(vec![vec![1, 2, 3]]);
        let (_, data) = range_of(read, 9, 10).await.expect("a range");
        assert!(data.is_empty());
    }
    /// A channel that answers each request with the next canned response.
    struct Canned(Vec<Response>);

    impl Channel for Canned {
        async fn call(&mut self, _request: &Request) -> Result<Response> {
            Ok(self.0.remove(0))
        }
    }

    #[tokio::test]
    async fn a_file_is_written_as_it_arrives_and_dropped_if_it_stops() {
        use crate::memory::MemoryStore;
        use crate::suite::Suite;
        use crate::testing::identity;
        use kemlock_domain::UserId;
        use std::sync::Mutex;

        /// The chunks a sink took, then how it ended.
        #[derive(Clone, Default)]
        struct Log(Arc<Mutex<Vec<String>>>);
        struct Sink(Log);
        impl BlobSink for Sink {
            fn write(&mut self, chunk: Vec<u8>) -> BoxFut<'_, std::result::Result<(), BlobError>> {
                self.0.0.lock().expect("log").push(chunk.len().to_string());
                Box::pin(async { Ok(()) })
            }
            fn finish(self: Box<Self>) -> BoxFut<'static, std::result::Result<(), BlobError>> {
                self.0.0.lock().expect("log").push("finished".to_owned());
                Box::pin(async { Ok(()) })
            }
            fn abort(self: Box<Self>) -> BoxFut<'static, ()> {
                self.0.0.lock().expect("log").push("aborted".to_owned());
                Box::pin(async {})
            }
        }
        struct Streaming(Log);
        impl BlobFiles for Streaming {
            fn read_chunk(
                &self,
                _blob: BlobId,
                _offset: u64,
                _len: u32,
            ) -> BoxFut<'_, std::result::Result<(u64, Vec<u8>), BlobError>> {
                Box::pin(async { Err(BlobError::NotFound) })
            }
            fn has(&self, _blob: BlobId) -> BoxFut<'_, std::result::Result<bool, BlobError>> {
                Box::pin(async { Ok(false) })
            }
            fn store(
                &self,
                _blob: BlobId,
                _data: Vec<u8>,
            ) -> BoxFut<'_, std::result::Result<(), BlobError>> {
                Box::pin(async { Err(BlobError::NotFound) })
            }
            fn sink(&self, _blob: BlobId, _size: u64) -> SinkFut<'_> {
                let sink = Sink(self.0.clone());
                Box::pin(async move { Ok(Some(Box::new(sink) as Box<dyn BlobSink>)) })
            }
        }

        const NOW: u64 = 1_800_000_000;
        let ib = identity(2, NOW, &Suite::IMPLEMENTED);
        let log = Log::default();
        let me = Replica::new(MemoryStore::new(ib.server), Arc::new(ib.clone()))
            .with_blob_files(Arc::new(Streaming(log.clone())));
        let vault = Owner::User(UserId::random());
        let blob = BlobId::random();
        let chunk = |offset: u64| Response::BlobChunk {
            vault,
            blob,
            size: 5,
            offset,
            data: if offset == 0 { vec![0; 3] } else { vec![0; 2] },
        };

        let mut whole = Canned(vec![chunk(0), chunk(3)]);
        me.fetch_blob(&mut whole, vault, blob, 5)
            .await
            .expect("fetched");
        let mut cut = Canned(vec![chunk(0), Response::error(1, "gone")]);
        assert!(me.fetch_blob(&mut cut, vault, blob, 5).await.is_err());
        assert_eq!(
            *log.0.lock().expect("log"),
            ["3", "2", "finished", "3", "aborted"]
        );
    }

    #[tokio::test]
    async fn files_a_peer_lists_are_held_to_this_servers_limits() {
        use crate::memory::MemoryStore;
        use crate::message::BlobEntry;
        use crate::suite::Suite;
        use crate::testing::{draft, identity};
        use kemlock_domain::{ItemId, UserId};
        use std::sync::atomic::{AtomicBool, Ordering};

        /// A disk that holds nothing yet and takes what it is given.
        struct Empty;
        impl BlobFiles for Empty {
            fn read_chunk(
                &self,
                _blob: BlobId,
                _offset: u64,
                _len: u32,
            ) -> BoxFut<'_, std::result::Result<(u64, Vec<u8>), BlobError>> {
                Box::pin(async { Err(BlobError::NotFound) })
            }
            fn has(&self, _blob: BlobId) -> BoxFut<'_, std::result::Result<bool, BlobError>> {
                Box::pin(async { Ok(false) })
            }
            fn store(
                &self,
                _blob: BlobId,
                _data: Vec<u8>,
            ) -> BoxFut<'_, std::result::Result<(), BlobError>> {
                Box::pin(async { Ok(()) })
            }
        }

        const NOW: u64 = 1_800_000_000;
        let ia = identity(1, NOW, &Suite::IMPLEMENTED);
        let ib = identity(2, NOW, &Suite::IMPLEMENTED);
        let home = ia.server;
        let low = Arc::new(AtomicBool::new(false));
        let me = Replica::new(MemoryStore::new(ib.server), Arc::new(ib.clone()))
            .with_blob_files(Arc::new(Empty))
            .with_largest_file(|| 100)
            .with_attachment_quota(|_| Some(150))
            .with_take_back_budget(100)
            .with_room({
                let low = low.clone();
                move || !low.load(Ordering::Relaxed)
            })
            // The account keeps no file of 7 bytes more.
            .with_account_room(|_, size| Box::pin(async move { size != 7 }));
        me.pin_peer(&ia.descriptor, NOW).await.expect("pin");
        let vault = Owner::User(UserId::random());
        me.accept_vault(vault, home, vec![ib.server])
            .await
            .expect("accept");
        let item = ItemId::random();
        me.store
            .put(draft(item, vault, None, 1, 1_000))
            .expect("an item");
        let entry = |n: u128, size: u64| BlobEntry {
            attachment: AttachmentId(uuid::Uuid::from_u128(n)),
            item,
            blob: BlobId::random(),
            size,
        };
        let too_large = entry(1, 1 << 62);
        let fits = entry(2, 90);
        let over_quota = entry(3, 90);
        let over_budget = entry(4, 50);
        let account_full = entry(5, 7);
        let mut channel = Canned(vec![
            Response::Blobs {
                vault,
                entries: vec![
                    too_large,
                    fits.clone(),
                    over_quota.clone(),
                    over_budget.clone(),
                    account_full,
                ],
                more: false,
            },
            Response::BlobChunk {
                vault,
                blob: fits.blob,
                size: 90,
                offset: 0,
                data: vec![0; 90],
            },
        ]);

        let report = me
            .sync_blobs(&mut channel, home, vault)
            .await
            .expect("sync");
        assert_eq!(
            (report.too_large, report.skipped, report.no_room),
            (1, 2, 2)
        );
        assert_eq!((report.rows, report.fetched, report.deferred), (2, 1, 1));
        assert!(report.paused);
        let held: Vec<AttachmentId> = me.store.attachments().iter().map(|a| a.id).collect();
        assert_eq!(held, vec![fits.attachment, over_budget.attachment]);

        // No room on the disk: the file is listed and not fetched.
        low.store(true, Ordering::Relaxed);
        let mut channel = Canned(vec![Response::Blobs {
            vault,
            entries: vec![entry(6, 5)],
            more: false,
        }]);
        let report = me
            .sync_blobs(&mut channel, home, vault)
            .await
            .expect("sync");
        assert!(report.paused);
        assert_eq!((report.rows, report.fetched, report.deferred), (1, 0, 1));
        low.store(false, Ordering::Relaxed);

        // An item takes only so many rows from a peer.
        for n in 0..MAX_LISTED_PER_ITEM {
            me.store.put_attachment(Attachment {
                id: AttachmentId(uuid::Uuid::from_u128(1_000 + u128::from(n))),
                item,
                owner: vault,
                blob: BlobId::random(),
                size: 0,
                status: AttachmentStatus::Ready,
                created_at: OffsetDateTime::now_utc(),
            });
        }
        let mut channel = Canned(vec![Response::Blobs {
            vault,
            entries: vec![entry(5, 1)],
            more: false,
        }]);
        let report = me
            .sync_blobs(&mut channel, home, vault)
            .await
            .expect("sync");
        assert_eq!((report.rows, report.skipped), (0, 1));
    }

    #[tokio::test]
    async fn a_peers_attachment_must_name_an_item_of_the_vault_and_a_file_no_other_row_holds() {
        use crate::memory::MemoryStore;
        use crate::message::BlobEntry;
        use crate::suite::Suite;
        use crate::testing::{draft, identity};
        use kemlock_domain::{ItemId, UserId};

        const NOW: u64 = 1_800_000_000;
        let ia = identity(1, NOW, &Suite::IMPLEMENTED);
        let ib = identity(2, NOW, &Suite::IMPLEMENTED);
        let home = ia.server;
        let me = Replica::new(MemoryStore::new(ib.server), Arc::new(ib.clone()));
        me.pin_peer(&ia.descriptor, NOW).await.expect("pin");
        let vault = Owner::User(UserId::random());
        me.accept_vault(vault, home, vec![ib.server])
            .await
            .expect("accept");
        let item = ItemId::random();
        me.store
            .put(draft(item, vault, None, 1, 1_000))
            .expect("an item");
        // A file another attachment already holds.
        let held_blob = BlobId::random();
        me.store.put_attachment(Attachment {
            id: AttachmentId(uuid::Uuid::new_v4()),
            item,
            owner: vault,
            blob: held_blob,
            size: 10,
            status: AttachmentStatus::Ready,
            created_at: OffsetDateTime::now_utc(),
        });
        let entry = |item: ItemId, blob: BlobId| BlobEntry {
            attachment: AttachmentId(uuid::Uuid::new_v4()),
            item,
            blob,
            size: 10,
        };
        let good = entry(item, BlobId::random());
        let unknown_item = entry(ItemId::random(), BlobId::random());
        let stolen_file = entry(item, held_blob);
        let mut channel = Canned(vec![Response::Blobs {
            vault,
            entries: vec![unknown_item.clone(), stolen_file.clone(), good.clone()],
            more: false,
        }]);

        let report = me
            .sync_blobs(&mut channel, home, vault)
            .await
            .expect("sync");
        assert_eq!((report.rows, report.skipped), (1, 2));
        let held: Vec<AttachmentId> = me.store.attachments().iter().map(|a| a.id).collect();
        assert!(held.contains(&good.attachment));
        assert!(!held.contains(&unknown_item.attachment));
        assert!(!held.contains(&stolen_file.attachment));
    }

    #[tokio::test]
    async fn a_peer_cannot_name_another_file_for_an_attachment_this_server_already_holds() {
        use crate::memory::MemoryStore;
        use crate::message::BlobEntry;
        use crate::suite::Suite;
        use crate::testing::{draft, identity};
        use kemlock_domain::{ItemId, UserId};

        const NOW: u64 = 1_800_000_000;
        let ia = identity(1, NOW, &Suite::IMPLEMENTED);
        let ib = identity(2, NOW, &Suite::IMPLEMENTED);
        let home = ia.server;
        let me = Replica::new(MemoryStore::new(ib.server), Arc::new(ib.clone()));
        me.pin_peer(&ia.descriptor, NOW).await.expect("pin");
        let vault = Owner::User(UserId::random());
        me.accept_vault(vault, home, vec![ib.server])
            .await
            .expect("accept");
        let item = ItemId::random();
        me.store
            .put(draft(item, vault, None, 1, 1_000))
            .expect("an item");
        // An upload this server's own user has started: the row is pending and its file not here.
        let pending = Attachment {
            id: AttachmentId(uuid::Uuid::new_v4()),
            item,
            owner: vault,
            blob: BlobId::random(),
            size: 10,
            status: AttachmentStatus::Pending,
            created_at: OffsetDateTime::now_utc(),
        };
        me.store.put_attachment(pending.clone());
        // The peer lists that attachment id (it knows it) with a file it names itself, and again
        // with the row's own file, which is not ready here.
        let other_file = BlobEntry {
            attachment: pending.id,
            item,
            blob: BlobId::random(),
            size: 10,
        };
        let own_file = BlobEntry {
            blob: pending.blob,
            ..other_file.clone()
        };
        let mut channel = Canned(vec![Response::Blobs {
            vault,
            entries: vec![other_file, own_file],
            more: false,
        }]);
        let report = me
            .sync_blobs(&mut channel, home, vault)
            .await
            .expect("sync");
        assert_eq!((report.rows, report.fetched, report.skipped), (0, 0, 2));
    }

    #[tokio::test]
    async fn the_file_list_is_bounded_and_must_move_forward() {
        use crate::extra::BlobSync as _;
        use crate::memory::MemoryStore;
        use crate::message::BlobEntry;
        use crate::suite::Suite;
        use crate::testing::identity;
        use kemlock_domain::{ItemId, UserId};

        const NOW: u64 = 1_800_000_000;
        let ia = identity(1, NOW, &Suite::IMPLEMENTED);
        let ib = identity(2, NOW, &Suite::IMPLEMENTED);
        let home = ia.server;
        let me = Replica::new(MemoryStore::new(ib.server), Arc::new(ib.clone()));
        me.pin_peer(&ia.descriptor, NOW).await.expect("pin");
        let vault = Owner::User(UserId::random());
        me.accept_vault(vault, home, vec![ib.server])
            .await
            .expect("accept");
        let entry = |n: u128| BlobEntry {
            attachment: AttachmentId(uuid::Uuid::from_u128(n)),
            item: ItemId::random(),
            blob: BlobId::random(),
            size: 10,
        };

        // A peer that always has one more entry: asked for a bounded number of pages, and the
        // listing says it didn't finish.
        struct Endless {
            calls: u128,
            vault: Owner,
        }
        impl Channel for Endless {
            async fn call(&mut self, _request: &Request) -> Result<Response> {
                self.calls += 1;
                Ok(Response::Blobs {
                    vault: self.vault,
                    entries: vec![BlobEntry {
                        attachment: AttachmentId(uuid::Uuid::from_u128(self.calls)),
                        item: ItemId::random(),
                        blob: BlobId::random(),
                        size: 10,
                    }],
                    more: true,
                })
            }
        }
        let mut endless = Endless { calls: 0, vault };
        let report = me
            .sync_blobs(&mut endless, home, vault)
            .await
            .expect("a bounded listing");
        assert!(report.unfinished);
        assert_eq!(endless.calls, crate::message::MAX_PAGES_PER_VISIT as u128);
        // Where it stopped is kept, so the next visit goes on from there.
        assert_eq!(
            me.store.blob_cursor(home, vault).await,
            Ok(*uuid::Uuid::from_u128(endless.calls).as_bytes())
        );

        // A second page that is not past the first is a peer saying there is more and repeating.
        let same = entry(10_000);
        let mut repeating = Canned(vec![
            Response::Blobs {
                vault,
                entries: vec![same.clone()],
                more: true,
            },
            Response::Blobs {
                vault,
                entries: vec![same],
                more: true,
            },
        ]);
        assert!(matches!(
            me.sync_blobs(&mut repeating, home, vault).await,
            Err(FedError::Invalid(_))
        ));
    }

    /// A home and a server that holds a copy of one of its vaults, with one item, no files yet.
    fn listing_setup() -> (
        Replica<crate::memory::MemoryStore>,
        ServerId,
        ServerId,
        Owner,
        kemlock_domain::ItemId,
        crate::identity::LocalIdentity,
        crate::identity::LocalIdentity,
    ) {
        use crate::memory::MemoryStore;
        use crate::suite::Suite;
        use crate::testing::{draft, identity};
        use kemlock_domain::{ItemId, UserId};

        const NOW: u64 = 1_800_000_000;
        let home = identity(1, NOW, &Suite::IMPLEMENTED);
        let other = identity(3, NOW, &Suite::IMPLEMENTED);
        let mine = identity(2, NOW, &Suite::IMPLEMENTED);
        let me = Replica::new(MemoryStore::new(mine.server), Arc::new(mine.clone()));
        let vault = Owner::User(UserId::random());
        let item = ItemId::random();
        me.store
            .put(draft(item, vault, None, 1, 1_000))
            .expect("an item");
        (me, home.server, other.server, vault, item, home, other)
    }

    /// Pins both peers and accepts the vault from the first.
    async fn accepted(
        me: &Replica<crate::memory::MemoryStore>,
        vault: Owner,
        home: &crate::identity::LocalIdentity,
        other: &crate::identity::LocalIdentity,
    ) {
        const NOW: u64 = 1_800_000_000;
        me.pin_peer(&home.descriptor, NOW).await.expect("pin");
        me.pin_peer(&other.descriptor, NOW).await.expect("pin");
        me.accept_vault(vault, home.server, vec![me.server_id(), other.server])
            .await
            .expect("accept");
    }

    fn listing(vault: Owner, entries: Vec<crate::message::BlobEntry>) -> Response {
        Response::Blobs {
            vault,
            entries,
            more: false,
        }
    }

    fn entry(item: kemlock_domain::ItemId, id: u8, size: u64) -> crate::message::BlobEntry {
        crate::message::BlobEntry {
            attachment: AttachmentId(uuid::Uuid::from_bytes([id; 16])),
            item,
            blob: BlobId::random(),
            size,
        }
    }

    #[tokio::test]
    async fn an_entry_that_is_no_file_does_not_stop_the_ones_after_it() {
        let (me, home, _, vault, item, h, o) = listing_setup();
        accepted(&me, vault, &h, &o).await;
        let empty = entry(item, 1, 0);
        let real = entry(item, 2, 5);
        let mut channel = Canned(vec![listing(vault, vec![empty, real.clone()])]);
        let report = me
            .sync_blobs(&mut channel, home, vault)
            .await
            .expect("synced");
        assert_eq!((report.rows, report.skipped, report.failed), (1, 0, 0));
        let held = me.store.attachments();
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].id, real.attachment);
    }

    #[tokio::test]
    async fn a_file_that_does_not_come_leaves_no_row_and_the_rest_are_listed() {
        let (me, home, _, vault, item, h, o) = listing_setup();
        let me = me.with_blob_files(Arc::new(Absent));
        accepted(&me, vault, &h, &o).await;
        let gone = entry(item, 1, 5);
        let broken = entry(item, 2, 5);
        let large = entry(item, 3, ON_DEMAND_THRESHOLD + 1);
        let refusal = |detail: &str| Response::Error {
            code: crate::message::code::REFUSED,
            detail: detail.to_owned(),
        };
        let mut channel = Canned(vec![
            listing(vault, vec![gone, broken, large.clone()]),
            refusal(NO_SUCH_FILE),
            refusal("something else"),
        ]);
        let report = me
            .sync_blobs(&mut channel, home, vault)
            .await
            .expect("synced");
        assert_eq!(
            (report.rows, report.missing, report.failed, report.deferred),
            (1, 1, 1, 1)
        );
        assert_eq!(me.store.attachments().len(), 1);
        assert_eq!(me.store.attachments()[0].id, large.attachment);
    }

    #[tokio::test]
    async fn the_homes_listing_replaces_a_replicas_and_a_deleted_file_stays_deleted() {
        let (me, home, other, vault, item, h, o) = listing_setup();
        accepted(&me, vault, &h, &o).await;
        let truth = entry(item, 1, 5);
        let mut planted = truth.clone();
        planted.blob = BlobId::random();
        planted.size = 9;

        let mut channel = Canned(vec![listing(vault, vec![planted.clone()])]);
        me.sync_blobs(&mut channel, other, vault)
            .await
            .expect("synced");
        assert_eq!(me.store.attachments()[0].blob, planted.blob);

        let mut channel = Canned(vec![listing(vault, vec![truth.clone()])]);
        let report = me
            .sync_blobs(&mut channel, home, vault)
            .await
            .expect("synced");
        assert_eq!((report.rows, report.skipped), (1, 0));
        assert_eq!(me.store.attachments()[0].blob, truth.blob);

        // The replica's listing no longer counts against the home's.
        let mut channel = Canned(vec![listing(vault, vec![planted])]);
        let report = me
            .sync_blobs(&mut channel, other, vault)
            .await
            .expect("synced");
        assert_eq!((report.rows, report.skipped), (0, 1));

        me.store.delete_attachment(truth.attachment);
        let mut channel = Canned(vec![listing(vault, vec![truth])]);
        let report = me
            .sync_blobs(&mut channel, home, vault)
            .await
            .expect("synced");
        assert_eq!((report.rows, report.skipped), (0, 0));
        assert!(me.store.attachments().is_empty());
    }

    #[tokio::test]
    async fn the_homes_listing_takes_a_file_a_replica_hung_on_another_id() {
        let (me, home, other, vault, item, h, o) = listing_setup();
        accepted(&me, vault, &h, &o).await;
        let truth = entry(item, 1, 5);
        let mut hung = truth.clone();
        hung.attachment = AttachmentId(uuid::Uuid::from_bytes([9; 16]));

        let mut channel = Canned(vec![listing(vault, vec![hung.clone()])]);
        me.sync_blobs(&mut channel, other, vault)
            .await
            .expect("synced");
        assert_eq!(me.store.attachments()[0].id, hung.attachment);
        assert_eq!(me.store.attachments()[0].blob, truth.blob);

        let mut channel = Canned(vec![listing(vault, vec![truth.clone()])]);
        let report = me
            .sync_blobs(&mut channel, home, vault)
            .await
            .expect("synced");
        assert_eq!((report.rows, report.skipped), (1, 0));
        let held = me.store.attachments();
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].id, truth.attachment);
        assert_eq!(held[0].blob, truth.blob);
    }

    #[tokio::test]
    async fn the_homes_listing_takes_a_deferred_file_a_replica_hung_on_another_id() {
        let (me, home, other, vault, item, h, o) = listing_setup();
        accepted(&me, vault, &h, &o).await;
        let truth = entry(item, 1, ON_DEMAND_THRESHOLD + 1);
        let mut hung = truth.clone();
        hung.attachment = AttachmentId(uuid::Uuid::from_bytes([9; 16]));

        let mut channel = Canned(vec![listing(vault, vec![hung.clone()])]);
        me.sync_blobs(&mut channel, other, vault)
            .await
            .expect("synced");
        assert_eq!(me.store.attachments()[0].id, hung.attachment);

        let me = me.with_blob_files(Arc::new(Absent));
        let mut channel = Canned(vec![listing(vault, vec![truth.clone()])]);
        let report = me
            .sync_blobs(&mut channel, home, vault)
            .await
            .expect("synced");
        assert_eq!((report.rows, report.deferred, report.skipped), (1, 1, 0));
        let held = me.store.attachments();
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].id, truth.attachment);
        assert_eq!(held[0].blob, truth.blob);
    }

    #[tokio::test]
    async fn a_hung_row_stays_when_the_homes_file_does_not_come() {
        let (me, home, other, vault, item, h, o) = listing_setup();
        accepted(&me, vault, &h, &o).await;
        let truth = entry(item, 1, 5);
        let mut hung = truth.clone();
        hung.attachment = AttachmentId(uuid::Uuid::from_bytes([9; 16]));

        let mut channel = Canned(vec![listing(vault, vec![hung.clone()])]);
        me.sync_blobs(&mut channel, other, vault)
            .await
            .expect("synced");

        let me = me.with_blob_files(Arc::new(Absent));
        let mut channel = Canned(vec![
            listing(vault, vec![truth]),
            Response::Error {
                code: crate::message::code::REFUSED,
                detail: NO_SUCH_FILE.to_owned(),
            },
        ]);
        let report = me
            .sync_blobs(&mut channel, home, vault)
            .await
            .expect("synced");
        assert_eq!((report.rows, report.missing), (0, 1));
        let held = me.store.attachments();
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].id, hung.attachment);
        assert_eq!(held[0].blob, hung.blob);
    }

    #[tokio::test]
    async fn a_replacement_keeps_the_row_when_the_homes_file_does_not_come() {
        let (me, home, other, vault, item, h, o) = listing_setup();
        accepted(&me, vault, &h, &o).await;
        let truth = entry(item, 1, 5);
        let mut planted = truth.clone();
        planted.blob = BlobId::random();
        planted.size = 9;

        let mut channel = Canned(vec![listing(vault, vec![planted.clone()])]);
        me.sync_blobs(&mut channel, other, vault)
            .await
            .expect("synced");
        assert_eq!(me.store.attachments()[0].blob, planted.blob);

        let me = me.with_blob_files(Arc::new(Absent));
        let mut channel = Canned(vec![
            listing(vault, vec![truth]),
            Response::Error {
                code: crate::message::code::REFUSED,
                detail: NO_SUCH_FILE.to_owned(),
            },
        ]);
        let report = me
            .sync_blobs(&mut channel, home, vault)
            .await
            .expect("synced");
        assert_eq!((report.rows, report.missing), (0, 1));
        let held = me.store.attachments();
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].blob, planted.blob);
        assert_eq!(held[0].size, planted.size);
    }

    #[tokio::test]
    async fn a_take_back_compares_a_file_whose_source_is_unknown() {
        use std::collections::HashMap;
        use std::sync::Mutex;

        /// Files held in memory.
        struct Held(Mutex<HashMap<BlobId, Vec<u8>>>);
        impl BlobFiles for Held {
            fn read_chunk(
                &self,
                blob: BlobId,
                offset: u64,
                len: u32,
            ) -> BoxFut<'_, std::result::Result<(u64, Vec<u8>), BlobError>> {
                Box::pin(async move {
                    let held = self.0.lock().expect("files");
                    let data = held.get(&blob).ok_or(BlobError::NotFound)?;
                    let start = usize::try_from(offset).unwrap_or(usize::MAX);
                    let end = start.saturating_add(len as usize).min(data.len());
                    Ok((
                        data.len() as u64,
                        data.get(start..end).unwrap_or(&[]).to_vec(),
                    ))
                })
            }
            fn has(&self, blob: BlobId) -> BoxFut<'_, std::result::Result<bool, BlobError>> {
                Box::pin(async move { Ok(self.0.lock().expect("files").contains_key(&blob)) })
            }
            fn store(
                &self,
                blob: BlobId,
                data: Vec<u8>,
            ) -> BoxFut<'_, std::result::Result<(), BlobError>> {
                Box::pin(async move {
                    self.0.lock().expect("files").insert(blob, data);
                    Ok(())
                })
            }
        }

        let (me, home, _, vault, item, h, o) = listing_setup();
        accepted(&me, vault, &h, &o).await;
        let listed = entry(item, 1, 5);
        me.store.put_attachment_without_origin(Attachment {
            id: listed.attachment,
            item,
            owner: vault,
            blob: listed.blob,
            size: 5,
            status: AttachmentStatus::Ready,
            created_at: OffsetDateTime::now_utc(),
        });
        let files = Arc::new(Held(Mutex::new(HashMap::from([(
            listed.blob,
            vec![1, 2, 3, 4, 5],
        )]))));
        let me = me.with_blob_files(files.clone());
        let until = Instant::now() + Duration::from_secs(60);
        let mut channel = Canned(vec![
            listing(vault, vec![listed.clone()]),
            Response::BlobChunk {
                vault,
                blob: listed.blob,
                size: 5,
                offset: 0,
                data: vec![9, 9, 9, 9, 9],
            },
        ]);
        let report = me
            .copy_blobs(&mut channel, home, vault, until, MAX_FETCH, true)
            .await
            .expect("taken");
        assert_eq!(report.failed, 1);

        // A local upload is known, and is not compared.
        let local = entry(item, 2, 5);
        me.store.put_attachment(Attachment {
            id: local.attachment,
            item,
            owner: vault,
            blob: local.blob,
            size: 5,
            status: AttachmentStatus::Ready,
            created_at: OffsetDateTime::now_utc(),
        });
        files
            .0
            .lock()
            .expect("files")
            .insert(local.blob, vec![1, 2, 3, 4, 5]);
        let mut channel = Canned(vec![listing(vault, vec![local])]);
        let report = me
            .copy_blobs(&mut channel, home, vault, until, MAX_FETCH, true)
            .await
            .expect("taken");
        assert_eq!(report.failed, 0);
    }

    #[tokio::test]
    async fn the_homes_listing_takes_a_hung_row_with_no_origin() {
        let (me, home, _, vault, item, h, o) = listing_setup();
        accepted(&me, vault, &h, &o).await;
        let truth = entry(item, 1, 5);
        let hung_id = AttachmentId(uuid::Uuid::from_bytes([9; 16]));
        me.store.put_attachment_without_origin(Attachment {
            id: hung_id,
            item,
            owner: vault,
            blob: truth.blob,
            size: 5,
            status: AttachmentStatus::Ready,
            created_at: OffsetDateTime::now_utc(),
        });

        let mut channel = Canned(vec![listing(vault, vec![truth.clone()])]);
        let report = me
            .sync_blobs(&mut channel, home, vault)
            .await
            .expect("synced");
        assert_eq!((report.rows, report.skipped), (1, 0));
        let held = me.store.attachments();
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].id, truth.attachment);
        assert_eq!(held[0].blob, truth.blob);
    }

    #[tokio::test]
    async fn a_differing_row_with_no_origin_gives_way_only_when_the_bytes_differ() {
        use std::collections::HashMap;
        use std::sync::Mutex;

        struct Held(Mutex<HashMap<BlobId, Vec<u8>>>);
        impl BlobFiles for Held {
            fn read_chunk(
                &self,
                blob: BlobId,
                offset: u64,
                len: u32,
            ) -> BoxFut<'_, std::result::Result<(u64, Vec<u8>), BlobError>> {
                Box::pin(async move {
                    let held = self.0.lock().expect("files");
                    let data = held.get(&blob).ok_or(BlobError::NotFound)?;
                    let start = usize::try_from(offset).unwrap_or(usize::MAX);
                    let end = start.saturating_add(len as usize).min(data.len());
                    Ok((
                        data.len() as u64,
                        data.get(start..end).unwrap_or(&[]).to_vec(),
                    ))
                })
            }
            fn has(&self, blob: BlobId) -> BoxFut<'_, std::result::Result<bool, BlobError>> {
                Box::pin(async move { Ok(self.0.lock().expect("files").contains_key(&blob)) })
            }
            fn store(
                &self,
                blob: BlobId,
                data: Vec<u8>,
            ) -> BoxFut<'_, std::result::Result<(), BlobError>> {
                Box::pin(async move {
                    self.0.lock().expect("files").insert(blob, data);
                    Ok(())
                })
            }
        }

        let (me, home, _, vault, item, h, o) = listing_setup();
        accepted(&me, vault, &h, &o).await;
        let truth = entry(item, 1, 5);
        let mut planted = truth.clone();
        planted.blob = BlobId::random();
        me.store.put_attachment_without_origin(Attachment {
            id: planted.attachment,
            item,
            owner: vault,
            blob: planted.blob,
            size: 5,
            status: AttachmentStatus::Ready,
            created_at: OffsetDateTime::now_utc(),
        });
        let files = Arc::new(Held(Mutex::new(HashMap::from([(
            planted.blob,
            vec![1, 2, 3, 4, 5],
        )]))));
        let me = me.with_blob_files(files.clone());

        // The bytes here match what the home serves: the row stays.
        let mut channel = Canned(vec![
            listing(vault, vec![truth.clone()]),
            Response::BlobChunk {
                vault,
                blob: truth.blob,
                size: 5,
                offset: 0,
                data: vec![1, 2, 3, 4, 5],
            },
        ]);
        let report = me
            .sync_blobs(&mut channel, home, vault)
            .await
            .expect("synced");
        assert_eq!((report.rows, report.skipped), (0, 1));
        assert_eq!(me.store.attachments()[0].blob, planted.blob);

        // The bytes here differ: the home's listing takes the row.
        files
            .0
            .lock()
            .expect("files")
            .insert(truth.blob, vec![1, 2, 3, 4, 5]);
        let mut channel = Canned(vec![
            listing(vault, vec![truth.clone()]),
            Response::BlobChunk {
                vault,
                blob: truth.blob,
                size: 5,
                offset: 0,
                data: vec![9, 9, 9, 9, 9],
            },
        ]);
        let report = me
            .sync_blobs(&mut channel, home, vault)
            .await
            .expect("synced");
        assert_eq!((report.rows, report.skipped), (1, 0));
        let held = me.store.attachments();
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].blob, truth.blob);
    }

    #[tokio::test]
    async fn a_row_with_no_origin_stays_when_the_home_needs_the_room() {
        let (me, home, _, vault, item, h, o) = listing_setup();
        accepted(&me, vault, &h, &o).await;
        let me = me.with_attachment_quota(|_| Some(10));
        let held_blob = BlobId::random();
        me.store.put_attachment_without_origin(Attachment {
            id: AttachmentId(uuid::Uuid::from_bytes([1; 16])),
            item,
            owner: vault,
            blob: held_blob,
            size: 8,
            status: AttachmentStatus::Ready,
            created_at: OffsetDateTime::now_utc(),
        });
        let fresh = entry(item, 2, 8);
        let mut channel = Canned(vec![
            listing(vault, vec![fresh.clone()]),
            Response::BlobChunk {
                vault,
                blob: fresh.blob,
                size: 8,
                offset: 0,
                data: vec![1; 8],
            },
        ]);
        let report = me
            .sync_blobs(&mut channel, home, vault)
            .await
            .expect("synced");
        assert_eq!(report.rows, 0);
        let rows = me.store.attachments();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].blob, held_blob);
    }

    /// Storage that holds nothing and takes anything.
    struct Absent;

    impl BlobFiles for Absent {
        fn read_chunk(
            &self,
            _blob: BlobId,
            _offset: u64,
            _len: u32,
        ) -> BoxFut<'_, std::result::Result<(u64, Vec<u8>), BlobError>> {
            Box::pin(async { Err(BlobError::NotFound) })
        }
        fn has(&self, _blob: BlobId) -> BoxFut<'_, std::result::Result<bool, BlobError>> {
            Box::pin(async { Ok(false) })
        }
        fn store(
            &self,
            _blob: BlobId,
            _data: Vec<u8>,
        ) -> BoxFut<'_, std::result::Result<(), BlobError>> {
            Box::pin(async { Ok(()) })
        }
    }

    /// A channel that answers a file list, its signed records, and then chunks.
    struct SignedChannel {
        blobs: Response,
        signed: Response,
        chunks: Vec<Response>,
    }

    impl Channel for SignedChannel {
        async fn call(&mut self, request: &Request) -> Result<Response> {
            match request {
                Request::Blobs { .. } => Ok(self.blobs.clone()),
                Request::SignedBlobs { .. } => Ok(self.signed.clone()),
                Request::Blob { .. } => Ok(self.chunks.remove(0)),
                _ => Err(FedError::Malformed("an unexpected request")),
            }
        }
    }

    fn signed_upload(
        home: &crate::identity::LocalIdentity,
        vault: Owner,
        entry: &crate::message::BlobEntry,
        digest: [u8; 32],
    ) -> Vec<u8> {
        let record = crate::filesign::FileRecord {
            vault,
            attachment: entry.attachment,
            item: entry.item,
            blob: entry.blob,
            size: entry.size,
            digest,
            signer: home.server,
            issued_at: 1_800_000_000,
            kind: crate::filesign::KIND_UPLOAD,
        };
        record.sign(&home.signing).expect("sign").encode()
    }

    #[tokio::test]
    async fn a_signed_listing_is_taken_only_when_the_signature_and_the_digest_match() {
        use crate::extra::BlobSync as _;
        use crate::filesign::SIGNED_FILES_CAPABILITY;
        use crate::memory::MemoryStore;
        use crate::suite::Suite;
        use crate::testing::{draft, identity_advertising};
        use kemlock_domain::{ItemId, UserId};
        use std::collections::HashMap;
        use std::sync::Mutex;

        struct Held(Mutex<HashMap<BlobId, Vec<u8>>>);
        impl BlobFiles for Held {
            fn read_chunk(
                &self,
                blob: BlobId,
                offset: u64,
                len: u32,
            ) -> BoxFut<'_, std::result::Result<(u64, Vec<u8>), BlobError>> {
                Box::pin(async move {
                    let files = self.0.lock().expect("files");
                    let data = files.get(&blob).ok_or(BlobError::NotFound)?;
                    let start = usize::try_from(offset).unwrap_or(usize::MAX);
                    let chunk = data.get(start..).unwrap_or(&[]);
                    let take = chunk.len().min(len as usize);
                    Ok((data.len() as u64, chunk[..take].to_vec()))
                })
            }
            fn has(&self, blob: BlobId) -> BoxFut<'_, std::result::Result<bool, BlobError>> {
                Box::pin(async move { Ok(self.0.lock().expect("files").contains_key(&blob)) })
            }
            fn store(
                &self,
                blob: BlobId,
                data: Vec<u8>,
            ) -> BoxFut<'_, std::result::Result<(), BlobError>> {
                Box::pin(async move {
                    self.0.lock().expect("files").insert(blob, data);
                    Ok(())
                })
            }
            fn delete(&self, blob: BlobId) -> BoxFut<'_, std::result::Result<(), BlobError>> {
                Box::pin(async move {
                    self.0.lock().expect("files").remove(&blob);
                    Ok(())
                })
            }
        }

        const NOW: u64 = 1_800_000_000;
        let extras = [SIGNED_FILES_CAPABILITY];
        let home = identity_advertising(1, NOW, &Suite::IMPLEMENTED, &extras);
        let mine = identity_advertising(2, NOW, &Suite::IMPLEMENTED, &extras);
        let files = Arc::new(Held(Mutex::new(HashMap::new())));
        let me = Replica::new(MemoryStore::new(mine.server), Arc::new(mine.clone()))
            .with_blob_files(files.clone());
        me.pin_peer(&home.descriptor, NOW).await.expect("pin");
        let vault = Owner::User(UserId::random());
        me.accept_vault(vault, home.server, vec![mine.server])
            .await
            .expect("accept");
        let item = ItemId::random();
        me.store
            .put(draft(item, vault, None, 1, 1_000))
            .expect("an item");
        let listed = entry(item, 1, 5);
        let bytes = vec![1, 2, 3, 4, 5];
        let digest = kemlock_crypto::hash::sha256(&bytes);

        // A listing with no signed record is left out.
        let mut channel = SignedChannel {
            blobs: listing(vault, vec![listed.clone()]),
            signed: Response::SignedBlobs {
                vault,
                records: vec![],
                more: false,
            },
            chunks: vec![],
        };
        let report = me
            .sync_blobs(&mut channel, home.server, vault)
            .await
            .expect("synced");
        assert_eq!((report.rows, report.skipped), (0, 1));
        assert!(me.store.attachments().is_empty());

        // The right signature and the wrong bytes are left out.
        let mut channel = SignedChannel {
            blobs: listing(vault, vec![listed.clone()]),
            signed: Response::SignedBlobs {
                vault,
                records: vec![signed_upload(&home, vault, &listed, digest)],
                more: false,
            },
            chunks: vec![Response::BlobChunk {
                vault,
                blob: listed.blob,
                size: 5,
                offset: 0,
                data: vec![9, 9, 9, 9, 9],
            }],
        };
        let report = me
            .sync_blobs(&mut channel, home.server, vault)
            .await
            .expect("synced");
        assert_eq!((report.rows, report.skipped), (0, 1));
        assert!(me.store.attachments().is_empty());

        // The signature and the digest match: the row and the record are kept.
        let mut channel = SignedChannel {
            blobs: listing(vault, vec![listed.clone()]),
            signed: Response::SignedBlobs {
                vault,
                records: vec![signed_upload(&home, vault, &listed, digest)],
                more: false,
            },
            chunks: vec![Response::BlobChunk {
                vault,
                blob: listed.blob,
                size: 5,
                offset: 0,
                data: bytes,
            }],
        };
        let report = me
            .sync_blobs(&mut channel, home.server, vault)
            .await
            .expect("synced");
        assert_eq!((report.rows, report.skipped), (1, 0));
        assert_eq!(me.store.attachments()[0].id, listed.attachment);
        assert!(
            me.store
                .signed_file(listed.attachment)
                .await
                .expect("record")
                .is_some()
        );

        // A signed deletion from the home removes the file.
        let deletion = crate::filesign::FileRecord {
            vault,
            attachment: listed.attachment,
            item: listed.item,
            blob: listed.blob,
            size: listed.size,
            digest,
            signer: home.server,
            issued_at: NOW,
            kind: crate::filesign::KIND_DELETION,
        };
        let mut channel = SignedChannel {
            blobs: listing(vault, vec![]),
            signed: Response::SignedBlobs {
                vault,
                records: vec![deletion.sign(&home.signing).expect("sign").encode()],
                more: false,
            },
            chunks: vec![],
        };
        me.sync_blobs(&mut channel, home.server, vault)
            .await
            .expect("synced");
        assert!(me.store.attachments().is_empty());
        assert!(
            me.store
                .attachment_deleted(listed.attachment)
                .await
                .expect("deleted")
        );
    }
}

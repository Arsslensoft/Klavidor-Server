//! Signed attachment records (docs/federation.md, "Signed files").
//!
//! The server that accepts an upload signs the attachment id, the item, the file id, the size and
//! the SHA-256 of the stored file. A deletion is signed the same way. A peer that advertises
//! [`SIGNED_FILES_CAPABILITY`] asks for these records and stores a listing only when the signature
//! checks and, once the bytes are here, the digest matches.

use crate::cbor::Value;
use crate::error::{FedError, Result};
use crate::signed::Signed;
use crate::wire::{item_id, owner, server_id};
use kemlock_crypto::sig::{SignerKey, VerifierKey};
use kemlock_domain::{AttachmentId, BlobId, ItemId, Owner, ServerId};

/// What a server says when it signs the files it accepted and the deletions it made.
pub const SIGNED_FILES_CAPABILITY: &str = "x-kemlock-signed-files1";

/// The `sig1` context of a file record.
pub const CONTEXT: &str = "federation-signed-file";

const VERSION: u64 = 1;
/// An upload the signer accepted.
pub const KIND_UPLOAD: u64 = 0;
/// A deletion the signer made.
pub const KIND_DELETION: u64 = 1;

/// One signed statement about a file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileRecord {
    pub vault: Owner,
    pub attachment: AttachmentId,
    pub item: ItemId,
    pub blob: BlobId,
    pub size: u64,
    pub digest: [u8; 32],
    pub signer: ServerId,
    pub issued_at: u64,
    /// [`KIND_UPLOAD`] or [`KIND_DELETION`].
    pub kind: u64,
}

impl FileRecord {
    pub fn to_body(&self) -> Vec<u8> {
        Value::map(vec![
            (0, Value::Uint(VERSION)),
            (1, Value::bytes(&self.vault.to_bytes())),
            (2, Value::bytes(self.attachment.0.as_bytes())),
            (3, Value::bytes(self.item.as_bytes())),
            (4, Value::bytes(self.blob.as_bytes())),
            (5, Value::Uint(self.size)),
            (6, Value::bytes(&self.digest)),
            (7, Value::bytes(self.signer.as_bytes())),
            (8, Value::Uint(self.issued_at)),
            (9, Value::Uint(self.kind)),
        ])
        .encode()
    }

    pub fn from_body(body: &[u8]) -> Result<Self> {
        let value = Value::decode(body)?;
        let f = value.as_fields()?;
        f.only(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9])?;
        if f.uint(0)? != VERSION {
            return Err(FedError::Malformed("unknown signed file version"));
        }
        let kind = f.uint(9)?;
        if kind != KIND_UPLOAD && kind != KIND_DELETION {
            return Err(FedError::Malformed("unknown signed file kind"));
        }
        let digest: [u8; 32] = f
            .bytes(6)?
            .try_into()
            .map_err(|_| FedError::Malformed("a file digest has the wrong length"))?;
        Ok(Self {
            vault: owner(f.fixed::<17>(1)?)?,
            attachment: AttachmentId(uuid::Uuid::from_bytes(f.fixed::<16>(2)?)),
            item: item_id(f.fixed::<16>(3)?),
            blob: BlobId::from_bytes(f.fixed::<16>(4)?),
            size: f.uint(5)?,
            digest,
            signer: server_id(f.fixed::<16>(7)?),
            issued_at: f.uint(8)?,
            kind,
        })
    }

    pub fn sign<K: SignerKey>(&self, key: &K) -> Result<Signed> {
        Signed::sign(key, CONTEXT, self.to_body())
    }

    pub fn verify<K: VerifierKey>(&self, signed: &Signed, key: &K) -> Result<()> {
        if signed.body != self.to_body() {
            return Err(FedError::Invalid("a signed file record is not canonical"));
        }
        signed.verify(key, CONTEXT)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::suite::Suite;
    use crate::testing::identity;
    use kemlock_domain::{AttachmentId, BlobId, ItemId, UserId};

    #[test]
    fn a_file_record_round_trips_and_a_changed_digest_does_not_verify() {
        const NOW: u64 = 1_800_000_000;
        let id = identity(1, NOW, &Suite::IMPLEMENTED);
        let record = FileRecord {
            vault: Owner::User(UserId::random()),
            attachment: AttachmentId::random(),
            item: ItemId::random(),
            blob: BlobId::random(),
            size: 12,
            digest: [7; 32],
            signer: id.server,
            issued_at: NOW,
            kind: KIND_UPLOAD,
        };
        let signed = record.sign(&id.signing).expect("sign");
        let again = FileRecord::from_body(&signed.body).expect("decode");
        assert_eq!(again, record);
        record.verify(&signed, &id.public).expect("verify");
        let mut other = record.clone();
        other.digest = [8; 32];
        assert!(other.verify(&signed, &id.public).is_err());
        let deletion = FileRecord {
            kind: KIND_DELETION,
            ..record
        };
        let signed = deletion.sign(&id.signing).expect("sign deletion");
        deletion
            .verify(&signed, &id.public)
            .expect("verify deletion");
    }
}

/// A stored signature of a file, as federation keeps it beside the row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredFileSign {
    pub attachment: AttachmentId,
    pub digest: [u8; 32],
    pub signer: ServerId,
    pub envelope: Vec<u8>,
    pub deleted: bool,
}

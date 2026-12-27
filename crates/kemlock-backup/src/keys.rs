//! The keys an archive is encrypted to.
//!
//! Two kinds. An age key (`age1...`, X25519) makes the archive a plain age file. A Klavidor backup
//! key (`klavidor1-backup-...`) is hybrid, ML-KEM-1024 and X25519, so an archive copied today
//! stays closed to a later quantum computer:
//!
//! ```text
//! "klavidor-backup/1\n" ‖ u32 big-endian length ‖ box ‖ age file
//! ```
//!
//! `box` is the `kx1` sealed box (context `backup-archive`, the first line as additional data) of
//! a passphrase made for this one archive, and the age file is encrypted to that passphrase.

use crate::error::BackupError;
use age::secrecy::SecretString;
use age::x25519;
use kemlock_app::b64url;
use kemlock_crypto::{kx1, rand, sealed_box};
use std::fmt;
use std::io::{BufRead, Write};
use std::str::FromStr;
use zeroize::Zeroizing;

/// What a hybrid public key starts with.
const RECIPIENT_PREFIX: &str = "klavidor1-backup-";
/// What a hybrid secret key starts with.
const IDENTITY_PREFIX: &str = "KLAVIDOR-BACKUP-KEY-1-";
/// What an archive for a hybrid key starts with, before the age file.
const MAGIC: &[u8] = b"klavidor-backup/1\n";
const CONTEXT: &str = "backup-archive";
/// scrypt's work factor, as a power of two. The passphrase is 32 random bytes, so there is nothing
/// to slow down a guess at.
const WORK_FACTOR: u8 = 1;
/// The longest sealed box an archive may name.
const MAX_BOX: usize = 4096;

/// What the age file inside an archive is encrypted to.
pub enum Sealer<'a> {
    Age(&'a x25519::Recipient),
    Passphrase(Box<age::scrypt::Recipient>),
}

/// The kind only: a passphrase recipient holds the passphrase.
impl fmt::Debug for Sealer<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Sealer::Age(_) => "Sealer::Age",
            Sealer::Passphrase(_) => "Sealer::Passphrase",
        })
    }
}

impl Sealer<'_> {
    pub(crate) fn recipient(&self) -> &dyn age::Recipient {
        match self {
            Sealer::Age(recipient) => *recipient,
            Sealer::Passphrase(recipient) => recipient.as_ref(),
        }
    }
}

/// What opens the age file inside an archive.
pub enum Opener<'a> {
    Age(&'a x25519::Identity),
    Passphrase(Box<age::scrypt::Identity>),
}

/// The kind only: what it holds opens an archive.
impl fmt::Debug for Opener<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Opener::Age(_) => "Opener::Age",
            Opener::Passphrase(_) => "Opener::Passphrase",
        })
    }
}

impl Opener<'_> {
    pub(crate) fn identity(&self) -> &dyn age::Identity {
        match self {
            Opener::Age(identity) => *identity,
            Opener::Passphrase(identity) => identity.as_ref(),
        }
    }
}

/// A public key archives are encrypted to.
pub trait ArchiveRecipient: fmt::Debug {
    /// Writes what precedes the age file to `out` and says what the age file is encrypted to.
    fn seal<'a>(&'a self, out: &mut dyn Write) -> Result<Sealer<'a>, BackupError>;
}

/// The secret half of an [`ArchiveRecipient`].
pub trait ArchiveIdentity {
    /// Reads what precedes the age file from `input` and says what opens the age file.
    fn open<'a>(&'a self, input: &mut dyn BufRead) -> Result<Opener<'a>, BackupError>;
}

fn read_error(e: std::io::Error) -> BackupError {
    BackupError::io("can't read the archive", e)
}

impl ArchiveRecipient for x25519::Recipient {
    fn seal<'a>(&'a self, _out: &mut dyn Write) -> Result<Sealer<'a>, BackupError> {
        Ok(Sealer::Age(self))
    }
}

impl ArchiveIdentity for x25519::Identity {
    fn open<'a>(&'a self, input: &mut dyn BufRead) -> Result<Opener<'a>, BackupError> {
        if input.fill_buf().map_err(read_error)?.starts_with(MAGIC) {
            return Err(BackupError::Key(
                "this archive was made for a Klavidor backup key: use that key's identity file"
                    .to_owned(),
            ));
        }
        Ok(Opener::Age(self))
    }
}

/// A recipient of either kind.
#[derive(Debug)]
pub enum BackupRecipient {
    Age(x25519::Recipient),
    Hybrid(Box<kx1::PublicKey>),
}

impl ArchiveRecipient for BackupRecipient {
    fn seal<'a>(&'a self, out: &mut dyn Write) -> Result<Sealer<'a>, BackupError> {
        let public = match self {
            BackupRecipient::Age(recipient) => return recipient.seal(out),
            BackupRecipient::Hybrid(public) => public,
        };
        let passphrase = Zeroizing::new(b64url::encode(&rand::bytes::<32>()));
        let sealed = sealed_box::seal(public, CONTEXT, MAGIC, passphrase.as_bytes())
            .map_err(|e| BackupError::Key(format!("the backup key can't be used: {e}")))?;
        let length = u32::try_from(sealed.len())
            .map_err(|_| BackupError::Key("the sealed passphrase is too long".to_owned()))?;
        out.write_all(MAGIC)
            .and_then(|()| out.write_all(&length.to_be_bytes()))
            .and_then(|()| out.write_all(&sealed))
            .map_err(|e| BackupError::io("can't start the encrypted archive", e))?;
        let mut recipient =
            age::scrypt::Recipient::new(SecretString::from(passphrase.as_str().to_owned()));
        recipient.set_work_factor(WORK_FACTOR);
        Ok(Sealer::Passphrase(Box::new(recipient)))
    }
}

/// An identity of either kind.
pub enum BackupIdentity {
    Age(x25519::Identity),
    Hybrid(kx1::PrivateKey),
}

impl fmt::Debug for BackupIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackupIdentity").finish_non_exhaustive()
    }
}

impl ArchiveIdentity for BackupIdentity {
    fn open<'a>(&'a self, input: &mut dyn BufRead) -> Result<Opener<'a>, BackupError> {
        let private = match self {
            BackupIdentity::Age(identity) => return identity.open(input),
            BackupIdentity::Hybrid(private) => private,
        };
        if !input.fill_buf().map_err(read_error)?.starts_with(MAGIC) {
            return Err(BackupError::Key(
                "this archive was made for an age key: use that key's identity file".to_owned(),
            ));
        }
        input.consume(MAGIC.len());
        let mut length = [0u8; 4];
        input.read_exact(&mut length).map_err(read_error)?;
        let length = usize::try_from(u32::from_be_bytes(length)).unwrap_or(usize::MAX);
        if length > MAX_BOX {
            return Err(BackupError::Verify(
                "the archive's header is damaged".to_owned(),
            ));
        }
        let mut sealed = vec![0; length];
        input.read_exact(&mut sealed).map_err(read_error)?;
        let passphrase = sealed_box::open(private, CONTEXT, MAGIC, &sealed)
            .map_err(|_| BackupError::Key("this identity doesn't open the archive".to_owned()))?;
        let passphrase = std::str::from_utf8(&passphrase)
            .map_err(|_| BackupError::Verify("the archive's header is damaged".to_owned()))?;
        Ok(Opener::Passphrase(Box::new(age::scrypt::Identity::new(
            SecretString::from(passphrase.to_owned()),
        ))))
    }
}

/// A recipient as `KEMLOCK_BACKUP_RECIPIENT` holds it: a Klavidor backup key or an age key.
pub fn parse_backup_recipient(text: &str) -> Result<BackupRecipient, BackupError> {
    let Some(encoded) = text.trim().strip_prefix(RECIPIENT_PREFIX) else {
        return crate::archive::parse_recipient(text).map(BackupRecipient::Age);
    };
    let bad = || BackupError::Key("the backup recipient isn't a whole Klavidor key".to_owned());
    let bytes = b64url::decode(encoded).ok_or_else(bad)?;
    let public = kx1::PublicKey::from_bytes(&bytes).map_err(|_| bad())?;
    Ok(BackupRecipient::Hybrid(Box::new(public)))
}

/// The identity of an identity file of either kind, comment lines skipped.
pub fn parse_backup_identity(text: &str) -> Result<BackupIdentity, BackupError> {
    let line = text
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))
        .ok_or_else(|| BackupError::Key("the identity file holds no key".to_owned()))?;
    let Some(encoded) = line.strip_prefix(IDENTITY_PREFIX) else {
        if line.starts_with("AGE-SECRET-KEY-PQ-") {
            return crate::archive::parse_identity(line).map(BackupIdentity::Age);
        }
        return x25519::Identity::from_str(line)
            .map(BackupIdentity::Age)
            .map_err(|e| BackupError::Key(format!("not a backup identity: {e}")));
    };
    let bad = || BackupError::Key("the identity file's key isn't whole".to_owned());
    let bytes = Zeroizing::new(b64url::decode(encoded).ok_or_else(bad)?);
    let bytes: &[u8; kx1::PRIVATE_KEY_LEN] = bytes.as_slice().try_into().map_err(|_| bad())?;
    Ok(BackupIdentity::Hybrid(kx1::PrivateKey::from_bytes(bytes)))
}

/// A new hybrid key: the text of its identity file, and its recipient.
pub fn new_backup_key() -> Result<(Zeroizing<String>, String), BackupError> {
    let (private, public) =
        kx1::generate().map_err(|e| BackupError::Key(format!("can't make a key: {e}")))?;
    let recipient = format!("{RECIPIENT_PREFIX}{}", b64url::encode(public.as_bytes()));
    let secret = Zeroizing::new(b64url::encode(private.as_bytes()));
    let file = Zeroizing::new(format!(
        "# Klavidor backup key. Keep this file away from the server and its backups.\n\
         # public key: {recipient}\n\
         {IDENTITY_PREFIX}{}\n",
        secret.as_str()
    ));
    Ok((file, recipient))
}

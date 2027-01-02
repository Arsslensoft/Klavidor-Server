//! `server.key` and the secrets sealed under it.
//!
//! `data/server.key` is 32 random bytes (docs/crypto.md, "Server-side secrets"), made at first
//! start with mode 0600 on Unix, or given by `KEMLOCK_SERVER_KEY_FILE` (a file, such as a mounted
//! secret) or `KEMLOCK_SERVER_KEY` (64 hex characters or 43 base64url characters), so that it can
//! live apart from the data. The sealed files have a copy
//! in the database (`shared_keys`), so replicas agree on them. The secrets the API needs that
//! can't be derived from it are kept sealed under it in files, because the store has no settings
//! API yet, among them the OPAQUE server setup (`opaque-setup.sealed`, purpose
//! `"opaque-setup"`). The key of access tokens is derived from it and stored nowhere
//! ([`access_token_key`]). Losing `server.key` loses the sealed files, which signs everyone out
//! and needs every OPAQUE account to register again, so the key is never part of a backup and
//! setup tells the admin to keep it apart.

use kemlock_app::b64url;
use kemlock_app::ports::Zeroizing;
use kemlock_crypto::hash;
use kemlock_crypto::opaque::OpaqueServer;
use kemlock_crypto::seal::{ServerSeal, generate_server_key};
use std::io::{self, Write};
use std::path::Path;

/// The key file's name inside the data folder.
pub const SERVER_KEY_FILE: &str = "server.key";
/// The sealed OPAQUE setup's file name.
pub const OPAQUE_SETUP_FILE: &str = "opaque-setup.sealed";
/// The sealed `opaque2` initial setup's file name.
pub const OPAQUE2_SETUP_FILE: &str = "opaque2-setup.sealed";
/// The sealed `opaque2` `sig2` server identity signing key's file name.
pub const OPAQUE2_SIGNING_KEY_FILE: &str = "opaque2-signing-key.sealed";
/// The sealed Ed25519 key an earlier release signed access tokens with. Nothing reads it: it is
/// kept for one release, so that a server can be rolled back, and a key rotation still moves it.
pub const SIGNING_KEY_FILE: &str = "token-signing-key.sealed";
/// `SecretSeal` purpose of the OPAQUE setup.
pub const PURPOSE_OPAQUE_SETUP: &str = "opaque-setup";
/// `SecretSeal` purpose of the `opaque2` initial setup.
pub const PURPOSE_OPAQUE2_SETUP: &str = "opaque2-setup";
/// `SecretSeal` purpose of the `opaque2` `sig2` server identity key.
pub const PURPOSE_OPAQUE2_SIGNING_KEY: &str = "opaque2-signing-key";
/// `SecretSeal` purpose of [`SIGNING_KEY_FILE`].
pub const PURPOSE_SIGNING_KEY: &str = "token-signing-key";

#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error("{what}: {source}")]
    Io {
        what: String,
        #[source]
        source: io::Error,
    },
    #[error("{0}")]
    Invalid(String),
}

fn io_error(what: impl Into<String>) -> impl FnOnce(io::Error) -> KeyError {
    let what = what.into();
    move |source| KeyError::Io { what, source }
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    text.as_bytes()
        .chunks(2)
        .map(|pair| {
            let digit = |b: u8| (b as char).to_digit(16);
            Some((digit(pair[0])? * 16 + digit(pair[1])?) as u8)
        })
        .collect()
}

/// Reads a server key given as 64 hex characters or 43 base64url characters.
pub fn parse_server_key(text: &str) -> Result<[u8; 32], KeyError> {
    let text = text.trim();
    let bytes = if text.len() == 64 {
        hex_decode(text)
    } else {
        b64url::decode(text)
    };
    bytes
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .ok_or_else(|| {
            KeyError::Invalid(
                "the server key must be 32 bytes, as 64 hex characters or 43 base64url characters"
                    .to_owned(),
            )
        })
}

/// Reads a server key kept in a file: the 32 bytes themselves, as `server.key` is, or the text
/// `KEMLOCK_SERVER_KEY` takes.
pub fn server_key_from_file(bytes: &[u8]) -> Result<[u8; 32], KeyError> {
    if let Ok(raw) = <[u8; 32]>::try_from(bytes) {
        return Ok(raw);
    }
    parse_server_key(std::str::from_utf8(bytes).unwrap_or_default())
}

/// Opens a new file for private data: it must not exist, and on Unix only its owner can read it.
pub(crate) fn create_private(path: &Path) -> io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// Opens a file of a folder that another user may own, for reading: a plain file, never through a
/// link, and without waiting on a pipe put in its place. A command run as root reads the data
/// folder, which the server's user can rearrange while it reads.
pub(crate) fn open_plain(path: &Path) -> io::Result<std::fs::File> {
    #[cfg(unix)]
    let file = {
        use rustix::fs::{Mode, OFlags};
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        match rustix::fs::open(path, flags, Mode::empty()) {
            Ok(file) => std::fs::File::from(file),
            Err(e) if e == rustix::io::Errno::LOOP => return Err(not_plain()),
            Err(e) => return Err(e.into()),
        }
    };
    #[cfg(not(unix))]
    let file = {
        if !std::fs::symlink_metadata(path)?.is_file() {
            return Err(not_plain());
        }
        std::fs::File::open(path)?
    };
    if !file.metadata()?.is_file() {
        return Err(not_plain());
    }
    Ok(file)
}

fn not_plain() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "it is a link or not a plain file",
    )
}

/// All of the file [`open_plain`] opens.
pub(crate) fn read_plain(path: &Path) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    io::Read::read_to_end(&mut open_plain(path)?, &mut bytes)?;
    Ok(bytes)
}

/// Whether people other than the owner and the owner's group can enter or read `path` (Unix; never
/// on other systems).
fn open_to_others(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path).is_ok_and(|meta| meta.permissions().mode() & 0o007 != 0)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

/// Makes the data folder. One the server creates is 0700 on Unix, so `server.key`, the database
/// and the sealed secrets in it are not for other local users to list or read. A folder that is
/// already there is left as it is (the operator, a container runtime or an installer chose its
/// mode), with a warning when others can read it.
pub fn create_data_folder(path: &Path) -> io::Result<()> {
    if path.is_dir() {
        if open_to_others(path) {
            tracing::warn!(
                folder = %path.display(),
                "the data folder can be read by other users of this machine; `chmod 700` it, \
                 since server.key and the database are in it"
            );
        }
        return Ok(());
    }
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)
}

/// The server key: `from_env` when set, else `<data>/server.key`, made if it doesn't exist.
pub fn load_or_create_server_key(
    data: &Path,
    from_env: Option<&str>,
) -> Result<[u8; 32], KeyError> {
    if let Some(text) = from_env {
        return parse_server_key(text);
    }
    let path = data.join(SERVER_KEY_FILE);
    let read = |path: &Path| -> Result<[u8; 32], KeyError> {
        let bytes =
            std::fs::read(path).map_err(io_error(format!("can't read {}", path.display())))?;
        <[u8; 32]>::try_from(bytes)
            .map_err(|_| KeyError::Invalid(format!("{} must be exactly 32 bytes", path.display())))
    };
    match create_private(&path) {
        Ok(mut file) => {
            let key = generate_server_key();
            file.write_all(&key)
                .and_then(|()| file.sync_all())
                .map_err(io_error(format!("can't write {}", path.display())))?;
            Ok(key)
        }
        // Made by another process (or an earlier start): use it.
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => read(&path),
        Err(e) => Err(KeyError::Io {
            what: format!("can't create {}", path.display()),
            source: e,
        }),
    }
}

/// A secret kept in `path` sealed under `seal` with `purpose`. Made with `make` and written
/// (privately, atomically) when the file doesn't exist.
pub fn load_or_create_sealed(
    path: &Path,
    seal: &ServerSeal,
    purpose: &str,
    make: impl FnOnce() -> Vec<u8>,
) -> Result<Zeroizing<Vec<u8>>, KeyError> {
    match std::fs::read(path) {
        Ok(sealed) => {
            return seal.open(purpose, &sealed).map_err(|_| {
                KeyError::Invalid(format!(
                    "{} doesn't open with this server key: was server.key replaced? With several \
                     replicas, every one needs the same KEMLOCK_SERVER_KEY",
                    path.display()
                ))
            });
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(KeyError::Io {
                what: format!("can't read {}", path.display()),
                source: e,
            });
        }
    }
    // A new key over a restored database would lock every account out of it. The server checks at
    // its start; a command that loads keys comes here without that.
    if let Some(why) = path.parent().and_then(crate::restore::unfinished_restore) {
        return Err(KeyError::Invalid(why));
    }
    let secret = Zeroizing::new(make());
    let sealed = seal.seal(purpose, &secret);
    let temporary = path.with_extension(format!("tmp{}", std::process::id()));
    let write = || -> io::Result<()> {
        let mut file = create_private(&temporary)?;
        file.write_all(&sealed)?;
        file.sync_all()?;
        std::fs::rename(&temporary, path)
    };
    if let Err(e) = write() {
        let _ = std::fs::remove_file(&temporary);
        return Err(KeyError::Io {
            what: format!("can't write {}", path.display()),
            source: e,
        });
    }
    Ok(secret)
}

/// The OPAQUE server setup, made at first start.
pub fn load_opaque_server(data: &Path, seal: &ServerSeal) -> Result<OpaqueServer, KeyError> {
    let bytes = load_or_create_sealed(
        &data.join(OPAQUE_SETUP_FILE),
        seal,
        PURPOSE_OPAQUE_SETUP,
        || OpaqueServer::generate().to_bytes(),
    )?;
    OpaqueServer::from_bytes(&bytes)
        .map_err(|_| KeyError::Invalid("the sealed OPAQUE setup is malformed".to_owned()))
}

/// The initial `opaque2` PQ server setup (epoch 1), made at first start.
pub fn load_opaque2_server(
    data: &Path,
    seal: &ServerSeal,
) -> Result<kemlock_crypto::opaque2::Opaque2ServerSetup, KeyError> {
    use kemlock_crypto::opaque2::Opaque2ServerSetup;
    let bytes = load_or_create_sealed(
        &data.join(OPAQUE2_SETUP_FILE),
        seal,
        PURPOSE_OPAQUE2_SETUP,
        || {
            Opaque2ServerSetup::generate(1)
                .expect("opaque2 setup")
                .to_bytes()
                .to_vec()
        },
    )?;
    Opaque2ServerSetup::from_bytes(&bytes)
        .map_err(|_| KeyError::Invalid("the sealed opaque2 setup is malformed".to_owned()))
}

/// The server's long-term `sig2` signing key that authenticates `opaque2` `server_kx1_pk` epochs.
pub fn load_opaque2_signing_key(
    data: &Path,
    seal: &ServerSeal,
) -> Result<kemlock_crypto::sig2::SigningKey, KeyError> {
    use kemlock_crypto::sig2::SigningKey as Sig2Key;
    let bytes = load_or_create_sealed(
        &data.join(OPAQUE2_SIGNING_KEY_FILE),
        seal,
        PURPOSE_OPAQUE2_SIGNING_KEY,
        || Sig2Key::generate().as_bytes().to_vec(),
    )?;
    let raw = Zeroizing::new(<[u8; 64]>::try_from(bytes.as_slice()).map_err(|_| {
        KeyError::Invalid("the sealed opaque2 signing key is malformed".to_owned())
    })?);
    Ok(Sig2Key::from_bytes(&raw))
}

/// The HMAC-SHA-512 key of access tokens: HKDF-SHA-512 of `server.key`, so that every replica has
/// the same one and there is nothing to store.
pub fn access_token_key(server_key: &[u8; 32]) -> Zeroizing<[u8; 64]> {
    let mut key = Zeroizing::new([0u8; 64]);
    hash::hkdf_sha512(
        server_key,
        None,
        b"kemlock/v1/access-token-mac",
        key.as_mut_slice(),
    )
    .expect("HKDF gives 64 bytes");
    key
}

/// The files of the token key an earlier release kept in the data folder. Nothing reads them now.
const OLD_TOKEN_KEY_FILES: [&str; 2] = ["rsa_key.pem", "rsa_key.pub.pem"];

/// Deletes the token key an earlier release left in the data folder (`rsa_key.pem` and
/// `rsa_key.pub.pem`): nothing uses it, and a key that can sign tokens is better gone than kept in
/// a folder that is backed up. `Ok(true)` when a file was removed; cheap and harmless when none is
/// there.
pub fn remove_old_token_key(data_folder: &Path) -> Result<bool, String> {
    let mut removed = false;
    for name in OLD_TOKEN_KEY_FILES {
        match std::fs::remove_file(data_folder.join(name)) {
            Ok(()) => removed = true,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("can't remove {name}: {e}")),
        }
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// A fresh, empty directory that is removed at the end of the test.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> TempDir {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let path = std::env::temp_dir().join(format!(
                "kemlock-server-test-{}-{name}-{nanos}",
                std::process::id()
            ));
            std::fs::create_dir_all(&path).expect("a temp dir");
            TempDir(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn the_old_token_key_is_deleted_and_nothing_else_is_touched() {
        let dir = TempDir::new("old-token-key");
        std::fs::write(dir.0.join("rsa_key.pem"), b"old private key").expect("key");
        std::fs::write(dir.0.join("rsa_key.pub.pem"), b"old public key").expect("public key");
        std::fs::write(dir.0.join(SERVER_KEY_FILE), b"the server key").expect("server key");
        assert_eq!(remove_old_token_key(&dir.0), Ok(true));
        assert!(!dir.0.join("rsa_key.pem").exists());
        assert!(!dir.0.join("rsa_key.pub.pem").exists());
        assert!(dir.0.join(SERVER_KEY_FILE).exists());
        // Again: nothing there, nothing removed.
        assert_eq!(remove_old_token_key(&dir.0), Ok(false));
        // Only the public half left over is removed too.
        std::fs::write(dir.0.join("rsa_key.pub.pem"), b"old public key").expect("public key");
        assert_eq!(remove_old_token_key(&dir.0), Ok(true));
    }

    #[cfg(unix)]
    #[test]
    fn a_data_folder_the_server_makes_is_private_and_one_that_exists_is_left_alone() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |path: &Path| {
            std::fs::metadata(path)
                .expect("a folder")
                .permissions()
                .mode()
                & 0o777
        };
        let dir = TempDir::new("data-folder");

        let made = dir.0.join("made").join("data");
        create_data_folder(&made).expect("created");
        assert_eq!(mode(&made), 0o700);
        assert!(!open_to_others(&made));
        // Again, it is there: nothing changes.
        create_data_folder(&made).expect("already there");
        assert_eq!(mode(&made), 0o700);

        let shared = dir.0.join("shared");
        std::fs::create_dir(&shared).expect("a folder");
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o755)).expect("755");
        assert!(open_to_others(&shared));
        create_data_folder(&shared).expect("already there");
        assert_eq!(mode(&shared), 0o755, "an existing folder is not chmodded");

        // Group access alone isn't "others".
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o770)).expect("770");
        assert!(!open_to_others(&shared));
    }

    #[test]
    fn a_server_key_is_made_once_and_reused() {
        let dir = TempDir::new("key");
        let first = load_or_create_server_key(&dir.0, None).expect("made");
        let file = std::fs::read(dir.0.join(SERVER_KEY_FILE)).expect("the file exists");
        assert_eq!(file, first);
        let second = load_or_create_server_key(&dir.0, None).expect("read");
        assert_eq!(first, second);
        assert_ne!(first, [0u8; 32]);
    }

    #[cfg(unix)]
    #[test]
    fn the_key_file_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new("mode");
        load_or_create_server_key(&dir.0, None).expect("made");
        let mode = std::fs::metadata(dir.0.join(SERVER_KEY_FILE))
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn a_key_from_the_environment_is_used_and_no_file_is_made() {
        let dir = TempDir::new("env");
        let hex = "0f".repeat(32);
        let key = load_or_create_server_key(&dir.0, Some(&hex)).expect("parsed");
        assert_eq!(key, [0x0f; 32]);
        assert!(!dir.0.join(SERVER_KEY_FILE).exists());

        let b64 = b64url::encode(&[7u8; 32]);
        assert_eq!(
            load_or_create_server_key(&dir.0, Some(&b64)).expect("parsed"),
            [7u8; 32]
        );
    }

    #[test]
    fn a_malformed_key_is_refused() {
        let dir = TempDir::new("bad");
        let not_hex = "zz".repeat(32);
        let too_short = "0f".repeat(31);
        for bad in ["", "abc", not_hex.as_str(), too_short.as_str()] {
            assert!(
                load_or_create_server_key(&dir.0, Some(bad)).is_err(),
                "{bad}"
            );
        }
        std::fs::write(dir.0.join(SERVER_KEY_FILE), [1u8; 5]).expect("written");
        assert!(load_or_create_server_key(&dir.0, None).is_err());
    }

    #[test]
    fn hex_and_base64url_keys_parse_the_same() {
        let bytes: Vec<u8> = (0..32).collect();
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            parse_server_key(&hex).expect("hex"),
            parse_server_key(&b64url::encode(&bytes)).expect("b64")
        );
        assert_eq!(
            parse_server_key(&format!(" {hex}\n")).expect("trimmed")[31],
            31
        );
    }

    #[test]
    fn a_sealed_secret_is_made_once_sealed_and_reopened() {
        let dir = TempDir::new("sealed");
        let seal = ServerSeal::new(&[9u8; 32]);
        let path = dir.0.join("secret.sealed");
        let first =
            load_or_create_sealed(&path, &seal, "test", || b"the secret".to_vec()).expect("made");
        assert_eq!(first.as_slice(), b"the secret");
        let on_disk = std::fs::read(&path).expect("the file exists");
        assert!(
            !on_disk.windows(10).any(|w| w == b"the secret"),
            "sealed, not plain"
        );
        let second = load_or_create_sealed(&path, &seal, "test", || unreachable!("exists"))
            .expect("reopened");
        assert_eq!(second.as_slice(), b"the secret");
        // No temporary file is left behind.
        let leftovers: Vec<_> = std::fs::read_dir(&dir.0)
            .expect("readable")
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().contains("tmp"))
            .collect();
        assert!(leftovers.is_empty());
    }

    #[test]
    fn a_sealed_secret_does_not_open_with_another_key_or_purpose() {
        let dir = TempDir::new("wrong");
        let seal = ServerSeal::new(&[9u8; 32]);
        let path = dir.0.join("secret.sealed");
        load_or_create_sealed(&path, &seal, "test", || b"x".to_vec()).expect("made");
        let other_key = ServerSeal::new(&[8u8; 32]);
        assert!(load_or_create_sealed(&path, &other_key, "test", Vec::new).is_err());
        assert!(load_or_create_sealed(&path, &seal, "other", Vec::new).is_err());
    }

    #[test]
    fn the_access_token_key_is_derived_from_the_server_key() {
        // HKDF-SHA-512 of 32 bytes of 0x07, no salt, computed apart from this code.
        let expected = "a87a0c1b4a8441d959ce64c88bc5251138a4b0b8a5f9e3eedaf34f3beaec0240\
                        9a73883e154997712e8974110a1e3fd334d9af9c44f4edf475e802ef39ba14f6";
        let key = access_token_key(&[7u8; 32]);
        let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, expected);
        assert_ne!(*access_token_key(&[8u8; 32]), *key);
    }

    #[test]
    fn the_opaque_setup_survives_a_restart() {
        let dir = TempDir::new("setup");
        let seal = ServerSeal::new(&[3u8; 32]);
        let first = load_opaque_server(&dir.0, &seal).expect("made");
        let again = load_opaque_server(&dir.0, &seal).expect("reloaded");
        assert_eq!(first.to_bytes(), again.to_bytes());
    }
}

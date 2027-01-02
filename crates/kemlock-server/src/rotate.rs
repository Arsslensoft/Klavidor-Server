//! `klavidor-cli server-key rotate`: moves a server from one `server.key` to a new one.
//!
//! The order lets it be cut off anywhere and run again:
//!
//! 1. it holds the data folder, so that no second rotation works on it, and proves that every
//!    file it will write can be written, and that the key in hand is the one the database is
//!    sealed under;
//! 2. it takes its claim on the database, which no server starts beside, and looks that no server
//!    says it runs (`kemlock_store_sql`, `running`);
//! 3. only then is the new key made and written, to `server.key.new` in the data folder or to the
//!    file the operator named, never over a file that is there;
//! 4. everything the database keeps sealed moves to it in one transaction;
//! 5. the data folder's sealed files are written from the database's copies;
//! 6. the old key is kept beside `server.key`, for the backups made under it, `server.key` is
//!    written from the key in memory and `server.key.new` is removed.
//!
//! While `server.key.new` is there a server does not start. With the key from
//! `KEMLOCK_SERVER_KEY` or `KEMLOCK_SERVER_KEY_FILE` the operator changes the setting afterwards;
//! a server still on the old key doesn't open the database and doesn't start either.
//!
//! The data folder's files keep their owner and mode, so that the server's own user can read what
//! a rotation run as root wrote. A new key is readable by that user, or its group where the old
//! one was, and by nobody else.
//!
//! That user owns the folder, so a rotation run as root trusts nothing in it: it reads plain files
//! only, never through a link, writes every file anew beside its place, and takes no mode bit
//! beyond the owner's and the group's reading and the owner's writing. A new key's file that the
//! operator named may be reached through links, as a mounted secret's is, where that user can't
//! have placed them.
//!
//! Access tokens end, since their key is derived from the server key, and clients get new ones
//! with their refresh tokens. The token signing key of an earlier release, which nothing reads
//! now, still moves, so that a server rolled back after a rotation starts: it is made anew, since
//! it was readable with the old key.

use crate::adapters::{OPAQUE_EPOCH_PURPOSE_PREFIX, OPAQUE2_EPOCH_PURPOSE_PREFIX};
use crate::backups::{key_opens_store, open_store, server_key_of, sqlite_file};
use crate::config::Config;
use crate::keys::{self, SERVER_KEY_FILE};
use crate::shared_keys;
use kemlock_api_fed::identity;
use kemlock_app::admin::SettingsRepo;
use kemlock_app::b64url;
use kemlock_app::ports::Zeroizing;
use kemlock_crypto::ed25519::SigningKey;
use kemlock_crypto::hash;
use kemlock_crypto::rand;
use kemlock_crypto::seal::{ServerSeal, generate_server_key};
use kemlock_store_sql::{ResealPurposes, ResealReport, SqlStore};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// The new key, beside `server.key`, while a rotation is under way.
pub const NEW_KEY_FILE: &str = "server.key.new";
/// Where the secret behind the salts of unknown addresses is kept, once a key has been replaced.
const PRELOGIN_SETTING: &str = "server.prelogin-secret";
const PRELOGIN_PURPOSE: &str = "prelogin-secret";
/// A new federation identity written beside the current one and not yet put in its place.
const STAGED_IDENTITY: &str = "federation-identity.next";
/// How long a rotation's claim lasts when nothing releases it.
const CLAIM_FOR: time::Duration = time::Duration::hours(24);

/// What to do.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RotateOptions {
    /// Report what would change and change nothing.
    pub dry_run: bool,
    /// Where the new key is written when the current one comes from the environment or a file.
    pub new_key_file: Option<PathBuf>,
    /// Go ahead although the database says a server, or another rotation, is running.
    pub force: bool,
}

/// What a rotation did, or would do.
#[derive(Debug)]
pub struct Rotated {
    pub report: ResealReport,
    /// The old `server.key`, kept in the data folder.
    pub old_key_kept: Option<PathBuf>,
    /// The new key's file, when the operator has to point the server at it.
    pub new_key_file: Option<PathBuf>,
    /// What the operator should look at.
    pub warnings: Vec<String>,
}

/// Why a server must not start: a rotation stopped half way.
pub fn unfinished_rotation(data: &Path) -> Option<String> {
    data.join(NEW_KEY_FILE).exists().then(|| {
        format!(
            "a server key rotation did not finish ({NEW_KEY_FILE} is in the data folder): run \
             `klavidor-cli server-key rotate --yes` again before starting the server"
        )
    })
}

/// The kept secret behind the salts of unknown addresses, if a key was replaced once.
pub(crate) async fn kept_prelogin(
    store: &SqlStore,
    seal: &ServerSeal,
) -> Result<Option<[u8; 32]>, kemlock_app::ports::StoreError> {
    let saved = SettingsRepo::settings_with_prefix(store, PRELOGIN_SETTING).await?;
    let Some((_, value)) = saved.iter().find(|(key, _)| key == PRELOGIN_SETTING) else {
        return Ok(None);
    };
    let kept = b64url::decode(value)
        .and_then(|sealed| seal.open(PRELOGIN_PURPOSE, &sealed).ok())
        .and_then(|plain| <[u8; 32]>::try_from(plain.as_slice()).ok());
    if kept.is_none() {
        tracing::warn!("the kept secret of the sign-in salts doesn't open with server.key");
    }
    Ok(kept)
}

/// The data folder's sealed files and the purpose of each.
pub(crate) fn sealed_files() -> [(&'static str, &'static str); 5] {
    [
        (keys::OPAQUE_SETUP_FILE, keys::PURPOSE_OPAQUE_SETUP),
        (keys::OPAQUE2_SETUP_FILE, keys::PURPOSE_OPAQUE2_SETUP),
        (
            keys::OPAQUE2_SIGNING_KEY_FILE,
            keys::PURPOSE_OPAQUE2_SIGNING_KEY,
        ),
        (keys::SIGNING_KEY_FILE, keys::PURPOSE_SIGNING_KEY),
        (identity::FILE_NAME, identity::SEAL_PURPOSE),
    ]
}

fn read_optional(path: &Path) -> Result<Option<Vec<u8>>, String> {
    match keys::read_plain(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("can't read {} as this user: {e}", path.display())),
    }
}

/// The server key a file holds, if the file is there.
fn read_key(path: &Path) -> Result<Option<[u8; 32]>, String> {
    let Some(bytes) = read_optional(path)? else {
        return Ok(None);
    };
    keys::server_key_from_file(&bytes)
        .map(Some)
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// Whether the links in `folder` can only be the operator's: it is outside the data folder, and on
/// a read-only mount, or root's or that of whoever runs this with nobody else writing in it.
#[cfg(unix)]
fn operators_folder(folder: &Path, data: &Path) -> io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    let folder = std::fs::canonicalize(folder)?;
    if folder.starts_with(std::fs::canonicalize(data)?) {
        return Ok(false);
    }
    let mounted = rustix::fs::statvfs(&folder)?.f_flag;
    if mounted.contains(rustix::fs::StatVfsMountFlags::RDONLY) {
        return Ok(true);
    }
    let meta = std::fs::metadata(&folder)?;
    let me = rustix::process::geteuid().as_raw();
    Ok((meta.uid() == 0 || meta.uid() == me) && meta.mode() & 0o022 == 0)
}

#[cfg(not(unix))]
fn operators_folder(folder: &Path, data: &Path) -> io::Result<bool> {
    Ok(!std::fs::canonicalize(folder)?.starts_with(std::fs::canonicalize(data)?))
}

/// The file at the end of the links from `path`, which the operator named: a mounted secret
/// reaches its file through some. Each one followed is in a folder [`operators_folder`] accepts.
fn behind_links(path: &Path, data: &Path) -> io::Result<PathBuf> {
    let mut current = path.to_owned();
    for _ in 0..8 {
        match std::fs::symlink_metadata(&current) {
            Ok(meta) if meta.is_symlink() => {}
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => return Ok(current),
        }
        let folder = folder_of(&current);
        if !operators_folder(folder, data)? {
            break;
        }
        current = folder.join(std::fs::read_link(&current)?);
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        "it is a link that the server's user could have placed: name the file itself, or put the \
         link in a folder outside the data folder that only root or you can write in",
    ))
}

/// The new key `path` holds, if the file is there. `named`: the operator gave the path.
fn read_new_key(path: &Path, data: &Path, named: bool) -> Result<Option<[u8; 32]>, String> {
    if !named {
        return read_key(path);
    }
    let file = behind_links(path, data)
        .map_err(|e| format!("can't read {} as this user: {e}", path.display()))?;
    read_key(&file)
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A name beside `path` that no other run uses: two in containers can share a process id.
fn beside(path: &Path, what: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".{}.{what}", hex(&rand::bytes::<8>())));
    PathBuf::from(name)
}

/// Who owns a file and who may read it.
#[cfg_attr(not(unix), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Access {
    uid: u32,
    gid: u32,
    mode: u32,
}

#[cfg(unix)]
fn access_from(meta: &std::fs::Metadata) -> Access {
    use std::os::unix::fs::MetadataExt;
    Access {
        uid: meta.uid(),
        gid: meta.gid(),
        // No setuid, setgid or execute bit, and nothing for others, whatever the file has.
        mode: meta.mode() & 0o640,
    }
}

/// Who a file of the data folder belongs to. A link says nothing: its target's owner and mode are
/// not the server's.
#[cfg(unix)]
fn access_of(path: &Path) -> Option<Access> {
    std::fs::symlink_metadata(path)
        .ok()
        .filter(|meta| !meta.is_symlink())
        .map(|meta| access_from(&meta))
}

/// Like [`access_of`] for a file the operator named in a setting, which a mounted secret often
/// reaches through a link.
#[cfg(unix)]
fn access_of_setting(path: &Path) -> Option<Access> {
    std::fs::metadata(path).ok().map(|meta| access_from(&meta))
}

#[cfg(not(unix))]
fn access_of(_path: &Path) -> Option<Access> {
    None
}

#[cfg(not(unix))]
fn access_of_setting(_path: &Path) -> Option<Access> {
    None
}

/// Gives `file` the owner and mode `wanted` names. It changes nothing it needn't, so that it works
/// as the server's own user, which may not change an owner.
#[cfg(unix)]
fn give(file: &std::fs::File, wanted: Access) -> io::Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt, fchown};
    let made = file.metadata()?;
    if (made.uid(), made.gid()) != (wanted.uid, wanted.gid)
        && let Err(e) = fchown(file, Some(wanted.uid), Some(wanted.gid))
        // The group alone doesn't matter to a file only its owner reads.
        && (made.uid() != wanted.uid || wanted.mode & 0o070 != 0)
    {
        return Err(e);
    }
    if made.mode() & 0o7777 != wanted.mode {
        file.set_permissions(std::fs::Permissions::from_mode(wanted.mode))?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn give(_file: &std::fs::File, _wanted: Access) -> io::Result<()> {
    Ok(())
}

fn not_given(path: &Path, wanted: Access, error: io::Error) -> String {
    let Access { uid, gid, mode } = wanted;
    let path = path.display();
    format!(
        "can't give {path} to the server's user: {error}. Run this as uid {uid} or as root (by \
         hand: chown {uid}:{gid} {path} && chmod {mode:o} {path})"
    )
}

/// Makes `path`, which must not be there, holding `bytes` and owned as `access` says. With
/// `must`, a file that can't be given that owner is an error; without, it is kept as it was made,
/// readable by its maker alone.
fn make_file(path: &Path, bytes: &[u8], access: Option<Access>, must: bool) -> Result<(), String> {
    let failed = |e: io::Error| format!("can't write {}: {e}", path.display());
    let mut file = keys::create_private(path).map_err(failed)?;
    let filled = (|| {
        file.write_all(bytes).map_err(failed)?;
        if let Some(wanted) = access
            && let Err(e) = give(&file, wanted)
            && must
        {
            return Err(not_given(path, wanted, e));
        }
        file.sync_all().map_err(failed)
    })();
    if filled.is_err() {
        let _ = std::fs::remove_file(path);
    }
    filled
}

/// Writes `bytes` to `path` in one step, owned and readable as `access` says: the file is right
/// before it takes the place of one that is there.
fn write_as(path: &Path, bytes: &[u8], access: Option<Access>) -> Result<(), String> {
    let temporary = beside(path, "tmp");
    make_file(&temporary, bytes, access, true)?;
    let renamed = std::fs::rename(&temporary, path)
        .map_err(|e| format!("can't write {}: {e}", path.display()));
    if renamed.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    renamed
}

/// Like [`write_as`], but never in place of a file that is there.
fn create_as(path: &Path, bytes: &[u8], access: Option<Access>, must: bool) -> Result<(), String> {
    let taken = || {
        format!(
            "{} is there already: another rotation wrote it. Run this again when it is done",
            path.display()
        )
    };
    let temporary = beside(path, "tmp");
    make_file(&temporary, bytes, access, must)?;
    // A link, unlike a rename, never takes the place of a file.
    let linked = std::fs::hard_link(&temporary, path);
    let _ = std::fs::remove_file(&temporary);
    match linked {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Err(taken()),
        // A file system without links.
        Err(_) if path.exists() => Err(taken()),
        Err(_) => make_file(path, bytes, access, must),
    }
}

/// Proves that files can be written in `folder` and given to whom they have to be.
fn probe(folder: &Path, wanted: &[Option<Access>]) -> Result<(), String> {
    let path = beside(&folder.join(".rotation"), "probe");
    for access in wanted {
        write_as(&path, b"probe", *access)?;
        std::fs::remove_file(&path).map_err(|e| format!("can't remove {}: {e}", path.display()))?;
    }
    Ok(())
}

/// Held for as long as a rotation works on `data`, so that no second one does beside it. The
/// system lets it go when the process ends, however it ends.
fn hold_data_folder(data: &Path) -> Result<Option<std::fs::File>, String> {
    if !cfg!(unix) {
        // A folder can't be opened this way; the database's claim holds others off.
        return Ok(None);
    }
    let folder = std::fs::File::open(data)
        .map_err(|e| format!("can't read {} as this user: {e}", data.display()))?;
    match folder.try_lock() {
        Ok(()) => Ok(Some(folder)),
        Err(std::fs::TryLockError::WouldBlock) => Err(
            "another server key rotation is running on this data folder: let it finish. Nothing \
             was changed"
                .to_owned(),
        ),
        // A file system without such locks.
        Err(std::fs::TryLockError::Error(_)) => Ok(None),
    }
}

/// Makes what was written in `folder` last through a power cut.
fn sync_folder(folder: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        std::fs::File::open(folder)?.sync_all()
    }
    #[cfg(not(unix))]
    {
        let _ = folder;
        Ok(())
    }
}

fn folder_of(path: &Path) -> &Path {
    match path.parent() {
        Some(folder) if !folder.as_os_str().is_empty() => folder,
        _ => Path::new("."),
    }
}

/// Who the server's own files belong to: its key file when it keeps one, else what it wrote in
/// the data folder, else its database.
fn server_access(config: &Config) -> Option<Access> {
    let data = config.data_folder.as_path();
    if config.server_key.is_none() {
        return access_of(&data.join(SERVER_KEY_FILE));
    }
    sealed_files()
        .iter()
        .find_map(|(name, _)| access_of(&data.join(name)))
        .or_else(|| sqlite_file(&config.database_url).and_then(|file| access_of(&file)))
        .map(|access| Access {
            mode: 0o600,
            ..access
        })
}

/// A new key for a setting is given to the server's user, readable by it alone, or by its group
/// too where the key in use is read that way (a mounted secret).
fn new_key_access(current: Option<Access>, server: Option<Access>) -> Option<Access> {
    server.map(|server| {
        let by_group =
            current.is_some_and(|current| current.gid == server.gid && current.mode & 0o040 != 0);
        Access {
            mode: if by_group { 0o640 } else { 0o600 },
            ..server
        }
    })
}

fn claim_name(key: &[u8; 32], label: &[u8]) -> String {
    hex(&hash::hmac_sha256(key, label)[..16])
}

/// What a rotation to `key` claims the database as. It says nothing about the key.
pub(crate) fn claim_of(key: &[u8; 32]) -> String {
    claim_name(key, b"kemlock/v1/rotation-claim")
}

/// The claim of a run from `old` that has not read or made its new key yet. A run after one that
/// stopped here takes it over; no server takes it for the claim of its own key.
fn starting_claim(old: &[u8; 32]) -> String {
    claim_name(old, b"kemlock/v1/rotation-start")
}

/// What a rotation works on, settled before anything changes.
struct Plan<'a> {
    data: &'a Path,
    old: &'a [u8; 32],
    new: &'a [u8; 32],
    new_path: &'a Path,
    /// Whether the key comes from a setting and not from the data folder.
    external: bool,
    /// Whether the new key's file was there: a run that stopped wrote it, or the operator.
    new_key_there: bool,
    key_access: Option<Access>,
    /// The sealed files, the purpose of each, and who each has to belong to.
    files: Vec<(&'static str, &'static str, Option<Access>)>,
}

/// Why a rotation stopped.
struct Stopped {
    why: String,
    /// Whether the database may be under the new key.
    moved: bool,
}

fn unmoved(why: impl ToString) -> Stopped {
    Stopped {
        why: why.to_string(),
        moved: false,
    }
}

fn moved(why: impl ToString) -> Stopped {
    Stopped {
        why: why.to_string(),
        moved: true,
    }
}

/// Replaces the server key. Every server on the database has to be stopped.
pub async fn rotate_server_key(
    config: &Config,
    options: &RotateOptions,
) -> Result<Rotated, String> {
    let data = config.data_folder.as_path();
    if let Some(why) = crate::restore::unfinished_restore(data) {
        return Err(why);
    }
    let _held = if options.dry_run {
        None
    } else {
        hold_data_folder(data)?
    };
    let external = config.server_key.is_some();
    let old = Zeroizing::new(server_key_of(config)?.ok_or_else(|| {
        "there is no server key to replace: check KEMLOCK_DATA_FOLDER and KEMLOCK_SERVER_KEY"
            .to_owned()
    })?);
    let new_path = match (external, &options.new_key_file) {
        (true, Some(path)) => path.clone(),
        (true, None) => {
            return Err(
                "the server key comes from KEMLOCK_SERVER_KEY or KEMLOCK_SERVER_KEY_FILE: give \
                 --new-key-file <file> (it is made if missing)"
                    .to_owned(),
            );
        }
        (false, None) => data.join(NEW_KEY_FILE),
        (false, Some(_)) => {
            return Err(
                "--new-key-file is for a key from KEMLOCK_SERVER_KEY or KEMLOCK_SERVER_KEY_FILE; \
                 this server keeps its key in the data folder"
                    .to_owned(),
            );
        }
    };
    // Looked at to know whose claim to take over; read again once the claim is held.
    let there = read_new_key(&new_path, data, external)?;
    if external && there == Some(*old) {
        return Err(
            "the key in --new-key-file is the one the server is set to: set the server back to \
             the key it had, or name another file"
                .to_owned(),
        );
    }
    let new = Zeroizing::new(there.unwrap_or_else(generate_server_key));

    let server = server_access(config);
    let key_access = if external {
        new_key_access(
            config
                .server_key_file
                .as_deref()
                .and_then(access_of_setting),
            server,
        )
    } else {
        server.map(|access| Access {
            mode: (access.mode & 0o640) | 0o400,
            ..access
        })
    };
    // Refused before anything changes: such a file is never read or written through.
    for name in sealed_files()
        .iter()
        .map(|(name, _)| *name)
        .chain([STAGED_IDENTITY, SERVER_KEY_FILE])
    {
        let path = data.join(name);
        if std::fs::symlink_metadata(&path).is_ok_and(|meta| !meta.is_file()) {
            return Err(format!(
                "{} is a link or not a plain file: put the file itself there. Nothing was changed",
                path.display()
            ));
        }
    }
    // Read before anything is written, which could change who a file belongs to.
    let files: Vec<_> = sealed_files()
        .into_iter()
        .chain([(STAGED_IDENTITY, identity::SEAL_PURPOSE)])
        .map(|(name, purpose)| (name, purpose, access_of(&data.join(name)).or(server)))
        .collect();
    if !options.dry_run {
        let wanted: Vec<_> = std::iter::once(server)
            .chain(files.iter().map(|(_, _, access)| *access))
            .collect();
        probe(data, &wanted).map_err(|e| format!("{e}. Nothing was changed"))?;
        if external && there.is_none() {
            probe(folder_of(&new_path), &[None])
                .map_err(|e| format!("{e}. Nothing was changed"))?;
        }
    }

    let plan = Plan {
        data,
        old: &old,
        new: &new,
        new_path: &new_path,
        external,
        new_key_there: there.is_some(),
        key_access,
        files,
    };
    let store = open_store(config).await?;
    let outcome = replace(&store, &plan, options).await;
    if let Err(e) = store.close().await {
        tracing::warn!(error = %e, "couldn't close the database cleanly");
    }
    outcome
}

fn purposes(new: &ServerSeal) -> ResealPurposes {
    let token_key = Zeroizing::new(SigningKey::generate().seed());
    ResealPurposes {
        files: sealed_files()
            .iter()
            .map(|(name, purpose)| ((*name).to_owned(), (*purpose).to_owned()))
            .collect(),
        opaque_epoch: |epoch| format!("{OPAQUE_EPOCH_PURPOSE_PREFIX}{epoch}"),
        opaque2_epoch: |epoch| format!("{OPAQUE2_EPOCH_PURPOSE_PREFIX}{epoch}"),
        settings: vec![(PRELOGIN_SETTING.to_owned(), PRELOGIN_PURPOSE.to_owned())],
        renewed: vec![(
            keys::SIGNING_KEY_FILE.to_owned(),
            new.seal(keys::PURPOSE_SIGNING_KEY, token_key.as_slice()),
        )],
    }
}

/// Everything that needs the database.
async fn replace(
    store: &SqlStore,
    plan: &Plan<'_>,
    options: &RotateOptions,
) -> Result<Rotated, String> {
    if store
        .restore_unfinished()
        .await
        .map_err(|e| e.to_string())?
    {
        return Err(
            "a restore into this database did not finish: run the same `klavidor-cli restore` \
             again first"
                .to_owned(),
        );
    }
    if !key_opens_store(store, plan.old).await? && !key_opens_store(store, plan.new).await? {
        return Err(
            "the server key doesn't open what the database holds: this isn't the key the server \
             runs with. Nothing was changed"
                .to_owned(),
        );
    }
    if options.dry_run {
        let (old, new) = (ServerSeal::new(plan.old), ServerSeal::new(plan.new));
        let report = store
            .reseal(&old, &new, &purposes(&new), true)
            .await
            .map_err(|e| e.error.to_string())?;
        return Ok(Rotated {
            report,
            old_key_kept: None,
            new_key_file: None,
            warnings: Vec::new(),
        });
    }

    let mut run = Run::default();
    let outcome = claimed(store, plan, options.force, &mut run).await;
    let mut kept_claim = None;
    if let Some(claim) = &run.claim
        && let Err(e) = store.release_rotation(claim).await
    {
        kept_claim = Some(format!(
            "the rotation's claim on the database couldn't be released ({e}): a server on the new \
             key drops it when it starts, and nothing else starts for {} hours",
            CLAIM_FOR.whole_hours()
        ));
    }
    let stopped = match outcome {
        Ok(mut rotated) => {
            rotated.warnings.extend(kept_claim);
            return Ok(rotated);
        }
        Err(stopped) => stopped,
    };
    let Stopped { mut why, moved } = stopped;
    if let Some(kept_claim) = kept_claim {
        why = format!("{why}\n{kept_claim}");
    }
    // An earlier run that stopped may have moved the database already.
    let opens_old = matches!(key_opens_store(store, plan.old).await, Ok(true));
    let moved = moved || (plan.new_key_there && !opens_old);
    if !moved {
        // Only what this run wrote and still holds its key is taken away, and only while the
        // database is under the old one.
        if run.wrote && opens_old && read_key(plan.new_path).ok().flatten() == Some(*plan.new) {
            let _ = std::fs::remove_file(plan.new_path);
        }
        let mut message = format!("{why}. This run changed nothing");
        if !plan.external && opens_old && plan.new_path.exists() {
            message = format!(
                "{message}. The database is still under the old key, and no server starts while \
                 {path} is there: to give up once no rotation is running, delete it",
                path = plan.new_path.display()
            );
        }
        return Err(message);
    }
    let new = plan.new_path.display();
    let (old, again) = if plan.external {
        (
            "in the server's setting".to_owned(),
            format!("klavidor-cli server-key rotate --yes --new-key-file {new}"),
        )
    } else {
        (
            format!("in {}", plan.data.join(SERVER_KEY_FILE).display()),
            "klavidor-cli server-key rotate --yes".to_owned(),
        )
    };
    Err(format!(
        "{why}\nThe database may be under the new key already. Both keys are kept: the old one \
         {old}, the new one in {new}. Don't start a server. Put right what stopped this, then \
         run:\n  {again}"
    ))
}

/// What a run has taken or made so far.
#[derive(Default)]
struct Run {
    /// The claim it holds.
    claim: Option<String>,
    /// Whether it wrote the new key's file.
    wrote: bool,
}

const HELD_BY_ANOTHER: &str = "another server key rotation holds the database (or one was killed \
                               before it wrote its key). If none is running, run this again with \
                               --force";

/// The rotation itself, under the claim.
async fn claimed(
    store: &SqlStore,
    plan: &Plan<'_>,
    force: bool,
    run: &mut Run,
) -> Result<Rotated, Stopped> {
    let claim = claim_of(plan.new);
    let first = if plan.new_key_there {
        claim.clone()
    } else {
        starting_claim(plan.old)
    };
    if !store
        .claim_rotation(&first, CLAIM_FOR, force)
        .await
        .map_err(unmoved)?
    {
        return Err(unmoved(HELD_BY_ANOTHER));
    }
    run.claim = Some(first.clone());
    let running = store.running_servers().await.map_err(unmoved)?;
    if !running.is_empty() && !force {
        return Err(unmoved(format!(
            "{} server process(es) are running on this database ({}): stop every one first. One \
             that was killed stops counting after three minutes. If none is running, run this \
             again with --force",
            running.len(),
            running.join(", ")
        )));
    }
    // Read again now that the claim is held: another run may have finished, or begun, since.
    let current = if plan.external {
        None
    } else {
        read_key(&plan.data.join(SERVER_KEY_FILE)).map_err(unmoved)?
    };
    let there = read_new_key(plan.new_path, plan.data, plan.external).map_err(unmoved)?;
    if current.is_some_and(|key| key != *plan.old)
        || there != plan.new_key_there.then_some(*plan.new)
    {
        return Err(unmoved(
            "the key files changed while this run was starting (another rotation?): run it again",
        ));
    }
    if first != claim {
        if !store
            .rename_rotation(&first, &claim, CLAIM_FOR)
            .await
            .map_err(unmoved)?
        {
            return Err(unmoved(HELD_BY_ANOTHER));
        }
        run.claim = Some(claim);
    }

    let mut warnings = Vec::new();
    // An earlier run put the new key in place and stopped before it removed its file.
    if !plan.external && plan.new == plan.old {
        std::fs::remove_file(plan.new_path)
            .map_err(|e| unmoved(format!("can't remove {}: {e}", plan.new_path.display())))?;
        warnings.push(format!(
            "the new key was in place already: removed {}",
            plan.new_path.display()
        ));
        return Ok(Rotated {
            report: ResealReport::default(),
            old_key_kept: None,
            new_key_file: None,
            warnings,
        });
    }

    // A file the operator points a setting at holds text, `server.key` holds the bytes.
    let text = format!("{}\n", b64url::encode(plan.new));
    let bytes = if plan.external {
        text.as_bytes()
    } else {
        plan.new.as_slice()
    };
    if !plan.new_key_there {
        create_as(plan.new_path, bytes, plan.key_access, !plan.external).map_err(unmoved)?;
        run.wrote = true;
        if let Err(e) = sync_folder(folder_of(plan.new_path)) {
            // Where folders can't be synced at all there is nothing more to do; any other
            // failure stops here, while nothing has moved.
            if !matches!(
                e.kind(),
                io::ErrorKind::Unsupported | io::ErrorKind::InvalidInput
            ) {
                return Err(unmoved(format!("can't sync the new key's folder: {e}")));
            }
        }
    }

    let (old_seal, new_seal) = (ServerSeal::new(plan.old), ServerSeal::new(plan.new));
    settle_files(store, plan, &old_seal, &new_seal)
        .await
        .map_err(unmoved)?;
    keep_prelogin(store, plan.old, &old_seal)
        .await
        .map_err(unmoved)?;
    // A run after a crash goes by the file: it has to hold the key the database moves to.
    let there = read_new_key(plan.new_path, plan.data, plan.external).map_err(unmoved)?;
    if there != Some(*plan.new) {
        return Err(unmoved("the new key's file changed while this ran"));
    }
    let report = store
        .reseal(&old_seal, &new_seal, &purposes(&new_seal), false)
        .await
        .map_err(|e| Stopped {
            why: e.error.to_string(),
            moved: e.may_have_moved,
        })?;

    write_files(store, plan, &old_seal, &new_seal)
        .await
        .map_err(moved)?;
    let mut old_key_kept = None;
    let mut new_key_file = None;
    if plan.external {
        // The file is what the operator gives the server: see that it still holds the key.
        let mut path = plan.new_path.to_owned();
        match read_new_key(&path, plan.data, true) {
            Ok(Some(key)) if key == *plan.new => {}
            Ok(None) => create_as(&path, bytes, plan.key_access, false).map_err(moved)?,
            // Somebody else's file is left as it is.
            _ => {
                path = beside(plan.new_path, "committed");
                create_as(&path, bytes, plan.key_access, false).map_err(moved)?;
                warnings.push(format!(
                    "{} no longer holds the new key, which is in {}",
                    plan.new_path.display(),
                    path.display()
                ));
            }
        }
        if let Some(Access { uid, gid, mode }) = access_of_setting(&path) {
            warnings.push(format!(
                "the server must be able to read {}: it is uid {uid}, group {gid}, mode {mode:o}",
                path.display()
            ));
        }
        new_key_file = Some(path);
    } else {
        let seconds = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let kept = plan.data.join(format!("{SERVER_KEY_FILE}.old-{seconds}"));
        write_as(&kept, plan.old, plan.key_access).map_err(moved)?;
        // From memory: nothing that happened to the file beside it matters now.
        let current = plan.data.join(SERVER_KEY_FILE);
        write_as(&current, plan.new, plan.key_access).map_err(moved)?;
        old_key_kept = Some(kept);
        match read_key(plan.new_path) {
            Ok(Some(key)) if key == *plan.new => {
                std::fs::remove_file(plan.new_path).map_err(|e| {
                    moved(format!(
                        "can't remove {path}: {e} (by hand: rm {path})",
                        path = plan.new_path.display()
                    ))
                })?;
            }
            Ok(None) => {}
            _ => warnings.push(format!(
                "{} holds another key, which nothing is sealed under: delete it before starting \
                 the server",
                plan.new_path.display()
            )),
        }
    }
    if let Err(e) = sync_folder(plan.data) {
        warnings.push(format!(
            "couldn't sync {}: {e}. Keep the machine on for a minute",
            plan.data.display()
        ));
    }
    Ok(Rotated {
        report,
        old_key_kept,
        new_key_file,
        warnings,
    })
}

/// The database's copies are what gets resealed, so they are first made the same as the files, as
/// a start does it: a change made to a file while the server was stopped is kept.
async fn settle_files(
    store: &SqlStore,
    plan: &Plan<'_>,
    old: &ServerSeal,
    new: &ServerSeal,
) -> Result<(), String> {
    for (name, purpose, access) in &plan.files {
        if *name == STAGED_IDENTITY {
            continue;
        }
        let path = plan.data.join(name);
        let Some(sealed) = read_optional(&path)? else {
            continue;
        };
        if old.open(purpose, &sealed).is_ok() || new.open(purpose, &sealed).is_ok() {
            shared_keys::settle(store, plan.data, name, &mut None).await?;
            // Written anew with its owner, never changed where it is: a link put there meanwhile
            // is replaced, not followed.
            if let (Some(_), Some(bytes)) = (access, read_optional(&path)?) {
                write_as(&path, &bytes, *access)?;
            }
        } else if store
            .shared_file(name)
            .await
            .map_err(|e| e.to_string())?
            .is_none()
        {
            // The file is all there is of its secret.
            return Err(format!(
                "{} doesn't open with the server key",
                path.display()
            ));
        }
    }
    Ok(())
}

/// Only the first replacement keeps it: a run after one that stopped must not write over it.
async fn keep_prelogin(store: &SqlStore, old: &[u8; 32], seal: &ServerSeal) -> Result<(), String> {
    let kept = SettingsRepo::settings_with_prefix(store, PRELOGIN_SETTING)
        .await
        .map_err(|e| e.to_string())?;
    if !kept.is_empty() {
        return Ok(());
    }
    let prelogin = crate::app::derive_secrets(old).prelogin;
    let sealed = seal.seal(PRELOGIN_PURPOSE, &prelogin);
    SettingsRepo::put_setting(store, PRELOGIN_SETTING, &b64url::encode(&sealed))
        .await
        .map_err(|e| e.to_string())
}

/// The data folder's files, once the database has moved.
async fn write_files(
    store: &SqlStore,
    plan: &Plan<'_>,
    old: &ServerSeal,
    new: &ServerSeal,
) -> Result<(), String> {
    for (name, purpose, access) in &plan.files {
        let path = plan.data.join(name);
        // The database is the server user's to write, so its copy is written out only when it is
        // what the rotation sealed. The staged identity has no copy of its own: a row under its
        // name is not one a server wrote.
        let copy = if *name == STAGED_IDENTITY {
            None
        } else {
            store
                .shared_file(name)
                .await
                .map_err(|e| e.to_string())?
                .filter(|copy| new.open(purpose, copy).is_ok())
        };
        if let Some(copy) = copy {
            write_as(&path, &copy, *access)?;
        } else if let Some(sealed) = read_optional(&path)?
            && new.open(purpose, &sealed).is_err()
            && let Ok(plain) = old.open(purpose, &sealed)
        {
            let resealed = if *name == keys::SIGNING_KEY_FILE {
                let token_key = Zeroizing::new(SigningKey::generate().seed());
                new.seal(purpose, token_key.as_slice())
            } else {
                new.seal(purpose, &plain)
            };
            write_as(&path, &resealed, *access)?;
        }
        // What the file and its copy last agreed on, and the file a start set aside, are under
        // the old key.
        for suffix in ["agreed.tmp", "replaced.tmp"] {
            let _ = std::fs::remove_file(plan.data.join(format!("{name}.{suffix}")));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config_of(data: &Path, extra: &[(&str, String)]) -> Config {
        let mut vars = vec![(
            "KEMLOCK_DATA_FOLDER".to_owned(),
            data.to_string_lossy().into_owned(),
        )];
        vars.extend(extra.iter().map(|(k, v)| ((*k).to_owned(), v.clone())));
        Config::from_sources(
            &|name| vars.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone()),
            None,
        )
        .expect("a config")
    }

    /// The key files of a server that has started once, with their copies in the database.
    async fn started(config: &Config) {
        let folder = config.data_folder.as_path();
        let key =
            keys::load_or_create_server_key(folder, config.server_key.as_deref()).expect("a key");
        let seal = ServerSeal::new(&key);
        let store = open_store(config).await.expect("a store");
        shared_keys::shared(&store, folder, keys::OPAQUE_SETUP_FILE, || {
            Ok(keys::load_opaque_server(folder, &seal)?)
        })
        .await
        .expect("the setup");
        // The token signing key an earlier release left, which a rotation still moves.
        shared_keys::shared(&store, folder, keys::SIGNING_KEY_FILE, || {
            Ok(keys::load_or_create_sealed(
                &folder.join(keys::SIGNING_KEY_FILE),
                &seal,
                keys::PURPOSE_SIGNING_KEY,
                || vec![1; 32],
            )?)
        })
        .await
        .expect("the old signing key");
        store.close().await.expect("closed");
    }

    fn file(data: &Path, name: &str) -> Vec<u8> {
        std::fs::read(data.join(name)).expect("there")
    }

    #[tokio::test]
    async fn a_dry_run_changes_nothing_and_a_rotation_moves_the_key_files() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let data = dir.path();
        let config = config_of(data, &[]);
        started(&config).await;
        let old = file(data, SERVER_KEY_FILE);
        let setup = file(data, keys::OPAQUE_SETUP_FILE);
        let old_seal = ServerSeal::new(&<[u8; 32]>::try_from(old.clone()).expect("32 bytes"));
        let secret = old_seal
            .open(keys::PURPOSE_OPAQUE_SETUP, &setup)
            .expect("opens");

        let dry = RotateOptions {
            dry_run: true,
            ..RotateOptions::default()
        };
        let planned = rotate_server_key(&config, &dry).await.expect("a dry run");
        assert_eq!(planned.report.resealed, 2);
        assert_eq!(file(data, SERVER_KEY_FILE), old);
        assert_eq!(file(data, keys::OPAQUE_SETUP_FILE), setup);
        assert!(!data.join(NEW_KEY_FILE).exists());

        let done = rotate_server_key(&config, &RotateOptions::default())
            .await
            .expect("rotated");
        let new = file(data, SERVER_KEY_FILE);
        assert_ne!(new, old);
        assert!(unfinished_rotation(data).is_none());
        assert_eq!(
            std::fs::read(done.old_key_kept.expect("kept")).expect("there"),
            old
        );
        let new_seal = ServerSeal::new(&<[u8; 32]>::try_from(new).expect("32 bytes"));
        let moved = new_seal
            .open(
                keys::PURPOSE_OPAQUE_SETUP,
                &file(data, keys::OPAQUE_SETUP_FILE),
            )
            .expect("opens with the new key");
        assert_eq!(moved.as_slice(), secret.as_slice());
        let store = open_store(&config).await.expect("a store");
        assert!(
            kept_prelogin(&store, &new_seal)
                .await
                .expect("read")
                .is_some_and(|kept| kept
                    == crate::app::derive_secrets(
                        &<[u8; 32]>::try_from(old.as_slice()).expect("32 bytes")
                    )
                    .prelogin),
        );
        store.close().await.expect("closed");
        // A start takes the files as they are.
        started(&config).await;
    }

    #[tokio::test]
    async fn a_rotation_that_stopped_is_finished_by_running_it_again() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let data = dir.path();
        let config = config_of(data, &[]);
        started(&config).await;
        // Cut off after the new key was written.
        std::fs::write(data.join(NEW_KEY_FILE), [8; 32]).expect("written");
        assert!(unfinished_rotation(data).is_some());
        rotate_server_key(&config, &RotateOptions::default())
            .await
            .expect("rotated");
        assert_eq!(file(data, SERVER_KEY_FILE), [8; 32]);
        assert!(unfinished_rotation(data).is_none());
        started(&config).await;
    }

    #[tokio::test]
    async fn a_key_from_the_environment_needs_a_file_for_the_new_one() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let data = dir.path();
        let config = config_of(data, &[("KEMLOCK_SERVER_KEY", "1".repeat(64))]);
        started(&config).await;
        assert!(
            rotate_server_key(&config, &RotateOptions::default())
                .await
                .is_err()
        );
        let path = data.join("next.key");
        let options = RotateOptions {
            new_key_file: Some(path.clone()),
            ..RotateOptions::default()
        };
        let done = rotate_server_key(&config, &options).await.expect("rotated");
        assert_eq!(done.new_key_file, Some(path.clone()));
        let text = std::fs::read_to_string(path).expect("there");
        let config = config_of(data, &[("KEMLOCK_SERVER_KEY", text.trim().to_owned())]);
        started(&config).await;
    }

    /// Nothing of the server key or what it sealed has changed.
    fn unchanged(data: &Path, key: &[u8], setup: &[u8]) {
        assert_eq!(file(data, SERVER_KEY_FILE), key);
        assert_eq!(file(data, keys::OPAQUE_SETUP_FILE), setup);
        assert!(!data.join(NEW_KEY_FILE).exists());
    }

    fn forced() -> RotateOptions {
        RotateOptions {
            force: true,
            ..RotateOptions::default()
        }
    }

    #[tokio::test]
    async fn a_running_server_stops_it_unless_forced() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let data = dir.path();
        let config = config_of(data, &[]);
        started(&config).await;
        let (key, setup) = (
            file(data, SERVER_KEY_FILE),
            file(data, keys::OPAQUE_SETUP_FILE),
        );
        let store = open_store(&config).await.expect("a store");
        store
            .say_running("one", "kemlock-server test", time::Duration::minutes(3))
            .await
            .expect("said");

        let refused = rotate_server_key(&config, &RotateOptions::default())
            .await
            .expect_err("a server runs");
        assert!(refused.contains("running"), "{refused}");
        unchanged(data, &key, &setup);
        assert!(!store.rotation_under_way().await.expect("read"));

        rotate_server_key(&config, &forced()).await.expect("forced");
        assert_ne!(file(data, SERVER_KEY_FILE), key);
        store.close().await.expect("closed");
    }

    #[tokio::test]
    async fn another_rotations_claim_stops_it_and_one_with_the_same_key_carries_on() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let data = dir.path();
        let config = config_of(data, &[]);
        started(&config).await;
        let (key, setup) = (
            file(data, SERVER_KEY_FILE),
            file(data, keys::OPAQUE_SETUP_FILE),
        );
        let store = open_store(&config).await.expect("a store");
        let hour = time::Duration::hours(1);
        assert!(
            store
                .claim_rotation("another", hour, false)
                .await
                .expect("claimed")
        );
        assert!(
            rotate_server_key(&config, &RotateOptions::default())
                .await
                .is_err()
        );
        unchanged(data, &key, &setup);
        store.release_rotation("another").await.expect("released");

        // A run that was killed after it wrote its key and before the database moved.
        std::fs::write(data.join(NEW_KEY_FILE), [8; 32]).expect("written");
        assert!(
            store
                .claim_rotation(&claim_of(&[8; 32]), hour, false)
                .await
                .expect("claimed")
        );
        rotate_server_key(&config, &RotateOptions::default())
            .await
            .expect("rotated");
        assert_eq!(file(data, SERVER_KEY_FILE), [8; 32]);
        assert!(!store.rotation_under_way().await.expect("read"));
        store.close().await.expect("closed");
    }

    #[tokio::test]
    async fn a_key_that_is_not_the_servers_changes_nothing() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let data = dir.path();
        started(&config_of(data, &[])).await;
        let (key, setup) = (
            file(data, SERVER_KEY_FILE),
            file(data, keys::OPAQUE_SETUP_FILE),
        );
        let wrong = config_of(data, &[("KEMLOCK_SERVER_KEY", "9".repeat(64))]);
        let next = data.join("next.key");
        let options = RotateOptions {
            new_key_file: Some(next.clone()),
            ..RotateOptions::default()
        };
        assert!(rotate_server_key(&wrong, &options).await.is_err());
        unchanged(data, &key, &setup);
        assert!(!next.exists());
    }

    #[tokio::test]
    async fn a_database_a_restore_left_half_done_is_not_resealed() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let rows = tempfile::tempdir().expect("a temp dir");
        let data = dir.path();
        let config = config_of(data, &[]);
        started(&config).await;
        let (key, setup) = (
            file(data, SERVER_KEY_FILE),
            file(data, keys::OPAQUE_SETUP_FILE),
        );
        let store = open_store(&config).await.expect("a store");
        let snapshot = store.snapshot_to(rows.path()).await.expect("a snapshot");
        // The rows are back and the files are not, as another server's data folder sees it.
        store
            .restore_and_mark(rows.path(), &snapshot.tables)
            .await
            .expect("restored");
        store.close().await.expect("closed");

        let refused = rotate_server_key(&config, &RotateOptions::default())
            .await
            .expect_err("half restored");
        assert!(refused.contains("restore"), "{refused}");
        unchanged(data, &key, &setup);
    }

    #[tokio::test]
    async fn a_command_takes_the_servers_key_and_never_makes_one() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let data = dir.path();
        let config = config_of(data, &[]);
        started(&config).await;
        let key = file(data, SERVER_KEY_FILE);
        let store = open_store(&config).await.expect("a store");
        assert_eq!(
            crate::backups::checked_server_key(&config, &store)
                .await
                .expect("the key")
                .as_slice(),
            key.as_slice()
        );
        let wrong = config_of(data, &[("KEMLOCK_SERVER_KEY", "9".repeat(64))]);
        assert!(
            crate::backups::checked_server_key(&wrong, &store)
                .await
                .is_err()
        );
        std::fs::remove_file(data.join(SERVER_KEY_FILE)).expect("removed");
        assert!(
            crate::backups::checked_server_key(&config, &store)
                .await
                .is_err()
        );
        assert!(!data.join(SERVER_KEY_FILE).exists());
        store.close().await.expect("closed");
    }

    /// A run that looked before another one's new key was there.
    async fn late(config: &Config, new: &[u8; 32], force: bool) -> String {
        let data = config.data_folder.as_path();
        let old = <[u8; 32]>::try_from(file(data, SERVER_KEY_FILE)).expect("32 bytes");
        let new_path = data.join(NEW_KEY_FILE);
        let plan = Plan {
            data,
            old: &old,
            new,
            new_path: &new_path,
            external: false,
            new_key_there: false,
            key_access: access_of(&data.join(SERVER_KEY_FILE)),
            files: Vec::new(),
        };
        let options = RotateOptions {
            force,
            ..RotateOptions::default()
        };
        let store = open_store(config).await.expect("a store");
        let outcome = replace(&store, &plan, &options).await;
        store.close().await.expect("closed");
        outcome.expect_err("refused")
    }

    #[tokio::test]
    async fn a_refused_run_leaves_another_runs_key_alone() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let data = dir.path();
        let config = config_of(data, &[]);
        started(&config).await;
        let key = file(data, SERVER_KEY_FILE);
        let store = open_store(&config).await.expect("a store");
        let hour = time::Duration::hours(1);
        // The other run holds the claim and has written its key.
        assert!(
            store
                .claim_rotation(&claim_of(&[8; 32]), hour, false)
                .await
                .expect("claimed")
        );
        std::fs::write(data.join(NEW_KEY_FILE), [8; 32]).expect("written");
        let refused = late(&config, &[7; 32], false).await;
        assert!(refused.contains("to give up"), "{refused}");
        assert_eq!(file(data, NEW_KEY_FILE), [8; 32]);
        // Taking the claim from it doesn't write over its key either.
        let refused = late(&config, &[7; 32], true).await;
        assert!(refused.contains("changed"), "{refused}");
        assert_eq!(file(data, NEW_KEY_FILE), [8; 32]);
        assert_eq!(file(data, SERVER_KEY_FILE), key);
        store.close().await.expect("closed");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn of_two_runs_started_together_one_rotates() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let data = dir.path();
        let config = config_of(data, &[]);
        started(&config).await;
        let options = RotateOptions::default();
        let (first, second) = tokio::join!(
            rotate_server_key(&config, &options),
            rotate_server_key(&config, &options),
        );
        assert_ne!(first.is_ok(), second.is_ok(), "{first:?} {second:?}");
        assert!(!data.join(NEW_KEY_FILE).exists());
        let store = open_store(&config).await.expect("a store");
        crate::backups::checked_server_key(&config, &store)
            .await
            .expect("server.key is the database's");
        store.close().await.expect("closed");
    }

    #[tokio::test]
    async fn a_key_put_in_place_by_a_run_that_stopped_there_is_finished() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let data = dir.path();
        let config = config_of(data, &[]);
        started(&config).await;
        let (key, setup) = (
            file(data, SERVER_KEY_FILE),
            file(data, keys::OPAQUE_SETUP_FILE),
        );
        std::fs::write(data.join(NEW_KEY_FILE), &key).expect("written");
        rotate_server_key(&config, &RotateOptions::default())
            .await
            .expect("finished");
        unchanged(data, &key, &setup);
    }

    #[tokio::test]
    async fn a_start_drops_the_claim_of_a_finished_rotation_to_its_key() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let data = dir.path();
        let config = config_of(data, &[]);
        started(&config).await;
        let key = <[u8; 32]>::try_from(file(data, SERVER_KEY_FILE)).expect("32 bytes");
        let store = open_store(&config).await.expect("a store");
        let hour = time::Duration::hours(1);
        // The claim of a run that hasn't got as far as its key is not dropped.
        assert!(
            store
                .claim_rotation(&starting_claim(&key), hour, false)
                .await
                .expect("claimed")
        );
        assert!(crate::app::build(&config).await.is_err());
        assert!(
            store
                .claim_rotation(&claim_of(&key), hour, true)
                .await
                .expect("claimed")
        );
        drop(crate::app::build(&config).await.expect("starts"));
        assert!(!store.rotation_under_way().await.expect("read"));
        store.close().await.expect("closed");
    }

    #[test]
    fn a_new_key_never_takes_the_place_of_a_file() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let path = dir.path().join("next.key");
        create_as(&path, b"first", None, false).expect("made");
        assert!(create_as(&path, b"second", None, false).is_err());
        assert_eq!(std::fs::read(&path).expect("there"), b"first");
        assert_eq!(std::fs::read_dir(dir.path()).expect("read").count(), 1);
    }

    /// A key mounted read-only as a secret: the new one goes elsewhere, readable by the server
    /// and no wider.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_new_key_for_a_read_only_secret_is_readable_by_the_server_alone() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("a temp dir");
        let data = dir.path();
        let secret = data.join("secret");
        std::fs::write(&secret, "2".repeat(64)).expect("written");
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o444)).expect("444");
        let name = secret.to_string_lossy().into_owned();
        let config = config_of(data, &[("KEMLOCK_SERVER_KEY_FILE", name)]);
        started(&config).await;
        let next = data.join("next.key");
        let options = RotateOptions {
            new_key_file: Some(next.clone()),
            ..RotateOptions::default()
        };
        rotate_server_key(&config, &options).await.expect("rotated");
        assert_eq!(access_of(&next).expect("there").mode & !0o640, 0);
        assert_eq!(
            std::fs::read_to_string(&secret).expect("kept"),
            "2".repeat(64)
        );
    }

    /// Owner and mode of a key for a setting are a courtesy; those of the data folder's files are
    /// not. Root can give any owner, so this says nothing as root.
    #[cfg(unix)]
    #[test]
    fn an_owner_that_cannot_be_given_stops_only_what_needs_it() {
        let dir = tempfile::tempdir().expect("a temp dir");
        if as_root(dir.path()) {
            return;
        }
        let roots = Some(Access {
            uid: 0,
            gid: 0,
            mode: 0o440,
        });
        let path = dir.path().join("next.key");
        assert!(create_as(&path, b"key", roots, true).is_err());
        assert!(!path.exists());
        create_as(&path, b"key", roots, false).expect("made");
        assert_eq!(access_of(&path).expect("there").mode, 0o600);
    }

    #[test]
    fn a_key_for_a_setting_is_never_wider_than_the_one_in_use() {
        let server = Some(Access {
            uid: 65532,
            gid: 65532,
            mode: 0o600,
        });
        let mode = |current: Option<Access>| new_key_access(current, server).expect("some").mode;
        let secret = |gid, mode| Some(Access { uid: 0, gid, mode });
        assert_eq!(mode(secret(65532, 0o440)), 0o640);
        assert_eq!(mode(secret(0, 0o444)), 0o600);
        assert_eq!(mode(None), 0o600);
    }

    #[cfg(unix)]
    fn as_root(folder: &Path) -> bool {
        access_of(folder).is_some_and(|access| access.uid == 0)
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_new_key_and_the_old_keep_the_mode_of_the_key() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("a temp dir");
        let data = dir.path();
        let config = config_of(data, &[]);
        started(&config).await;
        std::fs::set_permissions(
            data.join(SERVER_KEY_FILE),
            std::fs::Permissions::from_mode(0o640),
        )
        .expect("640");
        let done = rotate_server_key(&config, &RotateOptions::default())
            .await
            .expect("rotated");
        for path in [data.join(SERVER_KEY_FILE), done.old_key_kept.expect("kept")] {
            assert_eq!(access_of(&path).expect("there").mode, 0o640);
        }
    }

    /// Needs root, to give the files away: a volume whose root stays root's while the server's
    /// files are its own, as a Kubernetes `fsGroup` leaves it.
    #[cfg(unix)]
    #[tokio::test]
    async fn files_keep_their_owner_in_a_folder_that_has_another() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let data = dir.path();
        if !as_root(data) {
            return;
        }
        let config = config_of(data, &[]);
        started(&config).await;
        for name in [
            SERVER_KEY_FILE,
            keys::OPAQUE_SETUP_FILE,
            keys::SIGNING_KEY_FILE,
            "db.sqlite3",
        ] {
            std::os::unix::fs::chown(data.join(name), Some(65532), Some(65532)).expect("given");
        }
        let done = rotate_server_key(&config, &RotateOptions::default())
            .await
            .expect("rotated");
        for path in [
            data.join(SERVER_KEY_FILE),
            data.join(keys::OPAQUE_SETUP_FILE),
            data.join(keys::SIGNING_KEY_FILE),
            done.old_key_kept.expect("kept"),
        ] {
            let access = access_of(&path).expect("there");
            assert_eq!(
                (access.uid, access.gid),
                (65532, 65532),
                "{}",
                path.display()
            );
        }
    }

    /// The server's user owns the folder and the database: a row it adds is not written out.
    #[tokio::test]
    async fn a_staged_identity_is_never_taken_from_the_database() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let data = dir.path();
        let config = config_of(data, &[]);
        started(&config).await;
        let store = open_store(&config).await.expect("a store");
        store
            .put_shared_file(STAGED_IDENTITY, b"planted")
            .await
            .expect("stored");
        store.close().await.expect("closed");
        rotate_server_key(&config, &RotateOptions::default())
            .await
            .expect("rotated");
        assert!(!data.join(STAGED_IDENTITY).exists());
    }

    /// A link in the data folder is not followed: nothing of its target is read or changed.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_link_in_the_data_folder_stops_it_before_anything() {
        use std::os::unix::fs::PermissionsExt;
        for name in [STAGED_IDENTITY, keys::OPAQUE_SETUP_FILE] {
            let dir = tempfile::tempdir().expect("a temp dir");
            let outside = tempfile::tempdir().expect("another");
            let data = dir.path();
            let config = config_of(data, &[]);
            started(&config).await;
            let target = outside.path().join("target");
            std::fs::write(&target, b"someone else's").expect("written");
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o4755))
                .expect("mode");
            let _ = std::fs::remove_file(data.join(name));
            std::os::unix::fs::symlink(&target, data.join(name)).expect("linked");
            let refused = rotate_server_key(&config, &RotateOptions::default())
                .await
                .expect_err("refused");
            assert!(refused.contains("link"), "{refused}");
            assert!(!data.join(NEW_KEY_FILE).exists());
            assert_eq!(std::fs::read(&target).expect("there"), b"someone else's");
            let mode = std::fs::metadata(&target)
                .expect("there")
                .permissions()
                .mode();
            assert_eq!(mode & 0o7777, 0o4755, "{name}");
        }
    }

    /// A mounted secret reaches its file through links, which a rotation has to follow, and a
    /// link someone else could have placed must not be.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_new_key_is_read_through_the_operators_links_only() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = tempfile::tempdir().expect("a temp dir");
        let mount = tempfile::tempdir().expect("another");
        let data = dir.path();
        let secret = data.join("secret");
        std::fs::write(&secret, "2".repeat(64)).expect("written");
        let name = secret.to_string_lossy().into_owned();
        let config = config_of(data, &[("KEMLOCK_SERVER_KEY_FILE", name)]);
        started(&config).await;
        // As Kubernetes lays a Secret volume out.
        let version = mount.path().join("..version");
        std::fs::create_dir(&version).expect("a folder");
        std::fs::write(version.join("next.key"), "3".repeat(64)).expect("written");
        symlink("..version", mount.path().join("..data")).expect("linked");
        symlink("..data/next.key", mount.path().join("next.key")).expect("linked");
        symlink(version.join("next.key"), data.join("next.key")).expect("linked");
        let chmod = |mode| {
            std::fs::set_permissions(mount.path(), std::fs::Permissions::from_mode(mode))
                .expect("mode");
        };
        let config = &config;
        let rotate = move |new_key: PathBuf| async move {
            let options = RotateOptions {
                new_key_file: Some(new_key),
                ..RotateOptions::default()
            };
            rotate_server_key(config, &options).await
        };

        chmod(0o777);
        for link in [mount.path().join("next.key"), data.join("next.key")] {
            let refused = rotate(link).await.expect_err("refused");
            assert!(refused.contains("could have placed"), "{refused}");
        }
        chmod(0o755);
        let done = rotate(mount.path().join("next.key"))
            .await
            .expect("rotated");
        assert_eq!(done.new_key_file, Some(mount.path().join("next.key")));
    }

    /// Root writes into any folder, so this says nothing as root.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_folder_that_cannot_be_written_stops_it_before_anything() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("a temp dir");
        let data = dir.path();
        if as_root(data) {
            return;
        }
        let config = config_of(data, &[]);
        started(&config).await;
        let (key, setup) = (
            file(data, SERVER_KEY_FILE),
            file(data, keys::OPAQUE_SETUP_FILE),
        );
        let mode = |mode| std::fs::Permissions::from_mode(mode);
        std::fs::set_permissions(data, mode(0o500)).expect("500");
        let outcome = rotate_server_key(&config, &RotateOptions::default()).await;
        std::fs::set_permissions(data, mode(0o700)).expect("700");
        assert!(outcome.is_err());
        unchanged(data, &key, &setup);
    }
}

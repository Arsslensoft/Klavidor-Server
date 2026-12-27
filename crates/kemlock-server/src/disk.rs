//! The free space left where the server keeps its data. Under the floor
//! (`KEMLOCK_STORAGE_FREE_FLOOR_MIB`) the API takes nothing new, so the disk doesn't fill up under
//! the database; reading, editing and deleting go on.

use crate::backups::sqlite_file;
use kemlock_app::admin::Live;
use kemlock_blob::{Backend, BlobConfig};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::task::JoinHandle;

/// How often the free space is looked at.
const LOOK_EVERY: Duration = Duration::from_secs(30);

/// The bytes a program without special rights can still write under `folder`; `None` when the
/// system doesn't say.
#[cfg(unix)]
fn free_bytes(folder: &Path) -> Option<u64> {
    let stat = rustix::fs::statvfs(folder).ok()?;
    Some(stat.f_bavail.saturating_mul(stat.f_frsize))
}

#[cfg(not(unix))]
fn free_bytes(_folder: &Path) -> Option<u64> {
    None
}

fn look(folders: &[PathBuf], live: &Live) {
    let floor = live.free_floor();
    let free = folders.iter().filter_map(|folder| free_bytes(folder)).min();
    let low = floor > 0 && free.is_some_and(|free| free < floor);
    if low != live.storage_low() {
        if low {
            tracing::warn!(
                free_bytes = free,
                floor_bytes = floor,
                "the disk is almost full: new items, Sends, spaces and files are refused"
            );
        } else {
            tracing::info!("the disk has room again");
        }
    }
    live.set_storage_low(low);
}

/// The data folder, the folder of the stored files when it is a local one, and that of a SQLite
/// database, each of which may be on a disk of its own.
fn folders(data_folder: &Path, database_url: &str) -> Vec<PathBuf> {
    let mut folders = vec![data_folder.to_path_buf()];
    if let Ok(BlobConfig {
        backend: Backend::Local { folder },
        ..
    }) = BlobConfig::from_env(data_folder)
    {
        folders.push(folder);
    }
    if let Some(folder) = sqlite_file(database_url).and_then(|file| {
        let folder = file.parent()?;
        (!folder.as_os_str().is_empty()).then(|| folder.to_path_buf())
    }) {
        folders.push(folder);
    }
    folders
}

/// Looks at the server's [`folders`] now and then every [`LOOK_EVERY`].
pub fn watch(data_folder: &Path, database_url: &str, live: Live) -> JoinHandle<()> {
    let folders = folders(data_folder, database_url);
    look(&folders, &live);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(LOOK_EVERY);
        loop {
            tick.tick().await;
            look(&folders, &live);
        }
    })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn a_floor_above_the_free_space_marks_the_disk_low() {
        let folder = tempfile::tempdir().expect("a folder");
        let folders = [folder.path().to_path_buf()];
        let live = Live::new(false);
        look(&folders, &live);
        assert!(!live.storage_low(), "no floor");
        live.set_free_floor(u64::MAX);
        look(&folders, &live);
        assert!(live.storage_low());
        live.set_free_floor(1);
        look(&folders, &live);
        assert!(!live.storage_low());
    }

    #[test]
    fn a_database_on_another_disk_is_looked_at_too() {
        let data = Path::new("/srv/kemlock");
        let watched = folders(data, "sqlite:///mnt/db/kemlock.sqlite3?mode=rwc");
        assert!(watched.contains(&PathBuf::from("/mnt/db")));
        let watched = folders(data, "postgres://user@host/kemlock");
        assert!(!watched.iter().any(|folder| folder.starts_with("/mnt")));
    }
}

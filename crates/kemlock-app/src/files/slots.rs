//! The uploads running on this server. The quota counts a file once, when it is announced, so one
//! file takes one upload at a time: every upload running writes a copy of its own.

use super::FileError;
use kemlock_domain::{AttachmentId, UserId};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// The most uploads one account has running at once.
pub const MAX_UPLOADS_AT_ONCE: usize = 8;

/// The running uploads, each with the account that sends it. Clones share them.
#[derive(Clone, Debug, Default)]
pub struct UploadSlots(Arc<Mutex<HashMap<AttachmentId, UserId>>>);

/// One running upload; dropping it frees its place.
pub(super) struct Slot {
    slots: UploadSlots,
    file: AttachmentId,
}

impl UploadSlots {
    /// A place for `user` to upload `file`, unless that file is being uploaded already or the
    /// account has [`MAX_UPLOADS_AT_ONCE`] running.
    pub(super) fn claim(&self, file: AttachmentId, user: UserId) -> Result<Slot, FileError> {
        let mut running = self.running();
        if running.contains_key(&file) {
            return Err(FileError::UploadRunning);
        }
        if running.values().filter(|of| **of == user).count() >= MAX_UPLOADS_AT_ONCE {
            return Err(FileError::TooManyUploads);
        }
        running.insert(file, user);
        Ok(Slot {
            slots: self.clone(),
            file,
        })
    }

    fn running(&self) -> MutexGuard<'_, HashMap<AttachmentId, UserId>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.slots.running().remove(&self.file);
    }
}

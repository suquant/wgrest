//! The steps of a save on the disk, each down to the disk before the next.

use std::fs::{self, File};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::thread;
use std::time::Duration;

use wgrest_core::code::Code;
use wgrest_core::model::BrokenFile;

use crate::seams::StoreError;

pub(super) fn error(error: io::Error) -> StoreError {
    match error.kind() {
        io::ErrorKind::StorageFull
        | io::ErrorKind::ReadOnlyFilesystem
        | io::ErrorKind::QuotaExceeded => StoreError::DiskFull,
        _ => StoreError::Io(error.raw_os_error().unwrap_or(0)),
    }
}

/// Called before each step that changes the disk, so that a test can cut any of them.
fn disk(_what: &str, _path: &Path) -> io::Result<()> {
    #[cfg(test)]
    super::tests::disk(_what, _path)?;
    Ok(())
}

/// Writes a new file down to the disk.
pub(super) fn write_new(path: &Path, text: &str, mode: u32) -> io::Result<()> {
    disk("write", path)?;
    let _ = fs::remove_file(path);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)?;
    // The umask of the keeper does not get a say.
    file.set_permissions(fs::Permissions::from_mode(mode))?;
    file.write_all(text.as_bytes())?;
    file.sync_all()
}

pub(super) fn rename(from: &Path, to: &Path) -> io::Result<()> {
    disk("rename", from)?;
    fs::rename(from, to)?;
    let folder = to.parent().unwrap_or(Path::new("/"));
    disk("sync", folder)?;
    File::open(folder)?.sync_all()
}

/// The lock that `uci` holds on a file from before it reads it until its new one is in place.
/// None without a file, and after 2 s: nobody keeps the keeper waiting for longer.
pub(super) fn lock(path: &Path) -> Option<File> {
    for _ in 0..200 {
        let file = File::open(path).ok()?;
        // It may be the lock of a file that was replaced meanwhile.
        let same = |now: fs::Metadata| file.metadata().is_ok_and(|m| m.ino() == now.ino());
        if file.try_lock().is_ok() && fs::metadata(path).is_ok_and(same) {
            return Some(file);
        }
        thread::sleep(Duration::from_millis(10));
    }
    None
}

/// Removes a file that may be gone already.
pub(super) fn remove(path: &Path) -> io::Result<()> {
    disk("remove", path)?;
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// The text of a file, none if there is no file. Anything else in its place is somebody's own.
pub(super) fn look(path: &Path) -> Result<Option<String>, StoreError> {
    let broken = || {
        StoreError::Broken(BrokenFile {
            file: path.display().to_string(),
            line: 0,
            code: Code::FileInvalid,
        })
    };
    match fs::metadata(path) {
        Ok(m) if !m.is_file() => Err(broken()),
        Ok(_) => match fs::read(path) {
            Ok(bytes) => String::from_utf8(bytes).map(Some).map_err(|_| broken()),
            Err(e) => Err(error(e)),
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(error(e)),
    }
}

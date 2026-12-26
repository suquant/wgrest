//! What lies on the disk, and the operations that change it, each of which the cut test can stop.

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use super::{error, TEMP};
use crate::seams::StoreError;

pub(super) fn temp(path: &Path) -> PathBuf {
    let mut name = OsString::from(path);
    name.push(TEMP);
    name.into()
}

pub(super) fn parent(path: &Path) -> &Path {
    path.parent().unwrap_or(Path::new("/"))
}

/// Every operation that changes the disk passes here, where the cut test stops it.
fn step(_what: &str, _path: &Path) -> io::Result<()> {
    #[cfg(test)]
    super::tests::cut::hit(_what, _path)?;
    Ok(())
}

/// Writes a new file that only root reads, down to the disk.
pub(super) fn write_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let _ = remove(path);
    step("create", path)?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    step("write", path)?;
    file.write_all(bytes)?;
    step("fsync", path)?;
    file.sync_all()
}

pub(super) fn remove(path: &Path) -> io::Result<()> {
    step("remove", path)?;
    fs::remove_file(path)
}

pub(super) fn rename(from: &Path, to: &Path) -> io::Result<()> {
    step("rename", to)?;
    fs::rename(from, to)
}

pub(super) fn make_dirs(path: &Path) -> io::Result<()> {
    step("mkdir", path)?;
    fs::create_dir_all(path)
}

pub(super) fn sync_dir(path: &Path) -> io::Result<()> {
    step("fsync", path)?;
    File::open(path)?.sync_all()
}

/// The names of a folder; none if there is no folder.
pub(super) fn list(dir: &Path) -> io::Result<Vec<String>> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut names = Vec::new();
    for entry in entries {
        names.extend(entry?.file_name().into_string().ok());
    }
    names.sort();
    Ok(names)
}

pub(super) fn hash(bytes: &[u8]) -> Vec<u8> {
    ring::digest::digest(&ring::digest::SHA256, bytes)
        .as_ref()
        .to_vec()
}

/// What lies in the place of a file.
pub(super) enum There {
    Nothing,
    File(Vec<u8>),
    /// A folder, a pipe or a link that leads nowhere: somebody's own. It is not read, and
    /// nothing is written over it.
    Other,
}

pub(super) fn look(path: &Path) -> Result<There, StoreError> {
    if fs::metadata(path).is_ok_and(|m| m.is_file()) {
        return match fs::read(path) {
            Ok(bytes) => Ok(There::File(bytes)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(There::Nothing),
            Err(e) => Err(error(e)),
        };
    }
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(There::Other),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(There::Nothing),
        Err(e) => Err(error(e)),
    }
}

/// Whether a file still is as a save noted it.
pub(super) fn is_as(path: &Path, noted: &Option<Vec<u8>>) -> Result<bool, StoreError> {
    Ok(match look(path)? {
        There::Nothing => noted.is_none(),
        There::File(bytes) => *noted == Some(hash(&bytes)),
        There::Other => false,
    })
}

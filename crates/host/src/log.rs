//! The change log: one JSON line for each change, root's alone. The entry has no field for an
//! address and names a device by its id only.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use wgrest_core::code::Code;
use wgrest_core::model::Refusal;
use wgrest_core::wire::{LogAction, LogEntry};

/// How long a line is kept.
const KEPT: u64 = 90 * 24 * 3600;
/// How many lines are kept.
const LINES: usize = 1000;

/// The disk is full or cannot be read or written: the one code there is for both.
fn disk(_: io::Error) -> Refusal {
    Code::DiskFull.into()
}

fn options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.mode(0o600);
    options
}

fn line(entry: &LogEntry) -> Result<Vec<u8>, Refusal> {
    let mut line = serde_json::to_vec(entry).map_err(|_| Code::DiskFull)?;
    line.push(b'\n');
    Ok(line)
}

/// Appends a line.
pub fn add(path: &Path, entry: &LogEntry) -> Result<(), Refusal> {
    let mut file = options()
        .read(true)
        .append(true)
        .create(true)
        .open(path)
        .map_err(disk)?;
    let mut bytes = line(entry)?;
    // A line that a full disk or a power cut left open is closed, so that it spoils no other.
    if file.seek(SeekFrom::End(0)).map_err(disk)? > 0 {
        let mut last = [0];
        file.seek(SeekFrom::End(-1)).map_err(disk)?;
        file.read_exact(&mut last).map_err(disk)?;
        if last != *b"\n" {
            bytes.insert(0, b'\n');
        }
    }
    file.write_all(&bytes)
        .and_then(|()| file.sync_data())
        .map_err(disk)
}

/// The lines as they are in the file, oldest first; a broken one is left out.
fn entries(path: &Path) -> Result<Vec<LogEntry>, Refusal> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(disk(e)),
    };
    Ok(bytes
        .split(|b| *b == b'\n')
        .filter_map(|line| serde_json::from_slice(line).ok())
        .collect())
}

/// Leaves 1,000 lines, oldest first. What there is most of loses its oldest line, again and again:
/// a thousand new notes for a device do not push out the line that names a new admin.
fn shorten(entries: &mut Vec<LogEntry>) {
    let mut counts: Vec<(LogAction, usize, usize)> = Vec::new();
    for entry in entries.iter() {
        match counts.iter_mut().find(|c| c.0 == entry.action) {
            Some(count) => count.1 += 1,
            None => counts.push((entry.action, 1, 0)),
        }
    }
    for _ in LINES..entries.len() {
        if let Some(most) = counts.iter_mut().max_by_key(|c| c.1) {
            (most.1, most.2) = (most.1 - 1, most.2 + 1);
        }
    }
    entries.retain(|entry| {
        let over = counts.iter_mut().find(|c| c.0 == entry.action && c.2 > 0);
        over.map(|count| count.2 -= 1).is_none()
    });
}

/// At most 1,000 lines, newest first: between two trims there can be more.
pub fn read(path: &Path) -> Result<Vec<LogEntry>, Refusal> {
    let mut entries = entries(path)?;
    shorten(&mut entries);
    entries.reverse();
    Ok(entries)
}

/// Keeps 90 days and 1,000 lines. Not to be called while the clock cannot be trusted.
pub fn trim(path: &Path, now: u64) -> Result<(), Refusal> {
    let mut kept = entries(path)?;
    let before = kept.len();
    kept.retain(|e| e.at.saturating_add(KEPT) >= now);
    shorten(&mut kept);
    if kept.len() == before {
        return Ok(());
    }
    let mut bytes = Vec::new();
    for entry in &kept {
        bytes.append(&mut line(entry)?);
    }
    let next = path.with_extension("next");
    let _ = fs::remove_file(&next);
    let written = options()
        .write(true)
        .create_new(true)
        .open(&next)
        .and_then(|mut file: File| {
            file.write_all(&bytes)?;
            file.sync_all()
        })
        .and_then(|()| fs::rename(&next, path));
    written.map_err(|e| {
        let _ = fs::remove_file(&next);
        disk(e)
    })
}

#[cfg(test)]
mod tests;

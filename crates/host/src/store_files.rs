//! State in files under /etc. A save writes all of it or nothing: temporary files, then
//! `next.json` with the full new contents, which is the point from which the change is saved,
//! then the files take their places and `next.json` becomes `accepted.json`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use wgrest_core::code::Code;
use wgrest_core::conf;
use wgrest_core::model::{BrokenFile, Bundle, BundleFile, IfName, Secret};

use crate::seams::{FileStamp, Loaded, Stamp, Store, StoreError};

mod disk;

use disk::{
    hash, is_as, list, look, make_dirs, parent, remove, rename, sync_dir, temp, write_new, There,
};

/// The end of a temporary file's name. No tool reads such a file.
const TEMP: &str = ".wgrest-new";

/// The field of `next.json` that names each file this save changes, with the hash of what was
/// there before; none where there was no file.
const WAS: &str = "was";
type Was = BTreeMap<BundleFile, Option<Vec<u8>>>;

/// The WireGuard files and wgrest's own.
#[derive(Debug)]
pub struct FileStore {
    root: PathBuf,
    /// The files that were read or written.
    seen: Vec<BundleFile>,
}

impl Default for FileStore {
    fn default() -> Self {
        Self::at(Path::new("/"))
    }
}

fn error(error: io::Error) -> StoreError {
    match error.kind() {
        io::ErrorKind::StorageFull
        | io::ErrorKind::ReadOnlyFilesystem
        | io::ErrorKind::QuotaExceeded => StoreError::DiskFull,
        _ => StoreError::Io(error.raw_os_error().unwrap_or(0)),
    }
}

fn broken(path: &Path, line: u32) -> StoreError {
    StoreError::Broken(BrokenFile {
        file: path.display().to_string(),
        line,
        code: Code::FileInvalid,
    })
}

fn bundle(path: &Path) -> Result<Option<Bundle>, StoreError> {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|e| broken(path, u32::try_from(e.line()).unwrap_or(0))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(error(e)),
    }
}

impl FileStore {
    /// The files under `root`, which is `/` outside tests.
    pub fn at(root: &Path) -> Self {
        Self {
            root: root.to_owned(),
            seen: Vec::new(),
        }
    }

    /// Where a file is looked for.
    fn place(&self, file: &BundleFile) -> Result<PathBuf, StoreError> {
        let etc = self.root.join("etc");
        Ok(match file {
            BundleFile::WireGuard(net) => etc.join(format!("wireguard/{net}.conf")),
            BundleFile::Settings => etc.join("wgrest/wgrest.conf"),
            BundleFile::Exit(id) => etc.join(format!("wgrest/exits/{id}.conf")),
            // UCI is the other store's.
            _ => return Err(StoreError::NotReady),
        })
    }

    /// Where a file is: a link stays a link, and the file it leads to is read and written.
    fn path(&self, file: &BundleFile) -> Result<PathBuf, StoreError> {
        let place = self.place(file)?;
        Ok(match fs::canonicalize(&place) {
            Ok(real) if place.is_symlink() => real,
            _ => place,
        })
    }

    fn var(&self) -> PathBuf {
        self.root.join("var/lib/wgrest")
    }

    fn stamp_of(&self, files: &[BundleFile]) -> Result<Stamp, StoreError> {
        let mut stamps = Vec::new();
        for file in files {
            let path = self.path(file)?;
            match fs::metadata(&path) {
                Ok(meta) => stamps.push(FileStamp {
                    path,
                    size: meta.len(),
                    modified: (meta.mtime(), meta.mtime_nsec()),
                    inode: meta.ino(),
                }),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(error(e)),
            }
        }
        Ok(Stamp(stamps))
    }

    /// Temporary files of a save that never got as far as `next.json`.
    fn drop_temps(&self) -> io::Result<()> {
        let etc = self.root.join("etc");
        for dir in [
            etc.join("wireguard"),
            etc.join("wgrest"),
            etc.join("wgrest/exits"),
            self.var(),
        ] {
            for name in list(&dir)? {
                let path = dir.join(&name);
                if name.ends_with(TEMP) {
                    fs::remove_file(path)?;
                } else if path.is_symlink() {
                    // The temporary file of a link lies beside the file it leads to.
                    let _ = fs::canonicalize(path).and_then(|real| fs::remove_file(temp(&real)));
                }
            }
        }
        Ok(())
    }

    /// The second half of a save: each file that the save changes takes its new form. A file
    /// that is not as it was before the save has its new form already or is somebody's own edit,
    /// and stays. No file that the save does not name is written or removed.
    fn finish(&self) -> Result<(), StoreError> {
        let next = self.var().join("next.json");
        let Some(mut to) = bundle(&next)? else {
            return Ok(());
        };
        // Without the note of what was there, nothing on the disk may be touched.
        let was: Was = to
            .rest
            .remove(WAS)
            .and_then(|v| serde_json::from_value(v).ok())
            .ok_or_else(|| broken(&next, 0))?;
        for (file, before) in &was {
            let path = self.path(file)?;
            if !is_as(&path, before)? {
                continue;
            }
            match to.files.get(file) {
                Some(text) => {
                    write_new(&temp(&path), text.expose().as_bytes()).map_err(error)?;
                    // Writing took a while: look again, right before the file is replaced.
                    if !is_as(&path, before)? {
                        remove(&temp(&path)).map_err(error)?;
                        continue;
                    }
                    rename(&temp(&path), &path).map_err(error)?;
                }
                None => {
                    remove(&path).map_err(error)?;
                    let place = self.place(file)?;
                    if place != path {
                        remove(&place).map_err(error)?;
                    }
                }
            }
            sync_dir(parent(&path)).map_err(error)?;
        }
        rename(&next, &self.var().join("accepted.json")).map_err(error)?;
        sync_dir(&self.var()).map_err(error)
    }

    /// Every state file that is ours, and those that cannot be read as text.
    fn read_files(&self) -> Result<(Bundle, Vec<BrokenFile>), StoreError> {
        let etc = self.root.join("etc");
        let mut names: Vec<BundleFile> = vec![BundleFile::Settings];
        for (dir, prefix) in [("wireguard", "wireguard"), ("wgrest/exits", "exits")] {
            for name in list(&etc.join(dir)).map_err(error)? {
                names.extend(format!("{prefix}/{name}").parse::<BundleFile>().ok());
            }
        }
        let mut broken = Vec::new();
        let mut files = std::collections::BTreeMap::new();
        for file in names {
            let network = matches!(file, BundleFile::WireGuard(_));
            let text = match look(&self.path(&file)?)? {
                // Somebody else's interface is not read, kept or copied.
                There::File(bytes) if network && !conf::ours(&String::from_utf8_lossy(&bytes)) => {
                    continue
                }
                There::File(bytes) => String::from_utf8(bytes).ok(),
                There::Other if !network => None,
                There::Nothing | There::Other => continue,
            };
            match text {
                Some(text) => {
                    files.insert(file, Secret::new(text));
                }
                None => broken.push(BrokenFile {
                    file: file.to_string(),
                    line: 0,
                    code: Code::FileInvalid,
                }),
            }
        }
        let made = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let bundle = Bundle {
            format: Bundle::FORMAT,
            wgrest: env!("CARGO_PKG_VERSION").to_owned(),
            made,
            files,
            rest: Default::default(),
        };
        Ok((bundle, broken))
    }

    /// What runs: a network's file as last accepted; settings and exits as on the disk, if
    /// readable. A file that is gone or unreadable keeps its copy, or the next save loses it.
    fn accept(&self, mut disk: Bundle, accepted: Bundle) -> (Bundle, Vec<BrokenFile>) {
        let mut files = accepted.files;
        let mut broken = Vec::new();
        let there: BTreeSet<BundleFile> = disk.files.keys().cloned().collect();
        for (name, text) in std::mem::take(&mut disk.files) {
            // A network that is not in the copy was put here by hand: it is found, not taken.
            if matches!(name, BundleFile::WireGuard(_)) {
                continue;
            }
            let mut alone = Bundle {
                files: BTreeMap::new(),
                wgrest: String::new(),
                rest: BTreeMap::new(),
                ..disk
            };
            alone.files.insert(name.clone(), text.clone());
            let wrong = conf::state(&alone).1;
            if wrong.is_empty() || !files.contains_key(&name) {
                files.insert(name, text);
            } else {
                broken.extend(wrong);
            }
        }
        // One that is gone is not a word of ours, but it has to be said.
        for name in files.keys().filter(|n| !there.contains(n)) {
            if !matches!(name, BundleFile::WireGuard(_)) {
                broken.push(BrokenFile {
                    file: name.to_string(),
                    line: 0,
                    code: Code::FileInvalid,
                });
            }
        }
        disk.files = files;
        (disk, broken)
    }

    /// Writes `accepted.json` where no save does it. What it says is on the disk already, so
    /// one that cannot be written is tried again at the next load.
    fn keep_copy(&self, raw: &Bundle) {
        let path = self.var().join("accepted.json");
        let written = serde_json::to_vec(raw)
            .map_err(io::Error::from)
            .and_then(|bytes| {
                make_dirs(&self.var())?;
                write_new(&temp(&path), &bytes)?;
                rename(&temp(&path), &path)
            });
        if let Err(e) = written {
            eprintln!("accepted.json: {e}");
        }
    }

    /// What runs: the files with the accepted copy, and whether that copy is behind them.
    fn read_state(&self) -> Result<(Loaded, BTreeSet<BundleFile>, bool), StoreError> {
        let (disk, mut broken) = self.read_files()?;
        let mut names: BTreeSet<BundleFile> = disk.files.keys().cloned().collect();
        // Without the copy, or with a damaged one, the files and their marks alone count.
        let accepted = bundle(&self.var().join("accepted.json")).unwrap_or_default();
        let was = accepted.as_ref().map(|a| a.files.clone());
        let (raw, mut wrong) = match accepted {
            Some(accepted) => self.accept(disk, accepted),
            None => conf::readable(disk),
        };
        wrong.retain(|w| broken.iter().all(|b| b.file != w.file));
        broken.append(&mut wrong);
        let behind = was.as_ref() != Some(&raw.files);
        names.extend(raw.files.keys().cloned());
        Ok((Self::loaded(raw, broken), names, behind))
    }

    /// `load` without writing a byte, for a second program; none while a save is under way.
    pub fn peek(&self) -> Result<Loaded, StoreError> {
        if bundle(&self.var().join("next.json"))?.is_some() {
            return Err(StoreError::ChangedOnDisk);
        }
        Ok(self.read_state()?.0)
    }

    /// A save that cannot be finished now, for want of room most often, is a save all the same:
    /// what it says is what runs. It is told as a fault with the reason.
    fn unfinished(&self, why: StoreError) -> Result<(Loaded, BTreeSet<BundleFile>), StoreError> {
        let path = self.var().join("next.json");
        let next = bundle(&path).ok().flatten();
        let Some(mut raw) = next.filter(|n| n.rest.contains_key(WAS)) else {
            return Err(why);
        };
        raw.rest.remove(WAS);
        let names = raw.files.keys().cloned().collect();
        let said = BrokenFile {
            file: path.display().to_string(),
            line: 0,
            code: why.code(),
        };
        Ok((Self::loaded(raw, vec![said]), names))
    }

    fn loaded(raw: Bundle, mut unread: Vec<BrokenFile>) -> Loaded {
        let (state, mut broken) = conf::state(&raw);
        broken.append(&mut unread);
        Loaded {
            state,
            revision: raw.revision(),
            raw,
            broken,
        }
    }
}

impl Store for FileStore {
    fn load(&mut self) -> Result<Loaded, StoreError> {
        let (loaded, names) = match self.finish() {
            Ok(()) => {
                self.drop_temps().map_err(error)?;
                let (loaded, names, behind) = self.read_state()?;
                if behind {
                    self.keep_copy(&loaded.raw);
                }
                (loaded, names)
            }
            Err(e) => self.unfinished(e)?,
        };
        self.seen = names.into_iter().collect();
        Ok(loaded)
    }

    fn stamp(&self) -> Result<Stamp, StoreError> {
        let mut stamp = self.stamp_of(&self.seen)?;
        let next = self.var().join("next.json");
        if next.exists() {
            // It looks new each time, so that it is tried again until it is finished.
            let now = SystemTime::now().duration_since(UNIX_EPOCH);
            let now = now.unwrap_or_default();
            stamp.0.push(FileStamp {
                path: next,
                size: 0,
                modified: (now.as_secs() as i64, now.subsec_nanos().into()),
                inode: 0,
            });
        }
        Ok(stamp)
    }

    fn found(&self) -> Result<Vec<(IfName, Option<Secret>)>, StoreError> {
        let accepted = bundle(&self.var().join("accepted.json"))?.map(|b| b.files);
        let mut nets = BTreeSet::new();
        for name in list(&self.root.join("etc/wireguard")).map_err(error)? {
            if let Ok(BundleFile::WireGuard(net)) = format!("wireguard/{name}").parse() {
                nets.insert(net);
            }
        }
        for file in accepted.iter().flat_map(BTreeMap::keys) {
            if let BundleFile::WireGuard(net) = file {
                nets.insert(net.clone());
            }
        }
        let mut found = Vec::new();
        for net in nets {
            let file = BundleFile::WireGuard(net.clone());
            let known = accepted.as_ref().and_then(|a| a.get(&file));
            let disk = match look(&self.path(&file)?)? {
                There::File(bytes) => Some(bytes),
                There::Nothing => None,
                // Ours was here: shown as a file that says nothing, since it is not deleted.
                There::Other if known.is_some() => Some(Vec::new()),
                There::Other => continue,
            };
            let text = disk.as_deref().map(String::from_utf8_lossy);
            let as_accepted = match &accepted {
                Some(_) => {
                    disk.as_deref() == known.map(|t| t.expose().as_bytes()) && disk.is_some()
                }
                // Without the accepted copy the line of an adopted file alone counts.
                None => text.as_deref().is_some_and(conf::ours),
            };
            if !as_accepted {
                found.push((net, text.map(|t| Secret::new(t.into_owned()))));
            }
        }
        Ok(found)
    }

    fn save(&mut self, from: &Loaded, to: &Bundle) -> Result<Loaded, StoreError> {
        // A save that could not be finished comes first.
        self.finish()?;
        let names: BTreeSet<&BundleFile> = from.raw.files.keys().chain(to.files.keys()).collect();
        let mut changes: Vec<&BundleFile> = names
            .into_iter()
            .filter(|f| from.raw.files.get(f) != to.files.get(f))
            .collect();
        // A file that is to go and is gone already needs nothing.
        let gone = |f: &BundleFile| {
            let there = self.path(f).and_then(|path| look(&path));
            !to.files.contains_key(f) && matches!(there, Ok(There::Nothing))
        };
        changes.retain(|f| !gone(f));
        let mut was = Was::new();
        for file in &changes {
            let before = from.raw.files.get(file);
            was.insert((*file).clone(), before.map(|t| hash(t.expose().as_bytes())));
        }
        // Each file this save touches must hold what the caller believes it holds.
        let unchanged = || {
            for (file, before) in &was {
                if !is_as(&self.path(file)?, before)? {
                    return Err(StoreError::ChangedOnDisk);
                }
            }
            Ok(())
        };
        let mut temps = Vec::new();
        let write = |temps: &mut Vec<PathBuf>| {
            unchanged()?;
            for file in &changes {
                let Some(text) = to.files.get(file) else {
                    continue;
                };
                let path = self.path(file)?;
                temps.push(temp(&path));
                make_dirs(parent(&path)).map_err(error)?;
                write_new(&temp(&path), text.expose().as_bytes()).map_err(error)?;
            }
            unchanged()?;
            let next = self.var().join("next.json");
            let mut saved = to.clone();
            let value = serde_json::to_value(&was).map_err(|_| StoreError::Io(0))?;
            saved.rest.insert(WAS.to_owned(), value);
            let bytes = serde_json::to_vec(&saved).map_err(|_| StoreError::Io(0))?;
            temps.push(temp(&next));
            make_dirs(&self.var()).map_err(error)?;
            write_new(&temp(&next), &bytes).map_err(error)?;
            rename(&temp(&next), &next).map_err(error)?;
            // From here the change is saved.
            sync_dir(&self.var()).map_err(error)
        };
        if let Err(e) = write(&mut temps) {
            for path in temps {
                let _ = remove(&path);
            }
            let _ = remove(&self.var().join("next.json"));
            return Err(e);
        }
        // `finish` writes each file again from `next.json`, over its temporary name.
        // An error now is tried again at the next save or start, never a refusal.
        if let Err(e) = self.finish() {
            eprintln!("save {}", e.code());
        }
        // It is saved, whatever is said of the files now; the next look sees how they are.
        self.seen = to.files.keys().cloned().collect();
        Ok(Self::loaded(to.clone(), Vec::new()))
    }

    fn hold(&mut self, _old: Option<&Loaded>) -> Result<(), StoreError> {
        Ok(())
    }
}

#[cfg(test)]
mod tests;

//! State in UCI on OpenWrt: the sections named `wgrest_*` of `network` and `firewall`, the file
//! `/etc/config/wgrest`, and the exits as files. The files are read and written themselves, never
//! through `uci`, so that nobody's unsaved LuCI edit is read or committed with ours.
//!
//! A save is like the one of `store_files`: `next.json` with what was there and what shall be is
//! the point from which the change is saved; then each file gets our new sections between the
//! others it holds. `/var` is in memory on a router, so all of it lies under `/etc/wgrest`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use wgrest_core::code::Code;
use wgrest_core::conf;
use wgrest_core::model::{BrokenFile, Bundle, BundleFile, IfName, Secret};

use crate::seams::{FileStamp, Loaded, Stamp, Store, StoreError};

mod disk;
mod router;
mod sections;

use disk::{error, lock, look, remove, rename, write_new};
use sections::{interfaces, ours, splice, zones};

/// The sections named wgrest_*.
#[derive(Debug)]
pub struct UciStore {
    root: PathBuf,
    ubus: String,
    fw4: String,
    /// The files that were read or written last.
    seen: Vec<BundleFile>,
    /// A change is held by this process: it is put back only by the next one.
    holds: bool,
    /// What the files said last when all of them could be read.
    good: Option<Loaded>,
    /// The zones for the networks as they were when the firewall was last looked after.
    zones: Option<String>,
}

impl Default for UciStore {
    fn default() -> Self {
        Self::at(Path::new("/"), "ubus".to_owned(), "fw4".to_owned())
    }
}

/// Only some sections of these two are ours; the other files are ours as a whole.
fn shared(file: &BundleFile) -> bool {
    matches!(file, BundleFile::UciNetwork | BundleFile::UciFirewall)
}

/// What the bundle holds of a file's text.
fn part(file: &BundleFile, text: Option<String>) -> Option<String> {
    match file {
        _ if shared(file) => Some(ours(file, &text.unwrap_or_default())),
        BundleFile::UciWgrest => Some(text.unwrap_or_default()),
        _ => text,
    }
}

fn texts(bundle: &Bundle, file: &BundleFile) -> Option<String> {
    let text = bundle.files.get(file).map(|t| t.expose().to_owned());
    match file {
        BundleFile::UciNetwork | BundleFile::UciFirewall | BundleFile::UciWgrest => {
            Some(text.unwrap_or_default())
        }
        _ => text,
    }
}

/// The files of a save, by what they were and what they shall be.
fn files<'a>(was: &'a Bundle, to: &'a Bundle) -> BTreeSet<&'a BundleFile> {
    was.files.keys().chain(to.files.keys()).collect()
}

/// What these files say.
fn says(raw: Bundle) -> Loaded {
    let (state, broken) = conf::state(&raw);
    Loaded {
        state,
        revision: raw.revision(),
        raw,
        broken,
    }
}

impl UciStore {
    /// The files under `root` and the two programs that are told of a change.
    fn at(root: &Path, ubus: String, fw4: String) -> Self {
        Self {
            root: root.to_owned(),
            ubus,
            fw4,
            seen: Vec::new(),
            holds: false,
            good: None,
            zones: None,
        }
    }

    fn own(&self) -> PathBuf {
        self.root.join("etc/wgrest")
    }

    fn next(&self) -> PathBuf {
        self.own().join("next.json")
    }

    fn path(&self, file: &BundleFile) -> Result<PathBuf, StoreError> {
        let config = self.root.join("etc/config");
        let place = match file {
            BundleFile::UciNetwork => config.join("network"),
            BundleFile::UciWgrest => config.join("wgrest"),
            BundleFile::UciFirewall => config.join("firewall"),
            BundleFile::Exit(id) => self.own().join(format!("exits/{id}.conf")),
            _ => return Err(StoreError::NotReady),
        };
        // A link stays a link: the file it leads to is read and written.
        Ok(match fs::canonicalize(&place) {
            Ok(real) if place.is_symlink() => real,
            _ => place,
        })
    }

    /// Where the new form of a file is built: not in `/etc/config`, where each file is a
    /// package of `uci`.
    fn temp(&self, file: &BundleFile) -> PathBuf {
        let name = file.to_string().replace('/', "-");
        self.own().join(format!("new.{name}"))
    }

    fn part_on_disk(&self, file: &BundleFile) -> Result<Option<String>, StoreError> {
        Ok(part(file, look(&self.path(file)?)?))
    }

    /// Writes the new form of a file that says `there` into its temporary file; false if
    /// nothing is to be moved.
    fn prepare(
        &self,
        file: &BundleFile,
        there: &Option<String>,
        to: &Option<String>,
    ) -> Result<bool, StoreError> {
        let path = self.path(file)?;
        let text = match to {
            Some(to) if shared(file) => splice(file, there.as_deref().unwrap_or_default(), to),
            Some(to) => to.clone(),
            None => return Ok(false),
        };
        if there.as_deref() == Some(text.as_str()) || (there.is_none() && text.is_empty()) {
            return Ok(false);
        }
        // `network` keeps the mode it has; a new file is for root alone.
        let mode = fs::metadata(&path).map_or(0o600, |m| m.permissions().mode() & 0o777);
        for folder in [
            self.own(),
            path.parent().map_or_else(PathBuf::new, Into::into),
        ] {
            fs::create_dir_all(folder).map_err(error)?;
        }
        write_new(&self.temp(file), &text, mode).map_err(error)?;
        Ok(true)
    }

    /// Puts the new form of one file in place. Writing it takes a while, in which somebody else
    /// may save another part of the file: then it is written again.
    fn replace(&self, file: &BundleFile, was: &Bundle, to: &Bundle) -> Result<(), StoreError> {
        let (was, to) = (texts(was, file), texts(to, file));
        let path = self.path(file)?;
        for _ in 0..50 {
            let there = look(&path)?;
            if part(file, there.clone()) != was {
                return Ok(());
            }
            let moves = self.prepare(file, &there, &to)?;
            let _lock = lock(&path);
            if look(&path)? != there {
                continue;
            }
            return match to {
                None => remove(&path).map_err(error),
                Some(_) if moves => rename(&self.temp(file), &path).map_err(error),
                Some(_) => Ok(()),
            };
        }
        Err(StoreError::ChangedOnDisk)
    }

    /// The second half of a save. A file whose part of ours is not as the save found it has its
    /// new form already or is somebody's own edit, and stays.
    fn finish(&self) -> Result<bool, StoreError> {
        let next = self.next();
        let Some(journal) = look(&next)? else {
            return Ok(false);
        };
        let (was, to): (Bundle, Bundle) =
            serde_json::from_slice(journal.as_bytes()).map_err(|_| {
                StoreError::Broken(BrokenFile {
                    file: next.display().to_string(),
                    line: 0,
                    code: Code::FileInvalid,
                })
            })?;
        for file in files(&was, &to) {
            self.replace(file, &was, &to)?;
        }
        remove(&next).map_err(error)?;
        Ok(true)
    }

    /// Temporary files of a save that never got as far as `next.json`.
    fn drop_temps(&self) -> Result<(), StoreError> {
        let entries = match fs::read_dir(self.own()) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(error(e)),
        };
        for entry in entries {
            let path = entry.map_err(error)?.path();
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default();
            if name.starts_with("new.") {
                remove(&path).map_err(error)?;
            }
        }
        Ok(())
    }

    /// Saves these files, all or none. Each must hold of ours what `from` says. False if they
    /// are saved and not all in their places yet.
    fn write(&self, from: &Bundle, to: &Bundle) -> Result<bool, StoreError> {
        // The files that differ, as they were and as they shall be.
        let differ = |of: &Bundle| {
            let mut only = of.clone();
            only.files.retain(|f, _| texts(from, f) != texts(to, f));
            only
        };
        let (was, to) = (differ(from), differ(to));
        for file in files(&was, &to) {
            if self.part_on_disk(file)? != texts(&was, file) {
                return Err(StoreError::ChangedOnDisk);
            }
        }
        if was.files.is_empty() && to.files.is_empty() {
            return Ok(true);
        }
        let next = self.next();
        let new = self.own().join("new.journal");
        let commit = || {
            // All new files once before the change counts, so that a full disk refuses it.
            for file in files(&was, &to) {
                self.prepare(file, &look(&self.path(file)?)?, &texts(&to, file))?;
            }
            fs::create_dir_all(self.own()).map_err(error)?;
            let text = serde_json::to_string(&(&was, &to)).map_err(|_| StoreError::Io(0))?;
            write_new(&new, &text, 0o600).map_err(error)?;
            rename(&new, &next).map_err(error)
        };
        if let Err(e) = commit() {
            let _ = remove(&next);
            let _ = self.drop_temps();
            return Err(e);
        }
        // From here the change is saved: an error is tried again at the next save or start.
        let done = self.finish();
        if let Err(e) = &done {
            eprintln!("save {}", e.code());
        }
        let _ = self.drop_temps();
        Ok(done.is_ok())
    }

    fn read(&mut self) -> Result<Loaded, StoreError> {
        let mut names = vec![
            BundleFile::UciNetwork,
            BundleFile::UciWgrest,
            BundleFile::UciFirewall,
        ];
        match fs::read_dir(self.own().join("exits")) {
            Ok(entries) => {
                for entry in entries {
                    let name = entry.map_err(error)?.file_name();
                    names.extend(
                        name.to_str()
                            .and_then(|n| format!("exits/{n}").parse().ok()),
                    );
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(error(e)),
        }
        let mut files = BTreeMap::new();
        let mut unread = Vec::new();
        for file in &names {
            match self.part_on_disk(file) {
                Ok(Some(text)) => {
                    files.insert(file.clone(), Secret::new(text));
                }
                Ok(None) => {}
                Err(StoreError::Broken(broken)) => unread.push(broken),
                Err(e) => return Err(e),
            }
        }
        let made = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let raw = Bundle {
            format: Bundle::FORMAT,
            wgrest: env!("CARGO_PKG_VERSION").to_owned(),
            made,
            files,
            rest: Default::default(),
        };
        self.seen = names;
        let mut loaded = says(raw);
        loaded.broken.append(&mut unread);
        Ok(loaded)
    }

    fn held(&self) -> PathBuf {
        self.own().join("undo.json")
    }

    /// A change that was held when the keeper or the router stopped is taken back.
    fn put_back(&mut self) -> Result<(), StoreError> {
        let path = self.held();
        let Some(text) = look(&path)? else {
            return Ok(());
        };
        let old: Bundle = serde_json::from_slice(text.as_bytes()).map_err(|_| {
            StoreError::Broken(BrokenFile {
                file: path.display().to_string(),
                line: 0,
                code: Code::FileInvalid,
            })
        })?;
        let now = self.read()?.raw;
        self.write(&now, &old)?;
        self.reload(true, true);
        remove(&path).map_err(error)
    }
}

impl Store for UciStore {
    fn load(&mut self) -> Result<Loaded, StoreError> {
        // LuCI's undo would bring back what is finished or taken back here.
        let undone = || !self.holds && self.held().exists();
        if (self.next().exists() || undone()) && self.luci_waits() {
            return Err(StoreError::Pending);
        }
        if self.finish()? {
            // The save was cut before netifd and fw4 heard of it.
            self.reload(true, true);
        }
        self.drop_temps()?;
        if !self.holds {
            self.put_back()?;
        }
        let loaded = self.read()?;
        if loaded.broken.is_empty() {
            self.good = Some(loaded.clone());
            return Ok(self.follow(loaded));
        }
        for b in &loaded.broken {
            eprintln!("{}:{} {}", b.file, b.line, b.code);
        }
        // One wrong line in LuCI or an editor cuts nobody: what was good runs on, and no save
        // writes over the edit, since the file does not say what this says.
        Ok(match &self.good {
            Some(good) => Loaded {
                broken: loaded.broken,
                ..good.clone()
            },
            None => loaded,
        })
    }

    fn stamp(&self) -> Result<Stamp, StoreError> {
        let mut stamps = Vec::new();
        // When LuCI's undo clock ends, `load` has something to do again.
        if self.luci_waits() {
            stamps.push(FileStamp {
                path: self.root.join(router::CLOCK),
                size: 0,
                modified: (0, 0),
                inode: 0,
            });
        }
        for file in &self.seen {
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

    /// LuCI's Save is a finished edit: the next `load` takes it, and nothing waits for a person.
    fn found(&self) -> Result<Vec<(IfName, Option<Secret>)>, StoreError> {
        Ok(Vec::new())
    }

    fn save(&mut self, from: &Loaded, to: &Bundle) -> Result<Loaded, StoreError> {
        if self.luci_waits() {
            return Err(StoreError::Pending);
        }
        if self.finish()? {
            self.reload(true, true);
        }
        for file in to.files.keys() {
            self.path(file)?;
        }
        // The zones follow the interfaces. While these stay as they are, the zones are left to
        // whoever edits them.
        let (old, new) = (zones(&from.state), zones(&conf::state(to).0));
        let firewall = |b: &Bundle| texts(b, &BundleFile::UciFirewall);
        let mut to = to.clone();
        // What is put back brings the zones as they were, with what a person changed in them.
        if old != new && firewall(&from.raw) == firewall(&to) {
            let zones = Secret::new(new.clone());
            to.files.insert(BundleFile::UciFirewall, zones);
        }
        let network =
            |b: &Bundle| interfaces(&texts(b, &BundleFile::UciNetwork).unwrap_or_default());
        let reload = (
            network(&from.raw) != network(&to),
            firewall(&from.raw) != firewall(&to),
        );
        let refused = StoreError::Refused(Code::NotApplied);
        if reload.1 && !self.firewall_accepts() {
            return Err(refused);
        }
        // Again, since `fw4 check` takes a while.
        if self.luci_waits() {
            return Err(StoreError::Pending);
        }
        let done = self.write(&from.raw, &to)?;
        if reload.1 && !self.firewall_accepts() {
            self.write(&to, &from.raw)?;
            return Err(refused);
        }
        self.reload(reload.0, reload.1);
        let now = self.read()?;
        // What counts is what was saved, not what the files say until it is finished or a
        // wrong line in another of them is mended.
        let saved = if done && now.broken.is_empty() {
            now.clone()
        } else {
            says(to)
        };
        if saved.broken.is_empty() {
            self.good = Some(saved.clone());
        }
        self.zones = Some(new);
        Ok(Loaded {
            broken: now.broken,
            ..saved
        })
    }

    fn hold(&mut self, old: Option<&Loaded>) -> Result<(), StoreError> {
        let Some(old) = old else {
            remove(&self.held()).map_err(error)?;
            self.holds = false;
            return Ok(());
        };
        let text = serde_json::to_string(&old.raw).map_err(|_| StoreError::Io(0))?;
        let new = self.own().join("new.undo");
        fs::create_dir_all(self.own()).map_err(error)?;
        write_new(&new, &text, 0o600).map_err(error)?;
        rename(&new, &self.held()).map_err(error)?;
        self.holds = true;
        Ok(())
    }
}

#[cfg(test)]
mod lab;
#[cfg(test)]
mod tests;

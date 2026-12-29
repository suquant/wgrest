//! ForestVPN's engine: what web or the admin put into `incoming/` is copied, the copy is checked
//! against ForestVPN's signed list, and only then unpacked beside the version that runs.

use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use ring::digest::{digest, SHA256};
use ring::signature::{UnparsedPublicKey, ED25519};
use serde::Deserialize;
use wgrest_core::code::Code;
use wgrest_core::model::{Hash, Refusal};
use wgrest_core::wire::{
    engine_machine, EngineDoc, ENGINE_ARCHIVE as ARCHIVE, ENGINE_LARGEST, ENGINE_LIST as MANIFEST,
    ENGINE_SIGNATURE as SIGNATURE,
};

use crate::sys::{self, Pass};
use crate::upgrade::not_applied;

/// The engine's own folder, root's.
const ROOT: &str = "/var/lib/wgrest/engine";

fn root(openwrt: bool) -> &'static str {
    if openwrt {
        // `/var` of a router is in memory.
        "/usr/lib/wgrest/engine"
    } else {
        ROOT
    }
}
/// Where web puts what it downloads or is given.
const INCOMING: &str = "/var/lib/wgrest/web/incoming";
/// The key that signs ForestVPN's lists of files.
const KEY: [u8; 32] = [
    0x3a, 0x1a, 0x88, 0xa0, 0xb2, 0x14, 0x5a, 0xc7, 0xe5, 0xe0, 0xb9, 0x40, 0xa8, 0xd2, 0xb7, 0xee,
    0x8f, 0xa3, 0xdd, 0x01, 0x96, 0x09, 0xce, 0xc8, 0x5d, 0x19, 0xd0, 0x0c, 0xe7, 0x4c, 0xde, 0xaf,
];
/// The file that names the version in use and the one before it.
const INSTALLED: &str = "installed";

/// Where an engine is installed and what it has to pass.
pub(crate) struct Engine {
    root: PathBuf,
    key: [u8; 32],
    arch: &'static str,
}

/// The bytes of a release, read once: what is checked is what is installed.
pub(crate) struct Copy {
    manifest: Vec<u8>,
    signature: Vec<u8>,
    archive: Vec<u8>,
}

#[derive(Deserialize)]
struct Signature {
    sig: String,
}

#[derive(Deserialize)]
struct Manifest {
    seq: u64,
    packages: std::collections::BTreeMap<String, serde_json::Value>,
}

impl Manifest {
    /// The row of one machine. No other row is read: one in a form that came later would take the
    /// list from every machine.
    fn build(&self, arch: &str) -> Result<Build, Code> {
        let row = self.packages.get(arch).ok_or(Code::EngineUnavailable)?;
        let row = Formats::deserialize(row).map_err(|_| Code::DownloadMismatch)?;
        Ok(row.tar.ok_or(Code::EngineUnavailable)?.current)
    }
}

#[derive(Deserialize)]
struct Formats {
    tar: Option<Entry>,
}

#[derive(Deserialize)]
struct Entry {
    current: Build,
}

#[derive(Deserialize)]
struct Build {
    version: String,
    size: u64,
    files: std::collections::BTreeMap<String, String>,
}

pub(crate) fn unbase64(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut bits, mut count) = (0u32, 0);
    for byte in text.trim_end_matches('=').bytes() {
        let six = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        bits = (bits << 6) | u32::from(six);
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
        }
    }
    Some(out)
}

fn mismatch() -> Refusal {
    Code::DownloadMismatch.into()
}

fn disk(error: io::Error) -> Refusal {
    match error.kind() {
        io::ErrorKind::StorageFull | io::ErrorKind::ReadOnlyFilesystem => Code::DiskFull.into(),
        _ => not_applied("engine"),
    }
}

/// A plain file of at most `limit` bytes, opened without following a link and without waiting.
fn read_plain(path: &Path, limit: u64) -> Result<Vec<u8>, Refusal> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => Refusal::from(Code::NotFound),
            _ => mismatch(),
        })?;
    if !file.metadata().map_err(disk)?.is_file() {
        return Err(mismatch());
    }
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes).map_err(disk)?;
    if bytes.len() as u64 > limit {
        return Err(mismatch());
    }
    Ok(bytes)
}

/// Digits and dots, so that it can name a folder.
fn version(text: &str) -> bool {
    text.len() <= 32
        && text.starts_with(|c: char| c.is_ascii_digit())
        && text.bytes().all(|b| b.is_ascii_digit() || b == b'.')
}

fn archive_name(version: &str, arch: &str) -> String {
    format!("fv-{version}-linux-{arch}")
}

/// The hash that the list gives for the archive of this machine.
fn signed(build: &Build, arch: &str) -> Option<Hash> {
    let name = format!("{}.tar.gz", archive_name(&build.version, arch));
    build.files.get(&name)?.parse().ok()
}

/// Runs a host program that has to succeed.
fn run(program: &str, args: &[&str], input: &[u8]) -> Result<Vec<u8>, Refusal> {
    let out =
        sys::run(&mut Pass::default(), program, args, input).map_err(|_| not_applied("engine"))?;
    if out.status.success() {
        Ok(out.stdout)
    } else if ["No space left on device", "Wrote only"]
        .iter()
        // GNU tar says only the second when a part of a block still fitted.
        .any(|full| String::from_utf8_lossy(&out.stderr).contains(full))
    {
        Err(Code::DiskFull.into())
    } else {
        Err(mismatch())
    }
}

/// The licence that travels in the archive.
fn licence_of(archive: &[u8], version: &str, arch: &str) -> Option<String> {
    let member = format!("{}/LICENSE", archive_name(version, arch));
    let out = run("tar", &["-xzOf", "-", &member], archive).ok()?;
    String::from_utf8(out)
        .ok()
        .map(|t| t.chars().take(16_384).collect())
}

impl Engine {
    fn here() -> Self {
        Self {
            root: root(Path::new("/etc/openwrt_release").exists()).into(),
            key: KEY,
            arch: engine_machine(),
        }
    }

    /// The version in use and the one before it.
    fn versions(&self) -> (Option<String>, Option<String>) {
        let text = fs::read_to_string(self.root.join(INSTALLED)).unwrap_or_default();
        let mut lines = text
            .lines()
            .map(|l| Some(l.to_owned()).filter(|l| version(l)));
        (lines.next().flatten(), lines.next().flatten())
    }

    pub(crate) fn program(&self) -> PathBuf {
        let program = self.versions().0.map(|v| self.root.join(v).join("fv"));
        program.filter(|p| p.is_file()).unwrap_or_default()
    }

    /// Writes [`INSTALLED`] whole or not at all.
    fn choose(&self, current: &str, previous: Option<&str>) -> io::Result<()> {
        let next = self.root.join(".installed");
        fs::write(
            &next,
            format!("{current}\n{}\n", previous.unwrap_or_default()),
        )?;
        fs::File::open(&next)?.sync_all()?;
        fs::rename(next, self.root.join(INSTALLED))?;
        fs::File::open(&self.root)?.sync_all()
    }

    /// Reads the signed list first: nothing of an archive, up to 32 MiB of memory, is read for
    /// a list that nobody signed, and no more of it than the list names.
    pub(crate) fn take(&self, incoming: &Path) -> Result<Copy, Refusal> {
        let manifest = read_plain(&incoming.join(MANIFEST), 1 << 20)?;
        let signature = read_plain(&incoming.join(SIGNATURE), 4096)?;
        let size = self.row(&manifest, &signature)?.1.size;
        Ok(Copy {
            archive: read_plain(&incoming.join(ARCHIVE), size.min(ENGINE_LARGEST as u64))?,
            manifest,
            signature,
        })
    }

    /// The signed list's number and its row for this machine.
    fn row(&self, manifest: &[u8], signature: &[u8]) -> Result<(u64, Build), Refusal> {
        let signature: Signature = serde_json::from_slice(signature).map_err(|_| mismatch())?;
        let signature = unbase64(&signature.sig).ok_or_else(mismatch)?;
        UnparsedPublicKey::new(&ED25519, self.key)
            .verify(manifest, &signature)
            .map_err(|_| mismatch())?;
        let list: Manifest = serde_json::from_slice(manifest).map_err(|_| mismatch())?;
        Ok((list.seq, list.build(self.arch)?))
    }

    /// The signed list's row for this machine, with the archive it names checked against it.
    fn check(&self, copy: &Copy, lowest_seq: u64) -> Result<(u64, Build, Hash), Refusal> {
        let (seq, build) = self.row(&copy.manifest, &copy.signature)?;
        if seq < lowest_seq {
            return Err(mismatch());
        }
        let signed = signed(&build, self.arch).ok_or_else(mismatch)?;
        let got = digest(&SHA256, &copy.archive);
        if !version(&build.version)
            || build.size != copy.archive.len() as u64
            || got.as_ref() != signed.0
        {
            return Err(mismatch());
        }
        Ok((seq, build, signed))
    }

    /// Unpacks the one program into `staging` and lets it say its version.
    fn unpack(&self, copy: &Copy, build: &Build, staging: &Path) -> Result<(), Refusal> {
        let top = archive_name(&build.version, self.arch);
        let member = format!("{top}/fv");
        let into = staging.to_str().ok_or_else(|| not_applied("engine"))?;
        run(
            "tar",
            &["-xzf", "-", "-C", into, "--no-same-owner", &member],
            &copy.archive,
        )?;
        let program = staging.join(&member);
        // A link would name a program that nobody signed.
        if !fs::symlink_metadata(&program).is_ok_and(|m| m.is_file()) {
            return Err(mismatch());
        }
        let program = program.to_str().ok_or_else(|| not_applied("engine"))?;
        let says = run(program, &["--version"], b"")?;
        if String::from_utf8_lossy(&says).trim() != format!("fv {}", build.version) {
            return Err(mismatch());
        }
        // On the disk before anything names it, or a power cut leaves an empty program behind.
        fs::File::open(program)
            .and_then(|file| file.sync_all())
            .and_then(|()| fs::rename(program, staging.join("fv")))
            .and_then(|()| fs::remove_dir(staging.join(top)))
            .map_err(disk)
    }

    pub(crate) fn install(&self, copy: &Copy, lowest_seq: u64) -> Result<u64, Refusal> {
        let (seq, build, _) = self.check(copy, lowest_seq)?;
        let staging = self.root.join(".new");
        let _ = fs::remove_dir_all(&staging);
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&staging)
            .map_err(disk)?;
        let done = self.unpack(copy, &build, &staging).and_then(|()| {
            let licence =
                licence_of(&copy.archive, &build.version, self.arch).ok_or_else(mismatch)?;
            fs::write(staging.join("LICENSE"), licence).map_err(disk)?;
            fs::write(staging.join(MANIFEST), &copy.manifest).map_err(disk)?;
            let dest = self.root.join(&build.version);
            if dest.is_dir() {
                // The same version again: file by file, so that there is an engine at any moment.
                for name in ["LICENSE", MANIFEST, "fv"] {
                    fs::rename(staging.join(name), dest.join(name)).map_err(disk)?;
                }
            } else {
                fs::rename(&staging, dest).map_err(disk)?;
            }
            let (current, previous) = self.versions();
            let previous = if current.as_deref() == Some(build.version.as_str()) {
                previous
            } else {
                current
            };
            self.choose(&build.version, previous.as_deref())
                .map_err(disk)?;
            self.keep_only(&[Some(build.version.as_str()), previous.as_deref()]);
            Ok(seq)
        });
        let _ = fs::remove_dir_all(&staging);
        done
    }

    /// Removes every other version.
    fn keep_only(&self, keep: &[Option<&str>]) {
        for entry in fs::read_dir(&self.root).into_iter().flatten().flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if version(name) && !keep.contains(&Some(name)) {
                let _ = fs::remove_dir_all(entry.path());
            }
        }
    }

    /// Installs what lies in `incoming` and empties it, whether it passed or not.
    pub(crate) fn take_in(&self, incoming: &Path, lowest_seq: u64) -> Result<u64, Refusal> {
        let done = self
            .take(incoming)
            .and_then(|copy| self.install(&copy, lowest_seq));
        for name in [MANIFEST, SIGNATURE, ARCHIVE] {
            // Removes a link itself, never what it points to.
            let _ = fs::remove_file(incoming.join(name));
        }
        done
    }

    pub(crate) fn go_back(&self) -> Result<(), Refusal> {
        let (current, previous) = self.versions();
        let previous = previous.ok_or(Code::NotFound)?;
        self.choose(&previous, current.as_deref()).map_err(disk)
    }

    pub(crate) fn remove(&self) -> Result<(), Refusal> {
        match fs::remove_dir_all(&self.root) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(disk(e)),
            _ => Ok(()),
        }
    }

    /// What the sheet shows. A release that passed the check and waits in `incoming` is what is
    /// on offer; else it is what is installed.
    pub(crate) fn facts(&self, incoming: &Path) -> EngineDoc {
        let installed = self.versions().0.filter(|_| self.program().is_file());
        let offered = self.take(incoming).ok().and_then(|copy| {
            let (_, build, hash) = self.check(&copy, 0).ok()?;
            let licence = licence_of(&copy.archive, &build.version, self.arch);
            Some((build, hash, licence))
        });
        let stored = installed.as_ref().and_then(|v| {
            let folder = self.root.join(v);
            let list: Manifest =
                serde_json::from_slice(&fs::read(folder.join(MANIFEST)).ok()?).ok()?;
            let build = list.build(self.arch).ok()?;
            let hash = signed(&build, self.arch)?;
            Some((build, hash, fs::read_to_string(folder.join("LICENSE")).ok()))
        });
        let offer = offered.or(stored);
        let build = offer.as_ref().map(|o| &o.0);
        EngineDoc {
            publisher: "ForestVPN".to_owned(),
            // The licence is the one that comes with the file; none is claimed before it is here.
            licence: offer.as_ref().and_then(|o| o.2.clone()).unwrap_or_default(),
            contacts: ["api.fvpn.net", "sess.fvpn.net", "catalog.fvpn.net"]
                .map(str::to_owned)
                .into(),
            url: Some(match build {
                Some(b) => format!(
                    "https://downloads.fvpn.net/fv-files/{}/{}.tar.gz",
                    b.version,
                    archive_name(&b.version, self.arch)
                ),
                None => "https://downloads.fvpn.net/fv-files/latest/release.json".to_owned(),
            }),
            version: build.map(|b| b.version.clone()),
            size: build.map(|b| b.size),
            sha256: offer.as_ref().map(|o| o.1),
            installed,
            downloads: cfg!(feature = "downloads"),
            available: !self.arch.is_empty(),
        }
    }
}

/// Where the installed engine is; empty while there is none.
pub fn program() -> PathBuf {
    Engine::here().program()
}

/// What is installed and on offer.
pub fn facts() -> Result<EngineDoc, Refusal> {
    Ok(Engine::here().facts(Path::new(INCOMING)))
}

/// Checks the signed files in `incoming` and installs the engine; returns its release number.
pub fn from_incoming(incoming: &Path, lowest_seq: u64) -> Result<u64, Refusal> {
    Engine::here().take_in(incoming, lowest_seq)
}

/// Makes the version before the one in use the one in use, after an update that does not answer.
pub fn go_back() -> Result<(), Refusal> {
    Engine::here().go_back()
}

/// Removes the engine.
pub fn remove() -> Result<(), Refusal> {
    Engine::here().remove()
}

#[cfg(test)]
mod tests;

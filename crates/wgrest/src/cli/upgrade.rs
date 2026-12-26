//! `wgrest upgrade`: takes the signed list of the latest release, checks the archive against it,
//! asks the new build to read the state as the running one does, and lets a unit of its own put
//! it in place, watch it, and go back if it does not work. A lost login does not stop that unit.

use std::fs::{self, File};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};

use wgrest_host::sys::{self, Pass};
use wgrest_host::upgrade;

use super::shell::{in_unit, Args, Done, Fail, Shell};

#[path = "../../../../packaging/release/manifest.rs"]
#[allow(dead_code)]
mod manifest;

pub const USAGE: &str = "wgrest upgrade [--from <folder>]";
/// Where the releases lie.
const RELEASES: &str = "https://github.com/suquant/wgrest/releases";
/// The folder of the latest one.
const LATEST: &str = "latest/download";
const LIB: &str = "/usr/local/lib/wgrest";
const UNITS: &str = "/etc/systemd/system";
const LIST: &str = "release.json";
const SIGNATURE: &str = "release.json.sig";
/// What the unit that replaces the program says.
const LOG: &str = "/run/wgrest/upgrade.log";
/// Held by the command and then by its unit: one upgrade at a time.
const LOCK: &str = "/run/wgrest/upgrade.lock";

/// No archive of ours is larger.
const MOST_BYTES: u64 = 32 << 20;

struct Taken {
    release: manifest::Release,
    archive: String,
}

fn said(text: impl Into<String>) -> Fail {
    Fail::Said(text.into())
}

/// What to take of a list that is signed by one of `keys` and newer than `installed`.
fn accept(
    list: &[u8],
    signature: &[u8],
    keys: &[[u8; 32]],
    installed: u64,
) -> Result<Taken, String> {
    let lowest = installed.saturating_add(1);
    let release = manifest::open(list, signature, keys, lowest).map_err(|why| {
        let text = match why {
            "signature" => "The release list is not signed by a release key of wgrest.",
            "older release" => "There is no newer release than the one installed.",
            _ => "The release list cannot be read.",
        };
        format!("{text} Nothing was changed.")
    })?;
    let (archive, _) = release
        .package(manifest::arch())
        .ok_or("This release has no build for this processor. Nothing was changed.")?;
    let archive = archive.to_owned();
    Ok(Taken { release, archive })
}

/// The folder of the version that a list names. For a minute after a release GitHub can lead
/// `latest` to the old version for one file and to the new one for the next, so only the list is
/// taken from there. Nothing has checked the list yet: only digits and dots get into an address.
fn beside(list: &[u8]) -> String {
    let list: serde_json::Value = serde_json::from_slice(list).unwrap_or_default();
    match list.get("version").and_then(serde_json::Value::as_str) {
        Some(v) if v.bytes().all(|b| b.is_ascii_digit() || b == b'.') => format!("download/v{v}"),
        _ => LATEST.to_owned(),
    }
}

/// One file of a release: from the folder, or from `at` where releases lie.
fn file(from: Option<&str>, at: &str, name: &str, most: u64) -> Result<Vec<u8>, Fail> {
    if let Some(folder) = from {
        let path = Path::new(folder).join(name);
        if fs::metadata(&path)?.len() > most {
            return Err(said(format!("{name} is longer than a release's can be.")));
        }
        return Ok(fs::read(path)?);
    }
    wgrest_web::fetch::download(&format!("{RELEASES}/{at}/{name}"), most as usize)
        .map_err(|why| said(format!("The download of {name} failed: {why}.")))
}

/// The number of the installed release: of its list, or of this program if that is higher.
fn installed() -> u64 {
    let list = fs::read(Path::new(LIB).join(LIST)).unwrap_or_default();
    let list: serde_json::Value = serde_json::from_slice(&list).unwrap_or_default();
    let seq = list.get("seq").and_then(serde_json::Value::as_u64);
    seq.unwrap_or(0).max(manifest::SEQ)
}

fn staging() -> PathBuf {
    Path::new(LIB).join("new")
}

/// The unpacked folder of a version.
fn unpacked(version: &str) -> PathBuf {
    staging().join(format!("wgrest-{version}-linux-{}", manifest::arch()))
}

/// What `check-state` of this binary prints.
fn check_state(binary: &Path) -> Result<Vec<u8>, Fail> {
    let program = binary.to_str().ok_or_else(|| said("A path is not text."))?;
    let done = sys::run(&mut Pass::default(), program, &["check-state"], b"")
        .map_err(|_| said("check-state did not run. Nothing was changed."))?;
    if !done.status.success() {
        let why = String::from_utf8_lossy(&done.stderr).trim().to_owned();
        return Err(said(format!("check-state: {why} Nothing was changed.")));
    }
    Ok(done.stdout)
}

/// Downloads, checks and unpacks the release; gives its version.
fn stage(shell: &mut Shell, from: Option<&str>) -> Result<String, Fail> {
    let list = file(from, LATEST, LIST, 65536)?;
    let at = beside(&list);
    let signature = file(from, &at, SIGNATURE, 4096)?;
    let keys: Vec<_> = [manifest::PRESENT, manifest::NEXT]
        .iter()
        .filter_map(|k| manifest::public_key(k))
        .collect();
    let taken = accept(&list, &signature, &keys, installed()).map_err(Fail::Said)?;
    let version = taken.release.version.clone();
    shell.say(format_args!("wgrest {version} is out; downloading it."))?;
    // `check` holds the size of the list against what comes.
    let bytes = file(from, &at, &taken.archive, MOST_BYTES)?;
    taken
        .release
        .check(&taken.archive, &bytes)
        .map_err(|_| said("The file is not the one of the release list. Nothing was changed."))?;
    let folder = staging();
    let _ = fs::remove_dir_all(&folder);
    fs::DirBuilder::new().mode(0o700).create(&folder)?;
    let archive = folder.join("archive.tar.gz");
    fs::write(&archive, bytes)?;
    fs::write(folder.join(LIST), list)?;
    fs::write(folder.join(SIGNATURE), signature)?;
    let (Some(archive), Some(into)) = (archive.to_str(), folder.to_str()) else {
        return Err(said("A path is not text."));
    };
    let args = ["-xzf", archive, "-C", into];
    let done = sys::run(&mut Pass::default(), "tar", &args, b"")
        .map_err(|_| said("tar did not run. Nothing was changed."))?;
    let binary = unpacked(&version).join("wgrest");
    if !done.status.success() || !binary.is_file() {
        return Err(said("The archive cannot be unpacked. Nothing was changed."));
    }
    fs::set_permissions(&binary, fs::Permissions::from_mode(0o755))?;
    Ok(version)
}

/// Puts a whole copy of `from` in the place of `to`, which is never half a file.
fn place(from: &Path, to: &Path, mode: u32) -> std::io::Result<()> {
    let folder = to.parent().unwrap_or(Path::new("/"));
    fs::create_dir_all(folder)?;
    let new = folder.join(".wgrest.new");
    let copied = fs::copy(from, &new)
        .and_then(|_| fs::set_permissions(&new, fs::Permissions::from_mode(mode)))
        .and_then(|()| File::open(&new)?.sync_all())
        .and_then(|()| fs::rename(&new, to));
    if copied.is_err() {
        let _ = fs::remove_file(&new);
    }
    copied?;
    File::open(folder)?.sync_all()
}

/// The units of the new release and its list, once it is kept.
fn place_rest(unpacked: &Path) -> std::io::Result<()> {
    for unit in fs::read_dir(unpacked.join("systemd"))? {
        let unit = unit?;
        place(
            &unit.path(),
            &Path::new(UNITS).join(unit.file_name()),
            0o644,
        )?;
    }
    for name in [LIST, SIGNATURE] {
        place(&staging().join(name), &Path::new(LIB).join(name), 0o644)?;
    }
    Ok(())
}

fn alone() -> Result<File, Fail> {
    sys::try_lock(Path::new(LOCK))?
        .ok_or_else(|| said("An upgrade is running. Nothing was changed."))
}

fn systemctl(args: &[&str]) -> bool {
    sys::run(&mut Pass::default(), "systemctl", args, b"").is_ok_and(|d| d.status.success())
}

/// Replaces the program and watches the new one; in the unit of its own.
fn apply(shell: &mut Shell, version: &str) -> Done {
    let _alone = alone()?;
    let paths = upgrade::Paths::here();
    let before = upgrade::before(&paths.socket).map_err(|r| Fail::from(r.code))?;
    let folder = unpacked(version);
    let placed = place(&paths.installed, &paths.previous, 0o755)
        .and_then(|()| place(&folder.join("wgrest"), &paths.installed, 0o755));
    if let Err(e) = placed {
        // Nothing runs the new one yet, and nothing may bring the old one back at a later boot.
        let _ = fs::rename(&paths.previous, &paths.installed);
        return Err(e.into());
    }
    if !systemctl(&["restart", "--no-block", "wgrest.service"]) {
        upgrade::go_back(&paths).map_err(|r| Fail::from(r.code))?;
        return Err(said(
            "The service cannot be restarted; nothing was changed.",
        ));
    }
    if upgrade::watch(&paths, &before, version).is_err() {
        return Err(said(format!(
            "{version} did not start. The one before is back and devices are connected."
        )));
    }
    // Only now: the old program has to start with its own units.
    if let Err(e) = place_rest(&folder) {
        return Err(said(format!(
            "wgrest {version} runs now, with the services of the one before: {e}."
        )));
    }
    if !systemctl(&["daemon-reload"]) {
        shell.say("Run `systemctl daemon-reload`: the services changed.")?;
    }
    shell.say(format_args!(
        "wgrest {version} runs now. Devices stayed connected."
    ))
}

pub fn run(shell: &mut Shell, rest: &[String]) -> Done {
    let args = Args::parse(rest, &["--from", "--apply"], USAGE)?;
    if !args.words.is_empty() {
        return Err(Fail::Usage(USAGE));
    }
    if !sys::is_root() {
        return Err(said("Run this as root."));
    }
    if let Some(version) = args.get("--apply") {
        return apply(shell, version);
    }
    if !Path::new(LIB).join(LIST).is_file() {
        return Err(said(
            "This wgrest was not put here by its installer: a container takes a new tag, \
             a router uses its package manager.",
        ));
    }
    let alone = alone()?;
    let paths = upgrade::Paths::here();
    if paths.previous.exists() {
        upgrade::go_back(&paths).map_err(|r| Fail::from(r.code))?;
        return Err(said(
            "The last upgrade did not finish, so the program from before it is back. \
             Run `wgrest upgrade` again.",
        ));
    }
    let done = stage(shell, args.get("--from")).and_then(|version| {
        compare(&version)?;
        // From here on its unit holds it.
        drop(alone);
        replace(shell, &version)
    });
    let _ = fs::remove_dir_all(staging());
    done
}

/// The new build reads the state as the installed one does.
fn compare(version: &str) -> Done {
    let installed = upgrade::Paths::here().installed;
    if check_state(&unpacked(version).join("wgrest"))? != check_state(&installed)? {
        return Err(said(format!(
            "{version} reads the settings differently from what runs. Nothing was changed."
        )));
    }
    Ok(())
}

/// Starts the unit that replaces the program, and waits for it.
fn replace(shell: &mut Shell, version: &str) -> Done {
    let program = upgrade::Paths::here().installed;
    let args = ["upgrade", "--apply", version];
    if in_unit(shell, "upgrade-wgrest", LOG, &program, &args)? {
        Ok(())
    } else {
        Err(said("The upgrade did not finish; see the lines above."))
    }
}

#[cfg(test)]
mod tests;

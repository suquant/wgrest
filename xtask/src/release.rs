//! `cargo xtask release`: the files of a release, their signed list, and the signature.
//! `packaging/release/build.sh` runs `build` and `manifest` in the pinned container; a person
//! runs `sign` on their own machine.

use std::fs;
use std::path::Path;
use std::process::{Command, ExitCode};

#[path = "../../packaging/release/manifest.rs"]
mod manifest;

mod build;
mod feed;
mod sbom;
#[cfg(test)]
mod tests;

const LIST: &str = "release.json";
const SIGNATURE: &str = "release.json.sig";
/// The files without which a release is not one. The feed's two indexes are written by the
/// script of `packaging/openwrt`; the image is made from these archives after the signature.
const REQUIRED: [&str; 10] = [
    "wgrest-{version}-linux-x86_64.tar.gz",
    "wgrest-{version}-linux-i686.tar.gz",
    "wgrest-{version}-linux-aarch64.tar.gz",
    "wgrest-{version}-linux-armv7.tar.gz",
    "wgrest-{version}-linux-armv6.tar.gz",
    "wgrest-{version}-linux-riscv64.tar.gz",
    "install.sh",
    "wgrest-sbom.cdx.json",
    "Packages.gz",
    "packages.adb",
];
const INSTALL: &str = "packaging/install.sh";
/// What `install.sh` holds where a release puts the two keys.
const MARKS: [&str; 2] = ["@KEY_NOW@", "@KEY_NEXT@"];
const KEYS: [&str; 2] = [
    "packaging/release/present.pub",
    "packaging/release/next.pub",
];

/// `args` is what stands after `release`, such as the command that signs.
pub fn run(args: &[&str]) -> ExitCode {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    // The paths reach compilers and containers, which want them without `..`.
    let root = root.canonicalize().unwrap_or(root);
    let said = match args {
        ["build", dist] => build::all(&root, Path::new(dist), false),
        ["build", dist, "--partial"] => build::all(&root, Path::new(dist), true),
        ["manifest", dist] => write_manifest(Path::new(dist), false),
        ["manifest", dist, "--partial"] => write_manifest(Path::new(dist), true),
        ["sign", dist, key, feed_key] => {
            sign(&root, Path::new(dist), Path::new(key), Path::new(feed_key))
        }
        ["verify", dist] => verify_here(Path::new(dist)),
        _ => Err(
            "release: build <dist> | manifest <dist> [--partial] | sign <dist> \
                  <private key file> <private feed key file> | verify <dist>"
                .to_owned(),
        ),
    };
    match said {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

fn read(path: &Path) -> Result<Vec<u8>, String> {
    fs::read(path).map_err(|e| format!("{}: {e}", path.display()))
}

fn text(path: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))
}

fn write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    fs::write(path, bytes).map_err(|e| format!("{}: {e}", path.display()))
}

/// What still stands between this tree and a release; empty is nothing.
fn missing(root: &Path) -> Vec<String> {
    let mut missing = Vec::new();
    for name in KEYS {
        if raw_key(root, name).is_none() {
            missing.push(format!("{name}: a placeholder, not a public key"));
        }
    }
    if fs::read_to_string(root.join(feed::KEY))
        .ok()
        .and_then(|pem| feed::point(&pem))
        .is_none()
    {
        missing.push(format!("{}: a placeholder, not a public key", feed::KEY));
    }
    // With one key in both places there is none left on the day the first is lost.
    let [present, next] = KEYS.map(|name| raw_key(root, name));
    if present.is_some() && present == next {
        missing.push(format!("{}: the same key as {}", KEYS[1], KEYS[0]));
    }
    match fs::read_to_string(root.join(INSTALL)) {
        Ok(script) if MARKS.iter().all(|mark| script.contains(mark)) => {}
        Ok(_) => missing.push(format!("{INSTALL}: no {} to fill in", MARKS.join(" and "))),
        Err(_) => missing.push(INSTALL.to_owned()),
    }
    for name in ["packaging/image/Dockerfile", "packaging/openwrt/feed.sh"] {
        if !root.join(name).is_file() {
            missing.push(name.to_owned());
        }
    }
    missing
}

/// The 32 bytes of a committed key in base64, as `install.sh` holds it.
fn raw_key(root: &Path, name: &str) -> Option<String> {
    let pem = fs::read_to_string(root.join(name)).ok()?;
    Some(base64(&manifest::public_key(&pem)?))
}

/// `install.sh` as a release holds it: with the keys that are there filled in, and taking the
/// files of its own release, so that the one of an older release installs that one.
fn filled(root: &Path) -> Result<String, String> {
    let mut script = text(&root.join(INSTALL))?.replace(
        "/releases/latest/download\nPROTOCOLS=",
        concat!(
            "/releases/download/v",
            env!("CARGO_PKG_VERSION"),
            "\nPROTOCOLS="
        ),
    );
    for (mark, name) in MARKS.iter().zip(KEYS) {
        if let Some(key) = raw_key(root, name) {
            script = script.replace(mark, &key);
        }
    }
    Ok(script)
}

/// The list of the files that lie in `dist`; folders in it are not part of a release.
fn listing(dist: &Path, partial: bool) -> Result<String, String> {
    let seq = manifest::SEQ;
    let version = env!("CARGO_PKG_VERSION");
    let mut names = Vec::new();
    for entry in fs::read_dir(dist).map_err(|e| format!("{}: {e}", dist.display()))? {
        let entry = entry.map_err(|e| e.to_string())?;
        if entry.file_type().map_err(|e| e.to_string())?.is_file() {
            names.push(entry.file_name().to_string_lossy().into_owned());
        }
    }
    names.retain(|n| n != LIST && n != SIGNATURE);
    names.sort();
    let absent: Vec<_> = REQUIRED
        .iter()
        .map(|n| n.replace("{version}", version))
        .filter(|n| !names.contains(n))
        .collect();
    if !absent.is_empty() {
        if !partial {
            return Err(format!("not a release, missing: {}", absent.join(", ")));
        }
        println!("missing from the release: {}", absent.join(", "));
    }
    let (mut packages, mut files) = (Vec::new(), Vec::new());
    let prefix = format!("wgrest-{version}-linux-");
    for name in &names {
        // `install.sh` finds a row by these names.
        if !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
        {
            return Err(format!("{name}: not a name a release can list"));
        }
        let bytes = read(&dist.join(name))?;
        let (size, hash) = (bytes.len(), manifest::sha256(&bytes));
        let arch = name
            .strip_prefix(&prefix)
            .and_then(|rest| rest.strip_suffix(".tar.gz"));
        match arch {
            Some(arch) => packages.push(format!(
                "    \"{arch}\": {{\"tar\": {{\"current\": {{\"version\": \"{version}\", \
                 \"size\": {size}, \"files\": {{\"{name}\": \"{hash}\"}}}}}}}}"
            )),
            None => files.push(format!("    \"{name}\": \"{hash}\"")),
        }
    }
    Ok(format!(
        "{{\n  \"seq\": {seq},\n  \"version\": \"{version}\",\n  \"packages\": {{\n{}\n  }},\n  \
         \"files\": {{\n{}\n  }}\n}}\n",
        packages.join(",\n"),
        files.join(",\n")
    ))
}

fn write_manifest(dist: &Path, partial: bool) -> Result<(), String> {
    let list = listing(dist, partial)?;
    write(&dist.join(LIST), list.as_bytes())
}

/// Signs the feed of OpenWrt, then `release.json`, which lists the signed files, with the
/// private key in the file `key`, and the index for apk with `feed_key`. A key stays in its
/// file: `openssl` reads it, and asks for its passphrase itself.
fn sign(root: &Path, dist: &Path, key: &Path, feed_key: &Path) -> Result<(), String> {
    // A signature of an earlier list must not survive a run that is refused.
    let _ = fs::remove_file(dist.join(SIGNATURE));
    let missing = missing(root);
    if !missing.is_empty() {
        return Err(format!("not signed, missing:\n{}", missing.join("\n")));
    }
    let list = dist.join(LIST);
    if text(&list)? != listing(dist, false)? {
        return Err("not signed: release.json is not the list of the files beside it".to_owned());
    }
    if text(&dist.join("install.sh"))? != filled(root)? {
        return Err("not signed: install.sh is not this tree's, with its keys".to_owned());
    }
    feed::sign(root, dist, key, feed_key)?;
    write_manifest(dist, false)?;
    let raw = dist.join(".signature");
    let openssl = std::env::var_os("OPENSSL").unwrap_or_else(|| "openssl".into());
    let status = Command::new(openssl)
        .args(["pkeyutl", "-sign", "-rawin", "-inkey"])
        .arg(key)
        .arg("-in")
        .arg(&list)
        .arg("-out")
        .arg(&raw)
        .status()
        .map_err(|e| format!("openssl: {e}"))?;
    let signature = read(&raw);
    let _ = fs::remove_file(&raw);
    if !status.success() {
        return Err("openssl did not sign (version 3 is needed)".to_owned());
    }
    let signature = format!("{{\"sig\":\"{}\"}}\n", base64(&signature?));
    // Written only once it is known that wgrest will accept it.
    let list = read(&list)?;
    let by = KEYS
        .iter()
        .find(|name| {
            let pem = fs::read_to_string(root.join(name)).unwrap_or_default();
            manifest::public_key(&pem)
                .is_some_and(|key| manifest::open(&list, signature.as_bytes(), &[key], 0).is_ok())
        })
        .ok_or("not signed: this key is neither present.pub nor next.pub")?;
    write(&dist.join(SIGNATURE), signature.as_bytes())?;
    // Said, because the next key is for the day the present one is lost.
    println!("signed by the private half of {by}");
    Ok(())
}

/// Reads a release as `wgrest` built from this tree would.
fn verify_here(dist: &Path) -> Result<(), String> {
    let keys: Vec<_> = [manifest::PRESENT, manifest::NEXT]
        .iter()
        .filter_map(|k| manifest::public_key(k))
        .collect();
    verify(dist, &keys, manifest::SEQ)
}

/// The signature, the number and every listed file.
fn verify(dist: &Path, keys: &[[u8; 32]], lowest: u64) -> Result<(), String> {
    let release = manifest::open(
        &read(&dist.join(LIST))?,
        &read(&dist.join(SIGNATURE))?,
        keys,
        lowest,
    )?;
    if release.package(manifest::arch()).is_none() {
        return Err("it has no program for this machine".to_owned());
    }
    for name in release.names() {
        release
            .check(name, &read(&dist.join(name))?)
            .map_err(|e| format!("{name}: {e}"))?;
    }
    println!(
        "release {} ({}) is signed and whole",
        release.version, release.seq
    );
    Ok(())
}

fn base64(bytes: &[u8]) -> String {
    const SET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let mut three = [0u8; 3];
        for (to, from) in three.iter_mut().zip(chunk) {
            *to = *from;
        }
        let [a, b, c] = three.map(u32::from);
        let all = (a << 16) | (b << 8) | c;
        for place in 0..4 {
            let six = (all >> (18 - 6 * place)) & 63;
            match SET.get(six as usize) {
                Some(&letter) if place <= chunk.len() => out.push(char::from(letter)),
                _ => out.push('='),
            }
        }
    }
    out
}

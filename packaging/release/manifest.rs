//! The signed list of the files of a release, as a program reads it. `cargo xtask release`
//! includes this file, and so can `wgrest upgrade`; `install.sh` reads the same list with `sed`
//! and `openssl`. It uses nothing but `ring` and `serde_json`.
//!
//! `release.json` has the shape of ForestVPN's lists of files, which `install.sh` reads:
//! `seq`, `version`, `packages.<arch>.tar.current.{version, size, files: {archive: sha256}}` for
//! the program, and `files: {name: sha256}` for the rest. `release.json.sig` is
//! `{"sig":"<base64>"}`: an Ed25519 signature over the exact bytes of `release.json`.

use std::collections::BTreeMap;

use ring::digest::{digest, SHA256};
use ring::signature::{UnparsedPublicKey, ED25519};
use serde_json::Value;

/// The number of the release this source builds: 3.1.2 is 3001002. A program takes no lower one.
pub const SEQ: u64 = number(env!("CARGO_PKG_VERSION_MAJOR")) * 1_000_000
    + number(env!("CARGO_PKG_VERSION_MINOR")) * 1_000
    + number(env!("CARGO_PKG_VERSION_PATCH"));
/// The keys that sign releases: the one in use and the next one.
pub const PRESENT: &str = include_str!("present.pub");
pub const NEXT: &str = include_str!("next.pub");

/// Stands before the 32 bytes of an Ed25519 key in what `openssl pkey -pubout` writes.
const DER: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

const fn number(text: &str) -> u64 {
    match u64::from_str_radix(text, 10) {
        Ok(number) => number,
        Err(_) => 0,
    }
}

/// The name of this machine in `packages`.
pub fn arch() -> &'static str {
    match std::env::consts::ARCH {
        same @ ("x86_64" | "aarch64" | "riscv64") => same,
        "x86" => "i686",
        "arm" if cfg!(target_abi = "eabihf") => "armv7",
        "arm" => "armv6",
        _ => "",
    }
}

pub fn unbase64(text: &str) -> Option<Vec<u8>> {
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
    // What the last letter holds beyond the last byte has to be zero, so no other letter passes.
    (bits.trailing_zeros() >= count).then_some(out)
}

/// The key in a PEM file; none for a placeholder or anything else.
pub fn public_key(pem: &str) -> Option<[u8; 32]> {
    let mut lines = pem.lines();
    if lines.next() != Some("-----BEGIN PUBLIC KEY-----") {
        return None;
    }
    let der = unbase64(lines.next()?.trim())?;
    der.strip_prefix(&DER)?.try_into().ok()
}

/// Whether `signature` is one of `key` over `message`.
pub fn verifies(key: &[u8; 32], message: &[u8], signature: &[u8]) -> bool {
    UnparsedPublicKey::new(&ED25519, key)
        .verify(message, signature)
        .is_ok()
}

/// A list whose signature and number passed.
pub struct Release {
    pub seq: u64,
    pub version: String,
    /// The archive of the program and its size, by machine.
    packages: BTreeMap<String, (String, u64)>,
    /// SHA-256 in hex of every listed file.
    files: BTreeMap<String, String>,
}

/// Checks the signature by one of `keys` and then that the list is not older than `lowest_seq`.
pub fn open(
    manifest: &[u8],
    signature: &[u8],
    keys: &[[u8; 32]],
    lowest_seq: u64,
) -> Result<Release, &'static str> {
    let signature: Value = serde_json::from_slice(signature).map_err(|_| "signature")?;
    let signature = signature
        .get("sig")
        .and_then(Value::as_str)
        .and_then(unbase64)
        .ok_or("signature")?;
    let signed = keys.iter().any(|key| verifies(key, manifest, &signature));
    if !signed {
        return Err("signature");
    }
    let list: Value = serde_json::from_slice(manifest).map_err(|_| "list")?;
    let seq = list.get("seq").and_then(Value::as_u64).ok_or("list")?;
    if seq < lowest_seq {
        return Err("older release");
    }
    let version = list.get("version").and_then(Value::as_str).ok_or("list")?;
    let object = |value: Option<&Value>| value.and_then(Value::as_object).cloned().ok_or("list");
    let mut files = BTreeMap::new();
    for (name, hash) in object(list.get("files"))? {
        files.insert(name, hash.as_str().ok_or("list")?.to_owned());
    }
    let mut packages = BTreeMap::new();
    for (arch, package) in object(list.get("packages"))? {
        let current = package.pointer("/tar/current").ok_or("list")?;
        let size = current.get("size").and_then(Value::as_u64).ok_or("list")?;
        for (name, hash) in object(current.get("files"))? {
            files.insert(name.clone(), hash.as_str().ok_or("list")?.to_owned());
            packages.insert(arch.clone(), (name, size));
        }
    }
    Ok(Release {
        seq,
        version: version.to_owned(),
        packages,
        files,
    })
}

/// SHA-256 as the list writes it.
pub fn sha256(bytes: &[u8]) -> String {
    let digest = digest(&SHA256, bytes);
    digest.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

impl Release {
    /// The archive of the program for a machine, and its size.
    pub fn package(&self, arch: &str) -> Option<(&str, u64)> {
        let (name, size) = self.packages.get(arch)?;
        Some((name, *size))
    }

    /// The bytes are those of the listed file `name`.
    pub fn check(&self, name: &str, bytes: &[u8]) -> Result<(), &'static str> {
        let hash = self.files.get(name).ok_or("not listed")?;
        let size = self.packages.values().find(|(n, _)| n == name);
        if *hash != sha256(bytes) || size.is_some_and(|(_, s)| *s != bytes.len() as u64) {
            return Err("not the listed file");
        }
        Ok(())
    }

    pub fn names(&self) -> impl Iterator<Item = &String> {
        self.files.keys()
    }
}

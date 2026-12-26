//! The signatures of the OpenWrt feed, made on the signer's machine with `openssl` alone:
//! `usign`'s over `Packages` for opkg, by the key that signs the release, and apk's inside
//! `packages.adb`, by the feed's own EC key, since apk on OpenWrt takes no Ed25519.

use std::ffi::OsStr;
use std::fs;
use std::path::Path;
use std::process::Command;

use ring::digest::{digest, SHA256, SHA512};

use super::{base64, manifest, read, text, write, KEYS};

/// The public half of the key of the apk index, beside those of the release.
pub const KEY: &str = "packaging/release/feed.pub";
/// The names under which the public keys are published: what opkg is given for each key of
/// the release, and what apk is given.
const USIGN: [&str; 2] = ["wgrest-usign.pub", "wgrest-usign-next.pub"];
const APK: &str = "wgrest-apk.pem";

/// Stands before the point in the DER of a public key on P-256.
const P256: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// The point of the key in a PEM file; none for a placeholder or anything else.
pub fn point(pem: &str) -> Option<Vec<u8>> {
    let body = pem
        .trim()
        .strip_prefix("-----BEGIN PUBLIC KEY-----")?
        .strip_suffix("-----END PUBLIC KEY-----")?;
    let der = manifest::unbase64(&body.split_whitespace().collect::<String>())?;
    let point = der.strip_prefix(&P256)?;
    (point.len() == 65).then(|| point.to_vec())
}

fn openssl<I: AsRef<OsStr>>(args: impl IntoIterator<Item = I>) -> Result<(), String> {
    let openssl = std::env::var_os("OPENSSL").unwrap_or_else(|| "openssl".into());
    let status = Command::new(openssl)
        .args(args)
        .status()
        .map_err(|e| format!("openssl: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err("openssl did not sign (version 3 is needed)".to_owned())
    }
}

/// `openssl ARGS -out FILE MESSAGE`, and what it wrote. Its own files are beside the release,
/// and gone when it returns.
fn signed(dist: &Path, args: &[&OsStr], message: &[u8]) -> Result<Vec<u8>, String> {
    let (said, out) = (dist.join(".message"), dist.join(".signature"));
    let made = write(&said, message).and_then(|()| {
        let out_args = [OsStr::new("-out"), out.as_os_str()];
        openssl(
            args.iter()
                .copied()
                .chain(out_args)
                .chain(input(args, &said)),
        )?;
        read(&out)
    });
    let _ = fs::remove_file(said);
    let _ = fs::remove_file(out);
    made
}

/// `pkeyutl` names its input with `-in`, `dgst` takes it last.
fn input<'a>(args: &[&OsStr], said: &'a Path) -> Vec<&'a OsStr> {
    let flag = (args.first() == Some(&OsStr::new("pkeyutl"))).then(|| OsStr::new("-in"));
    flag.into_iter().chain([said.as_os_str()]).collect()
}

/// What a `usign` file holds: a comment, and `Ed`, the number of the key and the bytes.
fn usign(comment: &str, key: &[u8; 32], bytes: &[u8]) -> String {
    let number: Vec<u8> = digest(&SHA256, key)
        .as_ref()
        .iter()
        .take(8)
        .copied()
        .collect();
    let said: String = number.iter().map(|b| format!("{b:02x}")).collect();
    let body = [b"Ed".as_slice(), &number, bytes].concat();
    format!("untrusted comment: {comment} {said}\n{}\n", base64(&body))
}

/// The list of `Packages.gz`, as opkg reads it.
fn unpacked(dist: &Path) -> Result<Vec<u8>, String> {
    let out = Command::new("gzip")
        .args(["-d", "-c"])
        .arg(dist.join("Packages.gz"))
        .output()
        .map_err(|e| format!("gzip: {e}"))?;
    if out.status.success() {
        Ok(out.stdout)
    } else {
        Err("Packages.gz is not a gzip file".to_owned())
    }
}

/// The index of apk without a signature that it has, and the hash of its one block: the file
/// is `ADB.`, the schema, and blocks of a 32-bit word (kind and size) and their bytes, each
/// filled up to 8.
fn index(file: &[u8]) -> Option<(&[u8], Vec<u8>)> {
    let word = u32::from_le_bytes(file.get(8..12)?.try_into().ok()?);
    let size = usize::try_from(word & 0x3fff_ffff).ok()?;
    // Kind 0 is the data; a compressed index does not start with `ADB.`.
    if !file.starts_with(b"ADB.") || word >> 30 != 0 || size < 4 {
        return None;
    }
    let block = file.get(12..8 + size)?;
    let whole = file.get(..(8 + size).next_multiple_of(8))?;
    Some((whole, digest(&SHA512, block).as_ref().to_vec()))
}

/// The index with the signature of `key` after it, as `apk adbsign` writes it.
fn signed_index(dist: &Path, key: &Path, public: &Path, file: &[u8]) -> Result<Vec<u8>, String> {
    let point = text(public).ok().and_then(|pem| point(&pem));
    let point = point.ok_or(format!("not signed: {KEY} is no key on P-256"))?;
    let (whole, hash) = index(file).ok_or("not signed: packages.adb is not an index of apk")?;
    // Version 0 of the signature, SHA-512, and the name of the key.
    let mut head = vec![0, 4];
    head.extend(digest(&SHA512, &point).as_ref().iter().take(16));
    let message = [whole.get(4..8).unwrap_or_default(), &head, &hash].concat();
    let sign = ["dgst", "-sha512", "-sign"].map(OsStr::new);
    let signature = signed(dist, &[&sign[..], &[key.as_os_str()]].concat(), &message)?;

    // Checked before anything is written: a signature of another key would only be found by
    // the routers.
    let (said, sig) = (dist.join(".message"), dist.join(".signature"));
    let checked = write(&said, &message)
        .and_then(|()| write(&sig, &signature))
        .and_then(|()| {
            let verify = ["dgst", "-sha512", "-verify"].map(OsStr::new);
            let files = [
                public.as_os_str(),
                OsStr::new("-signature"),
                sig.as_os_str(),
            ];
            openssl(verify.into_iter().chain(files).chain([said.as_os_str()]))
        });
    let _ = fs::remove_file(said);
    let _ = fs::remove_file(sig);
    checked.map_err(|_| format!("not signed: this key is not the private half of {KEY}"))?;

    let size = u32::try_from(4 + head.len() + signature.len()).map_err(|e| e.to_string())?;
    let mut out = whole.to_vec();
    out.extend((1 << 30 | size).to_le_bytes());
    out.extend(head);
    out.extend(signature);
    out.resize(out.len().next_multiple_of(8), 0);
    Ok(out)
}

/// Signs the feed in `dist` and puts the public keys beside it. Nothing is written unless
/// both keys are the ones of the tree.
pub fn sign(root: &Path, dist: &Path, key: &Path, feed_key: &Path) -> Result<(), String> {
    let list = unpacked(dist)?;
    let pkeyutl = ["pkeyutl", "-sign", "-rawin", "-inkey"].map(OsStr::new);
    let signature = signed(dist, &[&pkeyutl[..], &[key.as_os_str()]].concat(), &list)?;
    let keys = KEYS.map(|name| {
        let pem = fs::read_to_string(root.join(name)).unwrap_or_default();
        manifest::public_key(&pem)
    });
    let by = keys
        .into_iter()
        .flatten()
        .find(|public| manifest::verifies(public, &list, &signature))
        .ok_or("not signed: this key is neither present.pub nor next.pub")?;

    let adb = dist.join("packages.adb");
    let public = root.join(KEY);
    let adb_signed = signed_index(dist, feed_key, &public, &read(&adb)?)?;

    write(&adb, &adb_signed)?;
    let sig = usign("signed by key", &by, &signature);
    write(&dist.join("Packages.sig"), sig.as_bytes())?;
    for (name, public) in USIGN.iter().zip(keys.into_iter().flatten()) {
        let text = usign("public key", &public, &public);
        write(&dist.join(name), text.as_bytes())?;
    }
    write(&dist.join(APK), &read(&public)?)
}

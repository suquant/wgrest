use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

use super::{filled, manifest, missing, read, sbom, sign, verify, write_manifest, REQUIRED};

use manifest::SEQ;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const INSTALL: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../packaging/install.sh");

/// A folder of its own that goes with the test.
struct Temp(PathBuf);

impl Temp {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "wgrest-release-test-{}-{number}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn openssl(args: &[&str]) {
    let status = Command::new("openssl").args(args).status().unwrap();
    assert!(status.success(), "openssl {args:?}");
}

/// A throw-away key pair: the private file and the public PEM.
fn key(dir: &Path, name: &str) -> (PathBuf, String) {
    let private = dir.join(format!("{name}.key"));
    let public = dir.join(format!("{name}.pub"));
    let (private_text, public_text) = (private.to_str().unwrap(), public.to_str().unwrap());
    openssl(&["genpkey", "-algorithm", "ed25519", "-out", private_text]);
    openssl(&["pkey", "-in", private_text, "-pubout", "-out", public_text]);
    (private.clone(), fs::read_to_string(&public).unwrap())
}

/// The feed's key for apk: an EC key, as apk on OpenWrt takes.
fn feed_key(dir: &Path, name: &str) -> (PathBuf, String) {
    let private = dir.join(format!("{name}.key"));
    let public = dir.join(format!("{name}.pub"));
    let (private_text, public_text) = (private.to_str().unwrap(), public.to_str().unwrap());
    let curve = "ec_paramgen_curve:prime256v1";
    openssl(&[
        "genpkey",
        "-algorithm",
        "EC",
        "-pkeyopt",
        curve,
        "-out",
        private_text,
    ]);
    openssl(&["pkey", "-in", private_text, "-pubout", "-out", public_text]);
    (private.clone(), fs::read_to_string(&public).unwrap())
}

/// An index as `apk mkndx --compression none` writes it, without its signature: the schema and
/// one block of 5 bytes, padded to 8.
const INDEX: &[u8] = b"ADB.indx\x09\0\0\0hello\0\0\0\0\0\0\0";

/// The list of the feed for opkg.
const LIST_FOR_OPKG: &str = "Package: wgrest\nArchitecture: x86_64\n\n";

fn base64_line(pem: &str) -> &str {
    pem.lines().nth(1).unwrap()
}

fn run(command: &mut Command) {
    let status = command.status().unwrap();
    assert!(status.success(), "{command:?}");
}

/// The archive of the program for x86_64.
fn archive() -> String {
    format!("wgrest-{VERSION}-linux-x86_64.tar.gz")
}

/// A repository with every part, two keys of its own, and the files of a release.
struct Fixture {
    temp: Temp,
    present: PathBuf,
    next: PathBuf,
    feed: PathBuf,
    keys: [String; 2],
}

impl Fixture {
    fn root(&self) -> PathBuf {
        self.temp.0.join("root")
    }

    fn dist(&self) -> PathBuf {
        self.temp.0.join("dist")
    }

    fn put(&self, name: &str, text: &str) {
        let path = self.root().join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    fn new() -> Self {
        let temp = Temp::new();
        let (present, present_pem) = key(&temp.0, "present");
        let (next, next_pem) = key(&temp.0, "next");
        let (feed, feed_pem) = feed_key(&temp.0, "feed");
        let fixture = Self {
            keys: [present_pem.clone(), next_pem.clone()],
            temp,
            present,
            next,
            feed,
        };
        fixture.put("packaging/release/feed.pub", &feed_pem);
        fixture.put("packaging/release/present.pub", &present_pem);
        fixture.put("packaging/release/next.pub", &next_pem);
        fixture.put("packaging/install.sh", "A='@KEY_NOW@'\nB='@KEY_NEXT@'\n");
        fixture.put("packaging/image/Dockerfile", "FROM scratch\n");
        fixture.put("packaging/openwrt/feed.sh", "#!/bin/sh\n");
        fs::create_dir_all(fixture.dist()).unwrap();
        for name in REQUIRED {
            let name = name.replace("{version}", VERSION);
            fs::write(fixture.dist().join(&name), format!("the file {name}")).unwrap();
        }
        fs::write(fixture.dist().join("packages.adb"), INDEX).unwrap();
        let list = fixture.temp.0.join("Packages");
        fs::write(&list, LIST_FOR_OPKG).unwrap();
        let packed = Command::new("gzip")
            .args(["-9", "-n", "-c"])
            .arg(&list)
            .output()
            .unwrap();
        fs::write(fixture.dist().join("Packages.gz"), packed.stdout).unwrap();
        // The archive is a real one, as `install.sh` unpacks it.
        let top = format!("wgrest-{VERSION}-linux-x86_64");
        let folder = fixture.temp.0.join(&top);
        fs::create_dir_all(folder.join("systemd")).unwrap();
        fs::write(folder.join("wgrest"), "the program").unwrap();
        run(Command::new("tar")
            .arg("-czf")
            .arg(fixture.dist().join(archive()))
            .arg("-C")
            .arg(&fixture.temp.0)
            .arg(&top));
        let install = filled(&fixture.root()).unwrap();
        fs::write(fixture.dist().join("install.sh"), install).unwrap();
        fixture
    }

    fn sign(&self, key: &Path) -> Result<(), String> {
        sign(&self.root(), &self.dist(), key, &self.feed)
    }

    fn signed(key_of: impl Fn(&Self) -> PathBuf) -> Self {
        let fixture = Self::new();
        write_manifest(&fixture.dist(), false).unwrap();
        fixture.sign(&key_of(&fixture)).unwrap();
        fixture
    }

    /// The program's reader, then the archive for this machine.
    fn rust(&self, lowest: u64) -> Result<(), &'static str> {
        let keys: Vec<[u8; 32]> = self
            .keys
            .iter()
            .filter_map(|k| manifest::public_key(k))
            .collect();
        let read = |name: &str| fs::read(self.dist().join(name)).unwrap();
        let release = manifest::open(
            &read("release.json"),
            &read("release.json.sig"),
            &keys,
            lowest,
        )?;
        let (name, _) = release.package("x86_64").ok_or("no package")?;
        release.check(name, &read(name))
    }

    /// The download and the checks of the real `install.sh`, from this folder instead of the
    /// release page. `None` while the tree has no `install.sh`.
    fn shell(&self) -> Option<Output> {
        let script = fs::read_to_string(INSTALL).ok()?;
        let key = |pem: &str| base64_line(pem).replace("MCowBQYDK2VwAyEA", "");
        let script = script
            .replace("@KEY_NOW@", &key(&self.keys[0]))
            .replace("@KEY_NEXT@", &key(&self.keys[1]));
        // Without the last line, which starts it.
        let (functions, last) = script.trim_end().rsplit_once('\n').unwrap();
        assert!(
            last.starts_with("main "),
            "install.sh starts by its last line"
        );
        let copy = self.temp.0.join("install-functions.sh");
        fs::write(&copy, functions).unwrap();
        let out = Command::new("sh")
            .args([
                "-c",
                ". \"$1\"; RELEASE=file://$2 PROTOCOLS='=file' ARCH=x86_64; fetch",
            ])
            .arg("sh")
            .arg(copy)
            .arg(self.dist())
            .output()
            .unwrap();
        Some(out)
    }

    fn flip(&self, name: &str, at: usize) {
        let path = self.dist().join(name);
        let mut bytes = fs::read(&path).unwrap();
        bytes[at] ^= 1;
        fs::write(path, bytes).unwrap();
    }
}

#[test]
fn a_release_signed_by_either_key_passes_both_readers() {
    for fixture in [
        Fixture::signed(|f| f.present.clone()),
        Fixture::signed(|f| f.next.clone()),
    ] {
        assert_eq!(fixture.rust(SEQ), Ok(()));
        match fixture.shell() {
            Some(out) => {
                assert!(out.status.success(), "{out:?}");
                assert!(!String::from_utf8_lossy(&out.stdout).contains("not checked"));
            }
            None => println!("missing: packaging/install.sh, its checks are not run"),
        }
    }
}

#[test]
fn the_installer_of_a_release_takes_the_files_of_that_release() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let script = filled(&root).unwrap();
    let line = script.lines().find(|l| l.starts_with("RELEASE=")).unwrap();
    let own = format!("https://github.com/suquant/wgrest/releases/download/v{VERSION}");
    assert_eq!(line, format!("RELEASE={own}"));
}

#[test]
fn one_changed_byte_is_refused_by_both_readers() {
    let archive = archive();
    for (name, at) in [
        (archive.as_str(), 20),
        ("release.json", 12),
        ("release.json.sig", 12),
    ] {
        let fixture = Fixture::signed(|f| f.present.clone());
        fixture.flip(name, at);
        assert!(fixture.rust(SEQ).is_err(), "{name}");
        assert!(
            !fixture.shell().is_some_and(|o| o.status.success()),
            "{name}"
        );
    }
}

/// Every bit of the list and of its signature counts, also those that base64 leaves unused.
#[test]
fn one_changed_bit_of_the_list_or_the_signature_is_refused() {
    let fixture = Fixture::signed(|f| f.present.clone());
    for name in ["release.json", "release.json.sig"] {
        let path = fixture.dist().join(name);
        let good = fs::read(&path).unwrap();
        for at in 0..good.len() {
            for bit in 0..8 {
                let mut bad = good.clone();
                bad[at] ^= 1 << bit;
                fs::write(&path, &bad).unwrap();
                assert!(fixture.rust(SEQ).is_err(), "{name}: byte {at}, bit {bit}");
            }
        }
        fs::write(&path, good).unwrap();
    }
    assert_eq!(fixture.rust(SEQ), Ok(()));
}

#[test]
fn a_cut_or_swapped_archive_is_refused_by_both_readers() {
    let fixture = Fixture::signed(|f| f.present.clone());
    let path = fixture.dist().join(archive());
    let good = fs::read(&path).unwrap();
    let other = fs::read(fixture.dist().join(archive().replace("x86_64", "i686"))).unwrap();
    for bad in [&good[..good.len() - 1], &other] {
        fs::write(&path, bad).unwrap();
        assert!(fixture.rust(SEQ).is_err());
        assert!(!fixture.shell().is_some_and(|o| o.status.success()));
    }
}

#[test]
fn verify_reads_every_file_of_the_list() {
    let fixture = Fixture::signed(|f| f.present.clone());
    let keys = [manifest::public_key(&fixture.keys[0]).unwrap()];
    let verify = || verify(&fixture.dist(), &keys, SEQ);
    assert_eq!(verify(), Ok(()));
    for name in REQUIRED {
        let path = fixture.dist().join(name.replace("{version}", VERSION));
        let good = fs::read(&path).unwrap();
        fs::write(&path, &good[..good.len() - 1]).unwrap();
        assert!(verify().is_err(), "{name} was cut");
        fs::remove_file(&path).unwrap();
        assert!(verify().is_err(), "{name} is gone");
        fs::write(&path, good).unwrap();
    }
    assert_eq!(verify(), Ok(()));
}

/// A number that a person has to raise is one day forgotten, and then the older of two releases
/// passes for the newer one.
#[test]
fn the_number_of_a_release_follows_from_its_version() {
    let fixture = Fixture::signed(|f| f.present.clone());
    let list = read(&fixture.dist().join("release.json")).unwrap();
    let list: serde_json::Value = serde_json::from_slice(&list).unwrap();
    let number = VERSION
        .split('.')
        .fold(0, |all, part| all * 1000 + part.parse::<u64>().unwrap());
    assert_eq!(list["seq"], number);
}

#[test]
fn a_lower_seq_is_refused() {
    let fixture = Fixture::signed(|f| f.present.clone());
    assert_eq!(fixture.rust(SEQ + 1), Err("older release"));
}

#[test]
fn a_stranger_key_is_refused_by_both_readers_and_by_sign() {
    let mut fixture = Fixture::signed(|f| f.present.clone());
    let (stranger, _) = key(&fixture.temp.0, "stranger");
    assert!(fixture.sign(&stranger).is_err());
    assert!(!fixture.dist().join("release.json.sig").exists());
    fixture.sign(&fixture.present).unwrap();
    fixture.keys = [
        key(&fixture.temp.0, "other").1,
        key(&fixture.temp.0, "another").1,
    ];
    assert!(fixture.rust(SEQ).is_err());
    assert!(!fixture.shell().is_some_and(|o| o.status.success()));
}

#[test]
fn a_placeholder_key_is_no_key_and_nothing_is_signed_with_it() {
    assert_eq!(manifest::public_key("placeholder\n"), None);
    let fixture = Fixture::new();
    write_manifest(&fixture.dist(), false).unwrap();
    fixture.put("packaging/release/next.pub", "placeholder\n");
    let refused = fixture.sign(&fixture.present).unwrap_err();
    assert!(refused.contains("next.pub"), "{refused}");
    assert!(!fixture.dist().join("release.json.sig").exists());
}

#[test]
fn one_key_in_both_places_is_refused() {
    let fixture = Fixture::new();
    write_manifest(&fixture.dist(), false).unwrap();
    fixture.put("packaging/release/next.pub", &fixture.keys[0]);
    let refused = fixture.sign(&fixture.present).unwrap_err();
    assert!(refused.contains("next.pub"), "{refused}");
}

#[test]
fn the_install_script_of_a_release_holds_both_keys() {
    let fixture = Fixture::new();
    let script = filled(&fixture.root()).unwrap();
    let key = |pem: &str| base64_line(pem).replace("MCowBQYDK2VwAyEA", "");
    assert_eq!(key(&fixture.keys[0]).len(), 44);
    assert_eq!(
        script,
        format!(
            "A='{}'\nB='{}'\n",
            key(&fixture.keys[0]),
            key(&fixture.keys[1])
        )
    );
}

#[test]
fn a_real_release_names_every_missing_part() {
    let fixture = Fixture::new();
    assert_eq!(missing(&fixture.root()), Vec::<String>::new());
    for name in [
        "packaging/install.sh",
        "packaging/image/Dockerfile",
        "packaging/openwrt/feed.sh",
    ] {
        fs::remove_file(fixture.root().join(name)).unwrap();
    }
    fixture.put("packaging/release/present.pub", "placeholder\n");
    let said = missing(&fixture.root()).join("\n");
    for part in ["present.pub", "install.sh", "image/Dockerfile", "feed.sh"] {
        assert!(said.contains(part), "{part} in {said}");
    }
}

#[test]
fn an_install_script_that_takes_no_keys_is_missing() {
    let fixture = Fixture::new();
    fixture.put("packaging/install.sh", "echo no checks\n");
    assert!(missing(&fixture.root()).join("\n").contains("install.sh"));
}

#[test]
fn a_release_without_one_of_its_files_is_not_listed_or_signed() {
    let fixture = Fixture::new();
    write_manifest(&fixture.dist(), false).unwrap();
    for name in REQUIRED {
        let path = fixture.dist().join(name.replace("{version}", VERSION));
        let kept = fs::read(&path).unwrap();
        fs::remove_file(&path).unwrap();
        assert!(fixture.sign(&fixture.present).is_err());
        assert!(write_manifest(&fixture.dist(), false).is_err());
        fs::write(&path, kept).unwrap();
    }
}

#[test]
fn sign_refuses_files_that_are_not_the_listed_ones() {
    let fixture = Fixture::new();
    write_manifest(&fixture.dist(), false).unwrap();
    let refused = |f: &Fixture| f.sign(&f.present).is_err();
    fs::write(fixture.dist().join("extra"), "x").unwrap();
    assert!(refused(&fixture));
    fs::remove_file(fixture.dist().join("extra")).unwrap();
    fixture.flip(&archive(), 0);
    assert!(refused(&fixture));
}

#[test]
fn sign_refuses_an_install_script_with_other_keys_than_the_tree_has() {
    let fixture = Fixture::new();
    fs::write(fixture.dist().join("install.sh"), "A='@KEY_NOW@'\n").unwrap();
    write_manifest(&fixture.dist(), false).unwrap();
    assert!(fixture.sign(&fixture.present).is_err());
}

fn openssl_says_yes(args: &[&str], files: &[&Path]) -> bool {
    Command::new("openssl")
        .args(args)
        .args(files)
        .output()
        .unwrap()
        .status
        .success()
}

/// What opkg does with `usign`: the second line of each file, and Ed25519 over the list.
#[test]
fn the_list_for_opkg_is_signed_as_usign_signs_it() {
    for (next, public) in [(false, "wgrest-usign.pub"), (true, "wgrest-usign-next.pub")] {
        let fixture = Fixture::signed(|f| {
            if next {
                f.next.clone()
            } else {
                f.present.clone()
            }
        });
        let line = |name: &str| {
            let text = fs::read_to_string(fixture.dist().join(name)).unwrap();
            let lines: Vec<_> = text.lines().map(str::to_owned).collect();
            assert_eq!(lines.len(), 2, "{name}");
            (lines[0].clone(), manifest::unbase64(&lines[1]).unwrap())
        };
        let ((head, key), (by, signature)) = (line(public), line("Packages.sig"));
        assert_eq!((&key[..2], &signature[..2]), (&b"Ed"[..], &b"Ed"[..]));
        // opkg finds the key in /etc/opkg/keys by this number.
        assert_eq!(key[2..10], signature[2..10]);
        let number: String = key[2..10].iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(head, format!("untrusted comment: public key {number}"));
        assert_eq!(by, format!("untrusted comment: signed by key {number}"));
        let raw = fixture.temp.0.join("signature");
        fs::write(&raw, &signature[10..]).unwrap();
        let list = fixture.temp.0.join("Packages");
        let pem = fixture.root().join(if next {
            "packaging/release/next.pub"
        } else {
            "packaging/release/present.pub"
        });
        assert!(openssl_says_yes(
            &["pkeyutl", "-verify", "-rawin", "-pubin", "-inkey"],
            &[&pem, Path::new("-in"), &list, Path::new("-sigfile"), &raw],
        ));
    }
}

/// The signature block of apk 3, as `apk adbsign` writes it.
#[test]
fn the_index_for_apk_holds_a_signature_of_the_feed_key() {
    let fixture = Fixture::signed(|f| f.present.clone());
    let signed = fs::read(fixture.dist().join("packages.adb")).unwrap();
    assert_eq!(&signed[..INDEX.len()], INDEX);
    let block = &signed[INDEX.len()..];
    assert_eq!(block.len() % 8, 0);
    let word = u32::from_le_bytes(block[..4].try_into().unwrap());
    assert_eq!(word >> 30, 1, "a block of a signature");
    let head = &block[4..22];
    assert_eq!(head[..2], [0, 4], "version 0, SHA-512");
    let pem = fixture.root().join("packaging/release/feed.pub");
    let der = Command::new("openssl")
        .args(["pkey", "-pubin", "-outform", "DER", "-in"])
        .arg(&pem)
        .output()
        .unwrap()
        .stdout;
    let point = &der[der.len() - 65..];
    let id = ring::digest::digest(&ring::digest::SHA512, point);
    assert_eq!(head[2..], id.as_ref()[..16]);
    let mut message = b"indx".to_vec();
    message.extend_from_slice(head);
    message.extend_from_slice(ring::digest::digest(&ring::digest::SHA512, b"hello").as_ref());
    let (said, signature) = (
        fixture.temp.0.join("said"),
        fixture.temp.0.join("signature"),
    );
    fs::write(&said, message).unwrap();
    let end = (word & 0x3fff_ffff) as usize;
    fs::write(&signature, &block[22..end]).unwrap();
    assert!(openssl_says_yes(
        &["dgst", "-sha512", "-verify"],
        &[&pem, Path::new("-signature"), &signature, &said],
    ));
    // Signing what is signed replaces the signature.
    fixture.sign(&fixture.present).unwrap();
    let again = fs::read(fixture.dist().join("packages.adb")).unwrap();
    assert_eq!(&again[..INDEX.len()], INDEX);
    assert!(again.len() <= INDEX.len() + 104);
    assert_eq!(fixture.rust(SEQ), Ok(()));
}

#[test]
fn the_signed_files_of_the_feed_and_its_keys_are_listed() {
    let fixture = Fixture::signed(|f| f.present.clone());
    let list = read(&fixture.dist().join("release.json")).unwrap();
    let list: serde_json::Value = serde_json::from_slice(&list).unwrap();
    for name in [
        "Packages.sig",
        "packages.adb",
        "wgrest-usign.pub",
        "wgrest-usign-next.pub",
        "wgrest-apk.pem",
    ] {
        let hash = manifest::sha256(&fs::read(fixture.dist().join(name)).unwrap());
        assert_eq!(list["files"][name], hash, "{name}");
    }
}

/// Nothing is touched when the feed cannot be signed with the key of the tree.
#[test]
fn a_feed_is_not_signed_with_a_placeholder_or_another_key() {
    let fixture = Fixture::new();
    write_manifest(&fixture.dist(), false).unwrap();
    let untouched = |f: &Fixture| {
        assert_eq!(fs::read(f.dist().join("packages.adb")).unwrap(), INDEX);
        assert!(!f.dist().join("Packages.sig").exists());
        assert!(!f.dist().join("release.json.sig").exists());
    };
    let (stranger, _) = feed_key(&fixture.temp.0, "stranger");
    let refused = sign(
        &fixture.root(),
        &fixture.dist(),
        &fixture.present,
        &stranger,
    )
    .unwrap_err();
    assert!(refused.contains("feed.pub"), "{refused}");
    untouched(&fixture);
    fixture.put("packaging/release/feed.pub", "placeholder\n");
    let refused = fixture.sign(&fixture.present).unwrap_err();
    assert!(refused.contains("feed.pub"), "{refused}");
    assert!(missing(&fixture.root()).join("\n").contains("feed.pub"));
    untouched(&fixture);
}

#[test]
fn the_parts_list_names_what_is_in_the_program_and_no_more() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let list: serde_json::Value = serde_json::from_str(&sbom::make(&root).unwrap()).unwrap();
    let parts = list["components"].as_array().unwrap();
    let part = |name: &str| parts.iter().find(|p| p["name"] == name);
    // Of the tests, of xtask, and of systems that wgrest is not built for.
    for name in [
        "proptest",
        "utoipa",
        "windows-sys",
        "jni",
        "security-framework",
    ] {
        assert!(part(name).is_none(), "{name}");
    }
    let ring = part("ring").unwrap();
    assert_eq!(ring["hashes"][0]["content"].as_str().unwrap().len(), 64);
    assert_eq!(ring["licenses"][0]["expression"], "Apache-2.0 AND ISC");
    assert_eq!(
        part("wgrest-host").unwrap()["purl"],
        format!("pkg:cargo/wgrest-host@{VERSION}")
    );
    assert!(part("react").is_some(), "the page's parts");
}

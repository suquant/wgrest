use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use ring::digest::{digest, SHA256};
use ring::signature::{Ed25519KeyPair, KeyPair};
use wgrest_core::code::Code;

use super::{run, signed, unbase64, Engine, Manifest, ARCHIVE};

const LICENCE: &str = "## Licence for the fv program\n\nFree to use.\n";

fn key() -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap()
}

fn base64(bytes: &[u8]) -> String {
    const ABC: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, b)| n | (u32::from(*b) << (16 - 8 * i)));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(ABC[(n >> (18 - 6 * i)) as usize & 63]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

struct Rig {
    engine: Engine,
    incoming: PathBuf,
    build: PathBuf,
}

fn rig(name: &str) -> Rig {
    let dir = std::env::temp_dir().join(format!("wgrest-engine-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    for sub in ["engine", "incoming", "build"] {
        fs::create_dir_all(dir.join(sub)).unwrap();
    }
    let mut public = [0; 32];
    public.copy_from_slice(key().public_key().as_ref());
    Rig {
        engine: Engine {
            root: dir.join("engine"),
            key: public,
            arch: "x86_64",
        },
        incoming: dir.join("incoming"),
        build: dir.join("build"),
    }
}

/// The archive as it is published, of a program that says it is `says`.
fn archive(rig: &Rig, version: &str, says: &str) -> Vec<u8> {
    let top = format!("fv-{version}-linux-x86_64");
    let dir = rig.build.join(&top);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("fv"), format!("#!/bin/sh\necho 'fv {says}'\n")).unwrap();
    fs::set_permissions(dir.join("fv"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(dir.join("LICENSE"), LICENCE).unwrap();
    fs::write(dir.join("COPYRIGHT"), "others").unwrap();
    pack(rig, &top)
}

fn pack(rig: &Rig, top: &str) -> Vec<u8> {
    let out = rig.build.join("a.tar.gz");
    let done = Command::new("tar")
        .arg("-czf")
        .arg(&out)
        .arg("-C")
        .arg(&rig.build)
        .arg(top)
        .status()
        .unwrap();
    assert!(done.success());
    fs::read(out).unwrap()
}

fn manifest(version: &str, seq: u64, archive: &[u8]) -> String {
    let name = format!("fv-{version}-linux-x86_64.tar.gz");
    serde_json::json!({"seq": seq, "issued_at": 1, "latest": version, "min_safe": version, "packages": {"x86_64": {"tar":
        {"current": {"version": version, "size": archive.len(), "path": format!("fv-files/{version}/{name}"),
            "files": {name: hex(digest(&SHA256, archive).as_ref())}}}}}})
    .to_string()
}

fn put(rig: &Rig, manifest: &str, signature: &str, archive: &[u8]) {
    fs::write(rig.incoming.join("release.json"), manifest).unwrap();
    fs::write(rig.incoming.join("release.json.sig"), signature).unwrap();
    fs::write(rig.incoming.join(ARCHIVE), archive).unwrap();
}

fn sign(manifest: &str) -> String {
    format!(
        r#"{{"sig":"{}"}}"#,
        base64(key().sign(manifest.as_bytes()).as_ref())
    )
}

/// Puts a good release of `version` into `incoming/`.
fn offer(rig: &Rig, version: &str, seq: u64) -> Vec<u8> {
    let data = archive(rig, version, version);
    let list = manifest(version, seq, &data);
    put(rig, &list, &sign(&list), &data);
    data
}

fn names(dir: &Path) -> Vec<String> {
    let mut all: Vec<_> = fs::read_dir(dir)
        .map(|d| {
            d.map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect()
        })
        .unwrap_or_default();
    all.sort();
    all
}

fn refused(rig: &Rig, lowest: u64) -> Code {
    let code = rig.engine.take_in(&rig.incoming, lowest).unwrap_err().code;
    assert_eq!(names(&rig.incoming), Vec::<String>::new());
    assert_eq!(names(&rig.engine.root), Vec::<String>::new());
    assert_eq!(rig.engine.program(), PathBuf::new());
    code
}

#[test]
fn a_signed_release_is_installed_with_its_licence() {
    let rig = rig("good");
    let data = offer(&rig, "0.30.0", 4);
    // Before it is installed, the sheet shows what the files in the folder say.
    let offered = rig.engine.facts(&rig.incoming);
    assert_eq!(offered.version.as_deref(), Some("0.30.0"));
    assert_eq!(offered.size, Some(data.len() as u64));
    assert_eq!(offered.licence, LICENCE);
    assert_eq!(offered.installed, None);

    assert_eq!(rig.engine.take_in(&rig.incoming, 4).unwrap(), 4);
    let program = rig.engine.program();
    assert!(program.ends_with("0.30.0/fv"), "{program:?}");
    assert_eq!(
        fs::metadata(&program).unwrap().permissions().mode() & 0o777,
        0o755
    );
    assert_eq!(names(&rig.incoming), Vec::<String>::new());
    let facts = rig.engine.facts(&rig.incoming);
    assert_eq!(facts.installed.as_deref(), Some("0.30.0"));
    assert_eq!(facts.licence, LICENCE);
    assert_eq!(
        facts.sha256.map(|h| h.to_string()),
        Some(hex(digest(&SHA256, &data).as_ref()))
    );
    assert!(facts.available);
    assert!(!facts.licence.contains("MIT"));
}

#[test]
fn the_hash_that_is_shown_is_the_one_of_this_file() {
    let rig = rig("hash");
    let data = archive(&rig, "0.30.0", "0.30.0");
    let other = format!(r#""files":{{"a.txt":"{}","#, "0".repeat(64));
    let list = manifest("0.30.0", 4, &data).replace(r#""files":{"#, &other);
    put(&rig, &list, &sign(&list), &data);
    rig.engine.take_in(&rig.incoming, 0).unwrap();
    assert_eq!(
        rig.engine
            .facts(&rig.incoming)
            .sha256
            .map(|h| h.to_string()),
        Some(hex(digest(&SHA256, &data).as_ref()))
    );
}

#[test]
fn one_changed_byte_is_refused_and_nothing_is_left() {
    for which in 0..3 {
        let rig = rig(&format!("byte{which}"));
        let mut data = archive(&rig, "0.30.0", "0.30.0");
        let mut list = manifest("0.30.0", 4, &data);
        let mut signature = sign(&list);
        match which {
            0 => list = list.replace("\"seq\":4", "\"seq\":5"),
            1 => signature.replace_range(8..9, if &signature[8..9] == "A" { "B" } else { "A" }),
            _ => data[20] ^= 1,
        }
        put(&rig, &list, &signature, &data);
        assert_eq!(refused(&rig, 0), Code::DownloadMismatch, "{which}");
    }
}

#[test]
fn an_older_list_and_a_program_that_is_something_else_are_refused() {
    let older = rig("older");
    offer(&older, "0.30.0", 3);
    assert_eq!(refused(&older, 4), Code::DownloadMismatch);
    let other = rig("other");
    let data = archive(&other, "0.30.0", "0.29.0");
    let list = manifest("0.30.0", 4, &data);
    put(&other, &list, &sign(&list), &data);
    assert_eq!(refused(&other, 0), Code::DownloadMismatch);
    // A version that would leave the engine's folder.
    let walk = rig("walk");
    let data = archive(&walk, "0.30.0", "0.30.0");
    let list = manifest("..", 4, &data);
    put(&walk, &list, &sign(&list), &data);
    assert_eq!(refused(&walk, 0), Code::DownloadMismatch);
    // A link where the program should be.
    let link = rig("member");
    archive(&link, "0.30.0", "0.30.0");
    let fv = link.build.join("fv-0.30.0-linux-x86_64/fv");
    fs::remove_file(&fv).unwrap();
    std::os::unix::fs::symlink("/bin/true", &fv).unwrap();
    let data = pack(&link, "fv-0.30.0-linux-x86_64");
    let list = manifest("0.30.0", 4, &data);
    put(&link, &list, &sign(&list), &data);
    assert_eq!(refused(&link, 0), Code::DownloadMismatch);
}

#[test]
fn the_list_as_it_is_published_is_read() {
    let list = include_str!("../../../../tests/fixtures/release/release.json");
    let list: Manifest = serde_json::from_str(list).unwrap();
    let build = list.build("x86_64").unwrap();
    assert_eq!((list.seq, build.size), (4, 8_000_000));
    assert!(signed(&build, "x86_64").is_some());
}

#[test]
fn an_entry_of_another_machine_in_a_form_we_do_not_know_does_no_harm() {
    let rig = rig("strange");
    let data = archive(&rig, "0.30.0", "0.30.0");
    let ours = manifest("0.30.0", 4, &data);
    for strange in ["null", r#""a.pkg""#, r#"{"tar":{}}"#] {
        let list = ours.replacen(
            r#""packages":{"#,
            &format!(r#""packages":{{"macos-aarch64":{strange},"#),
            1,
        );
        assert_ne!(list, ours);
        put(&rig, &list, &sign(&list), &data);
        assert_eq!(rig.engine.take_in(&rig.incoming, 0), Ok(4), "{strange}");
    }
    // A strange row of this machine is refused.
    let own = self::rig("strange-own");
    let broken = r#"{"seq":4,"packages":{"x86_64":{"tar":{}}}}"#;
    put(&own, broken, &sign(broken), &data);
    assert_eq!(refused(&own, 0), Code::DownloadMismatch);
}

#[test]
fn another_machine_has_no_engine_here() {
    let mut rig = rig("arch");
    offer(&rig, "0.30.0", 4);
    rig.engine.arch = "";
    assert!(!rig.engine.facts(&rig.incoming).available);
    assert_eq!(refused(&rig, 0), Code::EngineUnavailable);
}

#[test]
fn a_link_a_pipe_and_a_file_too_large_are_not_read() {
    for which in ["link", "pipe", "large"] {
        let rig = rig(which);
        offer(&rig, "0.30.0", 4);
        let path = rig.incoming.join(ARCHIVE);
        let real = rig.build.join("a.tar.gz");
        fs::remove_file(&path).unwrap();
        match which {
            "link" => std::os::unix::fs::symlink(&real, &path).unwrap(),
            "pipe" => assert!(Command::new("mkfifo")
                .arg(&path)
                .status()
                .unwrap()
                .success()),
            _ => fs::File::create(&path).unwrap().set_len(33 << 20).unwrap(),
        }
        assert_eq!(refused(&rig, 0), Code::DownloadMismatch, "{which}");
        assert!(real.exists(), "the link's target stays");
    }
    let empty = rig("empty");
    assert_eq!(refused(&empty, 0), Code::NotFound);
}

/// An archive that is not there is not found, so another answer says that it was not asked for.
#[test]
fn no_archive_is_read_for_a_list_that_nobody_signed() {
    let rig = rig("unsigned");
    let data = archive(&rig, "0.30.0", "0.30.0");
    let list = manifest("0.30.0", 4, &data);
    let other = sign(&manifest("0.31.0", 5, &data));
    for signature in [other.as_str(), "{}"] {
        put(&rig, &list, signature, b"");
        fs::remove_file(rig.incoming.join(ARCHIVE)).unwrap();
        assert_eq!(refused(&rig, 0), Code::DownloadMismatch, "{signature}");
    }
}

#[test]
fn what_is_checked_is_the_copy_not_the_file_that_can_still_change() {
    let rig = rig("copy");
    offer(&rig, "0.30.0", 4);
    let copy = rig.engine.take(&rig.incoming).unwrap();
    put(&rig, "{}", "{}", b"other");
    assert_eq!(rig.engine.install(&copy, 0).unwrap(), 4);
}

#[test]
fn an_update_stands_beside_the_old_one_and_can_be_taken_back() {
    let rig = rig("update");
    offer(&rig, "0.30.0", 4);
    rig.engine.take_in(&rig.incoming, 0).unwrap();
    for (version, seq) in [("0.31.0", 5), ("0.32.0", 6)] {
        offer(&rig, version, seq);
        rig.engine.take_in(&rig.incoming, seq - 1).unwrap();
    }
    assert!(rig.engine.program().ends_with("0.32.0/fv"));
    assert_eq!(names(&rig.engine.root), ["0.31.0", "0.32.0", "installed"]);
    rig.engine.go_back().unwrap();
    assert!(rig.engine.program().ends_with("0.31.0/fv"));
    rig.engine.remove().unwrap();
    assert_eq!(rig.engine.program(), PathBuf::new());
    assert!(!rig.engine.root.exists());
    rig.engine.remove().unwrap();
}

// Else a power cut in between leaves no engine, and its devices blocked.
#[test]
fn the_same_version_again_takes_the_place_of_its_files_not_of_the_folder() {
    use std::os::unix::fs::MetadataExt;
    let rig = rig("again");
    offer(&rig, "0.30.0", 4);
    rig.engine.take_in(&rig.incoming, 0).unwrap();
    let folder = rig.engine.root.join("0.30.0");
    let before = fs::metadata(&folder).unwrap().ino();
    fs::write(folder.join("fv"), "broken").unwrap();
    fs::remove_file(folder.join("LICENSE")).unwrap();
    offer(&rig, "0.30.0", 4);
    rig.engine.take_in(&rig.incoming, 4).unwrap();
    assert_eq!(fs::metadata(&folder).unwrap().ino(), before);
    assert_ne!(fs::read(folder.join("fv")).unwrap(), b"broken");
    assert_eq!(rig.engine.facts(&rig.incoming).licence, LICENCE);
    assert_eq!(names(&rig.engine.root), ["0.30.0", "installed"]);
}

// The archive was checked before: a disk that is full is not a file that nobody signed.
#[test]
fn a_full_disk_is_not_called_a_wrong_file() {
    let says = |text: &str| {
        let script = format!("echo '{text}' >&2; exit 2");
        run("sh", &["-c", &script], b"").unwrap_err().code
    };
    // GNU tar when nothing fitted, GNU tar when a part did, busybox.
    for full in [
        "tar: fv: Cannot write: No space left on device",
        "tar: fv: Wrote only 6656 of 10240 bytes",
        "tar: write error: No space left on device",
    ] {
        assert_eq!(says(full), Code::DiskFull, "{full}");
    }
    assert_eq!(
        says("tar: fv: Not found in archive"),
        Code::DownloadMismatch
    );
}

#[test]
fn base64_reads_what_it_should() {
    assert_eq!(unbase64("aGVsbG8="), Some(b"hello".to_vec()));
    assert_eq!(unbase64("AAEC"), Some(vec![0, 1, 2]));
    assert_eq!(unbase64("a b"), None);
}

/// `/var` of a router is in memory: an engine put there would be gone after every reboot.
#[test]
fn a_router_keeps_the_engine_on_its_flash() {
    assert_eq!(super::root(true), "/usr/lib/wgrest/engine");
    assert_eq!(super::root(false), super::ROOT);
}

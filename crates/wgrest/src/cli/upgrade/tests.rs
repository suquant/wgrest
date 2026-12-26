//! What the command takes of a signed list.

use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};

use super::{accept, beside, manifest, place};

fn pair() -> Ed25519KeyPair {
    let document = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    Ed25519KeyPair::from_pkcs8(document.as_ref()).unwrap()
}

fn key(pair: &Ed25519KeyPair) -> [u8; 32] {
    pair.public_key().as_ref().try_into().unwrap()
}

const ARCHIVE: &[u8] = b"the archive";

fn list(seq: u64) -> String {
    let arch = manifest::arch();
    let hash = manifest::sha256(ARCHIVE);
    format!(
        "{{\"seq\": {seq}, \"version\": \"3.0.1\", \"packages\": {{\"{arch}\": {{\"tar\": \
         {{\"current\": {{\"version\": \"3.0.1\", \"size\": {}, \"files\": \
         {{\"wgrest-3.0.1-linux-{arch}.tar.gz\": \"{hash}\"}}}}}}}}}}, \"files\": {{}}}}",
        ARCHIVE.len()
    )
}

fn signature(pair: &Ed25519KeyPair, list: &str) -> String {
    const SET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    let (mut bits, mut count) = (0u32, 0);
    for byte in pair.sign(list.as_bytes()).as_ref() {
        bits = (bits << 8) | u32::from(*byte);
        count += 8;
        while count >= 6 {
            count -= 6;
            out.push(SET[(bits >> count) as usize & 63] as char);
        }
    }
    out.push(SET[(bits << (6 - count)) as usize & 63] as char);
    format!("{{\"sig\":\"{out}==\"}}")
}

#[test]
fn a_newer_release_of_a_release_key_is_taken() {
    let ours = pair();
    let list = list(3_000_001);
    let sig = signature(&ours, &list);
    let taken = accept(list.as_bytes(), sig.as_bytes(), &[key(&ours)], 3_000_000).unwrap();
    assert_eq!(taken.release.version, "3.0.1");
    taken.release.check(&taken.archive, ARCHIVE).unwrap();
    assert!(taken.release.check(&taken.archive, b"the archivE").is_err());
}

#[test]
fn the_other_files_come_from_the_version_of_the_list() {
    assert_eq!(beside(list(3_000_001).as_bytes()), "download/v3.0.1");
    for odd in ["3.0.1/../../x", "3.0.1?a", "latest", "3.0.1 "] {
        let list = format!("{{\"version\": \"{odd}\"}}");
        assert_eq!(beside(list.as_bytes()), "latest/download", "{odd}");
    }
    assert_eq!(beside(b"no list"), "latest/download");
}

#[test]
fn a_changed_an_older_an_equal_and_a_foreign_list_are_refused() {
    let ours = pair();
    let keys = [key(&ours)];
    let good = list(3_000_001);
    let sig = signature(&ours, &good);
    let refused = |list: &str, sig: &str, installed| {
        accept(list.as_bytes(), sig.as_bytes(), &keys, installed)
            .err()
            .unwrap_or_else(|| panic!("taken: {list}"))
    };
    let changed = good.replace("3.0.1\", \"packages", "3.0.2\", \"packages");
    assert!(refused(&changed, &sig, 3_000_000).contains("not signed"));
    for installed in [3_000_001, 3_000_002] {
        assert!(refused(&good, &sig, installed).contains("no newer release"));
    }
    let foreign = signature(&pair(), &good);
    assert!(refused(&good, &foreign, 3_000_000).contains("not signed"));
}

#[test]
fn a_file_is_replaced_whole_and_never_written_over() {
    let folder = std::env::temp_dir().join(format!("wgrest-place-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder).unwrap();
    let path = |name: &str| folder.join(name);
    std::fs::write(path("new"), "new").unwrap();
    std::fs::write(path("unit"), "old").unwrap();
    // A second name of the old file sees every byte that is written into it.
    std::fs::hard_link(path("unit"), path("witness")).unwrap();
    place(&path("new"), &path("unit"), 0o644).unwrap();
    assert_eq!(std::fs::read_to_string(path("unit")).unwrap(), "new");
    assert_eq!(std::fs::read_to_string(path("witness")).unwrap(), "old");
    // One that cannot be copied leaves nothing.
    assert!(place(&path("none"), &path("unit"), 0o644).is_err());
    assert!(!path(".wgrest.new").exists());
    std::fs::remove_dir_all(folder).unwrap();
}

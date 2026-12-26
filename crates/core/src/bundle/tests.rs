use super::*;
use crate::conf::tests::{bundle, wg0};

fn sample() -> Bundle {
    bundle(&[
        ("wireguard/wg0.conf", &wg0()),
        ("wgrest.conf", "[Server]\n"),
    ])
}

fn pass(text: &str) -> Secret {
    Secret::new(text.to_owned())
}

#[test]
fn equal_files_give_equal_revisions() {
    let json = r#"{"format":1,"wgrest":"3.0.0","made":1,"files":{"wgrest.conf":"a"}}"#;
    let a: Bundle = serde_json::from_str(json).unwrap();
    let later: Bundle = serde_json::from_str(&json.replace("\"made\":1", "\"made\":2")).unwrap();
    let other: Bundle = serde_json::from_str(&json.replace("\"a\"", "\"b\"")).unwrap();
    assert_eq!(a.revision(), later.revision());
    assert_ne!(a.revision(), other.revision());
}

#[test]
fn a_sealed_backup_opens_with_its_passphrase_only() {
    let sealed = sample().seal(&pass("a long passphrase"), [3; 28]).unwrap();
    let text = sealed.expose();
    assert!(!text.contains("PrivateKey") && !text.contains("wireguard"));
    let opened = Bundle::open(&sealed, Some(&pass("a long passphrase"))).unwrap();
    assert_eq!(opened, sample());
    let code = |text: &str, phrase: Option<&str>| {
        Bundle::open(&pass(text), phrase.map(pass).as_ref())
            .unwrap_err()
            .code
    };
    assert_eq!(
        code(text, Some("a wrong passphrase")),
        Code::BackupPassphrase
    );
    assert_eq!(code(text, None), Code::BackupPassphrase);
    assert_eq!(
        code(&text[..text.len() - 9], Some("a long passphrase")),
        Code::BackupDamaged
    );
    let mut flipped = text.to_owned();
    let at = flipped.find("\"data\":\"").unwrap() + 8;
    let other = if &flipped[at..=at] == "0" { "1" } else { "0" };
    flipped.replace_range(at..=at, other);
    assert_eq!(
        code(&flipped, Some("a long passphrase")),
        Code::BackupPassphrase
    );
    let newer = text.replace("\"wgrest_backup\":1", "\"wgrest_backup\":2");
    assert_eq!(code(&newer, Some("a long passphrase")), Code::BackupNewer);
    // A count of rounds that a stranger picks must not hold the server for hours.
    let slow = text.replace("\"rounds\":600000", "\"rounds\":4000000000");
    assert_eq!(code(&slow, Some("a long passphrase")), Code::BackupDamaged);
    assert_eq!(
        sample().seal(&pass("short"), [0; 28]).unwrap_err().code,
        Code::PasswordShort
    );
}

#[test]
fn an_open_backup_and_names_that_do_not_belong() {
    let plain = serde_json::to_string(&sample()).unwrap();
    assert_eq!(Bundle::open(&pass(&plain), None).unwrap(), sample());
    let code = |text: String| Bundle::open(&pass(&text), None).unwrap_err().code;
    assert_eq!(
        code(plain.replace("\"format\":1", "\"format\":2")),
        Code::BackupNewer
    );
    for name in [
        "wireguard/../x.conf",
        "../wgrest.conf",
        "exits/../../etc.conf",
    ] {
        assert_eq!(
            code(plain.replace("wgrest.conf", name)),
            Code::BackupDamaged,
            "{name}"
        );
    }
    assert_eq!(code("not a backup".into()), Code::BackupDamaged);
}

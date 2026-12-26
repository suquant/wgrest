use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use wgrest_core::code::Code;
use wgrest_core::wire::{LogAction, LogEntry};

use super::*;

/// A file that is not there yet, in a folder of its own.
fn file(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("wgrest-log-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir.join("log.jsonl")
}

fn entry(at: u64, admin: &str) -> LogEntry {
    LogEntry {
        at,
        admin: admin.to_owned(),
        action: LogAction::DeviceRemoved,
        device: Some("k7m2q9x4".parse().unwrap()),
        subject: None,
    }
}

#[test]
fn both_of_two_admins_are_named_and_a_removed_device_has_no_name() {
    let path = file("two");
    assert_eq!(read(&path).unwrap(), []);
    add(&path, &entry(1, "Rosa")).unwrap();
    add(&path, &entry(2, "sam")).unwrap();
    // What is read is what is on the disk: newest first, and it survives a restart.
    assert_eq!(read(&path).unwrap(), [entry(2, "sam"), entry(1, "Rosa")]);
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::read_to_string(&path).unwrap().lines().next().unwrap(),
        r#"{"at":1,"admin":"Rosa","action":"device_removed","device":"k7m2q9x4"}"#
    );
}

#[test]
fn a_line_that_was_cut_off_costs_only_itself() {
    let path = file("cut");
    add(&path, &entry(1, "Rosa")).unwrap();
    let mut text = fs::read(&path).unwrap();
    text.extend_from_slice(b"{\"at\":2,\"adm");
    fs::write(&path, text).unwrap();
    add(&path, &entry(3, "sam")).unwrap();
    assert_eq!(read(&path).unwrap(), [entry(3, "sam"), entry(1, "Rosa")]);
}

#[test]
fn ninety_days_and_1000_lines_are_kept() {
    let path = file("trim");
    trim(&path, 1000).unwrap();
    assert!(!path.exists());
    let day = 24 * 3600;
    let now = 1000 * day;
    add(&path, &entry(now - 90 * day - 1, "old")).unwrap();
    add(&path, &entry(now - 90 * day, "Rosa")).unwrap();
    trim(&path, now).unwrap();
    assert_eq!(read(&path).unwrap(), [entry(now - 90 * day, "Rosa")]);
    for i in 0..1005 {
        add(&path, &entry(now + i, "Rosa")).unwrap();
    }
    // A busy day before the next trim does not make an answer that no line can carry.
    assert_eq!(read(&path).unwrap().len(), 1000);
    trim(&path, now).unwrap();
    let kept = read(&path).unwrap();
    assert_eq!(kept.len(), 1000);
    assert_eq!((kept[0].at, kept[999].at), (now + 1004, now + 5));
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(fs::read_dir(path.parent().unwrap()).unwrap().count(), 1);
}

// Whoever has a login could otherwise hide the admin that he added behind a thousand edits.
#[test]
fn many_lines_of_one_kind_push_out_no_other() {
    let path = file("flood");
    let mut admin = entry(1, "Rosa");
    admin.action = LogAction::AdminChanged;
    add(&path, &admin).unwrap();
    for i in 0..1500 {
        add(&path, &entry(2 + i, "Rosa")).unwrap();
    }
    assert_eq!(read(&path).unwrap().last(), Some(&admin));
    trim(&path, 1).unwrap();
    let kept = read(&path).unwrap();
    assert_eq!((kept.len(), kept[0].at), (1000, 1501));
    assert_eq!(kept[999], admin);
}

#[test]
fn a_log_that_cannot_be_written_or_read_is_said() {
    let path = file("broken");
    let inside = path.join("no").join("log.jsonl");
    assert_eq!(
        add(&inside, &entry(1, "Rosa")).unwrap_err().code,
        Code::DiskFull
    );
    let folder = path.parent().unwrap();
    assert_eq!(read(folder).unwrap_err().code, Code::DiskFull);
    assert_eq!(trim(folder, 1).unwrap_err().code, Code::DiskFull);
}

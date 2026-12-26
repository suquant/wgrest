//! `fake-ctl` answers both of its sockets and keeps every line it was not to get.

#![allow(clippy::unwrap_used)]

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

fn ask(socket: &Path, line: &str) -> serde_json::Value {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut stream = loop {
        match UnixStream::connect(socket) {
            Ok(stream) => break stream,
            Err(e) => assert!(Instant::now() < deadline, "{e}"),
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    writeln!(stream, "{line}").unwrap();
    let mut reply = String::new();
    BufReader::new(stream).read_line(&mut reply).unwrap();
    serde_json::from_str(&reply).unwrap()
}

#[test]
fn both_sockets_answer() {
    let dir = std::env::temp_dir().join(format!("wgrest-ctl-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_fake-ctl"))
        .args(["up", "--iface", "fvpn0", "--run-dir"])
        .arg(&dir)
        .arg("--ctl")
        .arg("--replies")
        .arg(&dir)
        .spawn()
        .unwrap();
    let ctl = dir.join("fvpn0.ctl");
    let mesh = dir.join("fvpn0.mesh");
    let status = ask(&ctl, r#"{"cmd":"status"}"#);
    let unknown = ask(&ctl, r#"{"cmd":"signout"}"#);
    let before = ask(&mesh, r#"{"cmd":"status"}"#);
    ask(&mesh, r#"{"cmd":"exit_on","engine":"kernel"}"#);
    let after = ask(&mesh, r#"{"cmd":"status"}"#);
    ask(&mesh, r#"{"cmd":"share"}"#);
    // From the folder: a command nothing is recorded for, and another state of the mesh.
    std::fs::write(dir.join("signout.json"), r#"{"ok":true}"#).unwrap();
    std::fs::write(dir.join("mesh_status.json"), r#"{"ok":true,"data":7}"#).unwrap();
    let signed_out = ask(&ctl, r#"{"cmd":"signout"}"#);
    let given = ask(&mesh, r#"{"cmd":"status"}"#);
    let strange = std::fs::read_to_string(dir.join("unexpected.log")).unwrap();
    child.kill().unwrap();
    child.wait().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(status["data"]["state"], "connected");
    assert_eq!(unknown["ok"], false);
    assert_eq!(signed_out["ok"], true);
    assert_eq!(given["data"], 7);
    assert_eq!(before["data"]["exit"]["on"], false);
    assert_eq!(after["data"]["exit"]["on"], true);
    assert_eq!(strange, "{\"cmd\":\"share\"}\n");
}

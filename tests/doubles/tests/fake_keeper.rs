//! What no line of the contract can show of `fake-keeper`: the shell's socket, which asks for no
//! login, and `--refuse`.

#![allow(clippy::unwrap_used)]

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[test]
fn the_shell_needs_no_login_and_one_write_is_refused() {
    let path = std::env::temp_dir().join(format!("wgrest-fake-{}.sock", std::process::id()));
    let mut child = Command::new(env!("CARGO_BIN_EXE_fake-keeper"))
        .args(["--refuse", "disk_full", "--socket"])
        .arg(&path)
        .stdin(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let stream = loop {
        match UnixStream::connect(&path) {
            Ok(stream) => break stream,
            Err(e) => assert!(Instant::now() < deadline, "{e}"),
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let mut lines = BufReader::new(stream);
    let mut ask = |act: &str| -> serde_json::Value {
        writeln!(lines.get_mut(), "{{\"id\":1,\"do\":{act}}}").unwrap();
        let mut reply = String::new();
        lines.read_line(&mut reply).unwrap();
        serde_json::from_str::<serde_json::Value>(&reply).unwrap()["reply"].take()
    };
    let stop = r#"{"change":{"change":{"stop":"wg0"}}}"#;
    let refused = ask(stop);
    let done = ask(stop);
    let link = ask(r#"{"admin_link":null}"#);
    let open = ask(r#"{"backup":{}}"#);
    child.kill().unwrap();
    child.wait().unwrap();
    std::fs::remove_file(&path).unwrap();
    assert_eq!(refused["error"]["code"], "disk_full");
    assert!(done["written"].is_object(), "{done}");
    assert_eq!(link["written"]["admin"]["name"], "rosa", "{link}");
    assert!(open["backup"].is_string(), "{open}");
}
